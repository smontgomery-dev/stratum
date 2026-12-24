"""Outbound-only site service. No listener or database.

The remote console for this site's switches runs here (console_work): the hub asks
for a switch's SSH host key or a terminal, and a terminal is relayed over a second
outbound connection to the hub. See console_relay.py on the server.
"""

import asyncio
import json
import logging
import os
import random
import re
import socket
import ssl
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

import config_reader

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
    import device_capture
except ImportError:  # installs from before real device tests
    device_capture = None  # type: ignore[assignment]
try:
    import packet_probe
except ImportError:  # installs from before packet capture
    packet_probe = None  # type: ignore[assignment]
try:
    import firewall_tunnel
except ImportError:  # installs from before firewall web pages
    firewall_tunnel = None  # type: ignore[assignment]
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
    import wan_speed
except ImportError:  # installs from before speed tests
    wan_speed = None  # type: ignore[assignment]
try:
    import site_guard
except ImportError:  # older installed runtimes can still receive monitoring updates
    site_guard = None  # type: ignore[assignment]
import connector_link
import drivers
from connector_link import (
    MAX_RESULT,
    PATH,
    WIRE_LOG,
    TunnelRefused,
    access_headers,
    public_context,
    tls,
    tunnel_client,
    tunnel_mode,
)
from drivers import (
    ConnectionMonitor,
    firmware_step,
    observe,
    permitted,
    port_run,
    read_clock,
    restart,
    run_unifi_action,
    save_startup,
)

PERIOD = 1.5
PORT = 443
# Discovery scans: the management port each platform's fixed identity read uses.
SCAN_PORTS = {
    "nxos": 443,
    "eos": 443,
    "iosxe": 443,
    "sonic": 443,
    "os10": 443,
    "aoscx": 443,
    "aoss": 443,
    "junos": 3443,
    "ios": 22,
}
SCAN_WIDTH = 32
SCAN_SECONDS = 840
# "port": a port read or change, run at once (drivers.UNDO_TIMEOUT plus a save).
# "test": a real device test (device_capture.TIMEOUT plus cleaning what was read).
# "capture": a packet capture (packet_probe.TIMEOUT plus packing the file).
LIMITS = {
    "poll": 60,
    "check": 22,
    "scan": 900,
    "action": 30,
    "port": 145,
    "test": 200,
    "capture": 230,
}
# A poll that also reads a backup, checks the clock or restarts the device gets the longer lease the
# hub grants it (connector_hub.LONG_POLL).
LONG_POLL = 150


def limit(kind, job):
    if (
        kind == "poll"
        and isinstance(job, dict)
        and any(job.get(k) for k in ("restart", "clock", "port", "backup"))
    ):
        return LONG_POLL
    return LIMITS[kind]


# Hub replies stay small, except a signed code update (compressed, about 100 KiB).
MAX_REPLY = 2 * 1024 * 1024
# A staged release is confirmed after this many exchanges with the hub.
CONFIRM_AFTER = 3
# Stop trying other platforms once a device rejects the account, to avoid lockouts.
REJECTED = ("Authentication failed", "Access denied")


# When the last exchange that the hub answered began. A change that can cut the site off
# is only kept once an exchange that began after it was answered (drivers "Safe undo").
CONTACT = {"at": 0.0}
CONTACT_WAIT = 40


async def in_contact(since):
    """Whether the hub answered an exchange that began after `since`."""
    until = time.monotonic() + CONTACT_WAIT
    while CONTACT["at"] <= since:
        if time.monotonic() > until:
            return False
        await asyncio.sleep(0.2)
    return True


async def change_port(job, account):
    """drivers.port_run, with word from the hub for a change that can cut the site off."""
    guard = {"alive": in_contact} if job["port"].get("undo") else {}
    return await port_run(
        job["platform"], job["address"], account, job["port"], **guard
    )


async def execute(kind, job):
    received = time.time()
    try:
        address = job["address"]
        if not permitted(address):
            return {"status": "error", "reason": "Outside permitted ranges"}
        account = [job["username"], job["password"]]
        if kind == "check":
            monitor = ConnectionMonitor(job["platform"])
            return await asyncio.wait_for(monitor.collect(address, *account), 14)
        # The server decides whether routing is read (on unless it sets
        # STRATUM_ROUTING=0) and sends the SSH host key it trusts for this device.
        changed = None
        if isinstance(job.get("port"), dict):
            # Before the poll, so the poll shows the port as it now is.
            changed = await change_port(job, account)
        result = await observe(
            job["platform"],
            address,
            account,
            bool(job.get("routing")),
            host_key=job.get("host_key"),
        )
        if changed:
            result["_port"] = changed
        if job.get("save") and result.get("status") != "error":
            # Before the backup read, so a backup taken now matches startup.
            result["_save"] = await save_startup(job["platform"], address, account)
        if job.get("backup"):
            await config_reader.capture(job["platform"], address, account, result)
        if result.get("status") != "error":
            # The job carries the server's time, so a wrong clock on this host
            # does not count against the device.
            if isinstance(job.get("clock"), dict):
                clock = dict(job["clock"], received=received)
                result["_clock"] = await read_clock(
                    job["platform"], address, account, clock
                )
            if isinstance(job.get("restart"), dict):
                # Last: the device goes down.
                order = dict(job["restart"], received=received)
                result["_restart"] = await restart(
                    job["platform"], address, account, order
                )
        return result
    except Exception:  # noqa: BLE001 - never send vendor responses or exception text to the hub
        return {"status": "error", "reason": "Monitoring unavailable"}


async def reachable(address, port):
    try:
        _, writer = await asyncio.wait_for(asyncio.open_connection(address, port), 1.5)
    except (OSError, TimeoutError):
        return False
    writer.close()
    with suppress(Exception):
        await writer.wait_closed()
    return True


async def identify(address, platforms, account):
    """Try the fixed identity read for platforms whose management port answers.

    Credentials only reach a device whose HTTPS certificate or SSH host key the
    site already trusts, because the drivers verify before authenticating.
    """
    ports = {}
    for port in dict.fromkeys(SCAN_PORTS[p] for p in platforms):
        ports[port] = await reachable(address, port)
    tries = [p for p in platforms if ports[SCAN_PORTS[p]]][:3]
    if not tries:
        return None
    reason = "Monitoring unavailable"
    for platform in tries:
        try:
            result = await asyncio.wait_for(
                ConnectionMonitor(platform).collect(address, *account), 14
            )
        except Exception:  # noqa: BLE001 - never forward vendor text
            result = {"status": "error", "reason": "Monitoring unavailable"}
        if result.get("status") in ("online", "partial"):
            return {**result, "address": address, "platform": platform}
        reason = str(result.get("reason") or reason)
        if reason.startswith(REJECTED):
            break
    return {"address": address, "platform": None, "status": "error", "reason": reason}


async def sweep(job):
    networks = [IPv4Network(n) for n in job["networks"].split(",")]
    hosts = [
        str(h)
        for net in networks
        for h in (net.hosts() if net.prefixlen < 31 else net)
        if permitted(str(h))
    ][:1024]
    account = [job["username"], job["password"]]
    platforms = [p for p in job["platforms"] if p in SCAN_PORTS]
    gate = asyncio.Semaphore(SCAN_WIDTH)

    async def one(address):
        async with gate:
            return await identify(address, platforms, account)

    found = await asyncio.wait_for(
        asyncio.gather(*(one(h) for h in hosts)), SCAN_SECONDS
    )
    return {"scanned": len(hosts), "found": [f for f in found if f]}


async def perform(kind, job):
    if kind == "port":
        # A port read or change (port_config.py on the hub). port_run checks the
        # address against the permitted networks and returns outcome codes only.
        account = [job["username"], job["password"]]
        result = await change_port(job, account)
        return {"id": job["id"], "result": result}
    if kind == "test":
        # A real device test (device_tests.py on the hub). Private data is replaced
        # here, before the report leaves the site.
        account = [job["username"], job["password"]]
        if device_capture is None:
            return {"id": job["id"], "result": {"code": "unsupported"}}
        result = await device_capture.run_test(
            job["platform"], job["address"], account, job
        )
        return {"id": job["id"], "result": result}
    if kind == "capture":
        # A packet capture on this host or on a switch port (packet_captures.py on the hub).
        if packet_probe is None:
            return {"id": job["id"], "result": {"code": "unsupported"}}
        return {"id": job["id"], "result": await packet_probe.run_capture(job)}
    if kind == "action":
        # An approved UniFi restart or PoE power-cycle (unifi_actions.py on the hub).
        return {"id": job["id"], "result": await run_unifi_action(job)}
    if kind == "scan":
        try:
            result = await sweep(job)
        except Exception:  # noqa: BLE001 - report an empty scan, never exception text
            result = {"scanned": 0, "found": []}
        return {"id": job["id"], "result": result}
    result = await execute(kind, job)
    if len(json.dumps(result)) > MAX_RESULT - 16384:
        result = {
            "status": "error",
            "reason": "Observation exceeds the connector size limit",
        }
    return {"id": job["id"], "result": result}


POLL_SLOTS = ("poll", "poll2", "poll3", "poll4")
# Host keys read for the remote console, reported in the next exchange.
CONSOLE_RESULTS: list = []
CONSOLE_SESSIONS: set = set()
MAX_CONSOLES = 4


async def console_key(job):
    try:
        if not permitted(job["address"]):
            raise PermissionError()
        key = await drivers.console_key(job["address"], job.get("legacy", True))
        CONSOLE_RESULTS.append(
            {"id": job["id"], "key": drivers.known_hosts_line(job["address"], key)}
        )
    except Exception:  # noqa: BLE001 - report a fixed failure, never device text
        CONSOLE_RESULTS.append({"id": job["id"], "error": "unreadable"})


def console_limit(job) -> int:
    """Seconds a console may stay open: what the hub says, within 5 minutes to 12 hours."""
    limit = job.get("limit")
    if not isinstance(limit, int) or isinstance(limit, bool):
        return 1800
    return max(300, min(43200, limit))


async def console_session(host, port, context, folder, job):
    """One terminal: SSH to the switch (pinned host key), relayed to the hub.

    The SSH login and the second hub connection both take several round trips,
    so they run side by side: the terminal is ready when the slower of the two
    is, not after both in turn. The job came over the authenticated exchange, and
    a session the hub then refuses is closed at once."""
    import asyncssh

    if not permitted(job["address"]):
        return
    loop = asyncio.get_running_loop()
    shell = loop.create_future()
    finished = asyncio.Event()

    async def hold():
        # Opens and closes the SSH session in this one task.
        try:
            async with drivers.console_shell(
                job["address"],
                job["username"],
                job["password"],
                asyncssh.import_known_hosts(job["host_key"] + "\n"),
                job.get("legacy", True),
            ) as pair:
                shell.set_result(pair)
                await finished.wait()
        except Exception as exc:  # noqa: BLE001 - reported below as a fixed code
            if not shell.done():
                shell.set_exception(exc)
        finally:
            if not shell.done():
                shell.cancel()

    holder = asyncio.create_task(hold())
    try:
        async with outbound(host, port, context, folder) as ws:
            await ws.send(f"console:{job['id']}:{job['token']}")
            if await asyncio.wait_for(ws.recv(), 8) != "console":
                return
            await relay(ws, shell, job)
    finally:
        finished.set()
        if not shell.done():
            holder.cancel()
        await asyncio.gather(holder, return_exceptions=True)
        if shell.done() and not shell.cancelled():
            shell.exception()  # retrieved: a refused session's error is not logged


async def web_session(host, port, context, folder, job):
    """A firewall's web page for an administrator: bytes between the hub and one
    address and port inside this site's networks. TLS runs from the server to the
    firewall, so nothing on the page can be read here."""
    if not permitted(job["address"]) or not 1 <= int(job["port"]) <= 65535:
        return
    async with outbound(host, port, context, folder) as ws:
        await ws.send(f"console:{job['id']}:{job['token']}")
        if await asyncio.wait_for(ws.recv(), 8) != "console":
            return
        async with asyncio.timeout(console_limit(job) + 60):
            await firewall_tunnel.serve(ws, job["address"], int(job["port"]))


async def relay(ws, shell, job):
    """Pass the terminal between the hub and the switch once SSH is open."""
    opened = False
    try:
        proc, old = await shell
        opened = True
        # "legacy": the switch offered only older SSH algorithms.
        await ws.send(json.dumps({"ready": True, **({"legacy": True} if old else {})}))

        async def down():
            while True:
                frame = json.loads(await ws.recv())
                if frame.get("resize"):
                    cols, rows = frame["resize"]
                    proc.change_terminal_size(
                        max(20, min(300, int(cols))),
                        max(4, min(100, int(rows))),
                    )
                elif isinstance(frame.get("data"), str):
                    proc.stdin.write(frame["data"][:8192])
                    await proc.stdin.drain()

        async def up():
            while True:
                block = await proc.stdout.read(8192)
                if not block:
                    return
                await ws.send(json.dumps({"data": block}))

        tasks = [asyncio.create_task(down()), asyncio.create_task(up())]
        try:
            # The hub ends the session at its limit; this is the backstop.
            await asyncio.wait(
                tasks,
                return_when=asyncio.FIRST_COMPLETED,
                timeout=console_limit(job) + 60,
            )
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
    except Exception as exc:  # noqa: BLE001 - a fixed code, never device text
        if not opened:
            # Tell the administrator why (drivers.SSH_FAILURES), not just that.
            with suppress(Exception):
                await ws.send(
                    json.dumps(
                        {
                            "error": drivers.ssh_failure(exc),
                            "kind": drivers.failure_kind(exc),
                        }
                    )
                )
    finally:
        with suppress(Exception):
            await ws.send(json.dumps({"closed": True}))


def console_work(host, port, context, folder, job):
    """Start a console job from the hub without holding up the exchange."""
    if not isinstance(job, dict) or len(CONSOLE_SESSIONS) >= MAX_CONSOLES:
        return
    if job.get("kind") == "key":
        work = console_key(job)
    elif job.get("kind") == "session":
        work = console_session(host, port, context, folder, job)
    elif job.get("kind") == "web" and firewall_tunnel is not None:
        work = web_session(host, port, context, folder, job)
    else:
        return

    async def guarded():
        with suppress(Exception):
            await asyncio.wait_for(work, console_limit(job) + 160)

    task = asyncio.create_task(guarded())
    CONSOLE_SESSIONS.add(task)
    task.add_done_callback(CONSOLE_SESSIONS.discard)


# The launcher's writable state folder (Docker /state, Windows Site\\updates,
# native CONNECTOR_STATE), or None when run without the launcher.
STATE: dict = {"path": None}


# Software updates (software_updates.py on the server): one step at a time. Reports go
# back in the next exchanges; the image comes over its own authenticated stream.
SOFTWARE: dict = {"task": None, "reports": []}
SOFTWARE_KEEP = 14 * 86400


def software_report(item):
    """Queue a report; a newer progress line replaces an unsent older one."""
    reports = SOFTWARE["reports"]
    if "progress" in item:
        reports[:] = [
            r for r in reports if not ("progress" in r and r["id"] == item["id"])
        ]
    reports.append(item)
    del reports[:-8]


def software_message():
    task = SOFTWARE["task"]
    return {
        "busy": task is not None and not task.done(),
        "reports": SOFTWARE["reports"][:4],
    }


async def download_image(host, port, context, folder, job, report):
    """The image for a stage step, from the hub, checked against its SHA-256.
    Cached by hash so several switches at the site share one download."""
    import hashlib
    import shutil

    if not re.fullmatch(r"[0-9a-f]{64}", str(job.get("sha256"))) or not re.fullmatch(
        r"[A-Za-z0-9][A-Za-z0-9._-]{0,120}\.bin", str(job.get("filename"))
    ):
        return None
    # The launcher's state folder: the install folder is read-only to the service
    # on Docker and Windows.
    cache = Path(STATE["path"] or folder) / "software"
    place = cache / job["sha256"]
    final = place / job["filename"]
    if (place / "verified").is_file() and final.is_file():
        return final
    place.mkdir(parents=True, exist_ok=True)
    # Older downloads nobody used for two weeks.
    for other in cache.iterdir():
        with suppress(OSError):
            if other != place and time.time() - other.stat().st_mtime > SOFTWARE_KEEP:
                shutil.rmtree(other, ignore_errors=True)
    partial = place / (job["filename"] + ".part")
    offset = partial.stat().st_size if partial.is_file() else 0
    size = int(job["size"])
    if offset > size:
        partial.unlink()
        offset = 0
    if shutil.disk_usage(place).free < size - offset + 256 * 1024 * 1024:
        return None
    async with outbound(host, port, context, folder) as ws:
        await ws.send(f"software:{job['id']}:{offset}")
        header = json.loads(await asyncio.wait_for(ws.recv(), 15))
        if header.get("size") != size or header.get("offset") != offset:
            return None
        with partial.open("ab") as out:
            received = offset
            while True:
                frame = await asyncio.wait_for(ws.recv(), 120)
                if isinstance(frame, str):
                    if json.loads(frame).get("done"):
                        break
                    return None
                out.write(frame)
                received += len(frame)
                if received > size:
                    return None
                report("download", received, size)
    if partial.stat().st_size != size:
        return None

    def digest():
        sha = hashlib.sha256()
        with partial.open("rb") as source:
            while block := source.read(4 * 1024 * 1024):
                sha.update(block)
        return sha.hexdigest()

    if await asyncio.to_thread(digest) != job["sha256"]:
        partial.unlink()
        return None
    os.replace(partial, final)
    (place / "verified").write_text(job["sha256"])
    return final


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


async def software_step(host, port, context, folder, job):
    job = dict(job, received=time.time())
    lease = job["id"]
    last = [0.0]

    def report(step, done, total):
        moment = time.monotonic()
        if moment - last[0] < 3 and done < total:
            return
        last[0] = moment
        software_report({"id": lease, "progress": [step, int(done), int(total)]})

    try:
        path = None
        if job.get("step") == "stage":
            try:
                path = await download_image(host, port, context, folder, job, report)
            except Exception:  # noqa: BLE001 - reported as a fixed code
                path = None
            if path is None:
                software_report({"id": lease, "result": {"code": "download"}})
                return
        result = await firmware_step(job, path, report)
    except Exception:  # noqa: BLE001 - never send device or exception text
        result = {"code": "failed"}
    software_report({"id": lease, "result": result})


def software_work(host, port, context, folder, job):
    if not isinstance(job, dict) or not permitted(str(job.get("address", ""))):
        return
    task = SOFTWARE["task"]
    if task is not None and not task.done():
        return
    SOFTWARE["task"] = asyncio.create_task(
        software_step(host, port, context, folder, job)
    )


# Internet speed tests (speedtests.py on the server): one at a time, in threads.
SPEED = wan_speed.Runner() if wan_speed is not None else None


def poll_message(pending):
    """Deliver one completed result, oldest first, within the existing frame limit."""
    for slot, task in pending.items():
        if slot in POLL_SLOTS and task.done():
            return slot, task.result()
    if any(slot in pending for slot in POLL_SLOTS):
        return None, "busy"
    return None, None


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
    if not re.fullmatch(r"https?://[^\s/]+(:\d{1,5})?/?", value):
        raise ValueError("Set CONNECTOR_PROXY to http://HOST:PORT")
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
        raise OSError("No connector endpoint")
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
        # pings keep console and download streams alive between frames.
        "ping_interval": 20,
        "ping_timeout": 20,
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
                "Cloudflare blocked the connector (Bot Fight Mode, a WAF rule or an "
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
                "The hub address answered without the connector path. Turn on tunnel "
                "mode on the server (./stratumctl set-tunnel) or check the address."
            ),
        )
    if status in (401, 403):
        return (
            "refused",
            (
                "A proxy in front of the hub refused the connector. If Cloudflare "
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


# Site settings the hub sends (networks, firewalls), applied without a restart.
CONFIG: dict = {"digest": None, "firewalls": set(), "ports": None}
# Once-a-second pings of this site's internet connection, when the hub asks for them.
PROBER = site_probe.Prober() if site_probe else None
# NetFlow and sFlow from this site's devices, when the hub turned it on.
FLOWS = flow_collector.Collector() if flow_collector else None
# The decrypted copy of traffic a firewall sends to a network card of this computer,
# read where the hub names the card (packet_probe.Observer). Older installs have none.
DECRYPTED = getattr(packet_probe, "Mirror", lambda: None)()
# What arrives on each listener of this connector.
ACTIVITY = getattr(site_receiver, "ACTIVITY", None)
# DNS, web, application and call quality checks the hub asks for.
SYNTHETICS = synthetic_probe.Runner(permitted) if synthetic_probe else None
# Ping tests (pings.py on the server): one at a time, in a thread.
PINGS = ping_probe.Runner(permitted) if ping_probe else None
# RADIUS accounting from this site's servers and switches, and checks of its RADIUS
# servers. Its settings hold a shared secret: they are kept in memory only.
RADIUS = radius_collector.Collector() if radius_collector else None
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
            DECRYPTED.configure(DECRYPTED.settings(copied), rules)
        except ValueError:
            copied = None
            DECRYPTED.configure(None)
    # Syslog and trap ports set in the console. None: this computer's own setting.
    ports = data.get("ports")
    if not isinstance(ports, dict):
        ports = None
    CONFIG.update(digest=digest, firewalls=firewalls, ports=ports)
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
        kept = {"ports", "flows", "synthetics", "decrypted"} <= saved.keys()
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
            "Connected to the Stratum hub.",
            level=logging.INFO,
            transport="tunnel"
            if tunnel_mode()
            else "signed channel"
            if connector_link.protected(ident)
            else "mutual TLS",
            storage=connector_link.key_store(ident),
        )
        connected.set()
        notify("connected")
        shown = "connected"
        exchanges = 0
        guard = site_guard.Session(folder) if runtime and site_guard else None
        hold = False
        leaving = False
        while True:
            # A hub that does not recognize poll_ready still sees the legacy
            # poll field as busy and will not send concurrent work.
            completed, report = poll_message(pending)
            message = {
                "poll": report,
                "poll_ready": completed is not None
                or any(k not in pending for k in POLL_SLOTS),
            }
            for kind in ("check", "scan", "action", "port", "test", "capture"):
                task = pending.get(kind)
                message[kind] = (
                    None if task is None else task.result() if task.done() else "busy"
                )
            if guard and runtime.mode != "trial":
                targets, recovery = guard.available()
                work = pending.get("guard")
                if recovery or work:
                    message["guard_recovery"] = recovery
                    message["guard_targets"] = targets
                    message["guard"] = (
                        None
                        if work is None
                        else work.result()
                        if work.done()
                        else "busy"
                    )
                    if work:
                        message["guard_ticket"] = guard.ticket
            # The LAN address lets Switch setup aim syslog and SNMP here, never at the hub.
            lan = lan_address(ws)
            if lan:
                message["lan"] = lan
            if runtime is not None:
                # Lets the hub keep every connector on the central version.
                message["version"] = runtime.describe()
                if hold:
                    message["hold"] = True
            own = OUTER["own"]
            if own is not None and not leaving:
                message["outer"] = own.report()
                if own.holding():
                    # An install is about to replace this program: take nothing new.
                    message["hold"] = True
            if leaving:
                # Uninstall requested: finish the jobs in hand, then confirm and stop.
                message["hold"] = True
                message["uninstall"] = "pending" if pending else "done"
            if packet_probe is not None and exchanges % CAPTURE_STATUS_EVERY == 0:
                message["capture_sources"] = await asyncio.to_thread(
                    packet_probe.sources
                )
            batch = []
            if intake is not None and not leaving:
                # Syslog and SNMP traps from this site's devices, inside the channel.
                size = batch_size()
                batch = intake.peek(size) if size else intake.peek()
                if batch:
                    message["syslog"] = batch
                if exchanges % INTAKE_STATUS_EVERY == 0 or getattr(
                    intake, "changed", False
                ):
                    tune_intake(intake)
                    message["intake"] = intake.status()
                    message["snmp_digest"] = intake.snmp_digest
            reported = CONSOLE_RESULTS[:4]
            if reported:
                message["console"] = reported
            software = software_message()
            message["software"] = software
            speed = SPEED.message() if SPEED is not None else None
            if speed:
                message["speed"] = speed
            pinged = PINGS.message() if PINGS is not None else None
            if pinged:
                message["ping"] = pinged
            # Certificate rotation and pushed settings (hubs from 2026-12-19 on).
            identity = rotation.report(ident)
            if identity:
                message["identity"] = identity
                if rotation.request:
                    message["renew"] = rotation.request
            message["config"] = CONFIG["digest"]
            # DHCP/DNS agents of this site: their reports and pairings (dhcp_role.py).
            relayed = agents.outgoing() if agents is not None and not leaving else None
            if relayed:
                message["dhcp"] = relayed
            # Latency, jitter and loss of this site's internet connection.
            measured = PROBER.message() if PROBER and not leaving else None
            if measured:
                message["probe"] = measured
            flows = FLOWS.message() if FLOWS and not leaving else None
            if flows:
                message["flows"] = flows
            # What each listener receives, for the console (listeners.py).
            heard = ACTIVITY.message() if ACTIVITY and not leaving else None
            if heard:
                message["listeners"] = heard
            checked = SYNTHETICS.message() if SYNTHETICS and not leaving else None
            if checked:
                message["synthetics"] = checked
            copied = DECRYPTED.message() if DECRYPTED and not leaving else None
            if copied:
                message["decrypted"] = copied
            accounted = RADIUS.message() if RADIUS and not leaving else None
            if accounted:
                message["radius"] = accounted
            began = time.monotonic()
            await ws.send(json.dumps(message))
            jobs = json.loads(await asyncio.wait_for(ws.recv(), 10))
            if not isinstance(jobs, dict):
                raise TypeError()
            CONTACT["at"] = began
            if "config" in jobs:
                apply_config(jobs.pop("config"), intake)
                RULES["after"] = 0.0
            if not leaving:
                await rules_start(host, port, context, folder)
            if jobs.pop("rotate", None) is True and rotation.writable:
                await rotation.start()
            if "renewed" in jobs and rotation.request is not None:
                if rotation.finish(jobs.pop("renewed")):
                    note(
                        "connector.certificate.rotated",
                        "Stored a new connector certificate. Reconnecting with it.",
                        level=logging.INFO,
                    )
                    rotated = True
                else:
                    rotated = False
            else:
                rotated = False
            del CONSOLE_RESULTS[: len(reported)]
            # Delivered: drop exactly the reports this exchange carried.
            for item in software["reports"]:
                with suppress(ValueError):
                    SOFTWARE["reports"].remove(item)
            software_work(host, port, context, ident, jobs.pop("software", None))
            console_work(host, port, context, ident, jobs.pop("console", None))
            if speed:
                SPEED.delivered(speed)
                SPEED.start(jobs.pop("speed", None), proxy_address())
            if pinged:
                PINGS.delivered(pinged)
                PINGS.start(jobs.pop("ping", None))
            if jobs.get("uninstalled"):
                raise Uninstalled()
            if jobs.pop("uninstall", None) and not leaving:
                leaving = True
                notify("uninstalling")
                note(
                    "connector.uninstall",
                    "Stratum asked this connector to uninstall. Finishing current work.",
                    level=logging.INFO,
                )
            if intake is not None:
                intake.delivered(len(batch))
                intake.configure_snmp(jobs.pop("snmp", None))
            del batch
            if measured:
                PROBER.delivered(measured)
            if flows:
                FLOWS.delivered(flows)
            if heard:
                ACTIVITY.delivered()
            if checked:
                SYNTHETICS.delivered(checked)
            if copied:
                DECRYPTED.delivered(copied)
            if accounted:
                RADIUS.delivered(accounted)
            if RADIUS is not None and "radius" in jobs:
                RADIUS.apply(jobs.pop("radius"))
            if relayed:
                agents.delivered(relayed)
                agents.apply(jobs.pop("dhcp", None))
            if guard:
                guard.pulse(jobs.pop("guard_lease", None))
                if "guard" in message and message["guard"] != "busy":
                    pending.pop("guard", None)
                    if "guard" in jobs:
                        pending["guard"] = asyncio.create_task(
                            guard.start(jobs.pop("guard"))
                        )
            exchanges += 1
            if OUTER["own"] is not None:
                OUTER["own"].answered()
            outer_start(host, port, context, ident, "own", jobs.pop("outer", None))
            chosen = agents.outer if agents is not None else None
            if chosen and chosen.pop("fresh", False):
                outer_start(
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
                if exchanges == CONFIRM_AFTER:
                    runtime.healthy()
                if offer and not hold and runtime.stage(offer):
                    # Finish the jobs in hand, take no new ones, then restart on the release.
                    hold = True
                    notify("updating")
                # A speed or ping test takes about a minute: let it finish and report first.
                testing = any(m and (m["busy"] or m["report"]) for m in (speed, pinged))
                if hold and not pending and not testing:
                    raise runtime.Restart()
                idle = not pending and not testing and not software_message()["busy"]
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
            for kind, value in message.items():
                if kind in LIMITS:
                    if kind == "poll":
                        if completed is not None:
                            pending.pop(completed, None)
                    elif value == "busy":
                        continue
                    else:
                        pending.pop(kind, None)
                    if kind in jobs:
                        slot = kind
                        if kind == "poll":
                            slot = next(k for k in POLL_SLOTS if k not in pending)
                        pending[slot] = asyncio.create_task(perform(kind, jobs[kind]))
                        asyncio.get_running_loop().call_later(
                            limit(kind, jobs[kind]),
                            expire,
                            pending,
                            slot,
                            weakref.ref(pending[slot]),
                        )
            del jobs, message, report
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
    path = marker(folder, runtime)
    with suppress(OSError):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            "Uninstalled from Stratum. Remove this connector from the host.\n",
            encoding="ascii",
        )
    for name in SECRETS:
        with suppress(OSError):
            (Path(folder) / name).unlink(missing_ok=True)


async def stay_down(runtime):
    """Docker restarts an exited container, so idle there. Other installs simply stop."""
    if runtime is not None and runtime.kind == "docker":
        await asyncio.Event().wait()


def note(event, text, level=logging.WARNING, **fields):
    """A catalogued event when events.py is installed, else a plain log line."""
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
        port = int(os.getenv("CONNECTOR_AGENT_PORT", "") or dhcp_role.PORT)
    except (OSError, ssl.SSLError, ValueError) as exc:
        note(
            "connector.agents.unavailable",
            "DHCP/DNS agents cannot reach this connector: its certificate could not be read.",
            reason=type(exc).__name__,
        )
        return None
    try:
        return await listener.start("0.0.0.0", port)
    except OSError as exc:
        note(
            "connector.agents.unavailable",
            f"DHCP/DNS agents cannot reach this connector: TCP {port} could not be "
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
            note(
                "connector.agents.listening",
                f"TCP {port} is free again. DHCP/DNS agents can reach this connector.",
                level=logging.INFO,
            )


async def run(host, folder, *, port=PORT, notify=lambda state: None, runtime=None):
    folder = Path(folder)
    if marker(folder, runtime).exists():
        notify("uninstalled")
        note(
            "connector.uninstalled",
            "This connector was uninstalled from Stratum. Remove it from this host.",
        )
        return await stay_down(runtime)
    state = runtime.state if runtime is not None else None
    STATE["path"] = state
    # Networks the hub sent last time replace the ones from the install.
    load_config()
    validate(host, os.getenv("MANAGEMENT_CIDRS", ""))
    pending: dict[str, asyncio.Task] = {}
    delay = 1
    intake = None
    if site_receiver is not None and site_receiver.enabled():
        intake = site_receiver.Intake()
        intake.request_ports(CONFIG["ports"])
        await intake.start()
        tune_intake(intake)
    outer_ready(runtime)
    agents = await agent_listener(intake, runtime)
    try:
        while True:
            connected = asyncio.Event()
            quick = False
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
                await channel(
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
                )
            except Uninstalled:
                if runtime is not None:
                    # The running code reached the hub; never roll back to code without this path.
                    runtime.healthy()
                decommission(folder, runtime)
                notify("uninstalled")
                note(
                    "connector.uninstalled",
                    "Uninstalled from Stratum. The pairing is revoked. Remove this connector from the host.",
                )
                break
            except Rotated:
                quick = True
            except ConnectionClosed as error:
                code = error.rcvd.code if error.rcvd else None
                if code == 1000 and connected.is_set():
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
                        "The hub refused this connector. Check the pairing in Sites, Connectors.",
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
                if task := pending.pop("guard", None):
                    task.cancel()
                    await asyncio.gather(task, return_exceptions=True)
            if quick:
                delay = 1
                await asyncio.sleep(0.2 + random.random() * 0.5)
                continue
            if connected.is_set():
                delay = 1
            await asyncio.sleep(delay + random.random())
            delay = min(30, delay * 2)
    finally:
        if PROBER is not None:
            PROBER.close()
        if FLOWS is not None:
            FLOWS.close()
        if DECRYPTED is not None:
            DECRYPTED.configure(None)
        if SYNTHETICS is not None:
            SYNTHETICS.close()
        if RADIUS is not None:
            RADIUS.close()
        if intake is not None:
            intake.close()
        if agents is not None:
            agents.close()
        for task in pending.values():
            task.cancel()
        await asyncio.gather(*pending.values(), return_exceptions=True)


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
