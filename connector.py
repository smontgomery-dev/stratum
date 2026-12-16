"""Outbound-only site service. No listener, database or interactive console."""

import asyncio
import json
import logging
import os
import random
import re
import socket
import ssl
import weakref
from contextlib import asynccontextmanager, suppress
from ipaddress import IPv4Network
from pathlib import Path

from websockets.asyncio.client import connect
from websockets.exceptions import ConnectionClosed, WebSocketException

import config_reader

try:
    import site_guard
except ImportError:  # older installed runtimes can still receive monitoring updates
    site_guard = None  # type: ignore[assignment]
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
from drivers import ConnectionMonitor, observe, permitted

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
LIMITS = {"poll": 60, "check": 22, "scan": 900}
# Hub replies stay small, except a signed code update (compressed, about 100 KiB).
MAX_REPLY = 2 * 1024 * 1024
# A staged release is confirmed after this many exchanges with the hub.
CONFIRM_AFTER = 3
# Stop trying other platforms once a device rejects the account, to avoid lockouts.
REJECTED = ("Authentication failed", "Access denied")


async def execute(kind, job):
    try:
        address = job["address"]
        if not permitted(address):
            return {"status": "error", "reason": "Outside permitted ranges"}
        account = [job["username"], job["password"]]
        if kind == "check":
            monitor = ConnectionMonitor(job["platform"])
            return await asyncio.wait_for(monitor.collect(address, *account), 14)
        result = await observe(
            job["platform"],
            address,
            account,
            job["routing"] and os.getenv("STRATUM_ROUTING") == "1",
        )
        if job.get("backup"):
            await config_reader.capture(job["platform"], address, account, result)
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


def expire(pending, kind, reference):
    # A prolonged outage must not retain site observations indefinitely.
    task = pending.get(kind)
    if task and task is reference():
        task.cancel()
        del pending[kind]


@asynccontextmanager
async def outbound(host, port, context, folder=None):
    """The hub link. Direct: mutual TLS. Tunnel: public TLS to the proxy, then the
    end-to-end channel from connector_link, so the proxy only relays ciphertext."""
    # A preconnected socket fixes the destination, including during HTTP redirects.
    sock = await asyncio.to_thread(socket.create_connection, (host, port), 8)
    try:
        sock.setblocking(False)
        async with connect(
            f"wss://{host}:{port}{PATH}",
            sock=sock,
            server_hostname=host,
            ssl=context,
            proxy=None,
            compression=None,
            logger=WIRE_LOG,
            open_timeout=10,
            close_timeout=3,
            max_size=MAX_REPLY,
            additional_headers=access_headers() if tunnel_mode() else None,
        ) as ws:
            if tunnel_mode():
                secured, _ = await tunnel_client(ws, host, "site", folder=folder)
                yield secured
            else:
                yield ws
    finally:
        sock.close()


def context_for(folder):
    if tunnel_mode():
        # The proxy's public certificate. The hub is checked inside the channel.
        return public_context()
    return tls(folder, server=False)


async def probe(host, folder):
    """Verify mutual trust and protocol without registering or claiming a job."""
    async with outbound(host, PORT, context_for(folder), folder) as ws:
        await ws.send("probe")
        if await asyncio.wait_for(ws.recv(), 8) != "ready":
            raise PermissionError()


ROLES = {"active": "connected", "standby": "standby"}


async def channel(
    host, port, context, folder, pending, connected, notify, runtime=None
):
    async with outbound(host, port, context, folder) as ws:
        path = folder / "pairing-code"
        code = path.read_text(encoding="ascii").strip() if path.is_file() else ""
        await ws.send(code or "resume")
        del code
        if await asyncio.wait_for(ws.recv(), 8) != "paired":
            raise PermissionError()
        logging.getLogger(__name__).info(
            "Connected to the Stratum hub using %s.",
            "the encrypted tunnel channel" if tunnel_mode() else "mutual TLS",
        )
        connected.set()
        notify("connected")
        shown = "connected"
        exchanges = 0
        guard = site_guard.Session(folder) if runtime and site_guard else None
        hold = False
        while True:
            # Two independent slots keep enrollment tests responsive during long polls.
            message = {}
            for kind in ("poll", "check", "scan"):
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
            if runtime is not None:
                # Lets the hub keep every connector on the central version.
                message["version"] = runtime.describe()
                if hold:
                    message["hold"] = True
            await ws.send(json.dumps(message))
            jobs = json.loads(await asyncio.wait_for(ws.recv(), 10))
            if guard:
                guard.pulse(jobs.pop("guard_lease", None))
                if "guard" in message and message["guard"] != "busy":
                    pending.pop("guard", None)
                    if "guard" in jobs:
                        pending["guard"] = asyncio.create_task(
                            guard.start(jobs.pop("guard"))
                        )
            exchanges += 1
            offer = jobs.pop("update", None)
            if runtime is not None:
                if exchanges == CONFIRM_AFTER:
                    runtime.healthy()
                if offer and not hold and runtime.stage(offer):
                    # Finish the jobs in hand, take no new ones, then restart on the release.
                    hold = True
                    notify("updating")
                if hold and not pending:
                    raise runtime.Restart()
            # The hub names a standby role when another connector covers the site.
            role = ROLES.get(jobs.pop("role", "active"), "connected")
            if role != shown:
                shown = role
                notify(role)
            for kind, value in message.items():
                if kind in LIMITS and value != "busy":
                    pending.pop(kind, None)
                    if kind in jobs:
                        pending[kind] = asyncio.create_task(perform(kind, jobs[kind]))
                        asyncio.get_running_loop().call_later(
                            LIMITS[kind],
                            expire,
                            pending,
                            kind,
                            weakref.ref(pending[kind]),
                        )
            del jobs, message
            await asyncio.sleep(PERIOD)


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


async def run(host, folder, *, port=PORT, notify=lambda state: None, runtime=None):
    validate(host, os.getenv("MANAGEMENT_CIDRS", ""))
    context = context_for(folder)
    pending: dict[str, asyncio.Task] = {}
    delay = 1
    try:
        while True:
            connected = asyncio.Event()
            try:
                await channel(
                    host, port, context, folder, pending, connected, notify, runtime
                )
            except ConnectionClosed as error:
                notify(
                    "rejected" if error.rcvd and error.rcvd.code == 1008 else "retrying"
                )
                logging.getLogger(__name__).warning(
                    "Hub closed the connection. Check the pairing and service status."
                )
            except (ssl.SSLCertVerificationError, TunnelRefused):
                notify("certificate")
                logging.getLogger(__name__).warning(
                    "Hub certificate verification failed. Check DNS, clock and CA."
                )
            except (OSError, WebSocketException, ValueError, TimeoutError):
                notify("retrying")
                logging.getLogger(__name__).warning(
                    "Link unavailable. Check TCP 443, certificates and pairing. Retrying."
                )
            finally:
                if task := pending.pop("guard", None):
                    task.cancel()
                    await asyncio.gather(task, return_exceptions=True)
            if connected.is_set():
                delay = 1
            await asyncio.sleep(delay + random.random())
            delay = min(30, delay * 2)
    finally:
        for task in pending.values():
            task.cancel()
        await asyncio.gather(*pending.values(), return_exceptions=True)


if __name__ == "__main__":
    logging.basicConfig(level=logging.WARNING)
    logging.getLogger(__name__).setLevel(logging.INFO)
    asyncio.run(
        run(
            os.getenv("CONNECTOR_HOST", ""),
            Path(os.getenv("CONNECTOR_TLS", "connector-secrets/site")),
        )
    )
