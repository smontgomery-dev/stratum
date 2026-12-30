"""What Stratum does at the devices of a site with a connector.

These jobs run on the server (site_relay.py starts them). They use the same drivers as
the central worker, and every connection they open goes through the site's connector,
which only passes the bytes along. The device's password is read here and used here:
it is never part of a message to a connector.
"""

import asyncio
import contextvars
import json
import time
from contextlib import suppress
from ipaddress import IPv4Network

import config_reader
import device_capture
import drivers
import packet_probe
from connector_link import MAX_RESULT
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

# The site whose connector carries this job's connections (site_relay.Site).
ROUTE: contextvars.ContextVar = contextvars.ContextVar("route", default=None)
CONTACT_WAIT = 40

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
# "capture": a packet capture on a switch port (packet_probe.TIMEOUT plus packing the file).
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
# A check that sets a FortiGate up (fortigate_setup.SECONDS and a little more).
SETUP = 64


def limit(kind, job):
    if (
        kind == "poll"
        and isinstance(job, dict)
        and any(job.get(k) for k in ("restart", "clock", "port", "backup", "flare"))
    ):
        return LONG_POLL
    if kind == "check" and isinstance(job, dict) and job.get("task"):
        # Over a command line it takes longer (SECONDS of these two modules).
        long = ("watchguard-", "firewall-", "vpn-")
        return SETUP + 18 * str(job["task"].get("op")).startswith(long)
    return LIMITS[kind]


# Stop trying other platforms once a device rejects the account, to avoid lockouts.
REJECTED = ("Authentication failed", "Access denied")


async def in_contact(since):
    """Whether the site's connector answers this server after `since`: a change that cut
    the site off from Stratum is not kept (drivers "Safe undo")."""
    until = max(since, time.monotonic()) + CONTACT_WAIT
    route = ROUTE.get()
    while time.monotonic() < until:
        with suppress(OSError, TimeoutError):
            if route is not None and await route.answers():
                return True
        await asyncio.sleep(0.2)
    return False


async def change_port(job, account):
    """drivers.port_run, with word from the site for a change that can cut the site off."""
    guard = {"alive": in_contact} if job["port"].get("undo") else {}
    return await port_run(
        job["platform"], job["address"], account, job["port"], **guard
    )


async def execute(kind, job):
    received = time.time()
    changed = None
    try:
        address = job["address"]
        if not permitted(address):
            return {"status": "error", "reason": "Outside permitted ranges"}
        account = [job["username"], job["password"]]
        if kind == "check" and isinstance(job.get("task"), dict):
            import fortigate_setup  # imports most of the server, and through it this module

            return await asyncio.wait_for(
                fortigate_setup.run(address, account, job["task"]),
                fortigate_setup.seconds(job["task"]),
            )
        if kind == "check":
            monitor = ConnectionMonitor(job["platform"])
            return await asyncio.wait_for(monitor.collect(address, *account), 14)
        # The server decides whether routing is read (on unless it sets
        # STRATUM_ROUTING=0) and sends the SSH host key it trusts for this device.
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
        if isinstance(job.get("flare"), dict) and result.get("status") != "error":
            import flare_unifi  # imports most of the server, and through it this module

            result["_flare"] = await flare_unifi.renew(address, account, job["flare"])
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
    except Exception:  # noqa: BLE001 - never keep vendor responses or exception text
        failed = {"status": "error", "reason": "Monitoring unavailable"}
        # What became of a port is known, whatever went wrong after it.
        return failed | ({"_port": changed} if changed else {})


async def reachable(address, port):
    try:
        _, writer = await asyncio.wait_for(asyncio.open_connection(address, port), 2.5)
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
        # A port read or change (port_config.py). port_run checks the
        # address against the permitted networks and returns outcome codes only.
        account = [job["username"], job["password"]]
        result = await change_port(job, account)
        return {"id": job["id"], "result": result}
    if kind == "test":
        # A real device test (device_tests.py). Private data is replaced here, before
        # the report is stored.
        account = [job["username"], job["password"]]
        result = await device_capture.run_test(
            job["platform"], job["address"], account, job
        )
        return {"id": job["id"], "result": result}
    if kind == "capture":
        # A packet capture on a switch port (packet_captures.py).
        return {"id": job["id"], "result": await packet_probe.run_capture(job)}
    if kind == "action":
        # An approved UniFi restart or PoE power-cycle (unifi_actions.py).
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
            "reason": "Observation exceeds the Stratum Relay size limit",
        }
    return {"id": job["id"], "result": result}


async def console_key(job):
    """The host key of a switch for the administrator to confirm: a console report."""
    try:
        if not permitted(job["address"]):
            raise PermissionError()
        key = await drivers.console_key(job["address"], job.get("legacy", True))
        return {"id": job["id"], "key": drivers.known_hosts_line(job["address"], key)}
    except Exception:  # noqa: BLE001 - report a fixed failure, never device text
        return {"id": job["id"], "error": "unreadable"}


def console_limit(job) -> int:
    """Seconds a console may stay open: what the job says, within 5 minutes to 12 hours."""
    limit = job.get("limit")
    if not isinstance(limit, int) or isinstance(limit, bool):
        return 1800
    return max(300, min(43200, limit))


async def console_session(link, job):
    """One terminal: SSH to the switch (pinned host key), passed to the browser.

    link has send and recv, and leads to the browser's terminal (console_relay.py)."""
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
        await relay(link, shell, job)
    finally:
        finished.set()
        if not shell.done():
            holder.cancel()
        await asyncio.gather(holder, return_exceptions=True)
        if shell.done() and not shell.cancelled():
            shell.exception()  # retrieved: a refused session's error is not logged


async def relay(ws, shell, job):
    """Pass the terminal between the browser and the switch once SSH is open."""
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
            # The terminal ends at its limit; this is the backstop.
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


async def software_step(job, report):
    """One step of a software update (software_updates.py). The image goes from here to
    the switch through the connector, which does not keep a copy."""
    import software_updates  # imports most of the server, and through it this module

    path = None
    if job.get("step") == "stage":
        path = software_updates.path_of(
            {"id": job["image"], "filename": job["filename"]}
        )
    try:
        return await firmware_step(dict(job, received=time.time()), path, report)
    except Exception:  # noqa: BLE001 - never keep device or exception text
        return {"code": "failed"}
