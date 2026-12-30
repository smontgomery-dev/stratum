"""The server's end of the relay: signing in to the devices of a site from here.

A site connector used to receive each device's password and sign in on the spot. Now it
passes traffic only (connector_link.Edge). This module keeps the other end:

1. The connector opens a second, authenticated connection to the hub and says "relay".
   connector_hub.py hands it to serve(), in the process that holds the connection.
2. A Site claims that site's work from the database (connector_hub.work) and runs it
   with the usual drivers (site_jobs.py), in a thread with an event loop of its own.
3. That loop (SiteLoop) cannot open a network connection by itself. Whatever a driver
   opens goes through the connector of the job's site, or fails. So a driver needs no
   change to work at a remote site, and none can miss the site by accident.

HTTPS and SSH end here, on the server, and the drivers check the device's certificate
or host key before they sign in. The connector sees ciphertext. It could still refuse
or cut a connection, or offer a certificate of its own, which then does not match.
"""

import asyncio
import concurrent.futures
import contextvars
import errno
import hashlib
import json
import logging
import shutil
import socket
import tempfile
import threading
import time
import weakref
from contextlib import suppress
from pathlib import Path

import connector_link as link_
import console_relay
import drivers
import events
import firewall_tunnel
import radius_collector
import site_jobs
from connector_link import Pump, Wire, read_frame
from site_jobs import ROUTE

LOG = logging.getLogger(__name__)
_RUNNING: set = set()


def _keep(work):
    """Run a coroutine beside the caller. The event loop holds tasks only weakly, so
    one that nobody keeps can vanish before it finishes."""
    task = asyncio.ensure_future(work)
    _RUNNING.add(task)
    task.add_done_callback(_RUNNING.discard)


PERIOD = 1.5
# A connector that lost its link reconnects within seconds. A new connection of a job
# that is under way waits this long for it.
LINK_WAIT = 20
PING_EVERY = 15
PING_WAIT = 20
# Seconds between two notes of how much passed over a link (hub_traffic.relayed).
COUNT_EVERY = 15
# After its session time a link stays this much longer while work is under way.
RENEW_WAIT = 1800
POLL_SLOTS = ("poll", "poll2", "poll3", "poll4")
MAX_CONSOLES = 4
FAILURES = {
    "outside": lambda: PermissionError(errno.EACCES, "Outside permitted ranges"),
    "refused": lambda: ConnectionRefusedError(errno.ECONNREFUSED, "Refused"),
    "timeout": lambda: TimeoutError("The device did not answer"),
}


def failure(reason):
    make = FAILURES.get(reason)
    return make() if make else OSError(errno.EHOSTUNREACH, "Unreachable")


# --------------------------------------------------------------- the loop


class SiteLoop(asyncio.SelectorEventLoop):
    """An event loop whose connections go through the connector of the job's site."""

    @staticmethod
    def _route():
        route = ROUTE.get()
        if route is None:
            raise PermissionError(errno.EACCES, "No site for this connection")
        return route

    async def create_connection(
        self,
        protocol_factory,
        host=None,
        port=None,
        *,
        ssl=None,
        sock=None,
        server_hostname=None,
        ssl_handshake_timeout=None,
        ssl_shutdown_timeout=None,
        **_,
    ):
        if sock is None:
            sock = await self._route().open(str(host), int(port))
            if ssl and server_hostname is None:
                server_hostname = str(host)
        elif sock.family != socket.AF_UNIX:
            raise PermissionError(errno.EACCES, "No site for this connection")
        try:
            return await super().create_connection(
                protocol_factory,
                ssl=ssl,
                sock=sock,
                server_hostname=server_hostname,
                ssl_handshake_timeout=ssl_handshake_timeout,
                ssl_shutdown_timeout=ssl_shutdown_timeout,
            )
        except BaseException:
            sock.close()
            raise

    async def create_datagram_endpoint(
        self, protocol_factory, local_addr=None, remote_addr=None, **_
    ):
        if remote_addr is None:
            raise PermissionError(errno.EACCES, "Nothing listens here")
        return await self._route().datagrams(protocol_factory, *remote_addr[:2])

    async def sock_connect(self, sock, address):
        if sock.family != socket.AF_UNIX:
            raise PermissionError(errno.EACCES, "No site for this connection")
        return await super().sock_connect(sock, address)


class Datagram(asyncio.DatagramTransport):
    """One UDP conversation with a device, as the drivers see it."""

    def __init__(self, wire, number, address, protocol):
        super().__init__()
        self.wire, self.number, self.address = wire, number, address
        self.protocol = protocol
        self.closed = False
        self.sends: set = set()

    def get_extra_info(self, name, default=None):
        return self.address if name == "peername" else default

    def is_closing(self):
        return self.closed

    def later(self, kind, payload=b""):
        task = asyncio.ensure_future(self.wire.send(kind, self.number, payload))
        self.sends.add(task)
        task.add_done_callback(self.sent)

    def sent(self, task):
        self.sends.discard(task)
        if not task.cancelled():
            task.exception()  # retrieved: the caller's own timeout reports it

    def sendto(self, data, addr=None):
        if not self.closed and len(self.sends) < 256:
            self.later(link_.DATA, data)

    def received(self, payload):
        if not self.closed and payload is not None:
            self.protocol.datagram_received(payload, self.address)

    def granted(self, payload):
        pass

    def failed(self, reason):
        if not self.closed:
            self.protocol.error_received(failure(reason))

    def close(self):
        if not self.closed:
            self.later(link_.CLOSE)
            self.stop()

    abort = close

    def stop(self):
        if not self.closed:
            self.closed = True
            self.wire.streams.pop(self.number, None)
            asyncio.get_running_loop().call_soon(self.protocol.connection_lost, None)


# ------------------------------------------------------------ between threads


class Crossing:
    """A link of one event loop, used from another."""

    def __init__(self, link, loop):
        self.link, self.loop = link, loop

    async def _there(self, work):
        return await asyncio.wrap_future(
            asyncio.run_coroutine_threadsafe(work, self.loop)
        )

    async def send(self, data):
        await self._there(self.link.send(data))

    async def recv(self):
        read = getattr(self.link, "recv_bytes", None) or self.link.recv
        return await self._there(read())

    async def close(self, code=1000, reason=""):
        await self._there(self.link.close(code, reason))


class End:
    """One end of a terminal that starts and ends on this server."""

    def __init__(self):
        self.queue: asyncio.Queue = asyncio.Queue(64)
        self.closed = asyncio.Event()
        self.peer: End = self

    @classmethod
    def pair(cls):
        one, other = cls(), cls()
        one.peer, other.peer = other, one
        other.closed = one.closed
        return one, other

    async def _open(self, work):
        """The result of work, unless the terminal closes first."""
        closing = asyncio.ensure_future(self.closed.wait())
        working = asyncio.ensure_future(work)
        try:
            await asyncio.wait({closing, working}, return_when="FIRST_COMPLETED")
            if working.done():
                return working.result()
            raise ConnectionResetError("The terminal was closed")
        finally:
            closing.cancel()
            working.cancel()

    async def send(self, data):
        await self._open(self.peer.queue.put(data))

    async def recv(self):
        if not self.queue.empty():
            return self.queue.get_nowait()
        return await self._open(self.queue.get())

    async def close(self, code=1000, reason=""):
        self.closed.set()


class CountedWire(Wire):
    """Frames over one link, with their size added to what the site carried."""

    def __init__(self, link, carried):
        super().__init__(link)
        self.carried = carried
        self.images: set[int] = set()  # streams that take software to a switch

    async def send(self, kind, stream=0, payload=b""):
        size = len(payload) + link_.FRAME.size
        self.carried["down"] += size
        if stream in self.images:
            self.carried["software"] += size
        await super().send(kind, stream, payload)


# --------------------------------------------------------------- one site

# Whether a job carries a software image, which is counted apart.
IMAGE: contextvars.ContextVar = contextvars.ContextVar("image", default=False)


def poll_message(pending):
    """Deliver one completed result, oldest first."""
    for slot, task in pending.items():
        if slot in POLL_SLOTS and task.done():
            return slot, task.result()
    if any(slot in pending for slot in POLL_SLOTS):
        return None, "busy"
    return None, None


class Site:
    """The work of one connector: its link, its jobs and their connections."""

    def __init__(self, uid, work, trust):
        self.uid, self.work, self.import_trust = uid, work, trust
        self.wire: CountedWire | None = None
        self.home = None  # the event loop of the link
        self.linked = asyncio.Event()
        self.number = 0
        self.opening: dict[int, asyncio.Future] = {}
        self.pings: dict[int, asyncio.Future] = {}
        self.pending: dict[str, asyncio.Task] = {}
        self.consoles: set = set()
        self.console_reports: list = []
        self.software: asyncio.Task | None = None
        self.software_reports: list = []
        self.holding = False
        self.renewing = False
        self.told = False
        self.worker: asyncio.Task | None = None
        self.nudge = asyncio.Event()
        self.radius: dict = {"digest": ""}
        self.checking: asyncio.Task | None = None
        self.checks: list = []
        self.carried = {"up": 0, "down": 0, "software": 0}
        self.counted = time.monotonic()
        self.place = drivers.Place(networks=("",))
        self.stamp = None
        self.files: dict[str, str] = {}
        self.folder: str | None = None

    # ------------------------------------------------------- connections

    def next(self):
        self.number = (self.number + 1) % 2**32
        return self.number

    async def link(self):
        if self.wire is None:
            try:
                await asyncio.wait_for(self.linked.wait(), LINK_WAIT)
            except TimeoutError:
                pass
        if self.wire is None:
            raise OSError(errno.ENETUNREACH, "The Stratum Relay is not connected")
        return self.wire

    async def ask(self, wire, number, kind, address, port):
        """Have the connector open a stream. Raises what a local attempt would."""
        future = self.opening[number]
        asked = {"kind": kind, "address": address, "port": port}
        try:
            async with asyncio.timeout(link_.DIAL_SECONDS + 5):
                await wire.send(link_.OPEN, number, json.dumps(asked).encode())
                await asyncio.shield(future)
        finally:
            self.opening.pop(number, None)

    async def open(self, address, port):
        """A socket that ends at the device, for asyncio to use as its own."""
        if not drivers.permitted(address):
            raise failure("outside")
        wire = await self.link()
        near, far = socket.socketpair()
        near.setblocking(False)
        far.setblocking(False)
        pump = None
        try:
            reader, writer = await asyncio.open_connection(sock=far)
            number = self.next()
            if IMAGE.get():
                wire.images.add(number)
            future = self.opening[number] = asyncio.get_running_loop().create_future()
            pump = Pump(wire, number, reader, writer, True, future)
            await self.ask(wire, number, "tcp", address, port)
        except BaseException:
            near.close()
            if pump is None:
                far.close()
            else:
                pump.stop()
            raise
        return near

    async def datagrams(self, protocol_factory, address, port):
        address, port = str(address), int(port)
        if not drivers.permitted(address):
            raise failure("outside")
        wire = await self.link()
        number = self.next()
        self.opening[number] = asyncio.get_running_loop().create_future()
        protocol = protocol_factory()
        transport = Datagram(wire, number, (address, port), protocol)
        wire.streams[number] = transport
        try:
            await self.ask(wire, number, "udp", address, port)
        except BaseException:
            wire.streams.pop(number, None)
            transport.later(link_.CLOSE)
            raise
        protocol.connection_made(transport)
        return transport, protocol

    async def answers(self):
        """Whether the connector answers a question asked now."""
        wire, number = self.wire, self.next()
        if wire is None:
            return False
        future = self.pings[number] = asyncio.get_running_loop().create_future()
        try:
            async with asyncio.timeout(PING_WAIT):
                await wire.send(link_.PING, number)
                await future
            return True
        finally:
            self.pings.pop(number, None)

    # -------------------------------------------------------------- link

    async def attach(self, link, home, seconds):
        """Serve one connection of the connector, until it ends."""
        old, wire = self.wire, CountedWire(link, self.carried)
        self.wire, self.home = wire, home
        self.holding = self.renewing = self.told = False
        self.linked.set()
        if old is not None:
            old.close()
            _keep(self.end(old))
        if self.worker is None:
            self.worker = asyncio.create_task(self.run())
        watch = asyncio.create_task(self.watch(wire))
        renew = asyncio.create_task(self.renew(wire, seconds))
        try:
            while True:
                self.take(wire, *await read_frame(link))
        finally:
            watch.cancel()
            renew.cancel()
            if self.wire is wire:
                self.wire = None
                self.linked.clear()
                for future in [*self.opening.values(), *self.pings.values()]:
                    if not future.done():
                        future.set_exception(
                            ConnectionResetError("The Stratum Relay disconnected")
                        )
                        future.exception()  # retrieved, if nobody waits any more
            wire.close()
            self.nudge.set()

    async def end(self, wire, code=1000, reason=""):
        with suppress(Exception):
            await wire.link.close(code, reason)

    async def watch(self, wire):
        """End a link that is dead without having said so."""
        while True:
            await asyncio.sleep(PING_EVERY)
            try:
                await self.answers()
            except (OSError, TimeoutError):
                return await self.end(wire)

    async def renew(self, wire, seconds):
        """Fresh keys and a new look at the pairing, when nothing is under way."""
        await asyncio.sleep(max(1, seconds))
        self.renewing = True
        self.nudge.set()
        until = time.monotonic() + RENEW_WAIT
        while (self.busy() or self.consoles) and time.monotonic() < until:
            await asyncio.sleep(1)
        await self.end(wire)

    def take(self, wire, kind, number, payload):
        self.carried["up"] += len(payload) + link_.FRAME.size
        stream = wire.streams.get(number)
        if kind in (link_.OPENED, link_.FAILED):
            reason = (
                None if kind == link_.OPENED else payload.decode("ascii", "replace")
            )
            future = self.opening.get(number)
            if future is not None and not future.done():
                if reason is None:
                    future.set_result(None)
                else:
                    future.set_exception(failure(reason))
            elif reason is not None and isinstance(stream, Datagram):
                stream.failed(reason)
        elif kind == link_.PONG:
            future = self.pings.get(number)
            if future is not None and not future.done():
                future.set_result(None)
        elif kind == link_.HOLD:
            self.holding, self.told = bool(number), False
            self.nudge.set()
        elif kind == link_.TRUST:
            if len(payload) <= link_.TRUST_LIMIT * 3:
                self.background(self.trust(payload))
        elif kind == link_.HEARD:
            self.background(wire.send(link_.ANSWER, number, self.answer(payload)))
        elif stream is None:
            return
        elif kind == link_.DATA:
            stream.received(payload)
        elif kind == link_.END:
            stream.received(None)
        elif kind == link_.GRANT:
            stream.granted(payload)
        elif kind == link_.CLOSE:
            wire.streams.pop(number, None)
            stream.stop()

    def background(self, work):
        async def quiet():
            try:
                await work
            except Exception as exc:  # noqa: BLE001 - the type is enough
                LOG.debug("Relay task: %s", type(exc).__name__)

        _keep(quiet())

    async def trust(self, payload):
        held = json.loads(payload)
        if isinstance(held, dict):
            await asyncio.to_thread(self.import_trust, self.uid, held)

    def answer(self, payload) -> bytes:
        """The signed answer to a RADIUS accounting packet the connector heard, or
        nothing. The packet itself is stored with the connector's next exchange."""
        secret = self.radius.get("secret")
        if not secret or len(payload) > 5000:
            return b""
        _source, _, data = payload.partition(b" ")
        return radius_collector.response(data, secret.encode()) or b""

    async def checked(self, work):
        """The result of one question to a RADIUS server, kept for the database. None
        when the link broke meanwhile: that says nothing about the server."""
        wire = self.wire
        if wire is None:
            work.close()
            return None
        result = await work
        if self.wire is not wire:
            return None
        self.checks.append(result)
        del self.checks[:-2000]
        return result

    def check_radius(self, wanted):
        """Ask the site's RADIUS servers once a minute, from now on as wanted says."""
        self.radius = wanted
        if self.checking is not None:
            self.checking.cancel()
            self.checking = None
        servers = wanted.get("servers") or []
        if any(s["check"] != "off" for s in servers):
            checker = radius_collector.Checker(
                wanted["secret"].encode(), servers, drivers.permitted, self.checked
            )
            self.checking = self.job(checker.watch())

    # -------------------------------------------------------------- work

    def busy(self):
        """Whether something is under way that a restart would cut off."""
        return bool(self.pending or self.software or self.software_reports)

    def message(self):
        """What the database step is told, in the form connector_hub.work reads."""
        completed, report = poll_message(self.pending)
        message = {
            "poll": report,
            "poll_ready": completed is not None
            or any(k not in self.pending for k in POLL_SLOTS),
            "hold": self.holding or self.renewing or self.wire is None,
            "console": self.console_reports[:4],
            "radius": self.checks[:200],
            "software": {
                "busy": self.software is not None,
                "reports": self.software_reports[:4],
            },
        }
        for kind in ("check", "scan", "action", "port", "test", "capture"):
            task = self.pending.get(kind)
            message[kind] = (
                None if task is None else task.result() if task.done() else "busy"
            )
        if any(self.carried.values()) and (
            self.wire is None or time.monotonic() - self.counted > COUNT_EVERY
        ):
            message["carried"] = dict(self.carried)
        return message, completed

    async def run(self):
        """Take work and give back results, while there is a link or work in hand."""
        try:
            while (
                self.wire is not None
                or self.busy()
                or self.consoles
                or any(self.carried.values())
            ):
                message, completed = self.message()
                try:
                    reply = await asyncio.to_thread(self.work, self.uid, message)
                except PermissionError:
                    return self.revoked()
                except Exception as exc:  # results stay until they are stored
                    events.emit(
                        "connector.exchange.failed",
                        "Stratum Relay exchange failed. Check the hub and database.",
                        error=type(exc).__name__,
                    )
                    LOG.debug("Relay work failure detail", exc_info=True)
                    if isinstance(exc, (ValueError, TypeError, KeyError)):
                        self.delivered(message, completed)  # one bad result, dropped
                    await asyncio.sleep(3)
                    continue
                self.delivered(message, completed)
                self.settle(reply)
                self.start(reply)
                wire = self.wire
                still = message["hold"] and self.holding and not self.busy()
                if still and wire and not self.told:
                    # Nothing more was given out and nothing is under way.
                    self.told = True
                    self.background(wire.send(link_.IDLE))
                more = "poll" in reply and any(
                    k not in self.pending for k in POLL_SLOTS
                )
                await asyncio.sleep(0.2)
                if not more:
                    with suppress(TimeoutError):
                        await asyncio.wait_for(self.nudge.wait(), PERIOD - 0.2)
                self.nudge.clear()
        finally:
            self.worker = None
            self.check_radius({"digest": ""})
            if self.wire is not None:
                # Not expected to happen. The connector comes back and starts it again.
                self.background(self.end(self.wire))
            else:
                SITES.pop(self.uid, None)
                if self.folder:
                    shutil.rmtree(self.folder, ignore_errors=True)
                    self.folder = self.stamp = None

    def revoked(self):
        """The pairing ended: stop what runs and close the link."""
        for task in [*self.pending.values(), *self.consoles, self.software]:
            if task is not None:
                task.cancel()
        self.pending.clear()
        if self.wire is not None:
            wire, self.wire = self.wire, None
            self.linked.clear()
            wire.close()
            _keep(self.end(wire, 1008, "Registration rejected"))

    def delivered(self, message, completed):
        if completed is not None:
            self.pending.pop(completed, None)
        for kind in ("check", "scan", "action", "port", "test", "capture"):
            if message[kind] not in (None, "busy"):
                self.pending.pop(kind, None)
        del self.console_reports[: len(message["console"])]
        del self.checks[: len(message["radius"])]
        if carried := message.get("carried"):
            self.counted = time.monotonic()
            for key, size in carried.items():
                self.carried[key] -= size
        for item in message["software"]["reports"]:
            with suppress(ValueError):
                self.software_reports.remove(item)

    def settle(self, reply):
        """The site's networks and trusted certificates, as the next jobs see them."""
        trust = reply.get("trust") or {}
        stamp = hashlib.sha256(json.dumps(trust, sort_keys=True).encode()).hexdigest()
        if stamp != self.stamp:
            if self.folder is None:
                self.folder = tempfile.mkdtemp(prefix="stratum-site-")
            files = {}
            for key in ("ca", "hosts"):
                if trust.get(key):
                    # A new name each time: a job that runs keeps the file it knows.
                    path = Path(self.folder) / f"{key}-{stamp[:16]}"
                    path.write_text(trust[key], encoding="utf-8")
                    files[key] = str(path)
            self.stamp, self.files = stamp, files
        place = drivers.Place(tuple(reply["networks"]), **self.files, site=self.uid)
        moved, self.place = place != self.place, place
        wanted = reply.get("radius_site") or {"digest": ""}
        if moved or wanted["digest"] != self.radius["digest"]:
            self.check_radius(wanted)

    def job(self, work):
        """A task whose connections go through this site, and only through it."""
        context = contextvars.copy_context()
        context.run(ROUTE.set, self)
        context.run(drivers.PLACE.set, self.place)
        task = asyncio.get_running_loop().create_task(work, context=context)
        task.add_done_callback(lambda _: self.nudge.set())
        return task

    def start(self, reply):
        for kind in site_jobs.LIMITS:
            if kind not in reply:
                continue
            slot = kind
            if kind == "poll":
                slot = next(k for k in POLL_SLOTS if k not in self.pending)
            job = reply[kind]
            task = self.pending[slot] = self.job(site_jobs.perform(kind, job))
            asyncio.get_running_loop().call_later(
                site_jobs.limit(kind, job), self.expire, slot, weakref.ref(task)
            )
        console = reply.get("console")
        if console and len(self.consoles) < MAX_CONSOLES:
            task = self.job(self.console(console))
            self.consoles.add(task)
            task.add_done_callback(self.consoles.discard)
        step = reply.get("software")
        if step and self.software is None:
            self.software = self.job(self.update(step))

    def expire(self, slot, reference):
        task = self.pending.get(slot)
        if task and task is reference():
            task.cancel()
            del self.pending[slot]

    async def console(self, job):
        with suppress(Exception):
            if job["kind"] == "key":
                self.console_reports.append(await site_jobs.console_key(job))
                return
            home, (near, far) = self.home, End.pair()

            async def browser():
                try:
                    if console_relay.LOCAL:
                        await console_relay.arrive(job["id"], far)
                    else:
                        await console_relay.forward(job["id"], job["token"], far)
                finally:
                    await far.close()

            shown = asyncio.run_coroutine_threadsafe(browser(), home)
            here = Crossing(near, home)
            if job["kind"] == "web":
                # A firewall's own web page (firewall_web.py), which checks the
                # certificate itself. This end only opens the address and port.
                work = firewall_tunnel.serve(here, job["address"], int(job["port"]))
                limit = int(job["limit"]) + 60
            else:
                work = site_jobs.console_session(here, job)
                limit = site_jobs.console_limit(job) + 160
            try:
                await asyncio.wait_for(work, limit)
            finally:
                # The last words are read first: the browser's side ends by itself.
                with suppress(Exception):
                    await asyncio.wait_for(asyncio.wrap_future(shown), 5)

    async def update(self, job):
        """One step of a software update, with its progress."""
        IMAGE.set(True)
        last = [0.0]

        def report(step, done, total):
            moment = time.monotonic()
            if moment - last[0] < 3 and done < total:
                return
            last[0] = moment
            self.software_reports[:] = [
                r for r in self.software_reports if "progress" not in r
            ] + [{"id": job["id"], "progress": [step, int(done), int(total)]}]

        try:
            result = await site_jobs.software_step(job, report)
            self.software_reports.append({"id": job["id"], "result": result})
        finally:
            self.software = None


# -------------------------------------------------------------- the thread

SITES: dict[str, Site] = {}
_engine: dict = {"loop": None}
_starting = threading.Lock()


def engine():
    """The event loop for work at remote sites, in a thread of its own."""
    with _starting:
        loop = _engine["loop"]
        if loop is None or loop.is_closed():
            loop = _engine["loop"] = SiteLoop()
            threading.Thread(
                target=loop.run_forever, name="site-relay", daemon=True
            ).start()
        return loop


async def serve(uid, link, work, trust, seconds):
    """Keep one connector's relay link until it closes."""
    home = asyncio.get_running_loop()

    async def attached():
        site = SITES.get(uid)
        if site is None:
            site = SITES[uid] = Site(uid, work, trust)
        await site.attach(Crossing(link, home), home, seconds)

    try:
        await asyncio.wrap_future(
            asyncio.run_coroutine_threadsafe(attached(), engine())
        )
    except concurrent.futures.CancelledError:
        raise asyncio.CancelledError() from None
