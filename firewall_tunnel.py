"""Carry TCP connections to one firewall over one connection to the server.

The server uses this to open the web page of a firewall at a remote site for an
administrator (firewall_web.py). The process with the page and the one that holds the
site connector's link (site_relay.py) can be two, so this carries bytes between them for
one address and port, nothing else. The bytes are TLS between the server and the
firewall, so the connector they pass sees no page and no password.

A frame is one letter, a stream number (4 bytes) and data: O opens a stream, D carries
data, A says how much was taken, C closes. A stream has at most WINDOW bytes on the way,
so a slow one does not hold up the others.
"""

import asyncio
import contextlib

WINDOW = 256 * 1024
BLOCK = 32 * 1024
STREAMS = 32
DIAL = 8


class Closed(Exception):
    """The connection between the two ends is gone."""


class Stream:
    def __init__(self, mux, number):
        self.mux, self.number = mux, number
        self.inbox: asyncio.Queue = asyncio.Queue()
        self.waiting = 0  # Bytes in the inbox.
        self.credit = WINDOW
        self.room = asyncio.Event()
        self.room.set()
        self.closed = False

    async def read(self):
        """The next block, or b"" at the end."""
        data = await self.inbox.get()
        if data:
            self.waiting -= len(data)
            await self.mux.send(b"A", self.number, len(data).to_bytes(4, "big"))
        return data

    async def write(self, data):
        while data:
            while self.credit <= 0 and not self.closed:
                self.room.clear()
                await self.room.wait()
            if self.closed:
                raise Closed()
            part = data[: min(BLOCK, self.credit)]
            data = data[len(part) :]
            self.credit -= len(part)
            await self.mux.send(b"D", self.number, part)

    def end(self):
        if not self.closed:
            self.closed = True
            self.room.set()
            self.inbox.put_nowait(b"")

    async def close(self):
        if not self.closed:
            self.end()
            with contextlib.suppress(Exception):
                await self.mux.send(b"C", self.number)
        self.mux.streams.pop(self.number, None)


class Mux:
    """Both ends. dial: how this end reaches the firewall, on the end that does."""

    def __init__(self, link, dial=None):
        self.link, self.dial = link, dial
        self.streams: dict[int, Stream] = {}
        self.tasks: set = set()
        self.last = 0
        self.gone = False

    async def send(self, kind, number, data=b""):
        # As text: the channel through Cloudflare Tunnel (connector_link.py) carries no
        # other frames. Every byte is one character.
        await self.link.send((kind + number.to_bytes(4, "big") + data).decode("latin-1"))  # fmt: skip

    async def open(self):
        if self.gone or len(self.streams) >= STREAMS:
            raise Closed()
        self.last += 1
        stream = self.streams[self.last] = Stream(self, self.last)
        await self.send(b"O", stream.number)
        return stream

    async def run(self):
        """Serve frames until the connection ends."""
        try:
            while True:
                frame = await self.link.recv()
                if not isinstance(frame, str) or len(frame) < 5:
                    return
                frame = frame.encode("latin-1")
                await self.take(frame[:1], int.from_bytes(frame[1:5], "big"), frame[5:])
        finally:
            self.gone = True
            for stream in list(self.streams.values()):
                stream.end()
            for task in list(self.tasks):
                task.cancel()
            await asyncio.gather(*self.tasks, return_exceptions=True)

    async def take(self, kind, number, data):
        if kind == b"O":
            if self.dial is None or number in self.streams:
                raise Closed()
            if len(self.streams) >= STREAMS:
                return await self.send(b"C", number)
            stream = self.streams[number] = Stream(self, number)
            task = asyncio.create_task(self.serve(stream))
            self.tasks.add(task)
            task.add_done_callback(self.tasks.discard)
            return None
        known = self.streams.get(number)
        if known is None:
            return None  # Closed here while this was on its way.
        if kind == b"D":
            known.waiting += len(data)
            if known.waiting > WINDOW:
                raise Closed()  # The other end does not keep to the window.
            if data and not known.closed:
                known.inbox.put_nowait(data)
        elif kind == b"A" and len(data) == 4:
            known.credit = min(WINDOW, known.credit + int.from_bytes(data, "big"))
            known.room.set()
        elif kind == b"C":
            known.end()
            self.streams.pop(number, None)
        return None

    async def serve(self, stream):
        try:
            async with asyncio.timeout(DIAL):
                reader, writer = await self.dial()
        except (OSError, TimeoutError):
            return await stream.close()
        return await pump(stream, reader, writer)


async def pump(stream, reader, writer):
    """Join a stream and a socket until either ends."""

    async def out():
        while data := await stream.read():
            writer.write(data)
            await writer.drain()

    async def back():
        while data := await reader.read(BLOCK):
            await stream.write(data)

    tasks = [asyncio.create_task(out()), asyncio.create_task(back())]
    try:
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        await stream.close()
        writer.close()
        with contextlib.suppress(Exception):
            await writer.wait_closed()


async def serve(link, address, port):
    """The far side of one session: this address and port, nothing else."""
    await Mux(link, lambda: asyncio.open_connection(address, port)).run()
