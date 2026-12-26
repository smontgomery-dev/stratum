"""Logs kept on the connector's own disk while the hub cannot be reached.

The receiver (site_receiver.Intake) holds about 20,000 messages in memory, which a
busy firewall fills in under a minute. When the hub is away, or takes messages more
slowly than they arrive, this module moves the oldest ones to disk and hands them
over once the hub answers again, next to the live ones.

What reaches the disk is unreadable there. Logs can hold passwords, so each chunk is
sealed to a key that only the Stratum server has (sealed.py). Without that key from
the hub nothing is written, and memory is all there is.

The disk cannot fill up: the chunks stay under a limit, a part of the disk is always
left free, and nothing is kept longer than KEEP. The oldest chunk goes first, and
what was lost that way is counted and reported.

The name of a chunk says only its order, its id, how many messages it holds and from
when. The hub remembers the ids it stored, so a chunk that is sent twice counts once.

Copies of client DHCP requests are not kept: they say what a client is now, and the
next one says it again.
"""

from __future__ import annotations

import asyncio
import base64
import json
import logging
import os
import re
import secrets
import shutil
import threading
import time
import zlib
from pathlib import Path

try:
    import sealed
except ImportError:  # pragma: no cover - releases from before sealed storage
    sealed = None  # type: ignore[assignment]

LOG = logging.getLogger("stratum.spool")
FOLDER = "log-spool"
RECORDS = 2000  # in one chunk, as many as the hub takes in one exchange
RAW = 1_000_000  # bytes in one chunk before it is compressed
KEEP = 14 * 86400
LIMIT = 10 * 1024**3
SHARE = 0.10  # of the disk, when that is less than LIMIT
FLOOR = 2 * 1024**3  # always left free, or FREE of the disk when that is more
FREE = 0.10
AWAY = 20  # seconds without an answer before messages go to disk
EVERY = 60  # seconds between two chunks while few messages arrive
CROWDED = 10_000  # messages in memory from which they go to disk anyway
ANSWER = 30  # first pause after a chunk that got no answer or was not taken
NAME = re.compile(r"^(\d{12})-([0-9a-f]{16})-(\d{1,5})-(\d{1,12})-(\d{1,12})\.sealed$")


def arrived(record, t) -> int:
    """When a message reached its receiver, for the server. One that waited here during
    an outage (connector_health.accept_spooled marks it late) may be days old."""
    received = record.get("received")
    limit = KEEP + 86400 if record.get("late") is True else 86400
    if isinstance(received, (int, float)) and abs(received - t) < limit:
        return int(received)
    return t


class Chunk:
    def __init__(self, path, size):
        self.path, self.size = path, size
        named = NAME.fullmatch(path.name)
        assert named is not None  # callers look at the name first
        number, ident, count, first, last = named.groups()
        self.id: str = ident
        self.number, self.count = int(number), int(count)
        self.first, self.last = int(first), int(last)


class Spool:
    """The chunks on disk. Safe to use from two threads."""

    def __init__(self, folder, limit=None, usage=shutil.disk_usage):
        self.folder = Path(folder)
        self.asked = limit
        self.usage = usage
        self.lock = threading.Lock()
        self.chunks: list[Chunk] = []
        self.dropped = 0  # messages that had to go, since the start
        self.dropped_at: int | None = None
        self.problem: str | None = None
        self.load()

    def load(self):
        try:
            for path in self.folder.iterdir():
                if NAME.fullmatch(path.name):
                    self.chunks.append(Chunk(path, path.stat().st_size))
                elif path.name.endswith(".tmp"):
                    path.unlink(missing_ok=True)  # cut off by a power failure
        except FileNotFoundError:
            pass
        except OSError:
            self.problem = "The folder for kept logs cannot be read."
        self.chunks.sort(key=lambda chunk: chunk.number)
        self.number = self.chunks[-1].number if self.chunks else 0

    @property
    def size(self):
        return sum(chunk.size for chunk in self.chunks)

    def limits(self):
        """(bytes the chunks may take, bytes of the disk to leave free)"""
        disk = self.usage(self.folder)
        limit = min(LIMIT, int(disk.total * SHARE))
        if self.asked is not None:
            limit = self.asked
        # A small disk: never ask for more free space than a quarter of it.
        floor = min(max(FLOOR, int(disk.total * FREE)), disk.total // 4)
        return limit, floor, disk.free

    def write(self, records, key) -> bool:
        """Seal and store one chunk. False, with the reason in problem, when not."""
        ident = secrets.token_hex(8)
        try:
            text = json.dumps({"id": ident, "records": records}, separators=(",", ":"))
            data = sealed.seal(zlib.compress(text.encode(), 6), key)
        except Exception as exc:  # noqa: BLE001 - never write what could not be sealed
            LOG.debug("Logs could not be sealed: %s", type(exc).__name__)
            self.problem = (
                "Logs could not be encrypted for the server, so none are kept on disk."
            )
            return False
        times = [int(r["received"]) for r in records]
        with self.lock:
            try:
                self.folder.mkdir(parents=True, exist_ok=True, mode=0o700)
                if not self.room(len(data)):
                    self.problem = "The disk is too full to keep logs."
                    return False
                name = f"{self.number + 1:012d}-{ident}-{len(records)}-{max(0, min(times))}-{max(0, max(times))}.sealed"
                self.store(self.folder / name, data)
            except OSError:
                self.problem = "Logs could not be written to the disk."
                return False
            self.number += 1
            self.chunks.append(Chunk(self.folder / name, len(data)))
            self.problem = None
        return True

    @staticmethod
    def store(path, data):
        temporary = path.with_suffix(".tmp")
        try:
            with os.fdopen(
                os.open(temporary, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600), "wb"
            ) as out:
                out.write(data)
                out.flush()
                os.fsync(out.fileno())
            os.replace(temporary, path)
        except OSError:
            temporary.unlink(missing_ok=True)
            raise

    def room(self, size) -> bool:
        """Make room for size more bytes. The oldest chunks go first."""
        limit, floor, free = self.limits()
        # What is not ours to delete can fill a disk too: do not empty the spool for it.
        if size > limit or free + self.size < floor + size:
            return False
        while self.chunks and (self.size + size > limit or free < floor + size):
            free += self.chunks[0].size
            self.lose(self.chunks[0])
        return True

    def lose(self, chunk):
        chunk.path.unlink(missing_ok=True)
        self.chunks.remove(chunk)
        self.dropped += chunk.count
        self.dropped_at = int(time.time())

    def trim(self, moment=None):
        """Drop what is too old, and give space back when the disk runs full."""
        moment = time.time() if moment is None else moment
        with self.lock:
            for chunk in [c for c in self.chunks if c.last < moment - KEEP]:
                self.lose(chunk)
            if self.chunks:
                self.room(0)

    def read(self, skip=()):
        """(chunk, its sealed bytes) of the oldest one that is not skipped, or None."""
        with self.lock:
            for chunk in list(self.chunks):
                if chunk.id in skip:
                    continue
                try:
                    return chunk, chunk.path.read_bytes()
                except FileNotFoundError:
                    self.chunks.remove(chunk)
                except OSError:
                    self.problem = "Kept logs could not be read from the disk."
                    return None
        return None

    def delete(self, ident):
        with self.lock:
            for chunk in [c for c in self.chunks if c.id == ident]:
                chunk.path.unlink(missing_ok=True)
                self.chunks.remove(chunk)

    def status(self):
        with self.lock:
            chunks = list(self.chunks)
        limit = None
        try:
            limit = self.limits()[0]
        except OSError:
            pass  # the folder is made with the first chunk
        return {
            "messages": sum(c.count for c in chunks),
            "bytes": sum(c.size for c in chunks),
            "limit": limit,
            "oldest": min((c.first for c in chunks), default=None),
            "newest": max((c.last for c in chunks), default=None),
            "dropped": self.dropped,
            "dropped_at": self.dropped_at,
            "problem": self.problem,
        }


class Keeper:
    """Moves messages between the receiver's memory, the disk and the hub."""

    def __init__(self, spool, intake, key):
        self.spool, self.intake, self.key = spool, intake, key
        self.heard = time.monotonic()  # the hub's last answer
        self.wrote = 0.0
        self.sent: str | None = None  # a chunk the hub has not answered yet
        self.pause = ANSWER
        self.until = 0.0
        self.refused: dict[str, float] = {}
        self.lock = asyncio.Lock()
        self.task: asyncio.Task | None = None

    def start(self):
        self.task = asyncio.create_task(self.run())
        return self

    async def run(self):
        trimmed = 0.0
        while True:
            await asyncio.sleep(2)
            try:
                await self.look()
                if time.monotonic() - trimmed > 600:
                    trimmed = time.monotonic()
                    await asyncio.to_thread(self.spool.trim)
            except Exception:  # keeping logs must never stop the connector
                LOG.exception("Keeping logs on disk failed")

    def usable(self):
        """Without the server's key nothing may go to disk."""
        return sealed is not None and sealed.usable(self.key())

    def due(self, now):
        waiting = len(self.intake.buffer)
        if not waiting or not self.usable():
            return False
        if waiting > CROWDED:
            return True
        return now - self.heard > AWAY and (
            waiting >= RECORDS or now - self.wrote >= EVERY
        )

    async def look(self):
        while self.due(time.monotonic()):
            async with self.lock:
                records = self.intake.spill(RECORDS, RAW)
                if not records:
                    self.wrote = time.monotonic()
                    return
                work = asyncio.ensure_future(
                    asyncio.to_thread(self.spool.write, records, self.key())
                )
                try:
                    kept = await asyncio.shield(work)
                except asyncio.CancelledError:
                    # Stopping. The thread cannot be stopped, so wait what it did.
                    if not await work:
                        self.intake.unspill(records)
                    raise
                self.wrote = time.monotonic()
                if not kept:
                    self.intake.unspill(records)
                    return

    def answered(self):
        self.heard = time.monotonic()

    def message(self, crowded=False):
        """The oldest chunk for the next exchange, or None. Live messages go first."""
        now = time.monotonic()
        if self.sent is not None:
            # The exchange that carried it ended without an answer. If the chunk was
            # the reason, sending it again at once would cost the live link as well.
            self.later(now)
        if crowded or now < self.until or not self.usable():
            return None
        self.refused = {k: at for k, at in self.refused.items() if at > now}
        found = self.spool.read(self.refused)
        if found is None:
            return None
        chunk, data = found
        self.sent = chunk.id
        return {
            "id": chunk.id,
            "count": chunk.count,
            "clock": int(time.time()),
            "data": base64.b64encode(data).decode("ascii"),
        }

    def later(self, now):
        self.sent = None
        self.until = now + self.pause
        self.pause = min(3600, self.pause * 2)

    def answer(self, reply):
        """What the hub said about the chunk of this exchange."""
        ident, self.sent = self.sent, None
        if ident is None:
            return
        if isinstance(reply, dict) and reply.get("id") == ident:
            if reply.get("ok") is True:
                self.spool.delete(ident)
                self.pause = ANSWER
                return
            # It could not store this one. Others may do; this one again in an hour.
            self.refused[ident] = time.monotonic() + 3600
        self.later(time.monotonic())

    async def close(self):
        """Before a restart: what is still in memory goes to disk."""
        if self.task is not None:
            self.task.cancel()
            await asyncio.gather(self.task, return_exceptions=True)
        while self.usable() and (records := self.intake.spill(RECORDS, RAW)):
            if not self.spool.write(records, self.key()):
                self.intake.unspill(records)
                return
