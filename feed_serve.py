"""Threat lists for the firewalls of a site, served by the site's connector.

The hub makes the lists (firewall_feeds.py) and names each one by its checksum in the
site settings. The connector downloads what it does not have, keeps the last good copy
on disk and answers firewalls over HTTPS:

    https://<connector>:6516/feeds/ips.txt      addresses and networks to block
    https://<connector>:6516/feeds/domains.txt  names
    https://<connector>:6516/feeds/urls.txt     web addresses, without http://
    https://<connector>:6516/feeds/hashes.txt   files (MD5, SHA-1, SHA-256)
    https://<connector>:6516/feeds/scanners.txt addresses that scan or guess passwords
    https://<connector>:6516/feeds/flare.txt    addresses that firewalls of other sites
                                                reported (Stratum Flare, a plugin)

It shares TCP 6516 with the DHCP/DNS agents (dhcp_role.Listener), because every install
already opens that port to the site's own networks. A request starts with GET or HEAD,
an agent with a JSON line.

What a firewall gets is always a whole list. While the hub is away, or a new copy is on
its way, that is the copy from before. When there is none, the answer is an error and
never an empty list: a firewall keeps what it has on an error, and would stop blocking
on an empty list.

Nothing else on this computer can be read here: a request names one of the lists above,
never a file. The connector works without this module until its first update brings it.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import os
import re
import time
import zlib
from email.utils import formatdate
from pathlib import Path

LISTS = ("ips", "domains", "urls", "hashes", "scanners", "flare")
FOLDER = "feeds"
INDEX = "index.json"
INCOMING = "incoming.tmp"
MAX_PACKED = 48 * 1024 * 1024
MAX_PLAIN = 128 * 1024 * 1024
BLOCK = 256 * 1024
SERVING = 8  # downloads at once; a firewall that finds more tries again
HEADERS = 60
WAIT = 15  # seconds for the rest of a request, and for a client to take one block
READERS = 40  # addresses remembered
SAY_EVERY = 60
_SHA = re.compile(r"[0-9a-f]{64}")
_REQUEST = re.compile(rb"(GET|HEAD) (\S{1,300}) HTTP/1\.[01]\r?\n")
WORDS = {
    200: "OK",
    304: "Not Modified",
    400: "Bad Request",
    403: "Forbidden",
    404: "Not Found",
    503: "Service Unavailable",
}


def settings(value):
    """The lists the hub names, checked: {name: {"sha256", "size", "items"}}, or None
    when this site serves none."""
    if value is None:
        return None
    if not isinstance(value, dict) or not isinstance(value.get("lists"), dict):
        raise TypeError()
    out = {}
    for name, given in value["lists"].items():
        if name not in LISTS or not isinstance(given, dict):
            raise ValueError()
        sha, size, items = given.get("sha256"), given.get("size"), given.get("items")
        if not isinstance(sha, str) or not _SHA.fullmatch(sha):
            raise ValueError()
        if type(size) is not int or not 0 < size <= MAX_PACKED:
            raise ValueError()
        if type(items) is not int or items < 0:
            raise ValueError()
        out[name] = {"sha256": sha, "size": size, "items": items}
    # Lists that are chosen but not made yet: a firewall is told to come back.
    waiting = value.get("waiting") or []
    if not isinstance(waiting, list) or any(n not in LISTS for n in waiting):
        raise ValueError()
    return {"lists": out, "waiting": [n for n in waiting if n not in out]}


def is_request(line: bytes) -> bool:
    return line.startswith((b"GET ", b"HEAD "))


def _unpack(source: bytes, target) -> int:
    """gzip data into a file, never more than MAX_PLAIN."""
    size, engine = 0, zlib.decompressobj(31)
    data = source
    while data or not engine.eof:
        block = engine.decompress(data, BLOCK)
        size += len(block)
        if size > MAX_PLAIN:
            raise ValueError("too large")
        target.write(block)
        data = engine.unconsumed_tail
        if not block and not data:
            break
    if not engine.eof:
        raise ValueError("incomplete")
    return size


class Server:
    def __init__(self, clock=time.time):
        self.clock = clock
        self.folder: Path | None = None
        self.wanted: dict | None = None
        self.held: dict[str, dict] = {}  # name -> {"sha256", "items", "size", "at"}
        self.open = 0
        self.readers: dict[str, dict] = {}
        self.trouble: str | None = None
        self.listening: int | None = None  # the port, set by the connector
        self.mutual = False
        self.said = 0.0
        self.fresh = True  # something changed since the last report

    # ------------------------------------------------------------ settings and files

    def place(self, state):
        """Where the copies are kept: the connector's state folder."""
        if state is None or self.folder is not None:
            return
        self.folder = Path(state) / FOLDER
        with contextlib.suppress(OSError, ValueError, KeyError, TypeError):
            saved = json.loads((self.folder / INDEX).read_text("utf-8"))
            for name, item in saved.items():
                if (
                    name in LISTS
                    and _SHA.fullmatch(item["sha256"])
                    and self.path(item).stat().st_size == item["size"]
                ):
                    self.held[name] = {
                        "sha256": item["sha256"],
                        "items": int(item["items"]),
                        "size": int(item["size"]),
                        "at": int(item["at"]),
                    }

    def configure(self, wanted):
        if wanted == self.wanted:
            return
        self.wanted, self.fresh = wanted, True
        chosen = {*wanted["lists"], *wanted["waiting"]} if wanted is not None else set()
        dropped = [n for n in self.held if n not in chosen]
        for name in dropped:
            del self.held[name]
        if dropped:
            self.save()

    def path(self, item) -> Path:
        assert self.folder is not None
        return self.folder / (item["sha256"] + ".txt")

    def save(self):
        """Write down which copies count, and remove the others."""
        if self.folder is None or not self.folder.is_dir():
            return
        wanted = self.wanted["lists"].values() if self.wanted else ()
        keep = {self.path(item).name for item in (*self.held.values(), *wanted)}
        keep |= {INDEX, INCOMING}  # a download may be under way
        with contextlib.suppress(OSError):
            temporary = self.folder / (INDEX + ".tmp")
            temporary.write_text(json.dumps(self.held), encoding="utf-8")
            os.replace(temporary, self.folder / INDEX)
            for path in self.folder.iterdir():
                if path.name not in keep:
                    # Windows refuses while a firewall still reads it: next time.
                    with contextlib.suppress(OSError):
                        path.unlink()

    def missing(self):
        """The next list to download, as (name, what the hub said), or None."""
        if self.wanted is None or self.folder is None:
            return None
        for name, item in self.wanted["lists"].items():
            if self.held.get(name, {}).get("sha256") != item["sha256"]:
                return name, item
        return None

    def store(self, name, item, data: bytes):
        """A download: checked against its checksum, then used from now on."""
        if self.folder is None:
            raise ValueError()
        if len(data) != item["size"] or (
            hashlib.sha256(data).hexdigest() != item["sha256"]
        ):
            raise ValueError()
        self.folder.mkdir(parents=True, exist_ok=True)
        temporary = self.folder / INCOMING
        try:
            with temporary.open("wb") as out:
                size = _unpack(data, out)
        except zlib.error:
            raise ValueError() from None
        os.replace(temporary, self.path(item))
        return {
            "sha256": item["sha256"],
            "items": item["items"],
            "size": size,
            "at": int(self.clock()),
        }

    def use(self, name, item, stored):
        """On the event loop: serve the stored copy, unless the settings moved on."""
        wanted = self.wanted
        if wanted is None or wanted["lists"].get(name) != item:
            return
        self.held[name] = stored
        self.trouble, self.fresh = None, True
        self.save()

    def failed(self, why):
        if why != self.trouble:
            self.trouble, self.fresh = why, True

    # ------------------------------------------------------------ answering

    def note(self, peer, name, code):
        """Who read what, for the console. Only the address, the list and the time."""
        seen = self.readers.get(peer)
        if seen is None:
            if len(self.readers) >= READERS:
                oldest = min(self.readers, key=lambda a: self.readers[a]["at"])
                del self.readers[oldest]
            seen = self.readers[peer] = {"lists": {}, "count": 0, "at": 0, "code": 0}
        moment = int(self.clock())
        # The first request and a changed outcome are news, a repeated one is not.
        if seen["code"] != code or (name and name not in seen["lists"]):
            self.fresh = True
        seen.update(count=seen["count"] + 1, at=moment, code=code)
        if name and code in (200, 304):
            seen["lists"][name] = moment

    async def answer(self, line: bytes, reader, writer, peer: str, allowed: bool):
        """One request, whose first line was read already. Closes the connection."""
        name, code = None, 400
        try:
            asked = {}
            async with asyncio.timeout(WAIT):
                for _ in range(HEADERS):
                    header = await reader.readline()
                    if header in (b"\r\n", b"\n", b""):
                        break
                    key, _, value = header.partition(b":")
                    asked[key.strip().lower()] = value.strip()[:500]
            match = _REQUEST.fullmatch(line)
            if not match:
                await self.say(writer, 400, "This is not a request for a list.\n")
                return
            head = match[1] == b"HEAD"
            path = match[2].split(b"?", 1)[0].decode("ascii", "replace")
            found = re.fullmatch(r"/feeds/([a-z]{1,20})\.txt", path)
            name = found[1] if found and found[1] in LISTS else None
            if not allowed:
                code = 403
                await self.say(
                    writer,
                    403,
                    f"{peer} is not in this site's networks. Add its network to the "
                    "site in Stratum.\n",
                )
                return
            wanted = self.wanted
            chosen = (
                wanted is not None
                and name is not None
                and (name in wanted["lists"] or name in wanted["waiting"])
            )
            if not chosen:
                code = 404
                await self.say(writer, 404, "There is no such list here.\n")
                return
            item = self.held.get(name or "")
            if item is None or self.open >= SERVING:
                code = 503
                await self.say(
                    writer,
                    503,
                    "The list is not ready yet. Try again in a minute.\n",
                    {"Retry-After": "60"},
                )
                return
            tag = f'"{item["sha256"][:32]}"'
            about = {
                "ETag": tag,
                "Last-Modified": formatdate(item["at"], usegmt=True),
                "Cache-Control": "no-cache",
            }
            if asked.get(b"if-none-match", b"").decode("ascii", "replace") == tag:
                code = 304
                await self.say(writer, 304, None, about)
                return
            self.open += 1
            try:
                code = await self.send(writer, item, about, head)
            finally:
                self.open -= 1
        except (TimeoutError, OSError, ValueError, asyncio.LimitOverrunError):
            pass  # the client went away or sent something else
        finally:
            self.note(peer, name, code)
            writer.close()

    async def send(self, writer, item, about, head):
        source = await asyncio.to_thread(self.path(item).open, "rb")
        try:
            await self.say(writer, 200, None, about, item["size"])
            while not head and (block := await asyncio.to_thread(source.read, BLOCK)):
                writer.write(block)
                await asyncio.wait_for(writer.drain(), WAIT)
            return 200
        finally:
            source.close()

    async def say(self, writer, code, text, extra=None, length=None):
        body = (text or "").encode()
        lines = [f"HTTP/1.1 {code} {WORDS[code]}"]
        if code != 304:
            lines += [
                "Content-Type: text/plain; charset=us-ascii",
                f"Content-Length: {len(body) if length is None else length}",
            ]
        lines += [f"{k}: {v}" for k, v in (extra or {}).items()]
        lines += ["X-Content-Type-Options: nosniff", "Connection: close", "", ""]
        writer.write("\r\n".join(lines).encode("ascii") + body)
        await asyncio.wait_for(writer.drain(), WAIT)

    # ------------------------------------------------------------ telling the hub

    def message(self):
        """What the console shows, when it changed and once a minute."""
        if self.wanted is None:
            return None
        moment = time.monotonic()
        if not self.fresh and moment - self.said < SAY_EVERY:
            return None
        self.said, self.fresh = moment, False
        return {
            "now": int(self.clock()),
            # The hub names only lists that this version knows: settings refuses others.
            "knows": list(LISTS),
            "port": self.listening,
            "mutual": self.mutual,
            "held": {
                name: {"sha256": x["sha256"], "items": x["items"], "at": x["at"]}
                for name, x in self.held.items()
            },
            "trouble": self.trouble,
            "readers": [
                {
                    "address": address,
                    "lists": dict(seen["lists"]),
                    "count": seen["count"],
                    "at": seen["at"],
                    "code": seen["code"],
                }
                for address, seen in self.readers.items()
            ],
        }
