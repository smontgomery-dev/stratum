"""The Stratum Sensor's installer as one image for one USB stick.

Ubuntu Server's own image, which stays signed by Ubuntu, with three files of ours in it:
the start menu (box-grub.cfg), the installer's answers and the box kit (box_kit.py). The
image is about 3 GB and is never stored here. box-image.json.gz is a recipe that says
which part of the image comes from which part of Ubuntu's. While someone downloads,
Stratum fetches those parts from Ubuntu, checks each against the recipe's SHA-256 and
passes them on. box_image_build.py writes the recipe. See docs/connector-box.md.
"""

import asyncio
import base64
import functools
import gzip
import hashlib
import io
import json
import logging
import re
import tarfile

import httpx
from fastapi import HTTPException
from fastapi.responses import StreamingResponse

import box_kit
import site_install

AT_ONCE = 3
BLOCK = 2**20
TRIES = 5
UNREACHABLE = (
    "Stratum could not reach Ubuntu's download server. Allow this server to open "
    "releases.ubuntu.com on TCP 443, then try again."
)
log = logging.getLogger("stratum.box_image")
_running = 0


class Broken(Exception):
    """Ubuntu's server sent something else, or nothing."""


@functools.lru_cache(1)
def recipe():
    packed = (site_install.ROOT / "box-image.json.gz").read_bytes()
    found = json.loads(gzip.decompress(packed))
    at, parts = 0, []
    for kind, count, value in found["parts"]:
        length = count * found["sector"]
        if kind == "copy":
            value *= found["sector"]
        elif kind == "data":
            value = base64.b64decode(value)
        parts.append((at, length, kind, value))
        at += length
    return {**found, "parts": parts, "length": at}


# The two installers. Both are the same Ubuntu with the same kit. They differ in
# the start menu, which tells box-setup.sh what it is installing on.
KINDS = {
    "physical": ("stratum-connector", "box-grub.cfg"),
    "virtual": ("stratum-vconnector", "box-grub-virtual.cfg"),
}
# What a virtual machine needs to be shut down and kept on time by its host. Each
# starts only on its own kind of host.
GUEST_TOOLS = ("open-vm-tools", "qemu-guest-agent")


def name(kind="physical"):
    return f"{KINDS[kind][0]}-ubuntu-{recipe()['ubuntu']}.iso"


def _tar(files):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for path, data in files.items():
            info = tarfile.TarInfo(path)
            info.size, info.mode = len(data), 0o644
            archive.addfile(info, io.BytesIO(data))
    return out.getvalue()


def answers(kind="physical"):
    """The kit's answers, with the box kit next to them instead of on a second stick."""
    text = box_kit.text("box-user-data.yaml").decode()
    if kind == "virtual":
        text, tools = re.subn(
            r"(\n  packages: \[[^\]\n]*)\]", rf"\1, {', '.join(GUEST_TOOLS)}]", text
        )
        if tools != 1:
            raise ValueError("box-user-data.yaml no longer fits box_image.answers")
    text, one = re.subn(
        r"    # From the second stick\n(?:    - .*\n)+",
        "    - mkdir -p /run/stratum-box\n"
        "    - tar -xf /cdrom/stratum.tar -C /run/stratum-box\n",
        text,
    )
    # The start menu looks for this file, so a forgotten stick does not install again.
    text, two = re.subn(
        r"(    - sh /run/stratum-box/box-setup\.sh install\n)",
        r"\1    - touch /target/boot/stratum-sensor-installed" + "\n",
        text,
    )
    if (one, two) != (1, 1):
        raise ValueError("box-user-data.yaml no longer fits box_image.answers")
    return text.encode()


def slots(kind="physical"):
    """Our files, each filled up to the room it has in the image."""
    ours = {
        "/boot/grub/grub.cfg": (box_kit.text(KINDS[kind][1]), b"\n"),
        "/autoinstall.yaml": (answers(kind), b"\n"),
        "/stratum.tar": (_tar(box_kit.programs()), b"\0"),
    }
    found = {}
    for _at, length, part, value in recipe()["parts"]:
        if part == "slot":
            data, filler = ours.pop(value)
            if len(data) > length:
                raise ValueError(f"{value} has outgrown its room in the image")
            found[value] = data + filler * (length - len(data))
    if ours:
        raise ValueError("The recipe has no room for " + ", ".join(ours))
    return found


class Ubuntu:
    """Ubuntu's image, read in checked chunks. Mostly one after the other."""

    def __init__(self, transport=None):
        self.client = httpx.AsyncClient(
            timeout=httpx.Timeout(60.0, connect=10.0),
            transport=transport,
            follow_redirects=False,
            headers={"User-Agent": "Stratum installer image"},
        )
        self.url = None
        self.response = self.blocks = None
        self.next = -1
        self.held = (-1, b"")

    async def close(self):
        await self._drop()
        await self.client.aclose()

    async def _drop(self):
        response, self.response, self.next = self.response, None, -1
        if response is not None:
            await response.aclose()

    async def find(self):
        """The first of Ubuntu's addresses that still has this image."""
        size = recipe()["size"]
        for url in recipe()["urls"]:
            try:
                answer = await self.client.head(url)
            except httpx.HTTPError:
                continue
            if (
                answer.status_code == 200
                and answer.headers.get("content-length") == str(size)
                and answer.headers.get("accept-ranges") == "bytes"
            ):
                self.url = url
                return
        raise Broken(UNREACHABLE)

    async def _open(self, number):
        await self._drop()
        start = number * recipe()["chunk"]
        request = self.client.build_request(
            "GET",
            self.url,
            headers={"Range": f"bytes={start}-", "Accept-Encoding": "identity"},
        )
        self.response = await self.client.send(request, stream=True)
        if self.response.status_code != 206:
            raise Broken(f"Ubuntu's server answered {self.response.status_code}")
        self.blocks = self.response.aiter_bytes(BLOCK)
        self.rest = b""
        self.next = number

    async def _read(self, number):
        found = recipe()
        if self.next != number:
            await self._open(number)
        want = min(found["chunk"], found["size"] - number * found["chunk"])
        data = bytearray(self.rest)
        while len(data) < want:
            try:
                data += await anext(self.blocks)
            except StopAsyncIteration:
                raise Broken("Ubuntu's server stopped early") from None
        self.rest = bytes(data[want:])
        chunk = bytes(data[:want])
        digest = await asyncio.to_thread(hashlib.sha256, chunk)
        if digest.hexdigest() != found["chunks"][number]:
            raise Broken("A part of Ubuntu's image does not have the expected SHA-256")
        self.next = number + 1
        return chunk

    async def chunk(self, number):
        if self.held[0] == number:
            return self.held[1]
        for attempt in range(TRIES):
            try:
                data = await self._read(number)
                break
            except (httpx.HTTPError, Broken):
                await self._drop()
                if attempt == TRIES - 1:
                    raise
                await asyncio.sleep(2**attempt)
        self.held = (number, data)
        return data


async def pieces(ubuntu, ours, start, end):
    """The bytes from start up to end of the image."""
    size = recipe()["chunk"]
    for at, length, kind, value in recipe()["parts"]:
        low, high = max(start, at) - at, min(end, at + length) - at
        if low >= high:
            continue
        if kind == "zero":
            yield bytes(high - low)
        elif kind != "copy":
            data = value if kind == "data" else ours[value]
            for i in range(low, high, BLOCK):
                yield data[i : min(high, i + BLOCK)]
        else:
            place, last = value + low, value + high
            while place < last:
                chunk = await ubuntu.chunk(place // size)
                skip = place % size
                block = chunk[skip : min(size, skip + BLOCK, skip + last - place)]
                yield block
                place += len(block)


def wanted(header, length):
    """(start, end) of the one range a browser asks for when it resumes, or None."""
    found = re.fullmatch(r"bytes=(\d{1,15})-(\d{0,15})", header or "")
    if not found:
        return None
    start = int(found[1])
    end = min(int(found[2]) + 1 if found[2] else length, length)
    if start >= end:
        raise HTTPException(416, headers={"Content-Range": f"bytes */{length}"})
    return start, end


async def check(transport=None, kind="physical"):
    """Asked before the download, so that a problem is a message and not a broken file."""
    await asyncio.to_thread(box_kit.ready)
    ubuntu = Ubuntu(transport)
    try:
        await ubuntu.find()
    except Broken as problem:
        raise HTTPException(502, str(problem)) from None
    finally:
        await ubuntu.close()
    return {
        "name": name(kind),
        "size": recipe()["length"],
        "ubuntu": recipe()["ubuntu"],
    }


async def download(request, transport=None, kind="physical"):
    await asyncio.to_thread(box_kit.ready)
    ours = await asyncio.to_thread(slots, kind)
    length = recipe()["length"]
    mark = hashlib.sha256(recipe()["sha256"].encode())
    for part in ours.values():
        mark.update(part)
    tag = f'"{mark.hexdigest()[:32]}"'
    headers = {
        "Content-Disposition": f'attachment; filename="{name(kind)}"',
        "Accept-Ranges": "bytes",
        "ETag": tag,
    }
    # A resumed download continues only the very same image.
    same = request.headers.get("if-range", tag) == tag
    span = wanted(request.headers.get("range"), length) if same else None
    start, end = span or (0, length)
    headers["Content-Length"] = str(end - start)
    if span:
        headers["Content-Range"] = f"bytes {start}-{end - 1}/{length}"
    if _running >= AT_ONCE:
        raise HTTPException(
            429, "Three installers are being downloaded already. Try again later."
        )
    ubuntu = Ubuntu(transport)
    try:
        await ubuntu.find()
    except Broken as problem:
        await ubuntu.close()
        raise HTTPException(502, str(problem)) from None

    async def body():
        global _running
        _running += 1
        try:
            async for piece in pieces(ubuntu, ours, start, end):
                yield piece
        except (httpx.HTTPError, Broken) as problem:
            # The browser sees a download that broke off, and can resume it.
            log.warning("The download of the installer image broke off: %s", problem)
            raise
        finally:
            _running -= 1
            await ubuntu.close()

    return StreamingResponse(
        body(),
        status_code=206 if span else 200,
        media_type="application/x-iso9660-image",
        headers=headers,
    )
