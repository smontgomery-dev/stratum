"""Make the recipe for the Stratum Sensor's installer image (box_image.py).

A developer runs this once for a new version of Ubuntu Server, with xorriso installed:

    python box_image_build.py ubuntu-26.04.1-live-server-amd64.iso

It adds three files with room to spare to Ubuntu's image (the start menu, the answers
and the box kit) and writes down how the result is put together from Ubuntu's own
bytes: box-image.json.gz. The image itself is not kept. Stratum repeats the recipe while
someone downloads. Install a virtual machine from the result before committing it
(docs/connector-box.md, For developers).
"""

import base64
import gzip
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

SECTOR = 2048
CHUNK = 8 * 2**20
# The files Stratum fills in later, and the room each one gets.
SLOTS = {
    "/boot/grub/grub.cfg": 4 * SECTOR,
    "/autoinstall.yaml": 16 * SECTOR,
    "/stratum.tar": 8 * 2**20,
}


def sectors(path):
    with open(path, "rb") as image:
        while block := image.read(512 * SECTOR):
            yield from (block[i : i + SECTOR] for i in range(0, len(block), SECTOR))


def template(source, folder):
    """Ubuntu's image with placeholders. xorriso keeps everything that makes it start."""
    filled, maps = {}, []
    for number, (name, room) in enumerate(SLOTS.items()):
        block = [
            hashlib.sha256(f"{name} {i}".encode()).digest() * (SECTOR // 32)
            for i in range(room // SECTOR)
        ]
        place = folder / str(number)
        place.write_bytes(b"".join(block))
        filled[name] = block
        maps += ["-map", place, name]
    # The start menu is not Ubuntu's any more: take it off the list that is checked.
    sums = folder / "md5sum.txt"
    run = ["xorriso", "-osirrox", "on", "-indev", source]
    subprocess.run([*run, "-extract", "/md5sum.txt", sums], check=True)
    sums.chmod(0o644)
    kept = [x for x in sums.read_text().splitlines() if "/grub.cfg" not in x]
    sums.write_text("\n".join(kept) + "\n")
    out = folder / "template.iso"
    subprocess.run(
        [
            *("xorriso", "-indev", source, "-outdev", out),
            *("-boot_image", "any", "replay", "-volid", "STRATUM_SENSOR"),
            *(*maps, "-map", sums, "/md5sum.txt"),
            *("-chown_r", "0", "/", "--", "-chgrp_r", "0", "/", "--"),
        ],
        check=True,
    )
    return out, filled


def recipe(source, original, out, filled):
    known = {}
    for number, block in enumerate(sectors(source)):
        known.setdefault(hashlib.sha256(block).digest(), number)
    slots = {block[0]: (name, len(block)) for name, block in filled.items()}
    parts, skip = [], 0  # [kind, sectors, source sector | bytes | name]
    for block in sectors(out):
        if skip:
            skip -= 1
            continue
        if block in slots:
            name, count = slots.pop(block)
            parts.append(["slot", count, name])
            skip = count - 1
            continue
        last = parts[-1] if parts else ["", 0, 0]
        if last[0] == "copy":
            # The same run of Ubuntu's image goes on.
            original.seek((last[2] + last[1]) * SECTOR)
            if original.read(SECTOR) == block:
                last[1] += 1
                continue
        if not any(block):
            if last[0] == "zero":
                last[1] += 1
            else:
                parts.append(["zero", 1, 0])
            continue
        at = known.get(hashlib.sha256(block).digest())
        if at is not None:
            parts.append(["copy", 1, at])
        elif last[0] == "data":
            last[1] += 1
            last[2] += block
        else:
            parts.append(["data", 1, bytearray(block)])
    if slots:
        raise SystemExit("A placeholder is not in the image in one piece.")
    return [
        [k, n, base64.b64encode(v).decode() if k == "data" else v] for k, n, v in parts
    ]


def main(source):
    source = Path(source)
    chunks, whole = [], hashlib.sha256()
    with source.open("rb") as image:
        while block := image.read(CHUNK):
            chunks.append(hashlib.sha256(block).hexdigest())
            whole.update(block)
    with tempfile.TemporaryDirectory(dir=source.parent) as folder:
        out, filled = template(source, Path(folder))
        with source.open("rb") as original:
            parts = recipe(source, original, out, filled)
    release = source.name.split("-")[1]
    series = ".".join(release.split(".")[:2])
    found = {
        "ubuntu": release,
        # Ubuntu moves an image to its archive when a newer one comes out.
        "urls": [
            f"https://releases.ubuntu.com/{series}/{source.name}",
            f"https://old-releases.ubuntu.com/releases/{series}/{source.name}",
            f"https://old-releases.ubuntu.com/releases/{release}/{source.name}",
        ],
        "size": source.stat().st_size,
        "sha256": whole.hexdigest(),
        "chunk": CHUNK,
        "chunks": chunks,
        "sector": SECTOR,
        "parts": parts,
    }
    text = json.dumps(found, separators=(",", ":")).encode()
    target = Path(__file__).with_name("box-image.json.gz")
    target.write_bytes(gzip.compress(text, 9, mtime=0))
    print(f"{target.name}: {target.stat().st_size} bytes, {len(parts)} parts")
    print(f"Ubuntu's image has the SHA-256 {found['sha256']}.")
    print(f"Compare it with SHA256SUMS at https://releases.ubuntu.com/{series}/")


if __name__ == "__main__":
    main(sys.argv[1])
