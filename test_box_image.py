"""The installer image: Ubuntu's own bytes, checked on the way, with the box kit in it."""

import base64
import gzip
import hashlib
import io
import json
import random
import re
import tarfile
from pathlib import Path

import httpx
import pytest
import yaml

import box_image
import box_kit
import connector_pki
import site_install
from test_box import ready

SECTOR = 2048
CHUNK = 16 * SECTOR
UBUNTU = random.Random(1).randbytes(50 * SECTOR)
SLOTS = {"/boot/grub/grub.cfg": 4, "/autoinstall.yaml": 8, "/stratum.tar": 400}
HEAD = b"h" * SECTOR


@pytest.fixture
def small(monkeypatch, tmp_path):
    """A recipe with the shape of the real one for a file of 100 KB."""
    parts = [
        ["data", 1, base64.b64encode(HEAD).decode()],
        ["zero", 2, 0],
        ["copy", 30, 3],
        *(["slot", room, name] for name, room in SLOTS.items()),
        ["copy", 12, 36],
        ["copy", 1, 0],
    ]
    recipe = {
        "ubuntu": "99.04",
        "urls": ["https://releases.ubuntu.com/a", "https://old-releases.ubuntu.com/a"],
        "size": len(UBUNTU),
        "sha256": hashlib.sha256(UBUNTU).hexdigest(),
        "chunk": CHUNK,
        "chunks": [
            hashlib.sha256(UBUNTU[i : i + CHUNK]).hexdigest()
            for i in range(0, len(UBUNTU), CHUNK)
        ],
        "sector": SECTOR,
        "parts": parts,
    }
    text = gzip.compress(json.dumps(recipe).encode())
    real = Path.read_bytes
    monkeypatch.setattr(
        Path,
        "read_bytes",
        lambda path: text if path.name == "box-image.json.gz" else real(path),
    )
    box_image.recipe.cache_clear()
    yield recipe
    box_image.recipe.cache_clear()


class Server:
    """Ubuntu's download server, with its bad days."""

    def __init__(self):
        self.gone, self.cut, self.bytes, self.asked = set(), 0, UBUNTU, []

    def __call__(self, request):
        self.asked.append((request.method, request.url.host))
        if request.url.host in self.gone:
            return httpx.Response(404)
        if request.method == "HEAD":
            size = str(len(self.bytes))
            return httpx.Response(
                200, headers={"content-length": size, "accept-ranges": "bytes"}
            )
        start = int(request.headers["range"].removeprefix("bytes=").rstrip("-"))
        rest = self.bytes[start:]
        if self.cut:
            self.cut -= 1
            rest = rest[: SECTOR * 3]
        return httpx.Response(206, content=rest)


@pytest.fixture
def server(monkeypatch):
    server = Server()
    made = box_image.Ubuntu.__init__
    monkeypatch.setattr(
        box_image.Ubuntu,
        "__init__",
        lambda self, _=None: made(self, httpx.MockTransport(server)),
    )

    async def at_once(_seconds):
        pass

    monkeypatch.setattr(box_image.asyncio, "sleep", at_once)
    return server


@pytest.fixture
def hub(client, monkeypatch):
    monkeypatch.setenv("CONNECTOR_HOST", "hub.example.net")
    monkeypatch.setenv("CONNECTOR_TUNNEL", "0")
    ready(client)
    connector_pki.hub_folder("hub.example.net")
    (connector_pki.root() / "enrollment").touch()
    return client


IMAGE = "/connectors/box-image"


def expected():
    ours = b"".join(box_image.slots().values())
    return b"".join(
        [
            HEAD,
            bytes(2 * SECTOR),
            UBUNTU[3 * SECTOR : 33 * SECTOR],
            ours,
            UBUNTU[36 * SECTOR : 48 * SECTOR],
            UBUNTU[:SECTOR],
        ]
    )


def test_image_is_ubuntu_with_our_files(hub, small, server):
    assert small["ubuntu"] == "99.04"
    said = hub.get(IMAGE + "/check").json()
    whole = expected()
    assert said["size"] == len(whole) and said["name"].endswith("99.04.iso")
    reply = hub.get(IMAGE)
    assert reply.status_code == 200 and reply.content == whole
    assert reply.headers["content-length"] == str(len(whole))
    assert said["name"] in reply.headers["content-disposition"]


def test_a_download_can_be_resumed_but_not_with_another_image(hub, small, server):
    whole, tag = expected(), hub.get(IMAGE).headers["etag"]
    for start, end in [(0, 1), (SECTOR * 5 + 7, SECTOR * 40), (len(whole) - 9, None)]:
        span = f"bytes={start}-{'' if end is None else end - 1}"
        reply = hub.get(IMAGE, headers={"Range": span, "If-Range": tag})
        assert reply.status_code == 206 and reply.content == whole[start:end]
        assert reply.headers["content-range"].endswith(f"/{len(whole)}")
    other = hub.get(IMAGE, headers={"Range": "bytes=5-", "If-Range": '"x"'})
    assert other.status_code == 200 and other.content == whole
    beyond = hub.get(IMAGE, headers={"Range": f"bytes={len(whole)}-"})
    assert beyond.status_code == 416


def test_a_cut_line_to_ubuntu_goes_on(hub, small, server):
    server.cut = 3
    assert hub.get(IMAGE).content == expected()


def test_altered_bytes_never_reach_the_browser_as_a_finished_file(hub, small, server):
    server.bytes = UBUNTU[: 20 * SECTOR] + b"evil" + UBUNTU[20 * SECTOR + 4 :]
    with pytest.raises(box_image.Broken, match="SHA-256"):
        hub.get(IMAGE)
    assert box_image._running == 0


def test_the_archive_is_used_when_ubuntu_moved_the_image(hub, small, server):
    server.gone = {"releases.ubuntu.com"}
    assert hub.get(IMAGE).content == expected()
    server.gone.add("old-releases.ubuntu.com")
    for path in (IMAGE, IMAGE + "/check"):
        reply = hub.get(path)
        assert reply.status_code == 502 and "TCP 443" in reply.json()["detail"]


def test_only_so_many_at_once(hub, small, server, monkeypatch):
    monkeypatch.setattr(box_image, "_running", box_image.AT_ONCE)
    assert hub.get(IMAGE).status_code == 429


def test_who_may_download_it_and_when(client, monkeypatch):
    from test_app import login

    monkeypatch.setenv("CONNECTOR_HOST", "")
    ready(client)
    for path in (IMAGE, IMAGE + "/check"):
        assert client.get(path).status_code == 409
    login(client, "viewer")
    for path in (IMAGE, IMAGE + "/check"):
        assert client.get(path).status_code == 403


def test_the_real_recipe_fits_our_files(hub):
    recipe = box_image.recipe()
    assert recipe["length"] % SECTOR == 0
    assert len(recipe["chunks"]) == -(-recipe["size"] // recipe["chunk"])
    assert all(u.startswith("https://") and ".ubuntu.com/" in u for u in recipe["urls"])
    for _at, length, kind, value in recipe["parts"]:
        assert kind in ("copy", "data", "zero", "slot")
        if kind == "copy":
            assert value + length <= recipe["size"]
        if kind == "data":
            assert len(value) == length
    ours = box_image.slots()
    with tarfile.open(fileobj=io.BytesIO(ours["/stratum.tar"])) as kit:
        files = {m.name: kit.extractfile(m).read() for m in kit}
    assert files == box_kit.programs()
    assert files["bundle.tar.gz"] == site_install.bundle()
    assert b"HUB='hub.example.net'" in files["box-setup.sh"]
    assert b"PRIVATE KEY" not in b"".join(ours.values())


def test_the_answers_differ_only_in_where_the_kit_is(hub):
    image = yaml.safe_load(box_image.answers())["autoinstall"]
    stick = yaml.safe_load(Path("box-user-data.yaml").read_text())["autoinstall"]
    early, late = image.pop("early-commands"), image.pop("late-commands")
    # The check, which needs no stick, is the same and comes last.
    assert early[-1] == stick.pop("early-commands")[-1] and "check" in early[-1]
    assert not any("CIDATA" in line for line in early)
    assert late[:-1] == stick.pop("late-commands")
    assert image == stick


def test_the_start_menu_erases_nothing_without_a_person(hub):
    menu = box_image.slots()["/boot/grub/grub.cfg"].decode()
    assert re.findall(r"^set timeout=(.*)$", menu, re.MULTILINE) == ["-1"]
    assert menu.count(" autoinstall ") == 1
    # The finished sensor's disk is recognised by what the installer leaves there.
    marker = re.search(r"--set=installed (\S+)", menu)[1]
    assert "touch /target/boot" + marker in box_image.answers().decode()
