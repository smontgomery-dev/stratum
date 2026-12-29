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


# ======================================================================================
# The relay's own page, on TCP 447
# ======================================================================================
#
# A small web page that the relay itself serves to the site it stands in, over HTTPS:
# how it is doing, a test of its connection to Stratum, a few settings of its own, its
# log, and a restart. It is the same on every install: the mini PC and the virtual
# machine from Stratum's image, a server somebody set up with Ubuntu, and Windows.
#
# Two ways in, and no other:
#
# - A Stratum sign-in. The password is never typed here. The page sends the browser to
#   Stratum, where the person signs in as always (second factor, passkey, single
#   sign-on) and says yes. Stratum then tells this relay, over the relay's own link, who
#   it was, and gives the browser a code for one use. Only the browser that asked and
#   came back with that code is signed in. Needs Stratum in reach.
# - The relay's own sign-in: the user "relay" and a password that Stratum shows to an
#   administrator and that changes every 12 hours. Stratum makes the passwords and sends
#   only their fingerprints, for the next 30 days. So this works while Stratum is out of
#   reach, and nothing on this computer says what a password is.
#
# It is in this file because launchers from before 2026-12-26 take 32 files. It listens
# only once Stratum has said so (settings "web"), and answers only private addresses.
# Standard library, and "cryptography" for its certificate, which every install has.

import hmac
import ipaddress
import secrets
import socket
import ssl
from collections import deque
from urllib.parse import parse_qs, urlsplit

PAGE_PORT = 447
NETWORK_AGAIN = 90  # seconds until the page may ask for another network address
PAGE_INSIDE = 8447  # where it listens in a container, published as 447
PAGE_USER = "relay"
ROTATE = 12 * 3600  # a password of the relay's own sign-in counts this long
GRACE = 1800  # and this much before and after, for clocks and for somebody typing
WINDOWS = 62  # fingerprints Stratum sends: 30 days ahead and the window before
ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # no 0, O, 1 or I
SESSION_IDLE = 15 * 60
SESSION_LONGEST = 4 * 3600
SESSIONS = 8
ASK = 300  # seconds a sign-in at Stratum may take
GRANT_WAIT = 15  # seconds the answer of Stratum may take to arrive here
TRIES, TRIES_WITHIN, LOCKED = 5, 600, 600  # wrong passwords from one address
ALL_TRIES = 40  # and from everywhere
PAGE_OPEN, PAGE_EACH = 48, 12  # connections at once, and from one address
PAGE_BODY = 16 * 1024
PAGE_SETTINGS = "page-settings.json"
PAGE_TLS = "page-tls"
_HEX = re.compile(r"[0-9a-f]{64}")
_ID = re.compile(r"[A-Za-z0-9_-]{1,64}")
_PROXY = re.compile(r"https?://[^\s/@]+(:\d{1,5})?/?")
COOKIE, COOKIE_ASK = "__Host-stratum-relay", "__Host-stratum-relay-ask"


def page_window(at=None):
    """The number of the 12 hours a moment is in."""
    return int(time.time() if at is None else at) // ROTATE


def page_clean(password) -> str:
    """A typed password as it counts: without dashes and spaces, in capitals."""
    return re.sub(r"[\s-]+", "", str(password or "")).upper()[:64]


def page_fingerprint(connector, window, password) -> str:
    """What the relay keeps of a password. The password has 100 random bits, so nobody
    finds it from this."""
    text = f"stratum relay page\n{connector}\n{int(window)}\n{page_clean(password)}"
    return hashlib.sha256(text.encode()).hexdigest()


def page_settings(value):
    """What the hub says about the page, checked. None: no page here."""
    if value is None:
        return None
    if not isinstance(value, dict) or value.get("on") is not True:
        if isinstance(value, dict) and value.get("on") is False:
            return None
        raise ValueError()
    uid, keys, url = value.get("id"), value.get("keys"), value.get("url") or ""
    if not isinstance(uid, str) or not _ID.fullmatch(uid):
        raise ValueError()
    if not isinstance(keys, dict) or len(keys) > WINDOWS + 2:
        raise ValueError()
    if not isinstance(url, str) or len(url) > 300:
        raise ValueError()
    if url and not re.fullmatch(
        r"https://[A-Za-z0-9.-]{1,253}(:\d{1,5})?(/[\w./~-]*)?", url
    ):
        raise ValueError()
    org = value.get("org") or ""
    if not isinstance(org, str) or not re.fullmatch(r"[\w.-]{0,80}", org, re.ASCII):
        raise ValueError()
    held = {}
    for window, print_ in keys.items():
        if not (isinstance(window, str) and window.isdecimal() and len(window) < 12):
            raise ValueError()
        if not isinstance(print_, str) or not _HEX.fullmatch(print_):
            raise ValueError()
        held[int(window)] = print_
    return {
        "id": uid,
        "name": _plain(value.get("name"), 80),
        "site": _plain(value.get("site"), 80),
        "serial": _plain(value.get("serial"), 20),
        "url": url.rstrip("/"),
        # The organization in Stratum, so that the sign-in there opens the right one.
        "org": org,
        "keys": held,
    }


def _plain(value, limit):
    kept = "".join(ch for ch in str(value or "") if ch.isprintable())
    return kept.strip()[:limit]


# ---------------------------------------------------- settings somebody made on the page

_INSTALLED: dict = {}  # what the install itself said, before anything from the page
LOCAL = ("CONNECTOR_PROXY", "CONNECTOR_LAN_ADDRESS")


def local_check(given):
    """{"proxy", "lan"} as typed on the page, checked. ValueError has a sentence."""
    if not isinstance(given, dict):
        raise ValueError("These settings could not be read.")  # noqa: TRY004
    proxy, lan = (
        str(given.get("proxy") or "").strip(),
        str(given.get("lan") or "").strip(),
    )
    if proxy and not _PROXY.fullmatch(proxy):
        raise ValueError(
            "Proxy: type it like http://proxy.example.net:3128, without a user name "
            "or password."
        )
    if lan:
        try:
            address = ipaddress.IPv4Address(lan)
        except ValueError:
            raise ValueError(
                "Address for devices: type four numbers with dots, like 192.168.1.20."
            ) from None
        if not address.is_private or address.is_loopback or address.is_link_local:
            raise ValueError(
                f"Address for devices: {address} is not an address inside a site."
            )
        lan = str(address)
    return {"proxy": proxy[:200] or None, "lan": lan or None}


def _address(words, name):
    try:
        value = ipaddress.IPv4Address(str(words).strip())
    except ValueError:
        raise ValueError(
            f"{name}: type four numbers with dots, like 192.168.1.20."
        ) from None
    if (
        value.is_multicast
        or value.is_loopback
        or value.is_unspecified
        or value.is_link_local
        or value.is_reserved
    ):
        raise ValueError(f"{name}: {value} cannot be used here.")
    return value


def network_check(given, cards):
    """The network address of a relay from Stratum's image as typed on the page,
    checked the way its own screen checks it (box_screen.settings). That program checks
    again before it uses anything: this is for a sentence about the first mistake.
    ValueError has that sentence."""
    if not isinstance(given, dict):
        raise ValueError("These settings could not be read.")  # noqa: TRY004
    if given.get("mode") == "automatic":
        return {"mode": "automatic"}
    if given.get("mode") != "fixed":
        raise ValueError("Choose an automatic or a fixed address.")
    card = given.get("card")
    if card not in cards:
        raise ValueError("Choose a network socket.")
    typed, _, size = str(given.get("address") or "").strip().partition("/")
    own = _address(typed, "Address")
    mask = (size or str(given.get("mask") or "")).strip().lstrip("/")
    try:
        if re.fullmatch(r"\d{1,2}", mask):
            bits = int(mask)
        else:
            number = int(ipaddress.IPv4Address(mask))
            bits = number.bit_count()
            if number != (0xFFFFFFFF << (32 - bits)) & 0xFFFFFFFF:
                raise ValueError
    except ValueError:
        raise ValueError("Subnet mask: type it like 255.255.255.0 or 24.") from None
    if not 8 <= bits <= 30:
        raise ValueError("Subnet mask: between 255.0.0.0 (8) and 255.255.255.252 (30).")
    net = ipaddress.IPv4Network((own, bits), strict=False)
    if own in (net.network_address, net.broadcast_address):
        raise ValueError(f"Address: {own} is not for a device in {net}.")
    router = _address(given.get("router") or "", "Router")
    if router not in net or router in (net.network_address, net.broadcast_address):
        raise ValueError(f"Router: {router} is not in the relay's network {net}.")
    if router == own:
        raise ValueError("Router: this is the relay's own address.")
    dns = [
        _address(item, "DNS server")
        for item in re.split(r"[ ,]+", str(given.get("dns") or "").strip())
        if item
    ]
    if not 1 <= len(dns) <= 2:
        raise ValueError(
            "DNS server: type one address, or two with a space between them."
        )
    return {
        "mode": "fixed",
        "card": card,
        "address": f"{own}/{bits}",
        "mask": "",
        "router": str(router),
        "dns": " ".join(str(item) for item in dns),
    }


def local_read(state):
    try:
        saved = json.loads((Path(state) / PAGE_SETTINGS).read_text("utf-8"))
        return local_check(saved)
    except (OSError, ValueError, TypeError):
        return {"proxy": None, "lan": None}


def local_apply(chosen):
    """Put them in force. Without one, what the install said counts again."""
    for name in LOCAL:
        _INSTALLED.setdefault(name, os.environ.get(name))
    for name, value in zip(
        LOCAL, (chosen.get("proxy"), chosen.get("lan")), strict=True
    ):
        value = value or _INSTALLED[name]
        if value:
            os.environ[name] = value
        else:
            os.environ.pop(name, None)


def local_start(state):
    """At the start of the relay: what was set on the page before."""
    if state is not None:
        local_apply(local_read(state))


def local_save(state, chosen):
    folder = Path(state)
    temporary = folder / ("." + PAGE_SETTINGS + ".tmp")
    temporary.write_text(json.dumps(chosen), encoding="utf-8")
    os.replace(temporary, folder / PAGE_SETTINGS)
    local_apply(chosen)


# -------------------------------------------------------------------- its certificate


def page_certificate(folder: Path, addresses=()):
    """(certificate file, key file, SHA-256 of the certificate). Made here, for this
    relay alone: a browser warns about it once, and Stratum shows the fingerprint to
    compare. Made again when it is about to end or the relay's address is not in it."""
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    cert_path, key_path = folder / "cert.pem", folder / "key.pem"
    wanted = set()
    for item in addresses:
        with contextlib.suppress(ValueError):
            wanted.add(ipaddress.ip_address(str(item)))
    now = datetime.datetime.now(datetime.UTC)
    with contextlib.suppress(OSError, ValueError, x509.ExtensionNotFound):
        cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
        names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        have = set(names.value.get_values_for_type(x509.IPAddress))
        if (
            key_path.is_file()
            and cert.not_valid_after_utc - now > datetime.timedelta(days=30)
            and wanted <= have
        ):
            return cert_path, key_path, cert.fingerprint(hashes.SHA256()).hex()
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    key = ec.generate_private_key(ec.SECP256R1())
    host = (socket.gethostname() or "stratum-relay")[:63]
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Stratum Relay")])
    names = [x509.DNSName("localhost")]
    if re.fullmatch(r"[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?", host):
        names.append(x509.DNSName(host))
    names += [
        x509.IPAddress(a)
        for a in sorted(wanted | {ipaddress.ip_address("127.0.0.1")}, key=str)
    ]
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=397))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        )
        .add_extension(x509.SubjectAlternativeName(names), critical=False)
        .sign(key, hashes.SHA256())
    )
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    temporary = key_path.with_name("key.tmp")
    temporary.unlink(missing_ok=True)
    with os.fdopen(
        os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb"
    ) as out:
        out.write(pem)
    os.replace(temporary, key_path)
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return cert_path, key_path, cert.fingerprint(hashes.SHA256()).hex()


def page_context(cert_path, key_path):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.set_ciphers("ECDHE+AESGCM:ECDHE+CHACHA20")
    context.options |= ssl.OP_NO_COMPRESSION | ssl.OP_NO_RENEGOTIATION
    context.load_cert_chain(cert_path, key_path)
    return context


def page_published():
    """(whether a browser at the site can get to the page, the port it uses, the port to
    listen on). In a container the install publishes the port and says so in
    CONNECTOR_WEB_PUBLISHED, like "0.0.0.0:447"; without that nothing would arrive."""
    inside = os.getenv("CONNECTOR_KIND", "native") == "docker"
    try:
        port = int(os.getenv("CONNECTOR_WEB_PORT", "") or 0)
    except ValueError:
        port = 0
    if not 0 < port < 65536:
        # A program without rights cannot open a port below 1024 everywhere.
        port = PAGE_INSIDE if inside else PAGE_PORT
    said = os.getenv("CONNECTOR_WEB_PUBLISHED", "").strip()
    if not said:
        return not inside, PAGE_PORT, port
    address, _, public = said.rpartition(":")
    if address.startswith("127.") or not public.isdecimal():
        return False, PAGE_PORT, port
    return 0 < int(public) < 65536, int(public), port


# ------------------------------------------------------------------------- the page


class Refused(Exception):
    """An answer that is not the page: (status, sentence)."""

    def __init__(self, status, text):
        super().__init__(text)
        self.status, self.text = status, text


class Quiet:
    """What the page asks of the relay around it. connector.py gives the real one."""

    def about(self):
        return {}

    def linked(self):
        return False

    def lan(self):
        return None

    async def test(self):
        return []

    def restart(self, what):
        raise ValueError("This relay cannot be restarted from here.")

    def log(self):
        return []

    def network(self):
        """How the network of a relay from Stratum's image is set, or None elsewhere."""
        return

    def network_ask(self, chosen):
        raise ValueError("The network address of this relay is not set here.")


def _private(address) -> bool:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return ip.is_private or ip.is_loopback or ip.is_link_local


class Page:
    def __init__(self, clock=time.time, port=None, public=PAGE_PORT):
        self.clock = clock
        self.port = port  # where it listens; None: CONNECTOR_WEB_PORT, else 447
        self.public = public  # where a browser finds it
        self.host: Quiet = Quiet()
        self.state: Path | None = None
        self.wanted: dict | None = None
        self.server = None
        self.listening: int | None = None
        self.print_: str | None = None
        self.trouble: str | None = None
        self.retry = None
        self.sessions: dict[str, dict] = {}
        self.asks: dict[str, dict] = {}  # request -> {"at", "address"}
        self.grants: dict[str, dict] = {}  # request -> {"code", "user", "until"}
        self.wrong: dict[str, list] = {}  # address -> times of wrong passwords
        self.all_wrong: deque = deque(maxlen=ALL_TRIES)
        self.events: deque = deque(maxlen=50)
        # Numbered from the clock, so they go on upwards when this program starts again.
        self.number = self.have = int(self.clock())
        self.open = 0
        self.per: dict[str, int] = {}
        self.said = 0.0
        self.fresh = True
        self.testing = False
        self.networked = -1e9  # when a new network address was last asked for

    # ------------------------------------------------------- settings and listening

    def configure(self, wanted):
        """From the hub's settings. Sessions end when the page is turned off or the
        relay's own passwords were changed for others."""
        if wanted == self.wanted:
            return
        before, self.wanted, self.fresh = self.wanted, wanted, True
        if wanted is None:
            self.sessions.clear()
            self.asks.clear()
            self.grants.clear()
        elif before is not None:
            # Only the windows both lists have can differ: a list that moved on by
            # twelve hours changes none of them.
            shared = before["keys"].keys() & wanted["keys"].keys()
            if any(before["keys"][w] != wanted["keys"][w] for w in shared):
                for token in [t for t, s in self.sessions.items() if s["how"] == "own"]:
                    del self.sessions[token]

    async def start(self, state, host=None):
        """Listen when the hub turned the page on. Safe to call again and again."""
        self.state = Path(state) if state is not None else self.state
        if host is not None:
            self.host = host
        if self.wanted is None or self.state is None:
            self.stop()
            return
        if self.server is not None:
            return
        port = self.port
        if port is None:
            reachable, public, port = page_published()
            if not reachable:
                said = (
                    "The install of this relay does not open TCP 447 yet. It comes "
                    "with the current install: run the installer again on this relay."
                )
                if said != self.trouble:
                    self.trouble, self.fresh = said, True
                return
            self.public = public
        try:
            addresses = [a for a in (self.host.lan(),) if a]
            cert, key, self.print_ = await asyncio.to_thread(
                page_certificate, self.state / PAGE_TLS, addresses
            )
            self.server = await asyncio.start_server(
                self.handle,
                "0.0.0.0",
                port,
                ssl=page_context(cert, key),
                ssl_handshake_timeout=10,
                limit=8192,
            )
        except (OSError, ssl.SSLError, ValueError) as problem:
            said = (
                f"TCP {port} could not be opened on this computer. It needs the "
                "current install of the relay, or another program holds the port."
                if isinstance(problem, OSError)
                and not isinstance(problem, ssl.SSLError)
                else "The certificate of the page could not be made."
            )
            if said != self.trouble:
                self.trouble, self.fresh = said, True
            return
        self.listening = self.server.sockets[0].getsockname()[1]
        self.trouble, self.fresh = None, True

    def stop(self):
        if self.server is not None:
            self.server.close()
            self.server, self.listening, self.fresh = None, None, True

    def close(self):
        if self.retry is not None:
            self.retry.cancel()
            self.retry = None
        self.stop()
        self.sessions.clear()

    async def keep(self, state, host, every=60):
        """Follows the settings: opens the page when it is turned on, tries again when
        the port was taken, and closes it when it is turned off."""
        while True:
            with contextlib.suppress(Exception):
                await self.start(state, host)
            # Soon after the settings changed, else once a minute.
            for _ in range(every // 2):
                await asyncio.sleep(2)
                if (self.wanted is None) != (self.server is None) and not self.trouble:
                    break

    # --------------------------------------------------------------- with the hub

    def note(self, kind, address, user="", how=""):
        self.number += 1
        self.events.append(
            {
                "n": self.number,
                "at": int(self.clock()),
                "kind": kind,
                "address": str(address)[:45],
                "user": str(user)[:100],
                "how": how,
            }
        )
        self.fresh = True

    def message(self):
        """For the hub, when something changed and once a minute. None without a page."""
        if self.wanted is None and not self.events:
            return None
        moment = time.monotonic()
        # While a sign-in waits for Stratum's answer, every exchange asks for it.
        if not self.fresh and not self.asks and moment - self.said < 60:
            return None
        self.said, self.fresh = moment, False
        self.tidy()
        return {
            "now": int(self.clock()),
            "port": self.public,
            "listening": self.server is not None,
            "print": self.print_,
            "trouble": self.trouble,
            "sessions": len(self.sessions),
            "events": [e for e in self.events if e["n"] > self.have][:20],
        }

    def apply(self, reply):
        """The hub's answer: which events it has, and who said yes to a sign-in."""
        if not isinstance(reply, dict):
            return
        have = reply.get("have")
        if type(have) is int and self.have < have <= self.number:
            self.have = have
        elif type(have) is int and have > self.number:
            # This program started again and counts from one: go on above the hub.
            self.have = self.number = have
        t = self.clock()
        for grant in (reply.get("grants") or [])[:16]:
            if not isinstance(grant, dict):
                continue
            request, code, user = (
                grant.get("request"),
                grant.get("code"),
                grant.get("user"),
            )
            if not (isinstance(request, str) and _HEX.fullmatch(request)):
                continue
            if not (isinstance(code, str) and _HEX.fullmatch(code)):
                continue
            # Only for a sign-in that was started here, and not for longer than that.
            if request in self.asks and request not in self.grants:
                self.grants[request] = {
                    "code": code,
                    "user": _plain(user, 100) or "administrator",
                    "until": t + 120,
                }

    def tidy(self):
        t = self.clock()
        for token in [
            k
            for k, s in self.sessions.items()
            if t - s["seen"] > SESSION_IDLE or t - s["at"] > SESSION_LONGEST
        ]:
            del self.sessions[token]
        for request in [k for k, a in self.asks.items() if t - a["at"] > ASK]:
            del self.asks[request]
            self.grants.pop(request, None)
        for request in [k for k, g in self.grants.items() if t > g["until"]]:
            del self.grants[request]
        for address in [
            k for k, times in self.wrong.items() if t - times[-1] > TRIES_WITHIN
        ]:
            del self.wrong[address]

    # --------------------------------------------------------------------- signing in

    def locked(self, address):
        """Seconds until this address may try a password again, or 0."""
        t = self.clock()
        times = [x for x in self.wrong.get(address, []) if t - x < TRIES_WITHIN]
        if len(times) >= TRIES:
            return int(times[-1] + LOCKED - t) + 1
        everyone = [x for x in self.all_wrong if t - x < TRIES_WITHIN]
        if len(everyone) >= ALL_TRIES:
            return int(everyone[-1] + LOCKED - t) + 1
        return 0

    def own(self, user, password):
        """Whether this is the relay's own sign-in of now."""
        wanted = self.wanted
        if wanted is None or not password:
            return False
        t = self.clock()
        window = page_window(t)
        windows = [window]
        if t - window * ROTATE < GRACE:
            windows.append(window - 1)
        if (window + 1) * ROTATE - t < GRACE:
            windows.append(window + 1)
        right = hmac.compare_digest(
            str(user).strip().lower().encode(), PAGE_USER.encode()
        )
        found = False
        for w in windows:
            held = wanted["keys"].get(w)
            typed = page_fingerprint(wanted["id"], w, password)
            # Every window is compared, also after one matched.
            found = hmac.compare_digest(typed, held or "0" * 64) or found
        return right and found

    def session(self, user, how, address):
        self.tidy()
        while len(self.sessions) >= SESSIONS:
            oldest = min(self.sessions, key=lambda k: self.sessions[k]["seen"])
            del self.sessions[oldest]
        token, t = secrets.token_urlsafe(32), self.clock()
        self.sessions[hashlib.sha256(token.encode()).hexdigest()] = {
            "user": user,
            "how": how,
            "address": address,
            "at": t,
            "seen": t,
        }
        self.note("signed-in", address, user, how)
        return token

    def signed(self, request):
        token = request["cookies"].get(COOKIE)
        if not token:
            return None
        key = hashlib.sha256(token.encode()).hexdigest()
        session, t = self.sessions.get(key), self.clock()
        if session is None:
            return None
        if t - session["seen"] > SESSION_IDLE or t - session["at"] > SESSION_LONGEST:
            del self.sessions[key]
            return None
        # A session stays with the address it was made for.
        if session["address"] != request["peer"]:
            return None
        session["seen"] = t
        return key, session

    # ----------------------------------------------------------------- one request

    async def handle(self, reader, writer):
        peer = (writer.get_extra_info("peername") or ("", 0))[0]
        self.open += 1
        self.per[peer] = self.per.get(peer, 0) + 1
        try:
            if self.open > PAGE_OPEN or self.per[peer] > PAGE_EACH:
                return
            try:
                async with asyncio.timeout(20):
                    request = await self.read(reader, peer)
                if request is None:
                    return
                status, headers, body = await self.answer(request)
            except Refused as no:
                status, headers, body = no.status, {}, self.sorry(no.text)
            except (TimeoutError, ValueError, asyncio.LimitOverrunError):
                return
            await self.send(writer, status, headers, body)
        except (OSError, TimeoutError, ssl.SSLError):
            pass  # the browser went away
        except Exception:  # noqa: BLE001 - a fault in the page never reaches the relay
            with contextlib.suppress(Exception):
                await self.send(writer, 500, {}, self.sorry("The page has a fault."))
        finally:
            self.open -= 1
            self.per[peer] -= 1
            if not self.per[peer]:
                del self.per[peer]
            with contextlib.suppress(Exception):
                writer.close()

    async def read(self, reader, peer):
        line = await reader.readline()
        if not line:
            return None
        found = re.fullmatch(rb"([A-Z]{3,7}) (/\S{0,1500}) HTTP/1\.[01]\r?\n", line)
        if not found:
            raise Refused(400, "This is not a request for the page.")
        headers = {}
        for _ in range(60):
            header = await reader.readline()
            if header in (b"\r\n", b"\n", b""):
                break
            key, colon, value = header.partition(b":")
            if not colon:
                raise Refused(400, "This is not a request for the page.")
            headers[key.strip().lower().decode("latin-1")] = value.strip().decode(
                "latin-1"
            )[:4096]
        else:
            raise Refused(400, "This request has too many headers.")
        method, target = found[1].decode(), urlsplit(found[2].decode("latin-1"))
        body = b""
        if method == "POST":
            size = headers.get("content-length", "")
            if not size.isdecimal() or int(size) > PAGE_BODY:
                raise Refused(413, "This request is too large.")
            body = await reader.readexactly(int(size))
        elif method not in ("GET", "HEAD"):
            raise Refused(405, "The page does not know this kind of request.")
        if not _private(peer):
            raise Refused(
                403,
                f"{peer} is not an address inside a site. This page is for the "
                "relay's own network only.",
            )
        # A name that leads here from elsewhere (DNS rebinding) gets no page: only the
        # relay's address, or this computer by name.
        name = headers.get("host", "").rsplit(":", 1)[0].strip("[]").lower()
        port = (
            headers.get("host", "").rsplit(":", 1)[-1]
            if ":" in headers.get("host", "")
            else "443"
        )
        known = {"localhost", socket.gethostname().lower()}
        try:
            ipaddress.ip_address(name)
        except ValueError:
            if name not in known:
                raise Refused(
                    421,
                    "Open this page by the address of the relay, like https://192.168.1.20:447.",
                ) from None
        cookies = {}
        for part in headers.get("cookie", "").split(";"):
            key, _, value = part.strip().partition("=")
            if key and re.fullmatch(r"[A-Za-z0-9_-]{1,200}", value):
                cookies[key] = value
        return {
            "method": method,
            "path": target.path,
            "query": {k: v[0] for k, v in parse_qs(target.query).items()},
            "headers": headers,
            "cookies": cookies,
            "body": body,
            "peer": peer,
            "host": name,
            "port": port if port.isdecimal() else "443",
        }

    async def send(self, writer, status, headers, body):
        words = {200: "OK", 303: "See Other"}.get(status, "Refused")
        lines = [f"HTTP/1.1 {status} {words}", f"Content-Length: {len(body)}"]
        base = {
            "Content-Type": "text/html; charset=utf-8",
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "no-referrer",
            "Cross-Origin-Opener-Policy": "same-origin",
            "Cross-Origin-Resource-Policy": "same-origin",
            "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
            "Content-Security-Policy": "default-src 'none'; script-src 'self'; "
            "style-src 'self'; img-src 'self' data:; connect-src 'self'; "
            "form-action 'none'; base-uri 'none'; frame-ancestors 'none'",
            "Connection": "close",
        }
        for key, value in {**base, **headers}.items():
            for item in value if isinstance(value, list) else [value]:
                lines.append(f"{key}: {item}")
        writer.write("\r\n".join(lines).encode("latin-1") + b"\r\n\r\n" + body)
        await asyncio.wait_for(writer.drain(), 20)

    def sorry(self, text):
        return (
            PAGE_SHELL.replace(
                "{{BODY}}",
                f'<main class="card"><h1>Stratum Relay</h1>'
                f'<p>{_html(text)}</p><p><a href="/">Back to the page</a></p></main>',
            )
        ).encode()

    @staticmethod
    def json(data, status=200, headers=None):
        return (
            status,
            {"Content-Type": "application/json", **(headers or {})},
            json.dumps(data, separators=(",", ":")).encode(),
        )

    def cookie(self, name, value, age, lax=False):
        # __Host-: only this address over HTTPS, and no page elsewhere can set it.
        return (
            f"{name}={value}; Path=/; Secure; HttpOnly; Max-Age={age}; "
            f"SameSite={'Lax' if lax else 'Strict'}"
        )

    async def answer(self, request):
        method, path = request["method"], request["path"]
        if method != "POST":
            if path == "/":
                return 200, {}, PAGE_SHELL.replace("{{BODY}}", PAGE_BODY_HTML).encode()
            if path == "/page.js":
                return (
                    200,
                    {"Content-Type": "text/javascript; charset=utf-8"},
                    PAGE_JS.encode(),
                )
            if path == "/page.css":
                return (
                    200,
                    {"Content-Type": "text/css; charset=utf-8"},
                    PAGE_CSS.encode(),
                )
            if path == "/api/state":
                return self.json(self.shown(request))
            if path == "/signed-in":
                return await self.came_back(request)
            if path == "/api/log":
                self.need(request)
                lines = await asyncio.to_thread(self.host.log)
                return self.json({"lines": lines[-300:]})
            raise Refused(404, "There is no such page here.")
        # Only this page itself may ask for a change: a form on another site cannot set
        # this header, and a browser says where a request comes from.
        if request["headers"].get("x-stratum-relay") != "1":
            raise Refused(403, "This request did not come from the relay's page.")
        origin = request["headers"].get("origin")
        if (
            origin
            and urlsplit(origin).netloc.lower()
            != request["headers"].get("host", "").lower()
        ):
            raise Refused(403, "This request did not come from the relay's page.")
        try:
            data = json.loads(request["body"] or b"{}")
        except ValueError:
            raise Refused(400, "This request could not be read.") from None
        if not isinstance(data, dict):
            raise Refused(400, "This request could not be read.")
        if path == "/api/sign-in":
            return await self.sign_in(request, data)
        if path == "/api/stratum":
            return self.to_stratum(request)
        if path == "/api/sign-out":
            found = self.signed(request)
            if found:
                del self.sessions[found[0]]
                self.note(
                    "signed-out", request["peer"], found[1]["user"], found[1]["how"]
                )
            return self.json(
                {"ok": True}, headers={"Set-Cookie": self.cookie(COOKIE, "", 0)}
            )
        session = self.need(request)
        if path == "/api/test":
            if self.testing:
                raise Refused(409, "A test is running already.")
            self.testing = True
            try:
                steps = await asyncio.wait_for(self.host.test(), 60)
            except TimeoutError:
                steps = [
                    {"name": "Test", "ok": False, "text": "The test took too long."}
                ]
            finally:
                self.testing = False
            return self.json({"steps": steps})
        if path == "/api/settings":
            try:
                chosen = local_check(data)
                await asyncio.to_thread(local_save, self.state, chosen)
            except ValueError as wrong:
                raise Refused(422, str(wrong)) from None
            except OSError:
                raise Refused(
                    500, "The settings could not be saved on this computer."
                ) from None
            self.note("settings", request["peer"], session["user"], session["how"])
            return self.json({"ok": True, "settings": chosen})
        if path == "/api/network":
            now = await asyncio.to_thread(self.host.network)
            if not now or not now.get("able"):
                raise Refused(
                    409,
                    "The network address of this relay is not set here. On a relay "
                    "that was not installed from Stratum's image it belongs to its "
                    "computer.",
                )
            if (now.get("order") or {}).get("state") == "taken" or (
                self.clock() - self.networked < NETWORK_AGAIN
            ):
                raise Refused(409, "The relay is changing its address. Wait a minute.")
            try:
                chosen = network_check(data, [c["name"] for c in now["cards"]])
                asked = await asyncio.to_thread(self.host.network_ask, chosen)
            except ValueError as wrong:
                raise Refused(422, str(wrong)) from None
            self.networked = self.clock()
            self.note("network", request["peer"], session["user"], session["how"])
            return self.json(
                {"ok": True, "id": asked, "address": chosen.get("address", "")}
            )
        if path == "/api/restart":
            what = data.get("what")
            if what not in ("software", "computer"):
                raise Refused(422, "Choose what to restart.")
            try:
                said = self.host.restart(what)
            except ValueError as wrong:
                raise Refused(409, str(wrong)) from None
            self.note(
                "restart-" + what, request["peer"], session["user"], session["how"]
            )
            return self.json({"ok": True, "text": said})
        raise Refused(404, "There is no such page here.")

    def need(self, request):
        found = self.signed(request)
        if not found:
            raise Refused(401, "Sign in first.")
        return found[1]

    def shown(self, request):
        """What the page draws. Before a sign-in only which relay this is."""
        wanted, found = self.wanted or {}, self.signed(request)
        linked = bool(self.host.linked())
        out = {
            "signed": bool(found),
            "name": wanted.get("name") or "Stratum Relay",
            "site": wanted.get("site") or "",
            "linked": linked,
            "stratum": linked and bool(wanted.get("url")) and bool(self.host.lan()),
            "own": bool(wanted.get("keys")),
            "locked": self.locked(request["peer"]),
        }
        if found:
            session, t = found[1], self.clock()
            out.update(
                user=session["user"],
                how=session["how"],
                serial=wanted.get("serial") or "",
                until=int(
                    min(session["seen"] + SESSION_IDLE, session["at"] + SESSION_LONGEST)
                    - t
                ),
                about=self.host.about(),
                settings=local_read(self.state) if self.state else {},
                network=self.host.network(),
                print=self.print_,
            )
        return out

    async def sign_in(self, request, data):
        peer = request["peer"]
        wait = self.locked(peer)
        if wait:
            raise Refused(
                429,
                f"Too many wrong passwords. Try again in {max(1, wait // 60)} minutes.",
            )
        user, password = data.get("user"), data.get("password")
        good = (
            isinstance(user, str)
            and isinstance(password, str)
            and self.own(user, password)
        )
        if not good:
            t = self.clock()
            self.wrong.setdefault(peer, []).append(t)
            self.wrong[peer] = self.wrong[peer][-TRIES:]
            self.all_wrong.append(t)
            if len(self.wrong) > 500:
                self.tidy()
            if self.locked(peer):
                self.note("locked", peer)
            else:
                self.note("wrong", peer)
            await asyncio.sleep(0.7)
            raise Refused(
                403,
                "That is not the relay's sign-in of now. It changes every 12 hours: "
                "look it up again in Stratum, on this relay's page.",
            )
        self.wrong.pop(peer, None)
        token = self.session(PAGE_USER, "own", peer)
        return self.json(
            {"ok": True},
            headers={"Set-Cookie": self.cookie(COOKIE, token, SESSION_LONGEST)},
        )

    def to_stratum(self, request):
        """Start a sign-in at Stratum: where the browser goes, and what it brings back."""
        wanted, lan = self.wanted or {}, self.host.lan()
        if not wanted.get("url") or not self.host.linked() or not lan:
            raise Refused(
                409,
                "This relay cannot reach Stratum right now, so it cannot check a "
                "Stratum sign-in. Use the relay's own sign-in.",
            )
        here = f"{lan}:{self.public}" if self.public != 443 else lan
        if request["host"] != lan or request["port"] != str(self.public):
            # Stratum sends the browser back to the address the relay told it itself,
            # and to no other. So the sign-in has to start there.
            return self.json({"move": f"https://{here}/"})
        self.tidy()
        if len(self.asks) >= 32:
            raise Refused(429, "Too many sign-ins were started. Try again in a minute.")
        secret = secrets.token_urlsafe(32)
        asked = hashlib.sha256(secret.encode()).hexdigest()
        self.asks[asked] = {"at": self.clock(), "address": request["peer"]}
        self.fresh = True
        url = f"{wanted['url']}/#/relay-sign-in?relay={wanted['id']}&request={asked}"
        if wanted.get("org"):
            url += f"&org={wanted['org']}"
        return self.json(
            {"url": url},
            headers={"Set-Cookie": self.cookie(COOKIE_ASK, secret, ASK, lax=True)},
        )

    async def came_back(self, request):
        """The browser returns from Stratum with a code. It counts once, for the
        browser that asked, when Stratum told this relay the same over its own link."""
        failed = Refused(
            403,
            "This sign-in could not be completed. Start it again on the relay's page.",
        )
        secret = request["cookies"].get(COOKIE_ASK, "")
        asked = hashlib.sha256(secret.encode()).hexdigest()
        code = request["query"].get("code", "")
        ask = self.asks.get(asked) if secret else None
        if (
            ask is None
            or not hmac.compare_digest(asked, request["query"].get("request", ""))
            or ask["address"] != request["peer"]
            or self.clock() - ask["at"] > ASK
            or not re.fullmatch(r"[A-Za-z0-9_-]{20,100}", code)
        ):
            raise failed
        until = time.monotonic() + GRANT_WAIT
        while asked not in self.grants and time.monotonic() < until:
            await asyncio.sleep(0.2)
        grant = self.grants.pop(asked, None)
        self.asks.pop(asked, None)
        given = hashlib.sha256(code.encode()).hexdigest()
        if (
            grant is None
            or self.clock() > grant["until"]
            or not hmac.compare_digest(given, grant["code"])
        ):
            raise failed
        token = self.session(grant["user"], "stratum", request["peer"])
        body = PAGE_SHELL.replace(
            "{{BODY}}",
            '<main class="card"><h1>Signed in</h1><p><a href="/">Continue to the relay</a></p></main>',
        ).replace("<head>", '<head><meta http-equiv="refresh" content="0;url=/">')
        return (
            200,
            {
                "Set-Cookie": [
                    self.cookie(COOKIE, token, SESSION_LONGEST),
                    self.cookie(COOKIE_ASK, "", 0, lax=True),
                ]
            },
            body.encode(),
        )


def _html(text):
    return (
        str(text)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )


PAGE_SHELL = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex"><link rel="icon" href="data:,">
<title>Stratum Relay</title><link rel="stylesheet" href="/page.css"></head>
<body>{{BODY}}</body></html>
"""

PAGE_BODY_HTML = """<header><svg viewBox="0 0 64 64" aria-hidden="true"><path d="M30.6 11C30 6.6 24.8 5 21.5 7.8 16.8 6.6 12.8 9.6 13 14 8.3 15 6.3 19.5 8 23.4 4.4 26 3.9 31.3 6.7 34.8 4.6 39.3 6.7 44.3 11.3 45.7 12 50.3 16.3 53 20.6 51.6 23.2 55.8 29.8 55 30.6 50Z"/><path d="M33.5 20H39l4.2-4.2M33.5 30H50M39.500 30l5 5.500M33.500 40.500H41l4.500 4.500" class="line"/><g><circle cx="45" cy="14.500" r="2.700"/><circle cx="52" cy="30" r="2.700"/><circle cx="46.300" cy="37.200" r="2.700"/><circle cx="47" cy="46.500" r="2.700"/></g></svg>
<div><b id="name">Stratum Relay</b><small id="site"></small></div>
<span id="who" hidden></span><button type="button" id="out" hidden>Sign out</button></header>
<main id="main" aria-live="polite"><p class="quiet">Loading</p></main>
<noscript><main class="card"><p>This page needs JavaScript.</p></main></noscript>
<script src="/page.js"></script>"""

PAGE_CSS = """:root{--base:#15171a;--raised:#1d2024;--input:#121416;--border:#2c3036;--text:#e8eaed;--muted:#9aa1ab;--orange:#f47b20;--green:#3fb97c;--red:#e5534b;--yellow:#d9a514;font:14px/1.5 Inter,"Segoe UI Variable Text","Segoe UI",system-ui,sans-serif;background:var(--base);color:var(--text)}
*{box-sizing:border-box}[hidden]{display:none!important}body,p,h1,h2,dl,dd{margin:0}
header{display:flex;align-items:center;gap:12px;padding:14px 20px;border-bottom:1px solid var(--border);background:var(--raised)}
header svg{width:30px;height:30px;fill:var(--orange)}header svg .line{fill:none;stroke:var(--orange);stroke-width:2.4;stroke-linecap:round}
header div{display:flex;flex-direction:column;flex:1;min-width:0}header small,.quiet,small{color:var(--muted)}#who{color:var(--muted);font-size:13px}
main{max-width:920px;margin:0 auto;padding:20px;display:grid;gap:16px}
.card,section{background:var(--raised);border:1px solid var(--border);border-radius:10px;padding:18px}
main.card{max-width:440px;margin:60px auto;display:grid;gap:12px}
h1{font-size:18px;font-weight:650}h2{font-size:15px;font-weight:650;margin-bottom:10px}
select{appearance:auto;width:100%;background:var(--input)}
button,input,select{font:inherit;color:inherit;border:1px solid var(--border);background:var(--base);border-radius:8px;min-height:37px;padding:0 14px}
button{cursor:pointer;font-weight:550;white-space:nowrap}button:hover:not(:disabled){border-color:var(--muted)}button:disabled{opacity:.5;cursor:default}
button.primary{background:var(--orange);color:#17120c;border-color:transparent;font-weight:620}
input{width:100%;background:var(--input);padding:9px 12px}input:focus{outline:0;border-color:var(--orange)}
:focus-visible{outline:2px solid var(--orange);outline-offset:2px}
label{display:grid;gap:5px;font-size:13px;color:var(--muted)}label input{color:var(--text);font-size:14px}
.sign{max-width:820px;margin:40px auto 0;display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:16px}
.sign section{display:grid;gap:12px;align-content:start}.sign-form{display:grid;gap:12px}.sign button,#settings button{justify-self:start}
section>p.quiet{margin-bottom:10px}section>.alert,section>form{margin:12px 0}.grid{align-items:start}
dl{display:grid;grid-template-columns:minmax(120px,max-content) 1fr;gap:7px 18px}dt{color:var(--muted)}dd{min-width:0;overflow-wrap:anywhere}
.mono{font-family:ui-monospace,"Cascadia Mono",Consolas,monospace;font-size:13px}
.badge{display:inline-block;border-radius:99px;padding:1px 9px;font-size:12px;font-weight:600;border:1px solid}
.good{color:var(--green)}.bad{color:var(--red)}.warn{color:var(--yellow)}
.row{display:flex;gap:10px;flex-wrap:wrap;align-items:center}.grid{display:grid;gap:12px;grid-template-columns:repeat(auto-fit,minmax(240px,1fr))}
ol{list-style:none;margin:10px 0 0;padding:0;display:grid;gap:6px}ol li{display:grid;grid-template-columns:20px 1fr;gap:8px}
.log{max-height:340px;overflow:auto;font-size:12.5px;margin-top:10px;border:1px solid var(--border);border-radius:8px;padding:8px 10px;background:var(--input)}
.log div{display:grid;grid-template-columns:150px 1fr;gap:10px;padding:2px 0}.log time{color:var(--muted)}
.alert{border:1px solid var(--red);color:var(--text);border-radius:8px;padding:9px 12px}.alert.info{border-color:var(--border);color:var(--muted)}
@media (max-width:560px){main{padding:12px}dl{grid-template-columns:1fr}.log div{grid-template-columns:1fr}}
"""

PAGE_JS = r"""'use strict';
(() => {
  const $ = id => document.getElementById(id);
  const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  const main = $('main');
  let state = null, note = '', steps = null, lines = null, busy = '';
  async function call(path, data) {
    const r = await fetch(path, data === undefined ? {cache:'no-store'} : {method:'POST', headers:{'Content-Type':'application/json','X-Stratum-Relay':'1'}, body:JSON.stringify(data)});
    const type = r.headers.get('content-type') || '';
    if (type.includes('json')) return r.json();
    const text = await r.text(), said = /<p>([^<]*)<\/p>/.exec(text);
    const box = document.createElement('textarea'); box.innerHTML = said ? said[1] : 'The relay did not answer.';
    const error = new Error(box.value); error.status = r.status; throw error;
  }
  const lasted = s => { const d = Math.floor(s/86400), h = Math.floor(s%86400/3600), m = Math.floor(s%3600/60); return d ? `${d} d ${h} h` : h ? `${h} h ${m} min` : `${m} min`; };
  const states = {connected:['good','Connected to Stratum'], standby:['good','Connected, on standby'], updating:['warn','Updating'], retrying:['bad','Not connected, trying again'],
    rejected:['bad','Stratum does not accept this relay'], certificate:['bad','The certificate of Stratum could not be checked'], uninstalled:['bad','Removed in Stratum'], uninstalling:['warn','Being removed'], starting:['warn','Starting']};
  const runs = {docker:'Docker', windows:'Windows service', native:'Linux service'};

  function signIn() {
    const s = state;
    const locked = s.locked ? `<p class="alert">Too many wrong passwords. Try again in ${Math.max(1, Math.ceil(s.locked/60))} minutes.</p>` : '';
    return `<div class="sign">
      <section><h2>Sign in with Stratum</h2>
        <p class="quiet">For an administrator of this site. You sign in at Stratum itself, so your password is never typed on this relay.</p>
        ${s.stratum ? '<div><button type="button" class="primary" data-do="stratum">Sign in with Stratum</button></div>'
          : `<p class="alert info">${s.linked ? 'Stratum has not told this relay where its own page is. Use the relay’s sign-in.' : 'This relay cannot reach Stratum right now, so it cannot check a Stratum sign-in. Use the relay’s sign-in.'}</p>`}
      </section>
      <section><h2>The relay’s sign-in</h2>
        <p class="quiet">Works without Stratum in reach. An administrator finds it in Stratum, on the page of this relay under “Its own page at the site”. It changes every 12 hours.</p>
        ${s.own ? `<form id="own" class="sign-form" autocomplete="off"><label>User<input name="user" value="relay" autocapitalize="none" spellcheck="false" required></label>
          <label>Password<input name="password" type="password" autocomplete="off" spellcheck="false" required></label>${locked}
          <div><button class="primary"${s.locked ? ' disabled' : ''}>Sign in</button></div></form>` : '<p class="alert info">Stratum has not given this relay a sign-in yet. It gets one with its first connection.</p>'}
      </section></div>${note ? `<p class="alert" role="alert">${esc(note)}</p>` : ''}`;
  }

  function signedIn() {
    const a = state.about || {}, set = state.settings || {};
    const [tone, words] = states[a.state] || ['warn', a.state || 'Starting'];
    const listening = Object.entries(a.listening || {}).map(([k, v]) => `${esc(k)} ${esc(v)}`).join(', ');
    return `${note ? `<p class="alert${note.good ? ' info' : ''}" role="status">${esc(note.text || note)}</p>` : ''}
    <section><h2>Status</h2><dl>
      <dt>Stratum</dt><dd><span class="badge ${tone}">${esc(words)}</span>${a.trouble && tone !== 'good' ? `<br><small>${esc(a.trouble)}</small>` : ''}</dd>
      <dt>Stratum Core</dt><dd class="mono">${esc(a.hub || '—')}</dd>
      <dt>Site</dt><dd>${esc(state.site || '—')}</dd>
      ${state.serial ? `<dt>Serial number</dt><dd class="mono">${esc(state.serial)}</dd>` : ''}
      <dt>Address</dt><dd class="mono">${esc(a.lan || 'not known')}</dd>
      <dt>Version</dt><dd>${esc(a.version || '—')}</dd>
      <dt>Runs as</dt><dd>${esc(runs[a.kind] || a.kind || '—')}${a.box ? ', on a relay installed from Stratum’s image' : ''}</dd>
      <dt>Clock</dt><dd>${esc(new Date(a.now * 1000).toLocaleString())}${Math.abs(Date.now() / 1000 - a.now) > 120 ? ' <span class="bad">differs from this computer’s clock. A wrong clock stops the connection to Stratum.</span>' : ''}</dd>
      <dt>Running for</dt><dd>${a.since ? esc(lasted(Math.max(0, a.now - a.since))) : '—'}</dd>
      ${listening ? `<dt>Receives on</dt><dd>${listening}</dd>` : ''}
      ${a.networks ? `<dt>Networks of the site</dt><dd class="mono">${esc(a.networks)}</dd>` : ''}
    </dl></section>
    <section><h2>Connection test</h2><p class="quiet">Checks every step between this relay and Stratum, and says which one fails.</p>
      <div class="row"><button type="button" data-do="test"${busy === 'test' ? ' disabled' : ''}>${busy === 'test' ? 'Testing…' : 'Test the connection'}</button></div>
      ${steps ? `<ol>${steps.map(s => `<li><span class="${s.ok ? 'good' : 'bad'}">${s.ok ? '✓' : '✕'}</span><span>${esc(s.name)}${s.text ? `<br><small>${esc(s.text)}</small>` : ''}</span></li>`).join('')}</ol>` : ''}</section>
    <section><h2>Settings</h2><form id="settings" class="grid" autocomplete="off">
      <label>Proxy to reach Stratum<input name="proxy" placeholder="None" value="${esc(set.proxy || '')}" spellcheck="false"><small>Like http://proxy.example.net:3128, without a password. Empty: ${esc(a.installed_proxy || 'no proxy')}.</small></label>
      <label>Address that devices send to<input name="lan" placeholder="Found automatically" value="${esc(set.lan || '')}" spellcheck="false"><small>Stratum tells switches and firewalls to send their logs here. Empty: found automatically.</small></label>
      <div class="row"><button class="primary">Save</button></div></form>
      <p class="quiet">Which Stratum this relay belongs to cannot be changed here.</p></section>
    ${networkPart()}
    <section><h2>Log</h2><p class="quiet">What the relay software says about itself. It holds no passwords and nothing a device sent.</p>
      <div class="row"><button type="button" data-do="log">${lines ? 'Read again' : 'Show the log'}</button></div>
      ${lines ? `<div class="log" tabindex="0">${lines.length ? lines.map(l => `<div><time>${esc(new Date(l.t * 1000).toLocaleString())}</time><span class="${l.l === 'info' ? '' : l.l === 'warning' ? 'warn' : 'bad'}">${esc(l.m)}</span></div>`).join('') : 'Nothing yet.'}</div>` : ''}</section>
    <section><h2>Restart</h2><p class="quiet">While it restarts, the devices of this site are not read.</p>
      <div class="row"><button type="button" data-do="software">Restart the relay software</button>${a.box ? '<button type="button" data-do="computer">Restart the whole relay</button>' : ''}</div></section>`;
  }

  // The network address of a relay from Stratum's image. The relay asks the program
  // behind its screen, which checks everything again and goes back by itself.
  const mask = size => { const n = size ? (0xffffffff << (32 - size)) >>> 0 : 0; return [24, 16, 8, 0].map(s => (n >>> s) & 255).join('.'); };
  function networkPart() {
    const n = state.network;
    if (!n) return state.about?.box ? '<section><h2>Network address</h2><p class="quiet">This relay cannot change its address from this page yet. That comes with the next update of its install. Until then it is set at the relay’s own screen, with a keyboard.</p></section>' : '';
    const now = n.now, [own, size] = (now.address || '').split('/'), last = n.order || {};
    const told = last.state === 'taken' ? ['info', 'The relay is trying the new settings. This takes up to a minute.']
      : last.state === 'kept' ? ['info', `The settings asked for ${esc(new Date(last.at * 1000).toLocaleString())} are in use.`]
      : last.state === 'undone' ? ['', `The settings asked for ${esc(new Date(last.at * 1000).toLocaleString())} were not kept, and the old ones are back. ${esc(last.why)}`]
      : last.state === 'refused' ? ['', `The relay did not take the settings. ${esc(last.why)}`] : null;
    const fixed = (edited.has('mode') ? chosenMode : now.fixed ? 'fixed' : 'automatic') === 'fixed';
    return `<section><h2>Network address</h2>
      <dl><dt>In use now</dt><dd><span class="mono">${esc(now.address || 'no address')}</span> · ${now.fixed ? 'fixed' : 'automatic (DHCP)'}</dd>
        <dt>Router</dt><dd class="mono">${esc(now.router || '—')}</dd><dt>DNS server</dt><dd class="mono">${esc(now.dns.join(', ') || '—')}</dd>
        <dt>Socket</dt><dd class="mono">${esc(now.card || '—')}</dd></dl>
      ${told ? `<p class="alert ${told[0]}" role="status">${told[1]}</p>` : ''}
      ${n.able ? `<form id="network" class="grid" autocomplete="off">
        <label>How it gets its address<select name="mode"><option value="automatic"${fixed ? '' : ' selected'}>Automatic (DHCP)</option><option value="fixed"${fixed ? ' selected' : ''}>Fixed address</option></select></label>
        ${fixed ? `<label>Address<input name="address" value="${esc(own || '')}" placeholder="192.168.1.20" spellcheck="false" inputmode="decimal" required></label>
        <label>Subnet mask<input name="mask" value="${esc(size ? mask(Number(size)) : '255.255.255.0')}" spellcheck="false" inputmode="decimal" required></label>
        <label>Router (gateway)<input name="router" value="${esc(now.router || '')}" spellcheck="false" inputmode="decimal" required></label>
        <label>DNS server<input name="dns" value="${esc(now.dns.join(' '))}" spellcheck="false" required><small>One address, or two with a space between them.</small></label>
        <label>Socket<select name="card">${n.cards.map(c => `<option value="${esc(c.name)}"${c.name === now.card ? ' selected' : ''}>${esc(c.name)} · ${esc(c.mac)} · ${c.cable ? 'cable in' : 'no cable'}</option>`).join('')}</select></label>` : ''}
        <div class="row"><button class="primary"${last.state === 'taken' ? ' disabled' : ''}>Use these settings</button></div></form>
      <p class="quiet">The relay tries the new settings for about a minute. If it does not reach Stratum with them, it goes back to the old ones by itself, so a mistake here cannot cut it off.</p>`
      : '<p class="quiet">The address cannot be changed right now: the relay is still being set up, or the program behind its screen does not answer.</p>'}</section>`;
  }
  let chosenMode = '';

  function draw() {
    if (!state) return;
    $('name').textContent = state.name; $('site').textContent = state.site;
    $('who').hidden = $('out').hidden = !state.signed;
    if (state.signed) $('who').textContent = state.how === 'own' ? 'The relay’s sign-in' : state.user;
    const typed = {}; main.querySelectorAll('input,select').forEach(i => { if (i.name && i.type !== 'password') typed[i.name] = i.value; });
    const at = document.activeElement?.name;
    main.innerHTML = state.signed ? signedIn() : signIn();
    if (at || Object.keys(typed).length) main.querySelectorAll('input,select').forEach(i => { if (i.name in typed && edited.has(i.name)) i.value = typed[i.name]; if (i.name === at) i.focus(); });
  }
  const edited = new Set();
  main.addEventListener('input', e => { if (e.target.name) edited.add(e.target.name); });
  main.addEventListener('change', e => { if (e.target.name === 'mode') { edited.add('mode'); chosenMode = e.target.value; draw(); } });

  async function load(quiet) {
    try { const was = state?.signed; state = await call('/api/state'); if (was && !state.signed) { note = 'You were signed out. Sign in again.'; steps = lines = null; } }
    catch (error) { if (!quiet) note = error.message; }
    if (!quiet || !main.contains(document.activeElement) || !['INPUT', 'SELECT'].includes(document.activeElement.tagName)) draw();
  }

  main.addEventListener('click', async e => {
    const what = e.target.closest('[data-do]')?.dataset.do;
    if (!what) return;
    note = '';
    try {
      if (what === 'stratum') { const go = await call('/api/stratum', {}); location.assign(go.url || go.move); return; }
      if (what === 'test') { busy = 'test'; draw(); steps = (await call('/api/test', {})).steps; }
      if (what === 'log') lines = (await call('/api/log')).lines.reverse();
      if (what === 'software' || what === 'computer') {
        if (!confirm(what === 'computer' ? 'Restart the whole relay? It takes a few minutes.' : 'Restart the relay software? It takes less than a minute, and you sign in again afterwards.')) return;
        note = {good:true, text:(await call('/api/restart', {what})).text};
      }
    } catch (error) { note = error.message; }
    busy = ''; await load();
  });
  main.addEventListener('submit', async e => {
    e.preventDefault();
    const data = Object.fromEntries(new FormData(e.target)); note = '';
    try {
      if (e.target.id === 'own') await call('/api/sign-in', data);
      if (e.target.id === 'network') {
        const fixed = data.mode === 'fixed', to = fixed ? data.address.split('/')[0].trim() : '';
        if (!confirm(fixed ? `Give the relay the address ${to}? If it does not reach Stratum with it within a minute, it goes back to the old one. This page is then at https://${to}${location.port ? ':' + location.port : ''}, and you sign in again there.`
          : 'Let the relay get its address by itself (DHCP)? Its address can change, and this page moves with it. Stratum shows the new address on the relay’s page. If the relay does not reach Stratum within a minute, it goes back.')) return;
        await call('/api/network', data); ['mode', 'address', 'mask', 'router', 'dns', 'card'].forEach(n => edited.delete(n));
        note = {good:true, text:fixed ? `The relay is changing its address. In a minute, open https://${to}${location.port ? ':' + location.port : ''} and sign in again. If that does not open, the relay went back to this address.`
          : 'The relay is asking the network for an address. If this page stops answering, look up the new address in Stratum, on this relay’s page.'};
      }
      if (e.target.id === 'settings') { await call('/api/settings', data); edited.clear(); note = {good:true, text:'Saved. The relay uses it from its next connection.'}; }
    } catch (error) { note = error.message; }
    await load();
  });
  $('out').onclick = async () => { try { await call('/api/sign-out', {}); } catch {} note = ''; steps = lines = null; await load(); };
  load();
  setInterval(() => load(true), 10000);
})();
"""
