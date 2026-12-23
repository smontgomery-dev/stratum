"""Test Stratum against one real device and keep what the device sent, without its
private data.

Runs where the device is polled: in the central worker or a site connector. It makes
the same fixed reads a poll makes (drivers.observe) and, where the platform has
backups, reads the configuration once. Nothing is written to the device.

Every reply is kept in memory, then private data is replaced before anything leaves
this process: addresses, host names, serial numbers, descriptions, VLAN and SSID
names and people. The replacements keep the length and shape ("core-sw1" becomes
"qmfa-tz7") and stay the same within one test, so the parsers still read the reply.
Passwords, keys and tokens become "[removed]". Whatever is not known to be harmless
is replaced. The running configuration itself is never kept, only its size.

replay() runs the parsers against a finished capture without a device
(device_replay.py, test_device_replay.py).
"""

import asyncio
import base64
import contextlib
import ipaddress
import json
import os
import re
import secrets
import tempfile
import time
import types
from urllib.parse import unquote

import asyncssh
import httpx

import config_reader
import drivers
import routing
import wireless

FORMAT = 1
TIMEOUT = 130
# One reply, all replies of a test, and rows kept of a longer JSON list or table.
BODY = 512 * 1024
TOTAL = 3 * 1024 * 1024
RAW = 8 * 1024 * 1024
ROWS = 60
EXCHANGES = 400
REMOVED = "[removed]"
WITHHELD = "[withheld: still held a private value after cleaning]"

# ------------------------------------------------------------------ what may stay

# Words of command output and status fields that name nobody. The words the parsers
# themselves look for are added by vocabulary().
WORDS = """
a an and any are as at by for from has in into is it no not of off on or other out per
the to total up via with yes ok none null true false unknown n/a na all new old next
last first active standby backup primary secondary master member stack module slot port
ports interface interfaces name status vlan vlans duplex speed type state mode protocol
protocols address addresses mac ip ipv4 ipv6 arp age aging dynamic static sticky secure
learned entries entry count counters input output errors drops packets bytes bits rate
load cpu memory disk flash free used size uptime time date clock zone utc year years
month months week weeks day days hour hours minute minutes second seconds sec secs msec
min hrs mon tue wed thu fri sat sun jan feb mar apr may jun jul aug sep oct nov dec
connected notconnect disabled enabled inactive suspended down err-disabled errdisabled
absent present half full auto a-full a-half a-1000 a-100 a-10 a-10g routed trunk access
hybrid tagged untagged native allowed voice data default management mgmt loopback tunnel
local remote device devices hostname platform capability capabilities holdtime hold ttl
chassis system id description desc version software hardware model serial number release
image boot reload reason power fan temperature normal fail failed failure pass passed
good bad warning critical error success router bridge switch station host repeater
telephone phone igmp lldp cdp neighbor neighbors codes code route routes gateway resort
set metric distance preference directly variably subnetted subnets masks connected bgp
ospf rip eigrp isis inter intra area external internal candidate summary replicated
override best path multipath peer as msgrcvd msgsent tblver inq outq state/pfxrcd idle
connect opensent openconfirm established full/dr full/bdr full/drother 2way init dead
priority pri dr bdr point-to-point broadcast unicast multicast vrf instance displayed
displaying showing rem loc chassis egress attributes selector fields filter format iface
descr subsystem subsystems component components depth table legend flags flag note press
more end building current configuration sfp qsfp base basetx baset sx lx sr lr copper
fiber fibre medium media mtu bandwidth delay reliability line encapsulation ethernet
gigabit fastethernet gigabitethernet
""".split()  # noqa: SIM905 - a list this long reads better as text

SECRET = re.compile(
    r"pass(?:word|wd|phrase)|secret|community|psk|preshared|private|token|credential"
    r"|encrypt|cookie|x509|certificate|pubkey|publickey|authkey|privkey|apikey"
    r"|sessionid|csrf|ticket|hash$|signature|licen[cs]ekey|activationkey"
)
# Fields a person or an organization fills in, whatever they hold.
PRIVATE = re.compile(
    r"name$|desc|alias|label|title|comment|remark|serial|contact|location|address\d*$"
    r"|domain|fqdn|ssid|user|owner|site|org|tenant|mail|phone|banner|path$|file|url"
    r"|uri$|fingerprint|notes?$|asset|customer|geo|latitude|longitude|street|city"
    r"|uuid|guid|profile|policy|tag$|group$"
)
# Fields with a fixed set of answers. An answer nobody expected is what a test is for.
FIXED = re.compile(
    r"stat(?:e|us)$|type$|mode$|kind$|duplex|speed|reason|role|proto|flags?$|oper"
    r"|capab|severity|level|band|version|release|firmware|build|model|platform|product"
    r"|pid$|image|unit|format|encoding|class|media|method|code$|result|vendor"
    r"|manufacturer|standard|medium|direction|power|health|enabled"
)
# Fields whose children are named by the data: {"vrfs": {"CUSTOMER-A": {...}}}.
KEYED = re.compile(
    r"vrfs?$|peers?$|neighbors?$|hosts?$|users?$|groups?$|vms?$|profiles?$|names?$"
    r"|vlans?$|lists?$|instances?$|members?$|domains?$"
)

PORT = re.compile(
    r"(?:(?:ethernet|eth|et|gigabitethernet|gi|gig|gigabit|fastethernet|fa|fas|te|ten"
    r"|tengigabitethernet|tengig|twe|twentyfivegige|twe|tw|twogigabitethernet"
    r"|fivegigabitethernet|fi|fo|fortygigabitethernet|hu|hundredgige|ap|appgigabitethernet"
    r"|port-channel|po|vlan|vl|loopback|lo|management|mgmt|ma|null|nu|tunnel|tu|nve"
    r"|ge-|xe-|et-|mge-|ae|irb\.?|em|me|fxp|vme|vcp-|bme|lag|trk|port|vmnic|vmk|ens|eno"
    r"|enp|vmbr|bond|tap|eth-trunk|wan|lan|internal|dmz|unit)\s?\d[\d/:.]*(?:s\d+)?"
    r"|\d+(?:/\d+){1,3}(?:[.:]\d+)?)",
    re.IGNORECASE,
)
# Orderable part numbers, so a capture still says what the hardware is.
PART = re.compile(
    r"(?:WS-C|C9[2-8]|C1[23]00|CBS|SG[235]|N[2-9]K-|N[2-9]K|Nexus|DCS-|DS-|EX\d|QFX|SRX|MX\d"
    r"|S[3-5]\d{3}|Z9\d|AS\d{4}|SN\d{4}|JL\d{3}|J9\d{3}|R\dJ|PWR-|SFP|QSFP|GLC-|ISR|ASR"
    r"|FG-|FGT|FS-|FAP|FP|ASA|FPR|PA-|USW|UAP|U6|U7|UDM|UXG|UCG|AIR-|CW9)[\w+/.-]*",
    re.IGNORECASE,
)
VERSION = re.compile(r"[vV]?\d+(?:\.\d+)+(?:[.(-]?[A-Za-z0-9]{1,8}\)?){0,3}[A-Za-z]?")
CLOCK = re.compile(
    r"\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2})?(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)?"
    r"|\d{1,2}:\d{2}(?::\d{2})?(?:\.\d+)?|(?:\d+[ywdhms])+|\*?\d+(?:\.\d+)?[%kKMGTB]?"
    r"|(?:\d+(?:\.\d+)?)?[kKMGT]?(?:b/s|bps|bit/s)|a-\d+[MGT]?|\d+[MG]b?|0x[0-9a-fA-F]{1,8}"
)
MAC = re.compile(
    r"(?<![0-9A-Fa-f:.-])(?:(?:[0-9A-Fa-f]{1,2}[:-]){5}[0-9A-Fa-f]{1,2}"
    r"|(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}|[0-9A-Fa-f]{6}-[0-9A-Fa-f]{6}"
    r"|[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4})(?![0-9A-Fa-f:.-])"
)
IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.]*\d)")
IPV6 = re.compile(
    r"(?<![0-9A-Fa-f:.])(?=[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*:)[0-9A-Fa-f:]{2,39}"
    r"(?:\.\d{1,3}){0,3}(?![0-9A-Fa-f:])"
)
RUN = re.compile(r"[A-Za-z]+|\d+|[^\W\d_]+")
# A word of command output with the punctuation that belongs to it.
TOKEN = re.compile(r"[^\s,;()\[\]{}\"'=<>|*#!]+")
CAMEL = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|\d+")
TITLE = re.compile(r"(?:[A-Z][a-z]+){2,}")
CONSONANTS = "bcdfghjklmnpqrstvwxz"


def _constants(value, seen):
    """Every string constant of a function, class or module, but not its docstring."""
    if isinstance(value, str):
        if len(value) <= 400:
            yield value
    elif isinstance(value, re.Pattern):
        if isinstance(value.pattern, str):
            yield value.pattern
    elif isinstance(value, types.CodeType):
        yield from value.co_names
        for item in value.co_consts:
            yield from _constants(item, seen)
    elif isinstance(value, (tuple, list, set, frozenset)):
        for item in value:
            yield from _constants(item, seen)
    elif isinstance(value, dict):
        for item in (*value.keys(), *value.values()):
            yield from _constants(item, seen)
    elif isinstance(value, (staticmethod, classmethod)):
        yield from _constants(value.__func__, seen)
    elif isinstance(value, property):
        yield from _constants(value.fget, seen)
    elif isinstance(value, types.FunctionType):
        yield from _constants(value.__code__, seen)
    elif isinstance(value, type) and value.__module__ in seen:
        for name, item in vars(value).items():
            if name != "__doc__":
                yield from _constants(item, seen)


_words: set = set()


def vocabulary():
    """Words that may stay: the list above and every word the parsers compare with.

    Read from the compiled modules, so it also works in the packaged Windows service.
    """
    if not _words:
        modules = (drivers, routing, wireless, config_reader)
        names = {m.__name__ for m in modules}
        found = {w.lower() for w in WORDS}
        for module in modules:
            for name, value in vars(module).items():
                if name.startswith("__"):
                    continue
                if (
                    isinstance(value, types.FunctionType)
                    and value.__module__ not in names
                ):
                    continue
                for text in _constants(value, names):
                    for w in re.findall(r"[A-Za-z][A-Za-z0-9_./-]*", text):
                        # Whole, and each part of a path.
                        found.update(x.strip(".-").lower() for x in (w, *w.split("/")))
        _words.update(w for w in found if w)
    return _words


# ------------------------------------------------------------------ cleaning


class Cleaner:
    """Replaces private values, the same way every time within one test."""

    def __init__(self, credentials=(), address=None, keep=()):
        self.words = vocabulary()
        self.runs: dict[str, str] = {}
        self.taken: set[str] = set()
        self.v4: dict[str, str] = {}
        self.v6: dict[str, str] = {}
        self.macs: dict[str, str] = {}
        self.keep = {str(k) for k in keep if k}
        self.secrets = {
            line
            for value in credentials
            for line in re.split(r"[\n;]", str(value or ""))
            if len(line) >= 3
        }
        self.known: set[str] = set()
        self.pattern = None
        if address:
            self.address(str(address))

    # -- learning what is private

    def harmless(self, text):
        if MAC.fullmatch(text) and self.mac(text) == text:
            return True  # An all-zero, broadcast or spanning-tree address.
        return (
            text.lower() in self.words
            or text in self.keep
            or bool(PORT.fullmatch(text) or CLOCK.fullmatch(text))
        )

    def learn(self, text):
        """A value known to be private, replaced wherever it appears from now on."""
        text = text.strip()
        if 3 <= len(text) <= 255 and "\n" not in text and not self.harmless(text):
            self.known.add(text)
            self.pattern = None

    def learn_from(self, node, key=""):
        """Private fields of a parsed poll result or a JSON reply."""
        if isinstance(node, dict):
            for k, v in node.items():
                self.learn_from(v, key if k == "data" else str(k))
        elif isinstance(node, (list, tuple)):
            for item in node:
                self.learn_from(item, key)
        elif isinstance(node, str) and PRIVATE.search(plain(key)):
            self.learn(node)

    # -- replacing

    def run(self, run):
        """Another run of letters or digits of the same length and kind."""
        key = run.lower()
        if key not in self.runs:
            if key.isdigit():
                letters = "0123456789"
            elif re.fullmatch(r"[0-9a-f]+", key) and len(key) > 3:
                letters = "abcdef"
            else:
                letters = CONSONANTS
            for _ in range(50):
                made = "".join(secrets.choice(letters) for _ in key)
                if made != key and made not in self.taken:
                    break
            self.runs[key] = made
            self.taken.add(made)
        made = self.runs[key]
        if run.isupper():
            return made.upper()
        if run[0].isupper():
            return made[0].upper() + made[1:]
        return made

    def disguise(self, text):
        """The same shape with every run of letters, and of three or more digits, replaced."""
        return RUN.sub(
            lambda m: m[0] if m[0].isdigit() and len(m[0]) < 3 else self.run(m[0]), text
        )

    def address(self, text):
        try:
            ip = ipaddress.ip_address(text)
        except ValueError:
            return text
        if ip.version == 4:
            octets = ip.packed
            if (
                ip.is_unspecified
                or ip.is_loopback
                or ip.is_multicast
                or octets[0] in (0, 255)
            ):
                return text
            if text not in self.v4:
                n = len(self.v4) + 1
                self.v4[text] = f"198.{18 + (n >> 16) % 2}.{(n >> 8) & 255}.{n & 255}"
            return self.v4[text]
        if ip.is_unspecified or ip.is_loopback or ip.is_multicast:
            return text
        full = ip.exploded
        if full not in self.v6:
            prefix = "fe80::" if ip.is_link_local else "2001:db8::"
            self.v6[full] = f"{prefix}{len(self.v6) + 1:x}"
        return self.v6[full]

    def mac(self, text):
        separators = re.sub(r"[0-9A-Fa-f]", "", text)
        parts = re.split(r"[:.-]", text)
        width = {6: 2, 3: 4, 2: 6}[len(parts)]
        plain_ = "".join(p.zfill(width) for p in parts).lower()
        if plain_ in ("0" * 12, "f" * 12) or plain_.startswith(("0180c2", "01000c")):
            return text
        if plain_ not in self.macs:
            self.macs[plain_] = f"0200{len(self.macs) + 1:08x}"
        made = self.macs[plain_]
        if text.upper() == text and re.search(r"[A-F]", text):
            made = made.upper()
        joined = [made[i : i + width] for i in range(0, 12, width)]
        return separators[0].join(joined)

    def fit(self, match, made):
        """Keep columns where they were: take spaces after the value, or add some."""
        gap = match["gap"]
        room = len(match[0]) - len(made)
        return made + (" " * max(1, room) if gap else "")

    def schema(self, name):
        """Whether every word inside a joined name such as RemotePortDescr may stay."""
        words = CAMEL.findall(name)
        return bool(words) and all(w.lower() in self.words for w in words)

    def private(self):
        """A pattern for every private value known so far, longest first."""
        if self.pattern is None:
            found = sorted(self.known, key=len, reverse=True)
            self.pattern = re.compile(
                r"(?<![A-Za-z0-9])(?:"
                + ("|".join(map(re.escape, found)) or r"(?!)")
                + r")(?![A-Za-z0-9])",
                re.IGNORECASE,
            )
        return self.pattern

    def token(self, text):
        """One word of command output: kept when harmless, otherwise disguised."""
        core = text.strip(".:-/_+")
        if (
            not core
            or not re.search(r"[^\W\d_]", core)
            or len(core) == 1
            or self.harmless(core)
            or core in self.taken
            or PART.fullmatch(core)
            or VERSION.fullmatch(core)
            or core.startswith(("198.18.", "198.19.", "2001:db8:", "fe80:"))
            or MAC.fullmatch(core)
        ):
            return text
        if TITLE.fullmatch(core) and self.schema(core):
            return text  # A column heading such as RemoteDevice.
        if ":" in core and all(self.harmless(p) for p in core.split(":") if p):
            return text
        if "/" in core and all(self.token(p) == p for p in core.split("/") if p):
            return text
        return self.disguise(text)

    def line(self, text):
        """Free text without addresses: known private values, then word by word."""
        out, last = [], 0
        for m in self.private().finditer(text):
            out.append(TOKEN.sub(lambda t: self.token(t[0]), text[last : m.start()]))
            out.append(self.disguise(m[0]))
            last = m.end()
        out.append(TOKEN.sub(lambda t: self.token(t[0]), text[last:]))
        return "".join(out)

    def text(self, text):
        """Command output, line by line. Lines about secrets keep their label only."""
        lines = []
        block = False
        for raw in text.replace("\r", "").split("\n"):
            if "-----BEGIN " in raw:
                block = True
            if block:
                block = "-----END " not in raw
                continue
            if config_reader.HIDDEN.search(raw) or re.search(
                r"(?i)password|secret|community|pre-?shared|private.key|passphrase", raw
            ):
                lines.append(config_reader.redact(raw))
                continue
            for secret in self.secrets:
                if secret.lower() not in self.words:
                    raw = raw.replace(secret, REMOVED)
            # Addresses are set aside first, so the words are judged without them.
            marked = []

            def hold(made, marked=marked):
                marked.append(made)
                return f"\x00{len(marked) - 1}\x01"

            held = raw
            for value in sorted((k for k in self.keep if len(k) > 2), key=len)[::-1]:
                held = re.sub(
                    rf"(?<![\w.]){re.escape(value)}(?!\w)",
                    lambda m, h=hold: h(m[0]),
                    held,
                )
            held = MAC.sub(lambda m, h=hold: h(self.mac(m[0])), held)
            for shape in (IPV4, IPV6):
                held = re.sub(
                    f"(?P<value>{shape.pattern})(?P<gap> *)",
                    lambda m, h=hold: h(self.fit(m, self.address(m["value"]))),
                    held,
                )
            held = held.replace(REMOVED, hold(REMOVED))
            parts = re.split(r"(\x00\d+\x01)", held)
            lines.append(
                "".join(
                    marked[int(p[1:-1])] if p.startswith("\x00") else self.line(p)
                    for p in parts
                )
            )
        return "\n".join(lines)

    def value(self, text, key):
        """One string of a JSON reply, judged by the field it is in."""
        name = plain(key)
        if not text or not text.strip():
            return text
        if SECRET.search(name):
            return REMOVED
        if name.endswith("base64encoded"):
            try:
                inner = base64.b64decode(text, validate=True).decode()
            except (ValueError, UnicodeDecodeError):
                return REMOVED
            return base64.b64encode(self.text(inner).encode()).decode()
        if "\n" in text:
            return self.text(text)
        if text in self.keep or PORT.fullmatch(text) or CLOCK.fullmatch(text):
            return text
        if re.fullmatch(r"/rest/v[\d.]+/\S+", text):
            return self.path(text)  # ArubaOS-CX refers to other records by path.
        cleaned = self.text(text)
        if PRIVATE.search(name) and not FIXED.search(name):
            if cleaned != text and (
                MAC.fullmatch(text) or IPV4.match(text) or IPV6.match(text)
            ):
                return cleaned
            if re.fullmatch(r"[A-Za-z]+", text) and text.lower() in self.words:
                # "default", "up": parsers compare these, and they name nobody.
                return text
            return self.disguise(text) if cleaned == text else cleaned
        if (
            FIXED.search(name)
            and len(text) <= 64
            and not any(p.search(text) for p in (self.private(), MAC, IPV4, IPV6))
            and not any(s in text for s in self.secrets)
        ):
            return text
        return cleaned

    def name(self, key, parent):
        """A JSON object's key. Most name the schema; some are data."""
        if PORT.fullmatch(key) or key.isdigit():
            return key
        if MAC.search(key) or IPV4.search(key) or IPV6.search(key):
            return self.text(key)
        if self.private().fullmatch(key):
            return self.disguise(key)
        if (
            KEYED.search(plain(parent))
            and key.lower() not in self.words
            and not self.schema(key.split(":")[-1])
        ):
            return self.disguise(key)
        return key

    def json(self, node, key="", rows=None):
        if isinstance(node, dict):
            return {
                self.name(str(k), key): self.json(
                    v, key if k == "data" else str(k), rows
                )
                for k, v in node.items()
            }
        if isinstance(node, list):
            return [self.json(v, key, rows) for v in (node[:rows] if rows else node)]
        if isinstance(node, str):
            return self.value(node, key)
        if (
            isinstance(node, (int, float))
            and not isinstance(node, bool)
            and SECRET.search(plain(key))
        ):
            return 0
        return node

    def xml(self, text):
        """Markup keeps its elements. Text and unknown attributes are cleaned."""
        text = re.sub(r"<!--.*?-->|<\?.*?\?>", "", text, flags=re.DOTALL)

        def content(m):
            return f"<{m[1]}{m[2]}>{self.value(m[3], m[1].split(':')[-1])}</"

        def attribute(m):
            name = m[1].split(":")[-1].lower()
            if m[1].startswith("xmlns") or name in ("type", "version", "encoding"):
                return m[0]
            return f' {m[1]}="{self.value(m[2], name)}"'

        text = re.sub(r"<([\w:.-]+)((?:\s[^<>]*)?)>([^<]+)</", content, text)
        return re.sub(r'\s([\w:.-]+)="([^"]*)"', attribute, text)

    def path(self, text):
        """A request path. The fixed parts are in the vocabulary, the rest is data."""
        return "/".join(
            p
            if not p
            or all(x.lower() in self.words for x in p.split(":"))
            or PORT.fullmatch(unquote(p))
            or self.schema(p)
            or re.fullmatch(r"v\d+(?:\.\d+)?", p)
            else self.text(unquote(p))
            for p in text.split("/")
        )

    def leaks(self, text):
        """Whether a cleaned reply still holds something that had to go."""
        folded = text.lower()
        for value in self.secrets | self.known:
            low = value.lower()
            if (
                len(low) >= 5
                and low in folded
                and low not in self.words
                and re.search(
                    rf"(?<![a-z0-9]){re.escape(low)}(?![a-z0-9])",
                    folded,
                )
                and low not in self.taken
            ):
                return True
        found = {m[0] for m in IPV4.finditer(text)}
        return any(a in self.v4 and a not in self.v4.values() for a in found)


def plain(key):
    return re.sub(r"[^a-z0-9]", "", str(key).split(":")[-1].lower())


# ------------------------------------------------------------------ recording


class Tee(httpx.AsyncByteStream):
    """Passes a reply on to the driver and keeps a copy, up to a limit."""

    def __init__(self, stream, entry):
        self.stream = stream
        self.entry = entry

    async def __aiter__(self):
        async for block in self.stream:
            if self.entry["size"] <= RAW:
                self.entry["raw"].append(block)
            self.entry["size"] += len(block)
            yield block

    async def aclose(self):
        await self.stream.aclose()


LOGIN = re.compile(r"(?i)login|logout|access/ticket|/api/auth")


def request_label(request):
    """(method, path, query, command) of a request. Never its credentials."""
    path = request.url.path
    query = request.url.query.decode(errors="replace")
    command = ""
    try:
        content = request.content
    except httpx.RequestNotRead:
        content = b""
    if content[:1] == b"{":
        try:
            data = json.loads(content)
        except ValueError:
            data = {}
        if isinstance(data.get("ins_api"), dict):
            command = str(data["ins_api"].get("input", ""))
        elif isinstance(data.get("params"), dict):
            cmds = data["params"].get("cmds") or []
            command = " ; ".join(
                str(c.get("cmd", "") if isinstance(c, dict) else c) for c in cmds
            )
            command += (
                " | text" if str(data["params"].get("format")) == "text" else " | json"
            )
        elif isinstance(data.get("cmd"), str):
            command = data["cmd"]
    elif b"Envelope" in content[:400]:
        body = content.decode(errors="replace")
        hit = re.search(r"<(?:\w+:)?Body[^>]*>\s*<(?:\w+:)?(\w+)", body)
        kinds = re.findall(r"<(?:\w+:)?type>([\w]+)</", body)
        query_ = re.search(r"(?i)select\b[^<]{0,120}?\bfrom\s+(\w+)", body)
        command = " ".join(
            filter(None, [hit and hit[1], ",".join(kinds), query_ and query_[1]])
        )
    return request.method, path, query, command


class Recorder:
    """Set as drivers.RECORDER for the time of one test."""

    def __init__(self):
        self.entries: list[dict] = []
        self.requests: dict[int, dict] = {}
        self.started = time.monotonic()
        # False while the configuration is read: its replies count but are not kept.
        self.keep = True

    def add(self, kind, **fields):
        entry = {
            "kind": kind,
            "at": time.monotonic(),
            "status": None,
            "raw": [],
            "size": 0,
            "keep": self.keep,
            **fields,
        }
        if len(self.entries) < EXCHANGES:
            self.entries.append(entry)
        return entry

    # httpx event hooks

    async def request(self, request):
        method, path, query, command = request_label(request)
        self.requests[id(request)] = self.add(
            "http", method=method, path=path, query=query, command=command
        )

    async def response(self, response):
        entry = self.requests.get(id(response.request))
        if entry is None:
            return
        entry["status"] = response.status_code
        entry["type"] = response.headers.get("content-type", "").split(";")[0]
        entry["encoding"] = response.headers.get("content-encoding", "")
        entry["took"] = time.monotonic() - entry["at"]
        if LOGIN.search(entry["path"]) or LOGIN.match(entry["command"]):
            entry["keep"] = False
        if response.is_stream_consumed:
            # A reply that came whole, as the test transports send it.
            entry.update(
                raw=[response.content], size=len(response.content), encoding=""
            )
        else:
            response.stream = Tee(response.stream, entry)

    # command output and SNMP, noted by the drivers

    def command(self, command, text, failed=False):
        entry = self.add("ssh", command=str(command))
        entry["status"] = "failed" if failed else "ok"
        data = str(text or "").encode()
        entry["raw"], entry["size"] = [data[:RAW]], len(data)

    def snmp(self, operation, oid, values):
        entry = self.add("snmp", command=f"{operation} {oid}")
        entry["status"], entry["values"] = "ok", dict(values)
        entry["size"] = len(values)


def snmp_index(cleaner, index):
    """A table index. Longer ones can hold addresses or names, so only their
    length is kept and a number that tells rows apart."""
    parts = index.split(".")
    if len(parts) < 4:
        return index
    seen = cleaner.runs.setdefault("\x00" + index, str(len(cleaner.runs)))
    return f"index-{seen}-of-{len(parts)}-parts"


def snmp_values(cleaner, entry, rows=None):
    out = {}
    walk = entry["command"].startswith("walk")
    for oid, value in list(entry["values"].items())[:rows]:
        if isinstance(value, bytes):
            try:
                text = value.decode()
                printable = text.isprintable()
            except UnicodeDecodeError:
                text, printable = "", False
            if printable:
                value = cleaner.value(text, "")
            elif len(value) == 6:
                value = "mac " + cleaner.mac(value.hex(":"))
            else:
                value = f"{len(value)} bytes"
        elif isinstance(value, str):
            # An OID (sysObjectID names the model) or an address.
            value = (
                value
                if value.startswith("1.3.6.") and len(value.split(".")) < 20
                else cleaner.text(value)
            )
        out[snmp_index(cleaner, oid) if walk else oid] = value
    return out


def decoded(entry):
    raw = b"".join(entry["raw"])
    if entry.get("encoding"):
        with contextlib.suppress(httpx.DecodingError):
            raw = httpx.Response(
                200, headers={"content-encoding": entry["encoding"]}, content=raw
            ).content
    return raw.decode("utf-8", errors="replace")


def finish(recorder, cleaner):
    """The recorded exchanges without private data, as plain JSON values."""
    parsed = []
    # First learn every private value from all replies, then clean them.
    for entry in recorder.entries:
        body = None
        if entry["keep"] and entry["kind"] != "snmp" and entry["size"] <= RAW:
            text = decoded(entry)
            if entry["kind"] == "http" and text.lstrip()[:1] in ("{", "["):
                try:
                    body = json.loads(text)
                    cleaner.learn_from(body)
                except (ValueError, RecursionError):
                    body = text
            else:
                body = text
        parsed.append(body)
    out, total = [], 0
    for entry, body in zip(recorder.entries, parsed, strict=True):
        item: dict = {
            "kind": entry["kind"],
            "command": cleaner.text(entry["command"])
            if entry["kind"] == "http"
            else entry["command"],
            "status": entry["status"],
            "size": entry["size"],
            "ms": round(1000 * entry.get("took", 0)),
        }
        if entry["kind"] == "http":
            item.update(
                method=entry["method"],
                path=cleaner.path(entry["path"]),
                query="".join(
                    p if p in "&=," else cleaner.text(p)
                    for p in re.split(r"([&=,])", unquote(entry["query"]))
                ),
                type=entry.get("type", ""),
            )
        if not entry["keep"]:
            item["note"] = "not kept"
        elif entry["size"] > RAW:
            item["note"] = "too large"
        else:
            try:
                item.update(reply(cleaner, entry, body))
            except Exception:  # noqa: BLE001 - never pass on what could not be cleaned
                item["note"] = "could not be cleaned"
        size = len(json.dumps(item))
        if cleaner.leaks(json.dumps(item, ensure_ascii=False)):
            item = {
                k: item[k]
                for k in ("kind", "status", "size", "ms", "method")
                if k in item
            }
            item.update(command="", note=WITHHELD)
            size = 200
        elif total + size > TOTAL:
            for field in ("json", "text", "snmp"):
                item.pop(field, None)
            item["note"] = "left out: the test reached its size limit"
            size = 300
        total += size
        out.append(item)
    return out


def reply(cleaner, entry, body):
    if entry["kind"] == "snmp":
        made = snmp_values(cleaner, entry, 400)
        cut = len(entry["values"]) > 400
        return {"snmp": made, **({"trimmed": True} if cut else {})}
    if isinstance(body, str):
        if entry["kind"] == "http" and body.lstrip().startswith("<"):
            made = cleaner.xml(body)
        else:
            made = cleaner.text(body)
        cut = len(made) > BODY
        return {"text": made[:BODY], **({"trimmed": True} if cut else {})}
    made = cleaner.json(body)
    if len(json.dumps(made)) > BODY:
        return {"json": cleaner.json(body, rows=ROWS), "trimmed": True}
    return {"json": made}


# ------------------------------------------------------------------ the test

# What each check looks at. The hub has the words (device_tests.CHECKS).
IDENTITY = ("model", "serial", "release", "hostname")


def counted(value):
    if value is None:
        return {"state": "unread"}
    n = len(value)
    return {"state": "pass" if n else "empty", "count": n}


def qualified(platform, release):
    """Whether this release is one Stratum reads tables and backups from."""
    patterns = [
        p
        for p in (
            config_reader.RELEASES.get(platform),
            drivers.DiscoveryMonitor.PROFILES.get(platform, (None,))[0],
        )
        if p
    ]
    if not patterns:
        return None
    return any(re.match(p, str(release or "")) for p in patterns)


def evaluate(platform, result, wanted):
    """One entry per check: a state, a count and the names of missing fields only."""
    checks: dict[str, dict] = {}
    status = result.get("status")
    checks["connect"] = {"state": "pass" if status in ("online", "partial") else "fail"}
    if checks["connect"]["state"] == "fail":
        return checks
    missing = [k for k in IDENTITY if not result.get(k)]
    checks["identity"] = {
        "state": "pass"
        if not missing
        else "partial"
        if len(missing) < len(IDENTITY)
        else "fail",
        "missing": missing,
    }
    known = qualified(platform, result.get("release"))
    if known is not None:
        checks["release"] = {"state": "pass" if known else "fail"}
    checks["uptime"] = {
        "state": "pass" if result.get("uptime_seconds") is not None else "unread"
    }
    if "ports" in wanted:
        checks["ports"] = counted(result.get("ports"))
    if "neighbors" in wanted:
        checks["neighbors"] = counted(result.get("neighbors"))
        checks["macs"] = counted(result.get("_learned"))
    if "routing" in wanted:
        tables = result.get("_routing") or {}
        read = {k: v for k, v in tables.items() if v is not None}
        rows = sum(len(v) for v in read.values() if isinstance(v, (list, dict)))
        checks["routing"] = {
            "state": "unread" if not read else "pass" if rows else "empty",
            "count": rows,
        }
        if result.get("ssh_key"):
            checks["routing"] = {"state": "hostkey"}
    if "wireless" in wanted:
        checks["aps"] = counted(result.get("access_points"))
        if result.get("clients") is not None:
            checks["stations"] = {
                "state": "pass" if result["clients"] else "empty",
                "count": result["clients"],
            }
        checks["ssids"] = counted(result.get("_wlans"))
    if "firewall" in wanted:
        checks["health"] = {
            "state": "pass"
            if any(v is not None for v in (result.get("health") or {}).values())
            else "unread"
        }
        checks["vpn"] = counted(result.get("_vpn"))
        checks["wan"] = counted(result.get("wan"))
        if result.get("_forti") is not None:
            checks["fortiswitches"] = counted(result["_forti"].get("switches"))
    if "ups" in wanted:
        ups = result.get("ups") or {}
        gone = [k for k in ("charge", "runtime", "load") if ups.get(k) is None]
        checks["ups"] = {
            "state": "unread" if not ups else "partial" if gone else "pass",
            "missing": gone,
        }
    if "host" in wanted:
        host = result.get("_esxi") or {}
        checks["vms"] = counted(host.get("vms"))
        checks["vswitches"] = counted(host.get("switches"))
        nics = [n for vm in host.get("vms") or [] for n in vm.get("nics") or []]
        rated = sum(n.get("rx_bps") is not None for n in nics)
        checks["vmtraffic"] = {"state": "pass" if rated else "empty", "count": rated}
    if "backup" in wanted:
        text = result.get("_config")
        checks["backup"] = (
            {"state": "pass", "count": len(text.splitlines())}
            if text
            else {
                "state": "release"
                if result.get("_config_error") == "release"
                else "fail",
                "code": result.get("_config_error") or "unreadable",
            }
        )
    return checks


async def _run(platform, address, account, job, transport):
    recorder = Recorder()
    marker = drivers.RECORDER.set(recorder)
    result: dict = {"status": "error", "reason": "Timeout"}
    wanted = set(job.get("wanted") or ())
    try:
        async with asyncio.timeout(TIMEOUT):
            driver = drivers.DRIVERS[platform](transport) if transport else None
            result = await drivers.observe(
                platform,
                address,
                account,
                "routing" in wanted,
                driver,
                host_key=job.get("host_key"),
            )
            if "backup" in wanted and result.get("status") != "error":
                recorder.keep = False
                await config_reader.capture(
                    platform, address, account, result, transport
                )
    except TimeoutError:
        pass
    finally:
        drivers.RECORDER.reset(marker)
    return recorder, result


async def run_test(platform, address, account, job, transport=None):
    """Read one device as a poll does and return the report the hub accepts."""
    if not drivers.permitted(address):
        return {"code": "outside"}
    if platform not in drivers.DRIVERS:
        return {"code": "unsupported"}
    began = time.monotonic()
    try:
        recorder, result = await _run(platform, address, account, job, transport)
    except Exception:  # noqa: BLE001 - never send device or exception text
        return {"code": "failed"}
    took = time.monotonic() - began
    cleaner = Cleaner(
        account,
        address,
        keep=[result.get("model"), result.get("release")],
    )
    cleaner.learn_from({k: v for k, v in result.items() if k != "_config"})
    for name in job.get("private") or ():
        cleaner.learn(str(name or ""))
    try:
        exchanges = await asyncio.to_thread(finish, recorder, cleaner)
    except Exception:  # noqa: BLE001 - a reply that cannot be cleaned never leaves
        exchanges = []
    return {
        "code": "done",
        "status": result.get("status"),
        "reason": str(result.get("reason") or "")[:300] or None,
        "model": result.get("model"),
        "release": result.get("release"),
        "seconds": round(took, 1),
        "checks": evaluate(platform, result, set(job.get("wanted") or ())),
        "exchanges": exchanges,
    }


# ------------------------------------------------------------------ replay

# Read by the drivers over connections a file can stand in for.
REPLAYABLE = (
    "nxos",
    "eos",
    "iosxe",
    "c9800",
    "sonic",
    "ios",
    "junos",
    "os10",
    "aoscx",
    "aoss",
)
REPLAY_ADDRESS = "192.0.2.1"


class _Process:
    def __init__(self, item):
        self.exit_status = 0 if item and item["status"] == "ok" else 1
        self.left = item.get("text", "") if item else ""
        self.stdout = self

    async def read(self, _size=-1):
        text, self.left = self.left, ""
        return text

    async def wait_closed(self):
        return None

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


class _Session(_Process):
    def __init__(self, items):
        self.items = items

    def create_process(self, command, **_):
        return _Process(self.items.get(command))

    async def run(self, command, **_):
        item = self.items.get(command)
        if not item or item["status"] != "ok":
            raise ValueError("Not in the capture")
        return types.SimpleNamespace(stdout=item.get("text", ""))


def replay_transport(exchanges):
    """Answers the drivers' requests from a capture. A request the capture does not
    have gets a 404, as from a release without that resource."""
    waiting: dict[tuple, list] = {}
    for item in exchanges:
        if item["kind"] == "http":
            key = tuple(
                item.get(k) or "" for k in ("method", "path", "query", "command")
            )
            waiting.setdefault(key, []).append(item)

    def answer(request):
        if LOGIN.search(request.url.path):
            # Sign-ins are never captured. The cookie satisfies both Aruba systems.
            return httpx.Response(
                201 if "sessions" in request.url.path else 200,
                headers={"Set-Cookie": "id=replay; Secure"},
                json={"cookie": "sessionId=replay0123456789"},
            )
        method, path, query, command = request_label(request)
        queue = waiting.get((method, path, unquote(query), command))
        if not queue:
            return httpx.Response(404)
        item = queue.pop(0) if len(queue) > 1 else queue[0]
        status = item["status"] if isinstance(item["status"], int) else 504
        if "json" in item:
            return httpx.Response(status, json=item["json"])
        return httpx.Response(
            status,
            text=item.get("text", ""),
            headers={"Content-Type": item.get("type") or "text/plain"},
        )

    return httpx.MockTransport(answer)


@contextlib.contextmanager
def _offline():
    """Settings the drivers check before they connect, for a replay only."""
    names = {"MANAGEMENT_CIDRS": REPLAY_ADDRESS + "/32"}
    with tempfile.NamedTemporaryFile() as hosts:
        names["DEVICE_KNOWN_HOSTS"] = hosts.name
        before = {k: os.environ.get(k) for k in names}
        os.environ.update(names)
        try:
            yield
        finally:
            for k, v in before.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v


async def replay(capture):
    """The checks again, from a capture instead of a device: (checks, poll result)."""
    with _offline():
        return await _replay(capture)


async def _replay(capture):
    platform = capture["platform"]
    if platform not in REPLAYABLE:
        raise ValueError(f"A {platform} capture cannot be replayed")
    exchanges = capture["exchanges"]
    items = {i["command"]: i for i in exchanges if i["kind"] == "ssh"}
    transport = replay_transport(exchanges)
    wanted = set(capture.get("wanted") or ()) - {"backup"}
    driver = (
        drivers.DRIVERS[platform]()
        if platform == "ios"
        else drivers.DRIVERS[platform](transport)
    )
    # Any valid key: no connection is made that could check it.
    trusted = asyncssh.generate_private_key("ssh-ed25519").export_public_key().decode()
    connect = drivers.ssh_connect
    drivers.ssh_connect = lambda *a, **k: _Session(items)
    try:
        result = await drivers.observe(
            platform, REPLAY_ADDRESS, ("replay", "replay"), False, driver
        )
        if "routing" in wanted:
            monitor = drivers.RoutingMonitor(
                platform, result.get("release"), transport, host_key=trusted
            )
            result["_routing"] = await monitor.collect(
                REPLAY_ADDRESS, "replay", "replay"
            )
    finally:
        drivers.ssh_connect = connect
    return evaluate(platform, result, wanted), result
