"""One vendor-neutral access list model with a parser and a renderer per dialect.

Reading: `parse(platform, config)` turns a saved backup (CLI text or a flattened JSON
document, see config_reader.flatten) into `AccessList` objects with normalized rules
and the interfaces they are attached to. Anything a parser cannot normalize is kept
as text on the rule with `partial=True`, so the console never hides an entry.

Planning: the ACL wizard writes rules in Stratum's neutral notation (`rule_text`,
`parse_rules`). `render(platform, acl, targets, existing)` returns the configuration
an operator applies, as CLI or API request bodies, plus notes on anything the
platform cannot express. Nothing here contacts a device.

Adding a vendor: add a parser to PARSERS and a renderer to RENDERERS under the dialect
named in platforms.REGISTRY. Syntax references are listed in docs/acls.md.
"""

from __future__ import annotations

import ipaddress
import itertools
import json
import re
from dataclasses import asdict, dataclass, field, replace

import platforms

FAMILIES = ("ipv4", "ipv6", "mac")
MAX_RULES = 200
NAME = re.compile(r"^[A-Za-z][\w.-]{0,63}$")
# Well-known port names used by Cisco-like CLIs and Junos. Unknown names stay text.
PORT_NAMES = {
    "ftp-data": 20,
    "ftp": 21,
    "ssh": 22,
    "telnet": 23,
    "smtp": 25,
    "tacacs": 49,
    "domain": 53,
    "dns": 53,
    "bootps": 67,
    "dhcp": 67,
    "bootpc": 68,
    "tftp": 69,
    "www": 80,
    "http": 80,
    "pop3": 110,
    "sunrpc": 111,
    "ntp": 123,
    "netbios-ns": 137,
    "netbios-dgm": 138,
    "netbios-ss": 139,
    "imap": 143,
    "imap4": 143,
    "snmp": 161,
    "snmptrap": 162,
    "bgp": 179,
    "ldap": 389,
    "https": 443,
    "isakmp": 500,
    "syslog": 514,
    "ldaps": 636,
    "radius": 1812,
    "radius-acct": 1813,
}
PROTOCOL_NUMBERS = {
    "icmp": 1,
    "igmp": 2,
    "tcp": 6,
    "udp": 17,
    "gre": 47,
    "esp": 50,
    "ah": 51,
    "icmpv6": 58,
    "ospf": 89,
    "pim": 103,
    "vrrp": 112,
}
PROTOCOL_NAMES = {v: k for k, v in PROTOCOL_NUMBERS.items()}
L4 = ("tcp", "udp")


class InvalidRule(ValueError):
    pass


@dataclass
class PortMatch:
    op: str  # eq, neq, lt, gt, range
    low: int
    high: int | None = None

    def text(self) -> str:
        if self.op == "range":
            return f"range {self.low} {self.high}"
        return f"{self.op} {self.low}"

    def bounds(self) -> tuple[int, int] | None:
        """Inclusive range for eq, lt, gt and range. neq has none."""
        if self.op == "eq":
            return self.low, self.low
        if self.op == "range":
            return self.low, int(self.high or self.low)
        if self.op == "lt":
            return 0, self.low - 1
        if self.op == "gt":
            return self.low + 1, 65535
        return None


@dataclass
class Rule:
    action: str  # permit, deny or remark
    protocol: str = "ip"  # ip (any), tcp, udp, icmp, icmpv6, a protocol name or number
    sources: list[str] = field(default_factory=list)  # empty means any
    destinations: list[str] = field(default_factory=list)
    source_ports: list[PortMatch] = field(default_factory=list)  # any of these
    destination_ports: list[PortMatch] = field(default_factory=list)
    seq: int | None = None
    name: str = ""  # Junos term, UniFi rule or SONiC rule name
    established: bool = False
    log: bool = False
    count: bool = False
    icmp_type: str = ""
    remark: str = ""
    raw: str = ""  # The entry as the device stores it
    partial: bool = False  # Some of the entry could not be normalized

    def text(self, family: str = "") -> str:
        return rule_text(self, family)


@dataclass
class AccessList:
    name: str
    family: str  # ipv4, ipv6 or mac
    rules: list[Rule] = field(default_factory=list)
    # Attachments as (interface or scope, direction).
    bindings: list[tuple[str, str]] = field(default_factory=list)
    kind: str = ""  # vendor label: standard, extended, filter, ACL rules ...

    def as_dict(self) -> dict:
        data = asdict(self)
        data["bindings"] = [{"interface": i, "direction": d} for i, d in self.bindings]
        for rule, out in zip(self.rules, data["rules"], strict=True):
            out["text"] = rule.text(self.family)
        return data


# Addresses ---------------------------------------------------------------------------


def wildcard_prefix(address: str, wildcard: str) -> str | None:
    """10.0.0.0 0.0.0.255 → 10.0.0.0/24. Non-contiguous wildcards return None."""
    try:
        bits = int(ipaddress.IPv4Address(wildcard))
        ipaddress.IPv4Address(address)
    except ValueError:
        return None
    inverse = ~bits & 0xFFFFFFFF
    length = (inverse).bit_count()
    if inverse != (0xFFFFFFFF << (32 - length)) & 0xFFFFFFFF:
        return None
    return str(ipaddress.ip_network(f"{address}/{length}", strict=False))


def mask_prefix(address: str, mask: str) -> str | None:
    """A dotted subnet mask: 10.0.0.0 255.255.255.0 → 10.0.0.0/24."""
    try:
        return str(ipaddress.ip_network(f"{address}/{mask}", strict=False))
    except ValueError:
        return None


def network(value: str) -> str | None:
    """Normalize a host or prefix. Hosts keep a /32 or /128."""
    try:
        net = ipaddress.ip_network(value.strip(), strict=False)
    except ValueError:
        return None
    if net.prefixlen == 0:
        return None
    return str(net)


def _is_host(prefix: str) -> bool:
    try:
        net = ipaddress.ip_network(prefix, strict=False)
    except ValueError:
        return False
    return net.prefixlen == net.max_prefixlen


def is_any(value: str) -> bool:
    return value in ("", "any", "0.0.0.0/0", "::/0", "ANY")


MAC = re.compile(
    r"^[0-9a-fA-F]{2}([:-]?)(?:[0-9a-fA-F]{2}\1){4}[0-9a-fA-F]{2}$|^[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}$|^[0-9a-fA-F]{6}-[0-9a-fA-F]{6}$"
)


def mac(value: str) -> str | None:
    raw = re.sub(r"[^0-9a-fA-F]", "", value)
    if not MAC.match(value) or len(raw) != 12:
        return None
    raw = raw.lower()
    return ":".join(raw[i : i + 2] for i in range(0, 12, 2))


def mac_mask_length(mask: str) -> int | None:
    """0000.00ff.ffff (Cisco wildcard) or ff:ff:ff:00:00:00 (prefix mask) → bits."""
    value = mac(mask)
    if value is None:
        return None
    bits = int(value.replace(":", ""), 16)
    if bits == 0:
        return 48
    ones = (bits).bit_count()
    if bits == (1 << 48) - (1 << (48 - ones)):
        return ones  # prefix mask
    if bits == (1 << (48 - (48 - ones))) - 1 and bits == (1 << ones) - 1:
        return 48 - ones  # wildcard
    return None


# Neutral notation ---------------------------------------------------------------------


def _endpoint(prefixes: list[str], family: str) -> str:
    if not prefixes:
        return "any"
    out = []
    for p in prefixes:
        if family != "mac" and _is_host(p):
            out.append("host " + p.rsplit("/", 1)[0])
        elif family == "mac" and "/" not in p:
            out.append("host " + p)
        else:
            out.append(p)
    return out[0] if len(out) == 1 else "{" + " ".join(out) + "}"


def _ports(ports: list[PortMatch]) -> str:
    if not ports:
        return ""
    if len(ports) == 1:
        return " " + ports[0].text()
    if all(p.op == "eq" for p in ports):
        return " eq " + " ".join(str(p.low) for p in ports)
    return " {" + ", ".join(p.text() for p in ports) + "}"


def rule_text(r: Rule, family: str = "") -> str:
    """Stratum's neutral notation, close to NX-OS/EOS syntax with CIDR prefixes."""
    seq = f"{r.seq} " if r.seq is not None else ""
    if r.action == "remark":
        return f"{seq}remark {r.remark}"
    fam = family or (
        "mac" if any(mac(x.split("/")[0]) for x in r.sources + r.destinations) else ""
    )
    if fam == "mac":
        text = f"{seq}{r.action} {_endpoint(r.sources, fam)} {_endpoint(r.destinations, fam)}"
        if r.protocol not in ("any", "ip", ""):
            text += " " + r.protocol
        return text + (" count" if r.count else "") + (" log" if r.log else "")
    text = (
        f"{seq}{r.action} {r.protocol} {_endpoint(r.sources, fam)}{_ports(r.source_ports)}"
        f" {_endpoint(r.destinations, fam)}{_ports(r.destination_ports)}"
    )
    if r.icmp_type:
        text += " " + r.icmp_type
    if r.established:
        text += " established"
    if r.count:
        text += " count"
    if r.log:
        text += " log"
    return text


class Tokens:
    def __init__(self, words):
        self.words = list(words)
        self.i = 0

    def peek(self, offset=0):
        j = self.i + offset
        return self.words[j] if j < len(self.words) else None

    def take(self):
        value = self.peek()
        self.i += 1
        return value

    def done(self):
        return self.i >= len(self.words)


def _port_value(word: str | None) -> int | None:
    if word is None:
        return None
    if word.isdecimal() and 0 <= int(word) <= 65535:
        return int(word)
    return PORT_NAMES.get(word.lower())


def _port_ops(t: Tokens) -> tuple[list[PortMatch], bool]:
    """eq 22 [443 ...] | neq n | lt n | gt n | range a b. Returns (ports, recognized)."""
    op = (t.peek() or "").lower()
    if (
        op.startswith("{")
        and op.endswith("}")
        and op[1:].split(" ")[0] in ("eq", "neq", "lt", "gt", "range")
    ):
        t.take()
        out, ok = [], True
        for part in op[1:-1].split(","):
            more, good = _port_ops(Tokens(part.split()))
            out += more
            ok = ok and good and bool(more)
        return out, ok
    if op not in ("eq", "neq", "lt", "gt", "range"):
        return [], True
    t.take()
    if op == "range":
        low, high = _port_value(t.take()), _port_value(t.take())
        if low is None or high is None or low > high:
            return [], False
        return [PortMatch("range", low, high)], True
    first = _port_value(t.take())
    if first is None:
        return [], False
    ports = [PortMatch(op, first)]
    # IOS allows several ports after eq; stop at the next keyword or address.
    while (
        op == "eq"
        and t.peek() is not None
        and _port_value(t.peek()) is not None
        and not _looks_address(t.peek())
    ):
        ports.append(PortMatch("eq", int(_port_value(t.take()) or 0)))
    return ports, True


def _looks_address(word: str | None) -> bool:
    if not word:
        return False
    return word in ("any", "host") or "." in word or ":" in word or "/" in word


def _address(t: Tokens, family: str, style: str) -> tuple[list[str], bool]:
    """Consume one address term. Returns (prefixes, recognized). Empty prefixes = any."""
    word = t.take()
    if word is None:
        return [], False
    low = word.lower()
    if low in ("any", "any4", "any6"):
        return [], True
    if low == "host":
        value = t.take() or ""
        if family == "mac":
            m = mac(value)
            return ([m] if m else [value]), m is not None
        net = network(value)
        return ([net] if net else [value]), net is not None
    if low in ("addrgroup", "object-group", "addressgroup", "portgroup"):
        return ["group " + (t.take() or "")], False
    if word.startswith("{") and word.endswith("}"):
        inner = Tokens(word[1:-1].split())
        out, ok = [], True
        while not inner.done():
            more, good = _address(inner, family, style)
            out += more
            ok = ok and good
        return out, ok
    if family == "mac":
        if "/" in word and mac(word.split("/")[0]) and word.split("/")[1].isdecimal():
            return [f"{mac(word.split('/')[0])}/{word.split('/')[1]}"], True
        m = mac(word)
        if m is None:
            return [word], False
        nxt = t.peek()
        if nxt and mac(nxt):
            bits = mac_mask_length(t.take() or "")
            if bits is None:
                return [m + " " + (nxt or "")], False
            return [m if bits == 48 else f"{m}/{bits}"], True
        return [m], True
    if word in ("0.0.0.0/0", "::/0"):
        return [], True
    if "/" in word:
        addr, _, length = word.partition("/")
        if "." in length:  # AOS-CX 10.0.0.0/255.255.255.0
            net = mask_prefix(addr, length)
        else:
            net = network(word)
        return ([net] if net else [word]), net is not None
    # Address followed by a wildcard (IOS, AOS-S) or a host on its own (IOS standard).
    nxt = t.peek()
    if (
        nxt
        and re.fullmatch(r"\d+\.\d+\.\d+\.\d+", nxt)
        and re.fullmatch(r"\d+\.\d+\.\d+\.\d+", word)
    ):
        t.take()
        if nxt == "255.255.255.255":
            return [], True  # AOS-S and IOS spell any as 0.0.0.0 255.255.255.255
        net = wildcard_prefix(word, nxt)
        return ([net] if net else [f"{word} {nxt}"]), net is not None
    net = network(word)
    return ([net] if net else [word]), net is not None


ICMP_TYPES = {
    "echo",
    "echo-reply",
    "unreachable",
    "time-exceeded",
    "redirect",
    "packet-too-big",
    "parameter-problem",
    "router-advertisement",
    "router-solicitation",
    "neighbor-solicitation",
    "neighbor-advertisement",
    "nd-na",
    "nd-ns",
    "ttl-exceeded",
    "echo-request",
    "source-quench",
    "mask-request",
    "mask-reply",
    "timestamp-request",
    "timestamp-reply",
}
IGNORED_FLAGS = {"log-input", "statistics", "hw-count"}


def parse_ace(
    text: str, family: str = "ipv4", *, standard: bool = False, style: str = "cisco"
) -> Rule:
    """Parse one entry in Cisco-like syntax (NX-OS, EOS, IOS, OS10, AOS-S, AOS-CX, neutral)."""
    raw = text.strip()
    t = Tokens(re.findall(r"\{[^}]*\}|\S+", raw))
    seq = None
    if (t.peek() or "").lower() in ("seq", "sequence"):
        t.take()
    if (t.peek() or "").isdecimal():
        seq = int(t.take() or 0)
    action = (t.take() or "").lower()
    if action in ("remark", "comment", "description"):
        return Rule("remark", seq=seq, remark=" ".join(t.words[t.i :]), raw=raw)
    if action not in ("permit", "deny"):
        raise InvalidRule("Start each rule with permit, deny or remark.")
    rule = Rule(action, seq=seq, raw=raw)
    ok = True
    if family == "mac":
        rule.protocol = "any"
        rule.sources, good = _address(t, "mac", style)
        ok = ok and good
        rule.destinations, good = _address(t, "mac", style)
        ok = ok and good
        if t.peek() and t.peek() not in ("log", "count"):
            rule.protocol = t.take() or "any"
    else:
        if not standard:
            proto = (t.take() or "").lower()
            if proto in ("ip", "ipv4", "ipv6", "any", ""):
                proto = "ip"
            elif proto.isdecimal():
                proto = PROTOCOL_NAMES.get(int(proto), proto)
            rule.protocol = proto
        rule.sources, good = _address(t, family, style)
        ok = ok and good
        if not standard:
            rule.source_ports, good = _port_ops(t)
            ok = ok and good
            if not t.done() and t.peek() not in ("log", "count", "established"):
                rule.destinations, good = _address(t, family, style)
                ok = ok and good
                rule.destination_ports, good = _port_ops(t)
                ok = ok and good
    while not t.done():
        word = (t.take() or "").lower()
        if word == "log":
            rule.log = True
        elif word in ("count", "counter"):
            rule.count = True
        elif word == "established" and rule.protocol == "tcp":
            rule.established = True
        elif word in ICMP_TYPES or (
            rule.protocol.startswith("icmp") and word.isdecimal() and not rule.icmp_type
        ):
            rule.icmp_type = word
        elif word in IGNORED_FLAGS:
            continue
        else:
            ok = False
            break
    if (rule.source_ports or rule.destination_ports) and rule.protocol not in L4:
        ok = False
    rule.partial = not ok
    return rule


def parse_rules(text: str, family: str) -> list[Rule]:
    """Rules typed in the ACL wizard, one per line. Unsequenced rules get 10, 20, …"""
    if family not in FAMILIES:
        raise InvalidRule("Choose IPv4, IPv6 or MAC.")
    rules: list[Rule] = []
    for number, line in enumerate(text.replace(";", "\n").splitlines(), 1):
        if not line.strip():
            continue
        try:
            rule = parse_ace(line, family)
        except InvalidRule as exc:
            raise InvalidRule(f"Rule {number}: {exc}") from None
        if rule.partial:
            raise InvalidRule(f"Rule {number} is not recognized: {line.strip()[:80]}")
        for p in rule.sources + rule.destinations:
            if (
                family == "ipv4"
                and ":" in p
                or family == "ipv6"
                and "." in p.split("/")[0]
            ):
                raise InvalidRule(f"Rule {number} mixes address families.")
        if family == "ipv6" and rule.protocol == "icmp":
            rule.protocol = "icmpv6"
        rules.append(rule)
    if not rules or len(rules) > MAX_RULES:
        raise InvalidRule(f"Enter 1–{MAX_RULES} rules.")
    used = {r.seq for r in rules if r.seq is not None}
    if len(used) != sum(r.seq is not None for r in rules):
        raise InvalidRule("Sequence numbers must be unique.")
    nxt = 10
    for r in rules:
        if r.seq is None:
            while nxt in used:
                nxt += 10
            r.seq = nxt
            used.add(nxt)
        nxt = int(r.seq) + 10
    rules.sort(key=lambda r: int(r.seq or 0))
    if any(not 1 <= int(r.seq or 0) <= 4294967294 for r in rules):
        raise InvalidRule("Sequence numbers must be 1–4294967294.")
    return rules


# Flattened JSON -----------------------------------------------------------------------

STEP = re.compile(r"([^/\[\]]+)((?:\[\d+\])*)")


def unflatten(text: str):
    """Rebuild the JSON document config_reader.flatten wrote. Redacted lines are skipped."""
    root: dict = {}
    for line in text.splitlines():
        if not line.startswith("/"):
            continue
        path, sep, value = line.partition(" = ")
        if not sep:
            continue
        try:
            scalar = json.loads(value)
        except ValueError:
            continue
        steps: list[str | int] = []
        for name, indexes in STEP.findall(path):
            steps.append(name)
            steps += [int(i) for i in re.findall(r"\d+", indexes)]
        node = root
        for here, nxt in itertools.pairwise(steps):
            empty: list | dict = [] if isinstance(nxt, int) else {}
            if isinstance(here, int):
                if not isinstance(node, list):
                    break
                while len(node) <= here:
                    node.append(None)
                if node[here] is None:
                    node[here] = empty
                node = node[here]
            else:
                if not isinstance(node, dict):
                    break
                node = node.setdefault(here, empty)
        else:
            last = steps[-1] if steps else None
            if isinstance(last, int) and isinstance(node, list):
                while len(node) <= last:
                    node.append(None)
                node[last] = scalar
            elif isinstance(last, str) and isinstance(node, dict):
                node[last] = scalar
    return root


def plain(node):
    """Drop YANG module prefixes from keys: Cisco-IOS-XE-acl:extended → extended."""
    if isinstance(node, dict):
        return {k.split(":", 1)[-1]: plain(v) for k, v in node.items()}
    if isinstance(node, list):
        return [plain(v) for v in node]
    return node


def find(node, key, limit=6):
    """Breadth-first search for the first dict value under `key`."""
    queue = [(node, 0)]
    while queue:
        here, depth = queue.pop(0)
        if isinstance(here, dict):
            if key in here:
                return here[key]
            if depth < limit:
                queue += [(v, depth + 1) for v in here.values()]
        elif isinstance(here, list) and depth < limit:
            queue += [(v, depth + 1) for v in here]
    return None


def items(value):
    if isinstance(value, list):
        return [v for v in value if v is not None]
    if isinstance(value, dict):
        return [value]
    return []


def present(node, key):
    """YANG empty leaves arrive as [null] in JSON."""
    return isinstance(node, dict) and key in node


# Cisco-like CLI -----------------------------------------------------------------------

HEADER = re.compile(
    r'^(ip|ipv6|mac) access-list (?:(standard|extended|resequence) )?"?([^"\s]+)"?(?:\s.*)?$',
    re.IGNORECASE,
)
CX_HEADER = re.compile(r"^access-list (ip|ipv6|mac) (\S+)$", re.IGNORECASE)
NUMBERED = re.compile(r"^access-list (\d+) (.+)$", re.IGNORECASE)
BIND = re.compile(
    r'^(ip|ipv6|mac)(?: port)? (?:access-group|traffic-filter) "?([^"\s]+)"? (in|out)\b',
    re.IGNORECASE,
)
CX_BIND = re.compile(
    r"^apply access-list (ip|ipv6|mac) (\S+) (in|out|routed-in|routed-out)$",
    re.IGNORECASE,
)
CLASS_BIND = re.compile(
    r'^(?:ipv6 )?access-class "?([^"\s]+)"? (in|out)\b', re.IGNORECASE
)
CONTEXT = re.compile(r"^(interface|vlan|line|control-plane)\b(.*)$", re.IGNORECASE)
FAMILY = {"ip": "ipv4", "ipv6": "ipv6", "mac": "mac"}
# Global commands that share the "ip access-list" prefix.
NOT_NAMES = {
    "logging",
    "log-update",
    "match-local-traffic",
    "persistent",
    "role-based",
    "counters",
    "fragments",
    "hardware",
}


def parse_cli(text: str, dialect: str) -> list[AccessList]:
    lists: dict[tuple[str, str], AccessList] = {}
    section: AccessList | None = None
    standard = False
    context = ""
    bindings: list[tuple[str, str, str, str]] = []  # family, name, interface, direction
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line in ("exit", "!", "end"):
            if line == "exit":
                section = None
            continue
        top = not raw[0].isspace()
        cx = CX_HEADER.match(line) if top else None
        header = HEADER.match(line) if top and not cx else None
        if cx or header:
            context = ""
            if cx:
                fam, name, kind = FAMILY[cx[1].lower()], cx[2], ""
            else:
                assert header is not None
                fam, kind, name = (
                    FAMILY[header[1].lower()],
                    (header[2] or "").lower(),
                    header[3],
                )
                if kind == "resequence":
                    section = None
                    continue
            if name.lower() in NOT_NAMES:
                section = None
                continue
            standard = kind == "standard"
            section = lists.setdefault(
                (name, fam), AccessList(name, fam, kind=kind or "named")
            )
            continue
        if top:
            section = None
            numbered = NUMBERED.match(line)
            if numbered:
                number = int(numbered[1])
                std = number < 100 or 1300 <= number < 2000
                acl = lists.setdefault(
                    (numbered[1], "ipv4"),
                    AccessList(
                        numbered[1], "ipv4", kind="standard" if std else "extended"
                    ),
                )
                acl.rules.append(_safe_ace(numbered[2], "ipv4", std, dialect))
                continue
            ctx = CONTEXT.match(line)
            context = (ctx[1].lower() + ctx[2]).strip() if ctx else ""
            if context.startswith("interface"):
                context = ctx[2].strip() if ctx else context
            elif context.startswith("vlan") and ctx:
                context = "vlan " + ctx[2].strip()
            # AOS-S and some CLIs also attach on one line: vlan 10 ip access-group "X" in
            inline = re.match(r"^(vlan \d+|interface \S+) (.+)$", line, re.IGNORECASE)
            if inline and BIND.match(inline[2]):
                b = BIND.match(inline[2])
                assert b is not None
                scope = (
                    inline[1].split(" ", 1)[1]
                    if inline[1].lower().startswith("interface")
                    else inline[1]
                )
                bindings.append((FAMILY[b[1].lower()], b[2], scope, b[3].lower()))
            continue
        if section is not None:
            word = line.split()[0].lower()
            if word in ("statistics", "counters", "no", "fragments"):
                continue
            section.rules.append(_safe_ace(line, section.family, standard, dialect))
            continue
        if context:
            b = BIND.match(line)
            if b:
                bindings.append((FAMILY[b[1].lower()], b[2], context, b[3].lower()))
                continue
            c = CX_BIND.match(line)
            if c:
                bindings.append((FAMILY[c[1].lower()], c[2], context, c[3].lower()))
                continue
            a = CLASS_BIND.match(line)
            if a:
                fam = "ipv6" if line.lower().startswith("ipv6") else "ipv4"
                bindings.append((fam, a[1], context, a[2].lower()))
    for fam, name, where, direction in bindings:
        bound = lists.get((name, fam)) or lists.get((name, "ipv4"))
        if bound is not None:
            bound.bindings.append((where, direction))
    return list(lists.values())


def _safe_ace(text, family, standard, dialect):
    try:
        return parse_ace(text, family, standard=standard, style=dialect)
    except InvalidRule:
        return Rule(
            "permit" if " permit " in f" {text} " else "deny",
            raw=text.strip(),
            partial=True,
        )


# IOS XE native (RESTCONF Cisco-IOS-XE-native, flattened) ----------------------------

XE_PORTS = ("eq", "neq", "lt", "gt")


def _xe_ports(ace: dict, side: str) -> list[PortMatch]:
    out = []
    for op in XE_PORTS:
        v = _port_value(str(ace.get(f"{side}-{op}", "")) or None)
        if v is not None:
            out.append(PortMatch(op, v))
    low = _port_value(str(ace.get(f"{side}-range1", "")) or None)
    high = _port_value(str(ace.get(f"{side}-range2", "")) or None)
    if low is not None and high is not None:
        out.append(PortMatch("range", low, high))
    return out


KNOWN_XE = {
    "action",
    "protocol",
    "any",
    "host",
    "host-address",
    "ipv4-address",
    "mask",
    "dst-any",
    "dst-host",
    "dst-host-address",
    "dst-address",
    "dst-wildcard",
    "dst-mask",
    "established",
    "log",
    "log-input",
    "ipv4-prefix",
    "prefix",
    "wildcard",
    "ack",
    "syn",
    *(f"{s}-{op}" for s in ("src", "dst") for op in (*XE_PORTS, "range1", "range2")),
}


def _xe_rule(seq, action, ace: dict) -> Rule:
    fields = " · ".join(k if v == [None] else f"{k}={v}" for k, v in ace.items())
    rule = Rule(action, seq=seq, raw=f"{seq} {action} · {fields}".strip(" ·"))
    proto = str(ace.get("protocol", "ip")).lower()
    rule.protocol = (
        "ip"
        if proto in ("ip", "ipv4")
        else PROTOCOL_NAMES.get(int(proto), proto)
        if proto.isdecimal()
        else proto
    )
    ok = True

    def endpoint(prefix):
        nonlocal ok
        if present(ace, prefix + "any") or (prefix == "" and present(ace, "any")):
            return []
        for host_key in (prefix + "host", prefix + "host-address"):
            if host_key in ace:
                net = network(str(ace[host_key]))
                ok = ok and net is not None
                return [net or str(ace[host_key])]
        addr_key = "ipv4-address" if prefix == "" else "dst-address"
        if prefix == "" and "ipv4-prefix" in ace:
            addr_key = "ipv4-prefix"
        if addr_key in ace:
            wild = (
                ace.get("mask")
                if prefix == ""
                else ace.get("dst-wildcard", ace.get("dst-mask"))
            )
            net = wildcard_prefix(str(ace[addr_key]), str(wild or "0.0.0.0"))
            ok = ok and net is not None
            return [net or f"{ace[addr_key]} {wild}"]
        return []

    rule.sources = endpoint("")
    rule.destinations = endpoint("dst-")
    rule.source_ports = _xe_ports(ace, "src")
    rule.destination_ports = _xe_ports(ace, "dst")
    rule.established = present(ace, "established")
    rule.log = present(ace, "log") or present(ace, "log-input")
    unknown = set(ace) - KNOWN_XE
    rule.partial = not ok or bool(unknown)
    return rule


def parse_iosxe(text: str) -> list[AccessList]:
    if not text.lstrip().startswith("/"):
        return parse_cli(text, "iosxe")
    doc = plain(unflatten(text))
    native = doc.get("native", doc)
    out: list[AccessList] = []
    acls = ((native.get("ip") or {}).get("access-list")) or {}
    for kind in ("standard", "extended"):
        for entry in items(acls.get(kind)):
            name = str(entry.get("name", ""))
            if not name:
                continue
            acl = AccessList(name, "ipv4", kind=kind)
            for row in items(entry.get("access-list-seq-rule")):
                seq = (
                    int(row["sequence"])
                    if str(row.get("sequence", "")).isdecimal()
                    else None
                )
                if "ace-rule" in row:
                    ace = row["ace-rule"] or {}
                    acl.rules.append(
                        _xe_rule(
                            seq,
                            str(ace.get("action", "")),
                            {k: v for k, v in ace.items() if k != "action"},
                        )
                    )
                elif "remark" in row:
                    acl.rules.append(
                        Rule(
                            "remark",
                            seq=seq,
                            remark=str(row["remark"]),
                            raw=f"{seq} remark {row['remark']}",
                        )
                    )
                else:
                    for action in ("permit", "deny"):
                        if isinstance(row.get(action), dict):
                            std = row[action].get("std-ace", row[action])
                            acl.rules.append(_xe_rule(seq, action, std))
            out.append(acl)
    for entry in items((native.get("ipv6") or {}).get("access-list")):
        name = str(entry.get("name", ""))
        if not name:
            continue
        acl = AccessList(name, "ipv6", kind="named")
        for row in items(entry.get("sequence")):
            seq = row.get("sequence-number", row.get("id"))
            seq = int(seq) if str(seq).isdecimal() else None
            for action in ("permit", "deny"):
                if isinstance(row.get(action), dict):
                    acl.rules.append(_xe_v6(seq, action, row[action]))
            if "remark" in row:
                acl.rules.append(
                    Rule(
                        "remark",
                        seq=seq,
                        remark=str(row["remark"]),
                        raw=f"remark {row['remark']}",
                    )
                )
        out.append(acl)
    for entry in items(
        ((native.get("mac") or {}).get("access-list") or {}).get("extended")
    ):
        name = str(entry.get("name", ""))
        if name:
            acl = AccessList(name, "mac", kind="extended")
            for row in items(
                entry.get("mac-access-list-ace-rule")
                or entry.get("access-list-seq-rule")
            ):
                action = "permit" if "permit" in json.dumps(row) else "deny"
                acl.rules.append(
                    Rule(
                        action, raw=json.dumps(row)[:200], partial=True, protocol="any"
                    )
                )
            out.append(acl)
    by_name = {(a.name, a.family): a for a in out}
    for kind, ports in (native.get("interface") or {}).items():
        for port in items(ports):
            label = f"{kind}{port.get('name', '')}"
            for fam, key in (("ipv4", "ip"), ("ipv6", "ipv6")):
                groups = ((port.get(key) or {}).get("access-group")) or {}
                if fam == "ipv6":
                    groups = ((port.get(key) or {}).get("traffic-filter")) or groups
                for direction in ("in", "out"):
                    spec = groups.get(direction)
                    filter_name = None
                    if isinstance(spec, dict):
                        node = spec.get("acl", spec)
                        filter_name = (
                            node.get("acl-name") if isinstance(node, dict) else None
                        )
                    elif isinstance(spec, (str, int)):
                        filter_name = str(spec)
                    if (
                        filter_name is None
                        and fam == "ipv6"
                        and isinstance(groups.get("list"), (str, int))
                    ):
                        filter_name = str(groups["list"])
                        direction = str(groups.get("direction", direction))
                    bound = (
                        by_name.get((str(filter_name), fam))
                        if filter_name is not None
                        else None
                    )
                    if bound is not None and (label, direction) not in bound.bindings:
                        bound.bindings.append((label, direction))
    return out


def _xe_v6(seq, action, ace):
    rule = Rule(
        action,
        seq=seq,
        raw=f"{seq} {action} · " + " · ".join(f"{k}={v}" for k, v in ace.items()),
    )
    rule.protocol = str(ace.get("protocol", "ipv6")).lower().replace("ipv6", "ip")
    ok = True
    for side, key in (("sources", ""), ("destinations", "dst-")):
        if present(ace, key + "any"):
            continue
        for k in (key + "host", key + "ipv6-prefix", key + "ipv6-address"):
            if k in ace:
                net = network(str(ace[k]))
                ok = ok and net is not None
                getattr(rule, side).append(net or str(ace[k]))
    rule.source_ports = _xe_ports(ace, "src")
    rule.destination_ports = _xe_ports(ace, "dst")
    rule.log = present(ace, "log")
    rule.partial = not ok or bool(
        set(ace) - KNOWN_XE - {"ipv6-prefix", "dst-ipv6-prefix", "dst-host", "host"}
    )
    return rule


# Junos (get-configuration JSON, flattened) -------------------------------------------


def _names(value) -> list[str]:
    out = []
    for v in items(value) if isinstance(value, (list, dict)) else [value]:
        if isinstance(v, dict):
            if "name" in v:
                out.append(str(v["name"]))
        elif v is not None:
            out.append(str(v))
    return out


def _junos_ports(values) -> tuple[list[PortMatch], bool]:
    out, ok = [], True
    for v in _names(values):
        if re.fullmatch(r"\d+-\d+", v):
            low, high = map(int, v.split("-"))
            out.append(PortMatch("range", low, high))
        else:
            n = _port_value(v)
            if n is None:
                ok = False
            else:
                out.append(PortMatch("eq", n))
    return out, ok


JUNOS_FROM = {
    "source-address",
    "destination-address",
    "protocol",
    "next-header",
    "source-port",
    "destination-port",
    "tcp-established",
    "icmp-type",
    "source-mac-address",
    "destination-mac-address",
    "ip-source-address",
    "ip-destination-address",
    "ip-protocol",
}


def _junos_term(term: dict, family: str) -> list[Rule]:
    name = str(term.get("name", ""))
    match = term.get("from") or {}
    then = term.get("then") or {}
    action = (
        "permit"
        if present(then, "accept")
        else "deny"
        if present(then, "discard") or present(then, "reject")
        else ""
    )
    base = Rule(
        action or "permit",
        name=name,
        raw=f"term {name} · from {json.dumps(match, separators=(',', ':'))} · then {', '.join(then)}"[
            :400
        ],
    )
    ok = bool(action)
    if family == "mac":
        srcs, dsts = (
            match.get("source-mac-address"),
            match.get("destination-mac-address"),
        )
    else:
        srcs = match.get("source-address", match.get("ip-source-address"))
        dsts = match.get("destination-address", match.get("ip-destination-address"))
    for side, value in (("sources", srcs), ("destinations", dsts)):
        for entry in (
            items(value) if isinstance(value, list) else ([value] if value else [])
        ):
            if isinstance(entry, dict) and present(entry, "except"):
                ok = False
            text = str(entry.get("name") if isinstance(entry, dict) else entry)
            norm = mac(text.split("/")[0]) if family == "mac" else network(text)
            ok = ok and norm is not None
            getattr(base, side).append(norm or text)
    base.source_ports, good = _junos_ports(match.get("source-port"))
    ok = ok and good
    base.destination_ports, good = _junos_ports(match.get("destination-port"))
    ok = ok and good
    base.established = present(match, "tcp-established")
    if "icmp-type" in match:
        base.icmp_type = " ".join(_names(match["icmp-type"]))
    base.log = present(then, "log") or present(then, "syslog")
    base.count = "count" in then
    if set(match) - JUNOS_FROM or set(then) - {
        "accept",
        "discard",
        "reject",
        "count",
        "log",
        "syslog",
    }:
        ok = False
    base.partial = not ok
    protocols = _names(
        match.get("protocol", match.get("next-header", match.get("ip-protocol")))
    )
    if not protocols:
        base.protocol = "any" if family == "mac" else "ip"
        if base.established:
            base.protocol = "tcp"
        return [base]
    rules = []
    for proto in protocols:
        r = Rule(**{**asdict(base), "source_ports": [], "destination_ports": []})
        r.source_ports, r.destination_ports = (
            list(base.source_ports),
            list(base.destination_ports),
        )
        r.protocol = (
            PROTOCOL_NAMES.get(int(proto), proto) if proto.isdecimal() else proto
        )
        rules.append(r)
    return rules


def parse_junos(text: str) -> list[AccessList]:
    doc = plain(unflatten(text))
    doc = doc.get("configuration", doc)
    firewall = doc.get("firewall") or {}
    out: dict[tuple[str, str], AccessList] = {}
    families = dict(firewall.get("family") or {})
    if firewall.get("filter"):
        families.setdefault("inet", {"filter": []})
        families["inet"] = {
            "filter": items(families["inet"].get("filter")) + items(firewall["filter"])
        }
    for fam_name, body in families.items():
        family = {
            "inet": "ipv4",
            "inet6": "ipv6",
            "ethernet-switching": "mac",
            "bridge": "mac",
        }.get(fam_name)
        if family is None:
            continue
        for flt in items((body or {}).get("filter")):
            name = str(flt.get("name", ""))
            acl = out.setdefault(
                (name, family),
                AccessList(
                    name,
                    family,
                    kind="filter" if family != "mac" else "ethernet-switching filter",
                ),
            )
            for term in items(flt.get("term")):
                acl.rules += _junos_term(term, family)
    for iface in items((doc.get("interfaces") or {}).get("interface")):
        for unit in items(iface.get("unit")):
            label = f"{iface.get('name')}.{unit.get('name', 0)}"
            for fam_name, fam_body in (unit.get("family") or {}).items():
                family = {
                    "inet": "ipv4",
                    "inet6": "ipv6",
                    "ethernet-switching": "mac",
                }.get(fam_name)
                flt = (fam_body or {}).get("filter") or {}
                for direction, key in (("in", "input"), ("out", "output")):
                    spec = flt.get(key)
                    filter_name = (
                        spec.get("filter-name") if isinstance(spec, dict) else spec
                    )
                    if not filter_name:
                        continue
                    bound = out.get((str(filter_name), family or "")) or next(
                        (a for (n, _), a in out.items() if n == str(filter_name)), None
                    )
                    if bound is not None:
                        bound.bindings.append((label, direction))
    return list(out.values())


# OpenConfig and SONiC ----------------------------------------------------------------

OC_ACTIONS = {
    "ACCEPT": "permit",
    "DROP": "deny",
    "REJECT": "deny",
    "FORWARD": "permit",
    "DENY": "deny",
    "PERMIT": "permit",
}
OC_TYPES = {
    "ACL_IPV4": "ipv4",
    "ACL_IPV6": "ipv6",
    "ACL_L2": "mac",
    "L3": "ipv4",
    "L3V6": "ipv6",
    "L2": "mac",
    "MIRROR": "ipv4",
    "CTRLPLANE": "ipv4",
}


def _oc_ports(value) -> tuple[list[PortMatch], bool]:
    if value in (None, "", "ANY"):
        return [], True
    text = str(value)
    m = re.fullmatch(r"(\d+)(?:\.\.|-)(\d+)", text)
    if m:
        return [PortMatch("range", int(m[1]), int(m[2]))], True
    n = _port_value(text)
    return ([PortMatch("eq", n)], True) if n is not None else ([], False)


def _oc_protocol(value) -> str:
    if value in (None, ""):
        return "ip"
    text = str(value).split(":")[-1]
    if text.isdecimal():
        return PROTOCOL_NAMES.get(int(text), text)
    return text.removeprefix("IP_").lower().replace("icmpv6", "icmpv6")


def _oc_prefix(value) -> list[str]:
    if value in (None, "", "0.0.0.0/0", "::/0", "ANY"):
        return []
    net = network(str(value))
    return [net or str(value)]


def holder(node, key, limit=6):
    """The first dict that has `key`."""
    queue = [(node, 0)]
    while queue:
        here, depth = queue.pop(0)
        if isinstance(here, dict):
            if key in here:
                return here
            if depth < limit:
                queue += [(v, depth + 1) for v in here.values()]
        elif isinstance(here, list) and depth < limit:
            queue += [(v, depth + 1) for v in here]
    return None


def parse_openconfig(doc: dict) -> list[AccessList]:
    container = holder(doc, "acl-sets") or {}
    acl_root = container.get("acl-sets")
    out: dict[tuple[str, str], AccessList] = {}
    sets = items((acl_root or {}).get("acl-set")) if isinstance(acl_root, dict) else []
    for entry in sets:
        cfg = entry.get("config") or {}
        name = str(entry.get("name") or cfg.get("name") or "")
        family = OC_TYPES.get(
            str(entry.get("type") or cfg.get("type") or "").split(":")[-1], "ipv4"
        )
        acl = out.setdefault(
            (name, family), AccessList(name, family, kind="OpenConfig")
        )
        for ace in items((entry.get("acl-entries") or {}).get("acl-entry")):
            seq = ace.get("sequence-id") or (ace.get("config") or {}).get("sequence-id")
            fwd = (((ace.get("actions") or {}).get("config")) or {}).get(
                "forwarding-action", ""
            )
            action = OC_ACTIONS.get(str(fwd).split(":")[-1], "")
            ip = (
                (ace.get("ipv4") or ace.get("ipv6") or ace.get("ip") or {}).get(
                    "config"
                )
            ) or {}
            l4 = ((ace.get("transport") or {}).get("config")) or {}
            l2 = ((ace.get("l2") or {}).get("config")) or {}
            rule = Rule(
                action or "deny",
                seq=int(seq) if seq is not None and str(seq).isdecimal() else None,
                raw=json.dumps(ace, separators=(",", ":"))[:400],
            )
            rule.protocol = (
                _oc_protocol(ip.get("protocol")) if family != "mac" else "any"
            )
            if family == "mac":
                rule.sources = [m for m in [mac(str(l2.get("source-mac", "")))] if m]
                rule.destinations = [
                    m for m in [mac(str(l2.get("destination-mac", "")))] if m
                ]
            else:
                rule.sources = _oc_prefix(
                    ip.get("source-address", ip.get("source-ip-address"))
                )
                rule.destinations = _oc_prefix(
                    ip.get("destination-address", ip.get("destination-ip-address"))
                )
            rule.source_ports, ok1 = _oc_ports(l4.get("source-port"))
            rule.destination_ports, ok2 = _oc_ports(l4.get("destination-port"))
            flags = (
                [
                    str(f).split(":")[-1]
                    for f in items(l4.get("tcp-flags"))
                    if isinstance(f, str)
                ]
                if isinstance(l4.get("tcp-flags"), list)
                else []
            )
            rule.established = "TCP_ACK" in flags or "TCP_RST" in flags
            rule.partial = not (action and ok1 and ok2) or bool(
                set(ip)
                - {
                    "protocol",
                    "source-address",
                    "destination-address",
                    "source-ip-address",
                    "destination-ip-address",
                }
            )
            acl.rules.append(rule)
        acl.rules.sort(key=lambda r: r.seq or 0)
    interfaces = container.get("interfaces")
    for iface in (
        items((interfaces or {}).get("interface"))
        if isinstance(interfaces, dict)
        else []
    ):
        label = str(iface.get("id") or (iface.get("config") or {}).get("id") or "")
        for direction, key in (("in", "ingress-acl-sets"), ("out", "egress-acl-sets")):
            for ref in items((iface.get(key) or {}).get(key[:-1])):
                name = str(
                    ref.get("set-name")
                    or (ref.get("config") or {}).get("set-name")
                    or ""
                )
                fam = OC_TYPES.get(
                    str(
                        ref.get("type") or (ref.get("config") or {}).get("type") or ""
                    ).split(":")[-1],
                    "ipv4",
                )
                bound = out.get((name, fam))
                if bound is not None:
                    bound.bindings.append((label, direction))
    return list(out.values())


def parse_sonic_tables(doc: dict) -> list[AccessList]:
    """sonic-acl YANG (ACL_TABLE_LIST / ACL_RULE_LIST) or config_db.json keyed tables."""
    tables = find(doc, "ACL_TABLE")
    rules = find(doc, "ACL_RULE")
    if not isinstance(tables, dict):
        return []
    rows = items(tables.get("ACL_TABLE_LIST")) or [
        {"aclname": k, **v} for k, v in tables.items() if isinstance(v, dict)
    ]
    out: dict[str, AccessList] = {}
    for t in rows:
        name = str(t.get("aclname") or t.get("table_name") or "")
        family = OC_TYPES.get(str(t.get("type", "L3")).upper(), "ipv4")
        acl = out.setdefault(
            name, AccessList(name, family, kind="SONiC " + str(t.get("type", "L3")))
        )
        stage = str(t.get("stage", "ingress")).lower()
        for port in items(t.get("ports")) if isinstance(t.get("ports"), list) else []:
            acl.bindings.append((str(port), "in" if stage == "ingress" else "out"))
    entries: list[dict] = []
    if isinstance(rules, dict):
        entries = items(rules.get("ACL_RULE_LIST")) or [
            {"aclname": k.split("|")[0], "rulename": k.split("|", 1)[-1], **v}
            for k, v in rules.items()
            if isinstance(v, dict)
        ]
    for row in entries:
        bound = out.get(str(row.get("aclname") or row.get("table_name") or ""))
        if bound is None:
            continue
        action = OC_ACTIONS.get(str(row.get("PACKET_ACTION", "")).upper(), "")
        prio = row.get("PRIORITY")
        rule = Rule(
            action or "deny",
            name=str(row.get("rulename", "")),
            raw=json.dumps(row, separators=(",", ":"))[:400],
        )
        rule.seq = int(prio) if prio is not None and str(prio).isdecimal() else None
        rule.protocol = _oc_protocol(row.get("IP_PROTOCOL"))
        rule.sources = _oc_prefix(row.get("SRC_IP") or row.get("SRC_IPV6"))
        rule.destinations = _oc_prefix(row.get("DST_IP") or row.get("DST_IPV6"))
        rule.source_ports, ok1 = _oc_ports(
            row.get("L4_SRC_PORT") or row.get("L4_SRC_PORT_RANGE")
        )
        rule.destination_ports, ok2 = _oc_ports(
            row.get("L4_DST_PORT") or row.get("L4_DST_PORT_RANGE")
        )
        known = {
            "aclname",
            "rulename",
            "PRIORITY",
            "PACKET_ACTION",
            "IP_PROTOCOL",
            "SRC_IP",
            "DST_IP",
            "SRC_IPV6",
            "DST_IPV6",
            "L4_SRC_PORT",
            "L4_DST_PORT",
            "L4_SRC_PORT_RANGE",
            "L4_DST_PORT_RANGE",
            "ETHER_TYPE",
            "IP_TYPE",
            "table_name",
        }
        rule.partial = not (action and ok1 and ok2) or bool(set(row) - known)
        bound.rules.append(rule)
    for acl in out.values():
        # SONiC evaluates the highest priority first.
        acl.rules.sort(key=lambda r: -(r.seq or 0))
    return list(out.values())


def parse_restconf(text: str, dialect: str) -> list[AccessList]:
    if not text.lstrip().startswith("/"):
        return parse_cli(text, dialect)
    doc = plain(unflatten(text))
    found = parse_openconfig(doc)
    names = {(a.name, a.family) for a in found}
    found += [a for a in parse_sonic_tables(doc) if (a.name, a.family) not in names]
    found += [a for a in parse_ietf(doc) if (a.name, a.family) not in names]
    return found


def parse_ietf(doc: dict) -> list[AccessList]:
    """RFC 8519 ietf-access-control-list, offered by some RESTCONF servers."""
    acls = find(doc, "acls")
    out = []
    for entry in items((acls or {}).get("acl")) if isinstance(acls, dict) else []:
        kind = str(entry.get("type", "")).split(":")[-1]
        family = "ipv6" if "ipv6" in kind else "mac" if "eth" in kind else "ipv4"
        acl = AccessList(str(entry.get("name", "")), family, kind="ietf")
        for n, ace in enumerate(items((entry.get("aces") or {}).get("ace")), 1):
            fwd = str((ace.get("actions") or {}).get("forwarding", "")).split(":")[-1]
            m = ace.get("matches") or {}
            ip = m.get("ipv4") or m.get("ipv6") or {}
            l4 = m.get("tcp") or m.get("udp") or {}
            rule = Rule(
                "permit" if fwd == "accept" else "deny",
                seq=n * 10,
                name=str(ace.get("name", "")),
                raw=json.dumps(ace, separators=(",", ":"))[:400],
            )
            rule.protocol = (
                "tcp"
                if "tcp" in m
                else "udp"
                if "udp" in m
                else "icmp"
                if "icmp" in m
                else _oc_protocol(ip.get("protocol"))
            )
            rule.sources = _oc_prefix(
                ip.get("source-ipv4-network") or ip.get("source-ipv6-network")
            )
            rule.destinations = _oc_prefix(
                ip.get("destination-ipv4-network") or ip.get("destination-ipv6-network")
            )
            for side, key in (
                ("source_ports", "source-port"),
                ("destination_ports", "destination-port"),
            ):
                spec = l4.get(key) or {}
                if "port" in spec:
                    getattr(rule, side).append(
                        PortMatch(
                            {"eq": "eq", "neq": "neq", "lt": "lt", "gt": "gt"}.get(
                                str(spec.get("operator", "eq")), "eq"
                            ),
                            int(spec["port"]),
                        )
                    )
                elif "lower-port" in spec:
                    getattr(rule, side).append(
                        PortMatch(
                            "range", int(spec["lower-port"]), int(spec["upper-port"])
                        )
                    )
            acl.rules.append(rule)
        out.append(acl)
    return out


# UniFi (Network Integration API snapshot, flattened) ---------------------------------


def _unifi_endpoint(spec) -> tuple[list[str], list[PortMatch], bool]:
    if not isinstance(spec, dict):
        return [], [], True
    kind = spec.get("type")
    ports = [
        PortMatch("eq", int(p))
        for p in items(spec.get("portFilter"))
        if str(p).isdecimal()
    ]
    if kind == "IP_ADDRESSES_OR_SUBNETS":
        nets = [
            network(str(a)) or str(a) for a in items(spec.get("ipAddressesOrSubnets"))
        ]
        return (
            nets,
            ports,
            all(network(str(a)) for a in items(spec.get("ipAddressesOrSubnets"))),
        )
    if kind == "MAC_ADDRESSES":
        bits = spec.get("prefixLength")
        macs = [mac(str(a)) or str(a) for a in items(spec.get("macAddresses"))]
        return [m if not bits else f"{m}/{bits}" for m in macs], [], True
    if kind == "PORTS":
        return [], ports, True
    if kind == "NETWORKS":
        return (
            ["network " + str(n) for n in items(spec.get("networkIds"))],
            ports,
            False,
        )
    return [], [], False


def parse_unifi(text: str) -> list[AccessList]:
    doc = unflatten(text)
    out = []
    for site, entry in doc.items():
        if not isinstance(entry, dict):
            continue
        rows = items(entry.get("acl-rules"))
        if rows:
            ipv4 = AccessList(
                f"{site} · switch ACL rules", "ipv4", kind="UniFi ACL rules"
            )
            macs = AccessList(
                f"{site} · switch MAC ACL rules", "mac", kind="UniFi ACL rules"
            )
            for row in sorted(rows, key=lambda r: int(r.get("index", 0) or 0)):
                family = "mac" if row.get("type") == "MAC" else "ipv4"
                rule = Rule(
                    "permit" if row.get("action") == "ALLOW" else "deny",
                    seq=int(row["index"])
                    if str(row.get("index", "")).isdecimal()
                    else None,
                    name=str(row.get("name", "")),
                    raw=f"{row.get('name', '')} · {row.get('action')} · {'enabled' if row.get('enabled', True) else 'disabled'}",
                )
                protos = [str(p).lower() for p in items(row.get("protocolFilter"))]
                rule.protocol = (
                    protos[0]
                    if len(protos) == 1
                    else "ip"
                    if family != "mac"
                    else "any"
                )
                rule.sources, rule.source_ports, ok1 = _unifi_endpoint(
                    row.get("sourceFilter")
                )
                rule.destinations, rule.destination_ports, ok2 = _unifi_endpoint(
                    row.get("destinationFilter")
                )
                rule.partial = (
                    not (ok1 and ok2) or row.get("enabled") is False or len(protos) > 2
                )
                if len(protos) == 2:
                    rule.remark = "TCP and UDP"
                (macs if family == "mac" else ipv4).rules.append(rule)
                devices = (
                    (row.get("enforcingDeviceFilter") or {}).get("deviceIds")
                ) or []
                scope = (
                    (
                        f"{len(devices)} chosen switch"
                        + ("es" if len(devices) > 1 else "")
                    )
                    if devices
                    else "All switches"
                )
                rule.raw += f" · {scope}"
                target = macs if family == "mac" else ipv4
                if (scope, "in") not in target.bindings:
                    target.bindings.append((scope, "in"))
            out += [a for a in (ipv4, macs) if a.rules]
        firewall = entry.get("firewall")
        policies = (
            items((firewall or {}).get("policies"))
            if isinstance(firewall, dict)
            else []
        )
        policies = policies or items(entry.get("firewall/policies"))
        if policies:
            acl = AccessList(
                f"{site} · firewall policies", "ipv4", kind="UniFi zone firewall"
            )
            for n, row in enumerate(policies, 1):
                action = str((row.get("action") or {}).get("type", ""))
                src = (row.get("source") or {}).get("zoneId") or (
                    row.get("source") or {}
                ).get("firewallZoneId")
                dst = (row.get("destination") or {}).get("zoneId") or (
                    row.get("destination") or {}
                ).get("firewallZoneId")
                acl.rules.append(
                    Rule(
                        "permit" if action == "ALLOW" else "deny",
                        seq=n,
                        name=str(row.get("name", "")),
                        raw=f"{row.get('name', '')} · {action} · zone {src} → {dst}",
                        partial=True,
                    )
                )
            out.append(acl)
    return out


PARSERS = {
    "nxos": lambda text: parse_cli(text, "nxos"),
    "eos": lambda text: parse_cli(text, "eos"),
    "ios": lambda text: parse_cli(text, "ios"),
    "aoss": lambda text: parse_cli(text, "aoss"),
    "aoscx": lambda text: parse_cli(text, "aoscx"),
    "iosxe": parse_iosxe,
    "junos": parse_junos,
    "os10": lambda text: parse_restconf(text, "os10"),
    "sonic": lambda text: parse_restconf(text, "sonic"),
    "unifi": parse_unifi,
}


def parse(platform: str, config: str) -> list[AccessList]:
    """ACLs in a saved configuration. Unknown platforms fall back to the CLI reader."""
    spec = platforms.get(platform)
    dialect = spec.acl if spec and spec.acl else "nxos"
    if config.lstrip().startswith("/") and dialect in (
        "nxos",
        "eos",
        "ios",
        "aoss",
        "aoscx",
    ):
        dialect = (
            "os10"  # A JSON document from an unexpected source: try the JSON models
        )
    return [a for a in PARSERS[dialect](config) if a.name]


def project(platform: str, config: str) -> dict:
    """The API shape for the ACLs tab."""
    lists = parse(platform, config)
    return {
        "platform": platform,
        "dialect": (platforms.get(platform) or platforms.REGISTRY["nxos"]).acl,
        "lists": [
            dict(
                a.as_dict(),
                # Kept for the earlier console: a label and the entries as stored.
                family_label=FAMILY_LABEL[a.family]
                + (f" {a.kind}" if a.kind in ("standard", "extended") else ""),
                entries=[r.raw or r.text(a.family) for r in a.rules],
                partial=sum(r.partial for r in a.rules),
            )
            for a in lists
        ],
    }


FAMILY_LABEL = {"ipv4": "IPv4", "ipv6": "IPv6", "mac": "MAC"}


# Rendering ---------------------------------------------------------------------------


def expand(rule: Rule) -> list[Rule]:
    """One entry per source × destination × port, for CLIs that take one of each."""
    out = []
    for s in rule.sources or [""]:
        for d in rule.destinations or [""]:
            for sp in rule.source_ports or (None,):
                for dp in rule.destination_ports or (None,):
                    r = Rule(
                        **{**asdict(rule), "source_ports": [], "destination_ports": []}
                    )
                    r.sources = [s] if s else []
                    r.destinations = [d] if d else []
                    r.source_ports = [sp] if sp else []
                    r.destination_ports = [dp] if dp else []
                    out.append(r)
    return out


def _cisco_addr(prefixes: list[str], style: str, family: str) -> str:
    if not prefixes:
        return "any"
    p = prefixes[0]
    if family == "mac":
        if "/" in p:
            m, bits = p.split("/")
            mask = (1 << (48 - int(bits))) - 1
            wild = f"{mask:012x}"
            if style in ("nxos", "ios", "iosxe", "eos"):
                return f"{_dotted_mac(m)} {wild[0:4]}.{wild[4:8]}.{wild[8:12]}"
            prefix_mask = ((1 << 48) - 1) ^ mask
            pm = f"{prefix_mask:012x}"
            return f"{m} " + ":".join(pm[i : i + 2] for i in range(0, 12, 2))
        if style in ("nxos", "eos"):
            return f"{_dotted_mac(p)} 0000.0000.0000"
        if style in ("ios", "iosxe"):
            return f"host {_dotted_mac(p)}"
        if style == "os10":
            return f"{p} 00:00:00:00:00:00"
        return p
    net = ipaddress.ip_network(p, strict=False)
    host = net.prefixlen == net.max_prefixlen
    if style in ("ios", "iosxe", "aoss") and net.version == 4:
        if host:
            return f"host {net.network_address}"
        return f"{net.network_address} {net.hostmask}"
    if style == "aoscx":
        return (
            str(net.network_address)
            if host
            else f"{net.network_address}/{net.prefixlen}"
        )
    if host and style in ("ios", "iosxe", "eos", "os10", "aoss"):
        return f"host {net.network_address}"
    return str(net) if not host or style == "nxos" else f"host {net.network_address}"


def _dotted_mac(m: str) -> str:
    raw = m.replace(":", "")
    return ".".join(raw[i : i + 4] for i in range(0, 12, 4))


def cisco_entry(r: Rule, style: str, family: str, *, seq_word: str = "") -> str:
    seq = f"{seq_word}{r.seq} " if r.seq is not None else ""
    if r.action == "remark":
        if style == "aoscx":
            return f"{seq}comment {r.remark}"
        if style == "aoss":
            return f'{seq}remark "{r.remark.replace(chr(34), "")}"'
        if style == "os10":
            return f"remark {r.remark}"
        return f"{seq}remark {r.remark}".strip()
    if family == "mac":
        proto = "" if r.protocol in ("any", "ip") else " " + r.protocol
        if style == "aoscx":
            proto = " any" if not proto else proto
        text = f"{seq}{r.action} {_cisco_addr(r.sources, style, family)} {_cisco_addr(r.destinations, style, family)}{proto}"
    else:
        proto = r.protocol
        if proto == "ip":
            proto = "any" if style == "aoscx" else "ipv6" if family == "ipv6" else "ip"
        if family == "ipv6" and proto == "icmpv6" and style != "aoscx":
            proto = "icmp"  # Cisco, Arista, Dell and AOS-S IPv6 ACLs call ICMPv6 icmp
        sp = " " + r.source_ports[0].text() if r.source_ports else ""
        dp = " " + r.destination_ports[0].text() if r.destination_ports else ""
        text = f"{seq}{r.action} {proto} {_cisco_addr(r.sources, style, family)}{sp} {_cisco_addr(r.destinations, style, family)}{dp}"
    if r.icmp_type:
        text += " " + r.icmp_type
    if r.established:
        text += " established"
    if r.count:
        text += " count" if style in ("aoscx", "os10") else ""
    if r.log:
        text += " log"
    return text


def _body(r: Rule, style: str, family: str) -> str:
    """The entry without its sequence number."""
    return cisco_entry(replace(r, seq=None), style, family)


def _flatten_rules(acl: AccessList) -> list[Rule]:
    """Expand multi-value rules and keep sequence numbers unique (n, n+1, …)."""
    out: list[Rule] = []
    taken = {r.seq for r in acl.rules}
    for rule in acl.rules:
        parts = expand(rule) if rule.action != "remark" else [rule]
        for n, part in enumerate(parts):
            if n:
                seq = int(rule.seq or 0) + n
                if seq in taken:
                    raise InvalidRule(
                        f"Rule {rule.seq} expands into {len(parts)} entries. Leave room after its sequence number."
                    )
                part.seq = seq
                taken.add(seq)
            out.append(part)
    return out


HEADERS = {
    "nxos": {
        "ipv4": "ip access-list {n}",
        "ipv6": "ipv6 access-list {n}",
        "mac": "mac access-list {n}",
    },
    "eos": {
        "ipv4": "ip access-list {n}",
        "ipv6": "ipv6 access-list {n}",
        "mac": "mac access-list {n}",
    },
    "ios": {
        "ipv4": "ip access-list extended {n}",
        "ipv6": "ipv6 access-list {n}",
        "mac": "mac access-list extended {n}",
    },
    "iosxe": {
        "ipv4": "ip access-list extended {n}",
        "ipv6": "ipv6 access-list {n}",
        "mac": "mac access-list extended {n}",
    },
    "os10": {
        "ipv4": "ip access-list {n}",
        "ipv6": "ipv6 access-list {n}",
        "mac": "mac access-list {n}",
    },
    "aoss": {"ipv4": 'ip access-list extended "{n}"', "ipv6": 'ipv6 access-list "{n}"'},
    "aoscx": {
        "ipv4": "access-list ip {n}",
        "ipv6": "access-list ipv6 {n}",
        "mac": "access-list mac {n}",
    },
}
INDENT = {
    "nxos": "  ",
    "eos": "   ",
    "ios": " ",
    "iosxe": " ",
    "os10": " ",
    "aoss": "   ",
    "aoscx": "    ",
}
SEQ_WORD = {"os10": "seq ", "ios": "", "iosxe": ""}


def _interface_kind(name: str) -> str:
    low = name.lower().replace(" ", "")
    if low.startswith(("vlan", "irb", "interfacevlan")):
        return "vlan"
    if low.startswith(("loopback", "lo0", "mgmt", "management")):
        return "routed"
    return "port"


def _cisco_bind(
    dialect: str,
    family: str,
    name: str,
    interface: str,
    direction: str,
    notes: list[str],
) -> list[str]:
    kind = _interface_kind(interface)
    pad = INDENT[dialect]
    word = {"ipv4": "ip", "ipv6": "ipv6", "mac": "mac"}[family]
    if dialect == "aoscx":
        target = (
            f"vlan {interface[4:].strip()}"
            if kind == "vlan"
            else f"interface {interface}"
        )
        cx_dir = direction
        if kind == "vlan" and direction in ("in", "out"):
            notes.append(
                f"AOS-CX applies `{direction}` on a VLAN to bridged traffic. Use routed-in on interface vlan for routed traffic."
            )
        return [target, f"{pad}apply access-list {word} {name} {cx_dir}"]
    if dialect == "aoss":
        target = (
            f"vlan {re.sub(r'[^0-9]', '', interface)}"
            if kind == "vlan"
            else f"interface {interface}"
        )
        return [target, f'{pad}{word} access-group "{name}" {direction}', f"{pad}exit"]
    lines = [f"interface {interface}"]
    if dialect == "nxos":
        if kind == "port":
            if direction == "out":
                notes.append(
                    f"NX-OS port ACLs filter inbound only. {interface} gets no outbound ACL; attach it to a routed or VLAN interface instead."
                )
                return []
            verb = {
                "ipv4": "ip port access-group",
                "ipv6": "ipv6 port traffic-filter",
                "mac": "mac port access-group",
            }[family]
        else:
            verb = {
                "ipv4": "ip access-group",
                "ipv6": "ipv6 traffic-filter",
                "mac": "mac port access-group",
            }[family]
        return lines + [f"{pad}{verb} {name} {direction}"]
    if dialect in ("ios", "iosxe"):
        verb = {
            "ipv4": "ip access-group",
            "ipv6": "ipv6 traffic-filter",
            "mac": "mac access-group",
        }[family]
        if family == "mac" and direction == "out":
            notes.append("Catalyst MAC ACLs filter inbound only.")
            return []
        return lines + [f"{pad}{verb} {name} {direction}"]
    if dialect == "os10":
        return lines + [f"{pad}{word} access-group {name} {direction}"]
    # EOS
    return lines + [f"{pad}{word} access-group {name} {direction}"]


def render_cisco(
    dialect: str,
    acl: AccessList,
    targets: list[tuple[str, str]],
    existing: AccessList | None,
) -> tuple[list[str], list[str]]:
    notes: list[str] = []
    header = HEADERS[dialect].get(acl.family)
    if header is None:
        raise InvalidRule(
            f"{platforms.NAMES.get(dialect, dialect)} has no {FAMILY_LABEL[acl.family]} ACLs."
        )
    if existing is not None and existing.kind == "standard":
        raise InvalidRule(
            f"{acl.name} is a standard ACL on this switch, and a plan writes extended entries. Choose another name."
        )
    pad = INDENT[dialect]
    seq_word = (
        "sequence "
        if dialect in ("ios", "iosxe") and acl.family == "ipv6"
        else SEQ_WORD.get(dialect, "")
    )
    rules = _flatten_rules(acl)
    lines = [header.format(n=acl.name)]
    if existing is not None and existing.rules:
        old = {r.seq: r for r in existing.rules if r.seq is not None}
        unsequenced = [r for r in existing.rules if r.seq is None]
        new = {r.seq: r for r in rules}
        for r in unsequenced:
            # Catalyst IOS shows no sequence numbers; an entry is removed by its text.
            lines.append(f"{pad}no {r.raw}")
        changed = []
        for seq in sorted(set(old) | set(new), key=lambda s: int(s or 0)):
            before, after = old.get(seq) if seq is not None else None, new.get(seq)
            same = (
                before is not None
                and after is not None
                and not before.partial
                and cisco_entry(before, dialect, acl.family)
                == cisco_entry(after, dialect, acl.family)
            )
            if not same:
                changed.append((seq, before, after))
        # A switch refuses an entry it already holds under another number, so an
        # entry that only moves is taken out before it is put back.
        bodies = {_body(after, dialect, acl.family) for _, _, after in changed if after}
        moved = {
            seq
            for seq, before, after in changed
            if before is not None
            and not before.partial
            and _body(before, dialect, acl.family) in bodies
            and (
                after is None
                or _body(after, dialect, acl.family)
                != _body(before, dialect, acl.family)
            )
        }
        lines += [f"{pad}no {seq_word}{seq}" for seq, _, _ in changed if seq in moved]
        for seq, before, after in changed:
            if before is not None and seq not in moved:
                lines.append(f"{pad}no {seq_word}{seq}")
            if after is not None:
                lines.append(
                    pad + cisco_entry(after, dialect, acl.family, seq_word=seq_word)
                )
        if any(r.partial for r in existing.rules):
            notes.append(
                "Some existing entries could not be read exactly. Compare with the device before applying."
            )
        if unsequenced:
            notes.append(
                "The saved configuration shows no sequence numbers, so the existing entries are removed and the list is rebuilt. Apply from the console or an out-of-band session."
            )
        else:
            notes.append(
                f"Edits {existing.name} in place by sequence number. Entries that did not change are left alone."
            )
    else:
        lines += [
            pad + cisco_entry(r, dialect, acl.family, seq_word=seq_word) for r in rules
        ]
    if dialect == "aoss":
        lines.append("   exit")
    for interface, direction in targets:
        lines += _cisco_bind(dialect, acl.family, acl.name, interface, direction, notes)
    if dialect == "aoss" and any(r.established for r in rules):
        raise InvalidRule(
            "AOS-S ACLs have no established keyword. Match the return traffic with a source port instead."
        )
    if dialect == "aoss" and any(r.log and r.action == "permit" for r in rules):
        raise InvalidRule("AOS-S logs deny entries only. Remove log from permit rules.")
    if (
        dialect in ("nxos", "eos")
        and acl.family == "mac"
        and any(r.protocol not in ("any", "ip") for r in rules)
    ):
        notes.append(
            "MAC ACL protocols are EtherType names or hex values on this platform. Check them before applying."
        )
    return lines, notes


def _junos_port_values(ports: list[PortMatch]) -> list[str]:
    out = []
    for p in ports:
        b = p.bounds()
        if b is None:
            raise InvalidRule(
                "Junos filters have no 'not equal' port match. Use two ranges."
            )
        out.append(str(b[0]) if b[0] == b[1] else f"{b[0]}-{b[1]}")
    return out


def render_junos(
    acl: AccessList, targets: list[tuple[str, str]], existing: AccessList | None
) -> tuple[list[str], list[str]]:
    fam = {"ipv4": "inet", "ipv6": "inet6", "mac": "ethernet-switching"}[acl.family]
    base = f"set firewall family {fam} filter {acl.name}"
    notes = ["Apply with commit confirmed 5, then commit after checking reachability."]
    lines = []
    if existing is not None:
        lines.append(f"delete firewall family {fam} filter {acl.name}")
        notes.append("Replaces the whole filter in one commit. The change is atomic.")
    for r in acl.rules:
        if r.action == "remark":
            continue
        term = f"{base} term {r.name or 't' + str(r.seq)}"
        if acl.family == "mac":
            for s in r.sources:
                lines.append(f"{term} from source-mac-address {s}")
            for d in r.destinations:
                lines.append(f"{term} from destination-mac-address {d}")
        else:
            for s in r.sources:
                lines.append(f"{term} from source-address {s}")
            for d in r.destinations:
                lines.append(f"{term} from destination-address {d}")
            if r.protocol != "ip":
                key = "next-header" if acl.family == "ipv6" else "protocol"
                lines.append(f"{term} from {key} {r.protocol}")
            sp = _junos_port_values(r.source_ports)
            dp = _junos_port_values(r.destination_ports)
            for v in sp:
                lines.append(f"{term} from source-port {v}")
            for v in dp:
                lines.append(f"{term} from destination-port {v}")
            if r.established:
                lines.append(f"{term} from tcp-established")
            if r.icmp_type:
                key = "icmp6-type" if acl.family == "ipv6" else "icmp-type"
                lines.append(f"{term} from {key} {r.icmp_type}")
        if r.count:
            lines.append(f"{term} then count {acl.name}-{r.name or 't' + str(r.seq)}")
        if r.log:
            lines.append(f"{term} then syslog")
        lines.append(f"{term} then {'accept' if r.action == 'permit' else 'discard'}")
    last = [r for r in acl.rules if r.action != "remark"][-1:]
    if not (
        last
        and last[0].action == "permit"
        and not last[0].sources
        and not last[0].destinations
        and last[0].protocol in ("ip", "any")
    ):
        notes.append(
            "Junos discards traffic that matches no term, like the implicit deny on other platforms."
        )
    for interface, direction in targets:
        name, _, unit = interface.partition(".")
        key = "input" if direction == "in" else "output"
        lines.append(
            f"set interfaces {name} unit {unit or 0} family {fam} filter {key} {acl.name}"
        )
    return lines, notes


SONIC_PROTO = {
    "tcp": "IP_TCP",
    "udp": "IP_UDP",
    "icmp": "IP_ICMP",
    "icmpv6": "IP_ICMPV6",
    "gre": "IP_GRE",
    "igmp": "IP_IGMP",
    "pim": "IP_PIM",
    "esp": 50,
    "ah": 51,
    "ospf": 89,
    "vrrp": 112,
}


def render_sonic(
    acl: AccessList, targets: list[tuple[str, str]], existing: AccessList | None
) -> tuple[list[str], list[str]]:
    if acl.family == "mac":
        raise InvalidRule(
            "This SONiC release has no MAC ACL table type in Stratum's plan."
        )
    notes = [
        "acl-loader replaces every rule of this table with the file (incremental update keeps other tables)."
    ]
    entries: dict = {}
    rules = [r for r in _flatten_rules(acl) if r.action != "remark"]
    for n, r in enumerate(rules, 1):
        ip_key = "ipv6" if acl.family == "ipv6" else "ip"
        ip: dict = {}
        if r.protocol not in ("ip", "any"):
            ip["protocol"] = SONIC_PROTO.get(
                r.protocol, PROTOCOL_NUMBERS.get(r.protocol, r.protocol)
            )
        if r.sources:
            ip[
                "source-ip-address" if acl.family == "ipv4" else "source-ipv6-address"
            ] = r.sources[0]
        if r.destinations:
            ip[
                "destination-ip-address"
                if acl.family == "ipv4"
                else "destination-ipv6-address"
            ] = r.destinations[0]
        entry: dict = {
            "config": {"sequence-id": n},
            "actions": {
                "config": {
                    "forwarding-action": "ACCEPT" if r.action == "permit" else "DROP"
                }
            },
            ip_key: {"config": ip},
        }
        transport: dict = {}
        for key, ports in (
            ("source-port", r.source_ports),
            ("destination-port", r.destination_ports),
        ):
            if ports:
                b = ports[0].bounds()
                if b is None:
                    raise InvalidRule("SONiC ACLs have no 'not equal' port match.")
                transport[key] = str(b[0]) if b[0] == b[1] else f"{b[0]}..{b[1]}"
        if r.established:
            transport["tcp-flags"] = ["TCP_ACK"]
            notes.append(
                "SONiC has no established keyword. The rule matches TCP_ACK, which also matches some non-return packets."
            )
        if transport:
            entry["transport"] = {"config": transport}
        if r.log or r.count:
            notes.append(
                "SONiC counts every rule. log and count are not separate options."
            )
        entries[str(n)] = entry
    body = {
        "acl": {
            "acl-sets": {"acl-set": {acl.name: {"acl-entries": {"acl-entry": entries}}}}
        }
    }
    kind = "L3V6" if acl.family == "ipv6" else "L3"
    port_names = ",".join(i for i, _ in targets)
    stages = {d for _, d in targets} or {"in"}
    if len(stages) > 1:
        raise InvalidRule(
            "A SONiC ACL table has one stage. Choose either inbound or outbound."
        )
    stage = "egress" if stages == {"out"} else "ingress"
    path = f"/tmp/stratum-acl-{acl.name}.json"
    lines = []
    if existing is None:
        lines.append(
            f"sudo config acl add table {acl.name} {kind}"
            + (f" -p {port_names}" if port_names else "")
            + f" -s {stage}"
        )
    lines += [
        f"cat > {path} <<'EOF'",
        json.dumps(body, indent=2),
        "EOF",
        f"sudo config acl update incremental {path}",
        "sudo config save -y",
    ]
    if existing is not None and port_names:
        notes.append(
            "The table already exists. Change its ports with config acl remove table and add table if the attachment changed."
        )
    notes.append(
        "SONiC evaluates entries by priority. acl-loader assigns them in file order."
    )
    return lines, notes


def render_unifi(
    acl: AccessList,
    targets: list[tuple[str, str]],
    existing: AccessList | None,
    device_ids: list[str] | None = None,
) -> tuple[list[str], list[str]]:
    notes = [
        "UniFi ACL rules are site-wide objects enforced on the chosen switches, not on single ports.",
        "Send each body to the console's Network API with an administrator API key, in order. Reorder with PUT /acl-rules/ordering if needed.",
    ]
    bodies = []
    for r in acl.rules:
        if r.action == "remark":
            continue
        if acl.family != "mac" and r.protocol not in ("ip", "tcp", "udp"):
            raise InvalidRule(
                f"UniFi ACL rules match TCP, UDP or all traffic. Rule {r.seq} uses {r.protocol}."
            )
        if r.established or r.icmp_type:
            raise InvalidRule(
                f"UniFi ACL rules have no established or ICMP type match (rule {r.seq})."
            )
        ports = []
        for side in (r.source_ports, r.destination_ports):
            values = []
            for p in side:
                b = p.bounds()
                if b is None or b[1] - b[0] > 32:
                    raise InvalidRule(
                        f"UniFi ACL rules take single ports. Rule {r.seq} needs a range."
                    )
                values += list(range(max(b[0], 1), b[1] + 1))
            ports.append(values)

        def endpoint(prefixes, port_list):
            if acl.family == "mac":
                if not prefixes:
                    return None
                bits = {p.split("/")[1] for p in prefixes if "/" in p}
                spec: dict = {
                    "type": "MAC_ADDRESSES",
                    "macAddresses": [p.split("/")[0] for p in prefixes],
                }
                if bits:
                    spec["prefixLength"] = int(bits.pop())
                return spec
            if prefixes:
                spec = {
                    "type": "IP_ADDRESSES_OR_SUBNETS",
                    "ipAddressesOrSubnets": [p.removesuffix("/32") for p in prefixes],
                }
                if port_list:
                    spec["portFilter"] = port_list
                return spec
            if port_list:
                return {"type": "PORTS", "portFilter": port_list}
            return None

        body: dict = {
            "type": "MAC" if acl.family == "mac" else "IPV4",
            "name": f"{acl.name} {r.seq}",
            "description": f"Stratum {acl.name}",
            "enabled": True,
            "action": "ALLOW" if r.action == "permit" else "BLOCK",
            "sourceFilter": endpoint(r.sources, ports[0]),
            "destinationFilter": endpoint(r.destinations, ports[1]),
        }
        if acl.family != "mac":
            body["protocolFilter"] = (
                None if r.protocol == "ip" else [r.protocol.upper()]
            )
        if device_ids:
            body["enforcingDeviceFilter"] = {"type": "DEVICES", "deviceIds": device_ids}
        bodies.append(body)
    lines = []
    old = {r.name: r for r in (existing.rules if existing else [])}
    for body in bodies:
        verb = (
            "PUT /v1/sites/{siteId}/acl-rules/{aclRuleId}"
            if body["name"] in old
            else "POST /v1/sites/{siteId}/acl-rules"
        )
        lines += [verb, json.dumps(body, indent=2)]
    mine = {b["name"] for b in bodies}
    for name in old:
        if name.startswith(acl.name + " ") and name not in mine:
            lines.append(
                f"DELETE /v1/sites/{{siteId}}/acl-rules/{{aclRuleId}}  # {name}"
            )
    if not device_ids:
        notes.append(
            "No UniFi device ID is known for the chosen switches, so the rules apply to every switch at the UniFi site."
        )
    if any(r.log or r.count for r in acl.rules):
        notes.append("UniFi ACL rules have no log or count option.")
    notes.append(
        "UniFi switches end their ACL with an implicit allow. Add a final BLOCK rule to deny other traffic."
    )
    return lines, notes


RENDERERS = {
    "nxos": lambda acl, t, e, **k: render_cisco("nxos", acl, t, e),
    "eos": lambda acl, t, e, **k: render_cisco("eos", acl, t, e),
    "ios": lambda acl, t, e, **k: render_cisco("ios", acl, t, e),
    "iosxe": lambda acl, t, e, **k: render_cisco("iosxe", acl, t, e),
    "os10": lambda acl, t, e, **k: render_cisco("os10", acl, t, e),
    "aoss": lambda acl, t, e, **k: render_cisco("aoss", acl, t, e),
    "aoscx": lambda acl, t, e, **k: render_cisco("aoscx", acl, t, e),
    "junos": lambda acl, t, e, **k: render_junos(acl, t, e),
    "sonic": lambda acl, t, e, **k: render_sonic(acl, t, e),
    "unifi": lambda acl, t, e, **k: render_unifi(acl, t, e, k.get("device_ids")),
}


def render(
    platform: str,
    acl: AccessList,
    targets: list[tuple[str, str]],
    existing: AccessList | None = None,
    **extra,
) -> tuple[list[str], list[str]]:
    spec = platforms.get(platform)
    if spec is None or not spec.has(platforms.ACL_PLAN) or spec.acl not in RENDERERS:
        raise InvalidRule(
            f"Stratum has no ACL plan for {platforms.NAMES.get(platform, platform)} yet."
        )
    if acl.family not in spec.acl_families:
        raise InvalidRule(
            f"{spec.name} ACL plans cover {', '.join(FAMILY_LABEL[f] for f in spec.acl_families)}."
        )
    lines, notes = RENDERERS[spec.acl](acl, targets, existing, **extra)
    return lines, list(dict.fromkeys(notes))
