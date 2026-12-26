"""Security › Intrusion detection for a firewall that only sends its logs.

A log line has no packets, but it names what a client asked for: a DNS name, the site of
a web filter log, the address a connection went to. Thousands of the Emerging Threats
rules look at nothing else ("a DNS question for evil.example"). index() takes those rules
apart into names and addresses, and Seen compares what firewall_logs.ingest() reads with
them. A match is stored like one of the engine's, under the number of the same rule.

Rules that need more than a name or an address are left out here. They need a copy of
the traffic and the engine (packet_probe.Engine).
"""

from __future__ import annotations

import ipaddress
import re
from collections import Counter
from functools import lru_cache

import packet_probe

RULE = re.compile(r"alert (\w+) (\S+) \S+ -> (\S+) \S+ \((.*)\)\s*$")
OPTION = re.compile(r'\s*([\w.-]+)(?::\s*((?:"(?:[^"\\]|\\.)*"|\\.|[^;\\])*))?;')
SID = re.compile(r"\bsid:\s*(\d+)")
# What a rule may say besides the name it looks for, without changing when it matches.
PLAIN = {
    "msg", "reference", "classtype", "sid", "rev", "metadata", "threshold", "flow",
    "priority", "gid", "target",
}  # fmt: skip
NAMES = {
    "dns.query": "asked", "dns_query": "asked", "tls.sni": "opened", "tls_sni": "opened",
    "http.host": "opened", "http_host": "opened",
}  # fmt: skip
AROUND = {"nocase", "fast_pattern", "startswith", "endswith", "dotprefix", "bsize", "isdataat"}  # fmt: skip
DOMAIN = re.compile(r"\.?[a-z0-9_-]+(?:\.[a-z0-9_-]+)+")
MOST = 20_000  # different things one report can name


def _text(value):
    """The characters of a rule's content, with |2e| read as a dot."""
    value = value.strip()
    if not (value.startswith('"') and value.endswith('"')):
        return ""  # not this: !"..."
    plain = lambda m: bytes.fromhex(m[1].replace(" ", "")).decode("latin-1")
    return re.sub(r"\|([0-9a-fA-F ]*)\|", plain, value[1:-1]).lower()


def _name(options):
    """(asked or opened, name, whether names below it count too) of a rule that looks
    for a name and nothing else, or None."""
    where, name, about = None, "", {}
    for key, value in options:
        if key in PLAIN:
            continue
        if key in NAMES:
            if where:
                return None
            where = NAMES[key]
        elif key == "content":
            if not where or name or not (name := _text(value or "")):
                return None
        elif key in AROUND:
            about[key] = (value or "").strip()
        else:
            return None
    if not where or not DOMAIN.fullmatch(name):
        return None
    whole = "startswith" in about or about.get("bsize") == str(len(name))
    ends = "endswith" in about or about.get("isdataat", "").replace(" ", "") == "!1,relative"  # fmt: skip
    if "bsize" in about and not whole:
        return None
    if name.startswith("."):
        # Mostly with dotprefix, which puts a dot before the name it compares.
        return (where, name[1:], True) if ends else None
    if whole and (ends or "bsize" in about):
        return where, name, False
    return (where, name, True) if ends else None


def _listed(kind, source, target, options):
    """The addresses of a rule that looks for a connection with them and nothing else."""
    if kind not in ("ip", "tcp") or any(
        k not in PLAIN and k not in ("flowbits", "flags") for k, _ in options
    ):
        return []
    for side, other in ((target, source), (source, target)):
        if other != "$HOME_NET" or not side.startswith("["):
            continue
        try:
            return [ipaddress.ip_network(a) for a in side.strip("[]").split(",")]
        except ValueError:
            return []
    return []


class Index:
    """The names and addresses of the rules."""

    def __init__(self, text, rank):
        """rank(line): the smaller, the more a rule says when several name the same."""
        self.names: dict[tuple, dict] = {("asked", False): {}, ("asked", True): {}, ("opened", False): {}, ("opened", True): {}}  # fmt: skip
        nets: dict[tuple, tuple] = {}
        best: dict = {}
        for line in text.splitlines():
            rule, number = RULE.match(line), SID.search(line)
            if not rule or not number:
                continue
            options, sid = OPTION.findall(rule[4]), int(number[1])
            if found := _name(options):
                where, name, below = found
                place = self.names[where, below]
                worth = (rank(line), sid)
                if name not in place or worth < best[where, below, name]:
                    place[name] = sid
                    best[where, below, name] = worth
                continue
            for net in _listed(rule[1], rule[2], rule[3], options):
                worth = (rank(line), sid)
                nets[net] = min(nets.get(net, worth), worth)
        self.sizes = sorted({(n.version, n.prefixlen) for n in nets}, reverse=True)
        self.nets = {(n.version, n.prefixlen, int(n.network_address)): w[1] for n, w in nets.items()}  # fmt: skip
        self.count = sum(map(len, self.names.values())) + len(self.nets)
        self.address = lru_cache(20_000)(self._address)

    def name(self, name, where="asked"):
        """The rule that names this site, or None."""
        name = name.strip(".").lower()
        if name == packet_probe.TRIAL_NAME:
            return packet_probe.TRIAL
        for kind in (where, "opened" if where == "asked" else "asked"):
            if sid := self.names[kind, False].get(name):
                return sid
            below, rest = self.names[kind, True], name
            while "." in rest:
                if sid := below.get(rest):
                    return sid
                rest = rest.partition(".")[2]
        return None

    def _address(self, value):
        """The rule that lists this public address, or None."""
        try:
            ip = ipaddress.ip_address(value)
        except ValueError:
            return None
        if not ip.is_global:
            return None
        number, width = int(ip), ip.max_prefixlen
        for version, length in self.sizes:
            if version == ip.version:
                start = number >> width - length << width - length
                if sid := self.nets.get((version, length, start)):
                    return sid
        return None


class Seen:
    """What the lines of one report name."""

    def __init__(self):
        self.lines = 0
        self.names: Counter = Counter()
        self.last: dict = {}

    def line(self, parsed, visited, stamp):
        """One line, as firewall_logs read it: what it is, and the site it names."""
        self.lines += 1
        if visited:
            self._add(*visited[:2], visited[2], "opened", stamp)
        if parsed is None:
            return
        kind = parsed["kind"]
        if kind == "dns":
            if not parsed.get("reply"):
                self._add(parsed.get("client"), parsed["name"], 53, "asked", stamp)
            return
        client, host = parsed.get("src"), parsed.get("host")
        port = parsed.get("dport") or 0
        if host and "." in host and not visited:
            self._add(client, host, port, "opened", stamp)
        if kind == "traffic" and not parsed.get("teardown"):
            self._add(client, parsed["dst"], port, "address", stamp)

    def _add(self, client, what, port, how, stamp):
        if not client or not what:
            return
        key = (client, what, port, how)
        if key not in self.names and len(self.names) >= MOST:
            return
        self.names[key] += 1
        self.last[key] = max(stamp, self.last.get(key, 0))

    def named(self):
        """How many lines named a site."""
        return sum(n for key, n in self.names.items() if key[3] != "address")

    def matches(self, index):
        """[rule, client, site name, port, times, last], as the engine reports them."""
        out = []
        for key, hits in self.names.items():
            client, what, port, how = key
            if how == "address":
                # From inside to a listed address. The other way round is somebody on
                # the internet who knocks, which the firewall logs all day.
                if ipaddress.ip_address(client).is_global:
                    continue
                sid = index.address(what)
            else:
                sid = index.name(what, how)
            if sid:
                out.append([sid, client, what, port, hits, self.last[key]])
        return out
