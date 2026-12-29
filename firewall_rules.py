"""Firewall rule cleanup (Security › Firewall rules): which FortiGate policies to tidy.

drivers.FortiRules reads the policies, the objects they name and their usage counters
beside a poll. This module compares them and keeps when each was last used. It finds

- unused rules: nothing matched them for the chosen time,
- hidden rules: one earlier rule already matches everything they match,
- rules that are too open, first those that let the internet in,
- rules that are switched off.

It only reports. Nothing here changes a firewall: the page gives the commands.

Two principles keep a finding honest. What Stratum cannot express as addresses or ports
(a country, a domain name, a cloud list) is compared by name only, so a rule is called
hidden when that is certain and otherwise not at all. And a FortiGate without a disk,
such as the 60F, forgets its counters at every restart, so "unused" counts from what
Stratum saw itself.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re

from fastapi import HTTPException
from pydantic import BaseModel, Field

import db
from db import now, run

DAY = 86400
VERSION = 1  # Raise it when the comparison changes, so stored findings are redone.
PERIODS = (30, 60, 90, 180, 365)
KINDS = ("hidden", "open", "unused", "disabled")
RANK = {"high": 0, "medium": 1, "low": 2}
STALE = 4 * 3600  # Policies are read every half hour.
# Without the counters for longer than this, a restart in between may have lost a use.
GAP = DAY
CLOCK = 3600  # How far the clock of a firewall may be off.
FULL = {4: (0, 2**32 - 1), 6: (0, 2**128 - 1)}
PORTS = (1, 65535)
NUMBERS = {"tcp": 6, "udp": 17, "sctp": 132, "icmp": 1, "icmp6": 58}
# Ports nobody should offer to the whole internet, and what they are.
RISKY = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    135: "Windows RPC",
    139: "Windows file sharing",
    445: "Windows file sharing",
    1433: "SQL Server",
    1521: "Oracle",
    2375: "Docker",
    3306: "MySQL",
    3389: "Remote Desktop",
    5432: "PostgreSQL",
    5900: "VNC",
    5985: "Windows remote management",
    5986: "Windows remote management",
    6379: "Redis",
    9200: "Elasticsearch",
    27017: "MongoDB",
}
# How a rule is used is not part of what it matches.
COUNTERS = ("hits", "bytes", "sessions", "first_used", "last_used")
WORDS = ("name", "comment", "log", "enabled")


# ------------------------------------------------------------------ sets of values


def merged(spans):
    """Spans in order, with overlapping and adjacent ones joined."""
    out: list = []
    for low, high in sorted(spans):
        if out and low <= out[-1][1] + 1:
            out[-1] = (out[-1][0], max(out[-1][1], high))
        else:
            out.append((low, high))
    return out


def inside(small, big):
    """Whether every span of small lies in one of big. Both are merged."""
    at = 0
    for low, high in small:
        while at < len(big) and big[at][1] < low:
            at += 1
        if at == len(big) or low < big[at][0] or high > big[at][1]:
            return False
    return True


class Reach:
    """Addresses as numbers, plus the names of objects that are not plain addresses."""

    def __init__(self, family):
        self.family = family
        self.spans: list = []
        self.names: set = set()
        self.vips: list = []

    def close(self):
        self.spans = merged(self.spans)
        self.full = self.spans == [FULL[self.family]]
        return self

    def within(self, other):
        """Whether other matches all of this. "all" does not match a virtual IP."""
        named = self.names if not other.full else set()
        return (
            inside(self.spans, other.spans)
            and named <= other.names
            and {v["name"] for v in self.vips} <= {v["name"] for v in other.vips}
        )

    @property
    def empty(self):
        return not (self.spans or self.names or self.vips)


class Offer:
    """Ports and protocols, plus the names of services that are more than that."""

    def __init__(self):
        self.spans: dict = {}
        self.names: set = set()

    def close(self):
        self.spans = {k: merged(v) for k, v in self.spans.items()}
        self.full = self.spans.get("ip") == [(0, 255)]
        return self

    def within(self, other):
        if other.full:
            return True
        if not self.names <= other.names:
            return False
        for kind, spans in self.spans.items():
            number = NUMBERS.get(kind)
            whole = number is not None and inside(
                [(number, number)], other.spans.get("ip", [])
            )
            if not whole and not inside(spans, other.spans.get(kind, [])):
                return False
        return True


class Rules:
    """The policies of one firewall with their objects looked up."""

    def __init__(self, data, wan=()):
        self.objects = {(o["vdom"], o["family"], o["name"]): o for o in data["objects"]}
        self.services = {(s["vdom"], s["name"]): s for s in data["services"]}
        self.wan = {(v, n) for v, n in data["wan"]}
        self.any_wan = set(wan)  # From the poll, which knows no VDOM.
        self.policy_mode = set(data["policy_mode"])
        self.kept: dict = {}
        self.ends: dict = {}

    def leaves(self, vdom, names, look):
        """The objects behind names, through every group. (name, None) is unknown."""
        todo, seen = [(n, look(vdom, n)) for n in names], set()
        while todo:
            name, item = todo.pop()
            if name in seen:
                continue
            seen.add(name)
            if item and item["kind"] == "group":
                todo += [(n, look(vdom, n)) for n in item["members"]]
            else:
                yield name, item

    def end(self, rule, key):
        """The addresses of one end of a rule, looked up once."""
        at = (id(rule), key)
        if at not in self.ends:
            family = 6 if key.endswith("6") else 4
            self.ends[at] = self.reach(rule["vdom"], family, rule[key])
        return self.ends[at]

    def reach(self, vdom, family, names):
        key = (vdom, family, tuple(names))
        if key not in self.kept:
            out = Reach(family)
            for name, item in self.leaves(
                vdom, names, lambda v, n: self.objects.get((v, family, n))
            ):
                if item and item["kind"] == "range":
                    out.spans.append(
                        (
                            int(ipaddress.ip_address(item["first"])),
                            int(ipaddress.ip_address(item["last"])),
                        )
                    )
                elif item and item["kind"] == "vip":
                    out.vips.append(item)
                elif not item and name == "all":
                    out.spans.append(FULL[family])
                else:
                    out.names.add(name)
            self.kept[key] = out.close()
        return self.kept[key]

    def offer(self, vdom, names):
        key = (vdom, tuple(names))
        if key not in self.kept:
            out = Offer()
            for name, item in self.leaves(
                vdom, names, lambda v, n: self.services.get((v, n))
            ):
                if item and item["kind"] == "ports":
                    for kind, low, high in item["spans"]:
                        out.spans.setdefault(kind, []).append((low, high))
                elif not item and name == "ALL":
                    out.spans["ip"] = [(0, 255)]
                else:
                    out.names.add(name)
            self.kept[key] = out.close()
        return self.kept[key]

    def leads_out(self, rule, name):
        return (
            (rule["vdom"], name) in self.wan
            or name in self.any_wan
            or bool(re.fullmatch(r"wan\d*|virtual-wan-link", name))
        )

    # ---- one rule behind another

    def covers(self, a, b):
        """Whether rule a, which comes first, matches everything b matches."""
        # Most pairs differ here, and it takes no further lookups.
        if (
            b["src"]
            and self.side(b, "dst")
            and not (a["isdb_src"] or b["isdb_src"] or a["negated"] or b["negated"])
            and not self.end(b, "src").within(self.end(a, "src"))
        ):
            return False
        for key in ("srcintf", "dstintf"):
            if "any" not in a[key] and not set(b[key]) <= set(a[key]):
                return False
        if a["schedule"] not in ("always", b["schedule"]):
            return False
        # Somebody who is not signed in falls through a rule that asks for a user.
        if a["who"] and not (b["who"] and set(b["who"]) <= set(a["who"])):
            return False
        if any(b["extras"].get(k) != v for k, v in a["extras"].items()):
            return False
        active = [
            s for s in ("", "6") if self.side(b, "src" + s) and self.side(b, "dst" + s)
        ]
        if not active:
            return False
        for suffix in active:
            if not self.side(a, "src" + suffix) or not self.side(a, "dst" + suffix):
                return False
            for end in ("src", "dst"):
                if not self.wider(a, b, end + suffix):
                    return False
        return self.serves(a, b)

    @staticmethod
    def side(rule, key):
        """The names that fill one end of a rule: internet services or addresses."""
        return rule["isdb_" + key] or rule[key]

    def wider(self, a, b, key):
        cloud = "isdb_" + key
        if a[cloud]:
            return (
                set(b[cloud]) <= set(a[cloud])
                and bool(b[cloud])
                and cloud not in a["negated"] + b["negated"]
            ) or self.equal(a, b, cloud)
        mine = self.end(a, key)
        if key in a["negated"]:
            return not b[cloud] and self.equal(a, b, key)
        if mine.full:
            return bool(b[cloud]) or not self.end(b, key).vips
        if b[cloud] or key in b["negated"]:
            return False
        return self.end(b, key).within(mine)

    @staticmethod
    def equal(a, b, key):
        return (
            bool(a[key])
            and set(a[key]) == set(b[key])
            and (key in a["negated"]) == (key in b["negated"])
        )

    def serves(self, a, b):
        """The same for ports. An internet service brings its own."""
        clouds = [k for k in ("isdb_dst", "isdb_dst6") if a[k] or b[k]]
        if all(a[k] for k in clouds) and clouds:
            return True  # Compared as a destination already.
        mine = self.offer(a["vdom"], a["service"])
        if "service" in a["negated"]:
            return not clouds and self.equal(a, b, "service")
        if mine.full:
            return True
        if clouds or "service" in b["negated"]:
            return False
        return self.offer(b["vdom"], b["service"]).within(mine)

    def hidden(self, rules):
        """rule key -> the first earlier rule that matches everything it matches."""
        out: dict = {}
        before: dict = {}
        for b in rules:
            if not b["enabled"] or b["vdom"] in self.policy_mode:
                continue
            fit = b["action"] in ("accept", "deny") and b["whole"]
            earlier = before.setdefault(b["vdom"], [])
            if fit:
                for a in earlier:
                    if self.covers(a, b):
                        out[key_of(b)] = {
                            "kind": "hidden",
                            # A block that does not block is worse than a spare rule.
                            "severity": "high"
                            if a["action"] == "accept" and b["action"] == "deny"
                            else "medium",
                            "by": key_of(a),
                            "same": a["action"] == b["action"],
                            "pair": digest([matching(a), matching(b)]),
                        }
                        break
                else:
                    # A rule that is hidden itself hides nothing its cover does not.
                    earlier.append(b)
        return out

    # ---- rules that are too open

    def everything(self, rule, key):
        """Whether one end of a rule is every address of its family."""
        if rule["isdb_" + key] or not rule[key]:
            return False
        # Everything except a few addresses is as good as everything.
        family = 6 if key.endswith("6") else 4
        return (
            key in rule["negated"] or self.reach(rule["vdom"], family, rule[key]).full
        )

    def opened(self, rule, families):
        """(whether every port is open, the risky ones that are).

        A virtual IP that forwards one port only opens that port, whatever the
        service says."""
        offer = self.offer(rule["vdom"], rule["service"])
        everything = offer.full or "service" in rule["negated"]
        whole = everything or any(
            inside([PORTS], offer.spans.get(k, [])) for k in ("tcp", "udp")
        )
        spans = [PORTS] if everything else offer.spans.get("tcp", [])
        targets = [
            self.reach(rule["vdom"], 6 if s else 4, rule["dst" + s]) for s in families
        ]
        vips = [v for r in targets for v in r.vips]
        if vips and not any(r.spans or r.names for r in targets):
            forwards = [v["ports"] for v in vips]
            if None not in forwards:
                whole = False
                inner = [
                    tuple(map(int, f[4:].split("-")))
                    for f in forwards
                    if f.startswith("tcp:")
                ]
                spans = [
                    (max(a, c), min(b, d))
                    for a, b in spans
                    for c, d in inner
                    if max(a, c) <= min(b, d)
                ]
        found = [p for p in RISKY if any(a <= p <= b for a, b in spans)]
        # Access lists on the virtual IP itself: somebody chose who may come in.
        limited = bool(vips) and all(v["type"] == "filtered" for v in vips)
        return whole, found, limited

    def open(self, rule):
        """The finding for a rule that lets too much through, or None."""
        if (
            rule["action"] != "accept"
            or not rule["enabled"]
            or rule["vdom"] in self.policy_mode
            or rule["who"]
            or any(k.startswith("ztna") for k in rule["extras"])
        ):
            return None
        families = [
            s
            for s in ("", "6")
            if self.side(rule, "dst" + s) and self.everything(rule, "src" + s)
        ]
        if not families:
            return None
        inbound = "any" in rule["srcintf"] or any(
            self.leads_out(rule, n) for n in rule["srcintf"]
        )
        outbound = bool(rule["dstintf"]) and all(
            self.leads_out(rule, n) for n in rule["dstintf"]
        )
        anywhere = any(self.everything(rule, "dst" + s) for s in families)
        whole, risky, limited = self.opened(rule, families)
        found = {"kind": "open", "ports": []}
        if inbound and not outbound:
            if limited:
                return None
            if whole:
                return {**found, "severity": "high", "why": "internet_all"}
            if risky:
                names = list(dict.fromkeys(f"{RISKY[p]} ({p})" for p in risky))[:6]
                return {
                    **found,
                    "severity": "high",
                    "why": "internet_risky",
                    "ports": names,
                }
            if anywhere:
                return {**found, "severity": "medium", "why": "internet_anywhere"}
            return None
        if not whole or not anywhere:
            return None
        if outbound:
            return {**found, "severity": "low", "why": "outbound"}
        return {**found, "severity": "medium", "why": "internal"}


def key_of(rule):
    """A policy keeps its UUID when it is moved or renamed."""
    return f"{rule['vdom']}/{rule['uuid'] or rule['id']}"


def digest(value):
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()[:32]


def matching(rule):
    """The parts of a policy that decide what it matches."""
    return {k: v for k, v in rule.items() if k not in COUNTERS + WORDS}


def compare(data, wan=()):
    """The findings that need no counters: rule key -> a list."""
    book = Rules(data, wan)
    out: dict = {}
    for key, found in book.hidden(data["rules"]).items():
        out.setdefault(key, []).append(found)
    for rule in data["rules"]:
        found = book.open(rule)
        if found:
            out.setdefault(key_of(rule), []).append(found)
    return out


# ------------------------------------------------------------------ keeping them


def sync(c, device: dict, report: dict, result: dict, t: int):
    """Record what one poll read. An answer without policies changes only the state."""
    uid = device["id"]
    old = (
        run(c, "SELECT * FROM firewall_rules WHERE device=:d", d=uid).mappings().first()
    )
    fields = {"state": report["state"], "checked": t}
    if report["rules"] is not None:
        wan = sorted(w["name"] for w in result.get("wan") or [] if w.get("name"))
        static = {
            "rules": [
                {k: v for k, v in r.items() if k not in COUNTERS}
                for r in report["rules"]
            ],
            **{k: report[k] for k in ("objects", "services", "wan", "policy_mode")},
            "zones": report.get("zones"),
        }
        mark = digest([VERSION, wan, static])
        fields["stamp"] = t
        if not old or old["digest"] != mark:
            fields.update(
                digest=mark,
                rules=json.dumps({**static, "complete": report["complete"]}),
                findings=json.dumps(_dated(compare(static, wan), old, t)),
            )
        if report["counted"]:
            fields["counted"] = t
        _use(c, uid, report, old, result.get("uptime_seconds"), t)
    if old:
        sets = ",".join(f"{k}=:{k}" for k in fields)
        run(c, f"UPDATE firewall_rules SET {sets} WHERE device=:device", device=uid, **fields)  # fmt: skip
    else:
        row = {"device": uid, **fields}
        run(
            c,
            f"INSERT INTO firewall_rules({','.join(row)}) VALUES({','.join(':' + k for k in row)})",
            **row,
        )


def _dated(found, old, t):
    """Since when each pair of rules is known, for telling whether the firewall itself
    disproves the finding (_judge)."""
    before = {
        (key, item["pair"]): item["since"]
        for key, items in json.loads((old or {}).get("findings") or "{}").items()
        for item in items
        if item["kind"] == "hidden"
    }
    for key, items in found.items():
        for item in items:
            if item["kind"] == "hidden":
                item["since"] = before.get((key, item["pair"]), t)
    return found


def _use(c, uid, report, old, uptime, t):
    """When each policy was last used, across restarts of the firewall."""
    known = {
        r["rule"]: dict(r)
        for r in run(
            c, "SELECT * FROM firewall_rule_use WHERE device=:d", d=uid
        ).mappings()
    }
    last = old["counted"] if old else None
    # Counters fell, or the firewall restarted, while nobody looked for a long time.
    restarted = (uptime is not None and last and t - uptime > last) or any(
        r["hits"] is not None
        and (known.get(key_of(r)) or {}).get("hits") is not None
        and r["hits"] < known[key_of(r)]["hits"]
        for r in report["rules"]
    )
    blind = bool(last and t - last > GAP and restarted)
    present = set()
    for rule in report["rules"]:
        key = key_of(rule)
        if key in present:
            continue
        present.add(key)
        was = known.get(key)
        mark = digest(matching(rule))
        on = int(rule["enabled"])
        row = (
            dict(was)
            if was
            else {
                "device": uid,
                "rule": key,
                "digest": mark,
                "enabled": on,
                # Its last use proves that the rule was there. Nothing else does.
                "since": min(rule["last_used"] or t, t) if report["counted"] else t,
                "used": None,
                "hits": None,
                "bytes": None,
            }
        )
        if row["digest"] != mark:
            # It matches something else now, so not being used counts from here.
            row.update(digest=mark, since=t)
        if row["enabled"] != on:
            row.update(enabled=on, since=t)
        if blind:
            row["since"] = t
        if report["counted"]:
            seen = [row["used"], rule["last_used"] and min(rule["last_used"], t)]
            grew = was and any(
                rule[k] is not None and row[k] is not None and rule[k] > row[k]
                for k in ("hits", "bytes")
            )
            # Hits count new sessions only: a long one still uses the rule.
            if grew or rule["sessions"]:
                seen.append(t)
            row["used"] = max((s for s in seen if s), default=None)
            row.update(hits=rule["hits"], bytes=rule["bytes"])
        if row == was:
            continue
        if was:
            run(
                c,
                """UPDATE firewall_rule_use SET digest=:digest,enabled=:enabled,since=:since,
                used=:used,hits=:hits,bytes=:bytes
                WHERE device=:device AND rule=:rule""",
                **row,
            )
        else:
            run(
                c,
                """INSERT INTO firewall_rule_use(device,rule,digest,enabled,since,used,hits,bytes)
                VALUES(:device,:rule,:digest,:enabled,:since,:used,:hits,:bytes)""",
                **row,
            )
    if report["complete"]:
        for key in known.keys() - present:
            for table in ("firewall_rule_use", "firewall_rule_keeps"):
                run(c, f"DELETE FROM {table} WHERE device=:d AND rule=:r", d=uid, r=key)


def forget(c, uid: str):
    """Drop everything about a firewall that left the site."""
    for table in ("firewall_rules", "firewall_rule_use", "firewall_rule_keeps"):
        run(c, f"DELETE FROM {table} WHERE device=:d", d=uid)


# ------------------------------------------------------------------ the page


def _devices(c, user, site="", uid=""):
    from tenancy import require_admin

    require_admin(user)
    if user["scope"] and site and site != user["scope"]:
        raise HTTPException(403, "Site unavailable")
    return (
        run(
            c,
            """SELECT d.id,d.name,d.site,d.latest,f.state,f.checked,f.stamp,f.counted,
            f.rules,f.findings,a.config FROM devices d
            LEFT JOIN firewall_rules f ON f.device=d.id
            LEFT JOIN firewall_access a ON a.device=d.id
            WHERE d.tenant=:tenant AND d.platform='fortigate' AND (:scope='' OR d.site=:scope)
            AND (:site='' OR d.site=:site) AND (:uid='' OR d.id=:uid) ORDER BY d.site,d.name""",
            tenant=user["tenant"],
            scope=user["scope"] or "",
            site=site or "",
            uid=uid or "",
        )
        .mappings()
        .all()
    )


def _judge(rule, use, static, keeps, days, t):
    """Every finding about one rule, worst first, and what was kept."""
    found = []
    enabled = rule["enabled"]
    for item in static:
        # The firewall itself shows that something still reaches the rule.
        if item["kind"] == "hidden" and use and (use["used"] or 0) > item["since"] + CLOCK:  # fmt: skip
            continue
        found.append(dict(item))
    idle = None
    if not enabled:
        found.append(
            {
                "kind": "disabled",
                "severity": "low",
                "since": use["since"] if use else None,
            }
        )
    elif use and use["counted"]:
        # In whole days, so the page changes only when something did.
        idle = max(0, t - max(use["used"] or 0, use["since"])) // DAY * DAY
        # A hidden rule cannot be used: that says nothing more.
        if idle >= days * DAY and not any(f["kind"] == "hidden" for f in found):
            found.append(
                {
                    "kind": "unused",
                    "severity": "low" if rule["action"] == "deny" else "medium",
                    "idle": idle,
                    "used": use["used"],
                }
            )
    found.sort(key=lambda f: (RANK[f["severity"]], KINDS.index(f["kind"])))
    mark = digest(matching(rule))
    out: dict = {"findings": [], "kept": [], "idle": idle}
    for item in found:
        keep = keeps.get((key_of(rule), item["kind"]))
        if keep and keep["digest"] == mark:
            out["kept"].append(
                {**item, **{k: keep[k] for k in ("note", "actor", "stamp")}}
            )
        else:
            out["findings"].append(item)
    return out


def _commands(rule, several):
    """What switches a rule off on the FortiGate, to paste into its CLI."""
    if several and not re.fullmatch(r"[\w.-]{1,64}", rule["vdom"]):
        return None
    lines = ["config firewall policy", f"    edit {rule['id']}", "        set status disable", "    next", "end"]  # fmt: skip
    return "\n".join(
        ["config vdom", f"edit {rule['vdom']}", *lines, "end"] if several else lines
    )


def _firewall(c, d, days, t):
    """(summary, every rule) of one FortiGate."""
    data = json.loads(d["rules"]) if d["rules"] else None
    try:
        latest = json.loads(d["latest"] or "{}")
    except ValueError:
        latest = {}
    out = {
        "id": d["id"],
        "name": d["name"],
        "site": d["site"],
        "answering": latest.get("status") in ("online", "partial"),
        "state": d["state"],
        "checked": d["checked"],
        "read": d["stamp"],
        "fresh": bool(d["stamp"] and d["stamp"] > t - STALE),
        "counted": bool(d["counted"]),
        "rules": 0,
        "on": 0,
        "complete": True,
        "policy_mode": [],
        "config": bool(d["config"]),
        "watched": None,
        "waiting": 0,
    }
    if not data:
        return out, []
    use = {
        r["rule"]: dict(r)
        for r in run(
            c, "SELECT * FROM firewall_rule_use WHERE device=:d", d=d["id"]
        ).mappings()
    }
    keeps = {
        (r["rule"], r["kind"]): r
        for r in run(
            c, "SELECT * FROM firewall_rule_keeps WHERE device=:d", d=d["id"]
        ).mappings()
    }
    static = json.loads(d["findings"] or "{}")
    by_key = {key_of(r): r for r in data["rules"]}
    several = len({r["vdom"] for r in data["rules"]}) > 1
    seat: dict = {}
    rows = []
    for rule in data["rules"]:
        key = key_of(rule)
        seat[rule["vdom"]] = seat.get(rule["vdom"], 0) + 1
        mine = use.get(key)
        if mine:
            mine["counted"] = bool(d["counted"])
        judged = _judge(rule, mine, static.get(key, []), keeps, days, t)
        for item in judged["findings"] + judged["kept"]:
            by = by_key.get(item.get("by"))
            if by:
                item["by"] = {k: by[k] for k in ("id", "name", "action")}
        row = {
            "key": key,
            "device": d["id"],
            "firewall": d["name"],
            "site": d["site"],
            "vdom": rule["vdom"] if several else None,
            "place": seat[rule["vdom"]],
            **{k: rule[k] for k in ("id", "name", "comment", "enabled", "action", "schedule", "log", "negated")},
            "from": rule["srcintf"],
            "to": rule["dstintf"],
            "source": rule["isdb_src"] + rule["src"] + rule["isdb_src6"] + rule["src6"],
            "target": rule["isdb_dst"] + rule["dst"] + rule["isdb_dst6"] + rule["dst6"],
            "service": [] if rule["isdb_dst"] else rule["service"],
            "who": [w.split(":", 1)[1] for w in rule["who"]],
            "extras": sorted(rule["extras"]),
            "used": mine["used"] if mine else None,
            "since": mine["since"] if mine else None,
            "hits": mine["hits"] if mine else None,
            "bytes": mine["bytes"] if mine else None,
            "commands": _commands(rule, several) if rule["enabled"] else None,
            **judged,
        }  # fmt: skip
        rows.append(row)
    out.update(
        rules=len(rows),
        on=sum(r["enabled"] for r in rows),
        complete=data["complete"],
        policy_mode=data["policy_mode"],
        watched=min((u["since"] for u in use.values()), default=None),
        # Never used so far, and not watched long enough to say so.
        waiting=sum(
            r["enabled"]
            and r["used"] is None
            and r["idle"] is not None
            and r["idle"] < days * DAY
            for r in rows
        ),
    )
    return out, rows


def _days(days):
    if days not in PERIODS:
        raise HTTPException(422, "Choose 30, 60, 90, 180 or 365 days")
    return days


def overview(user, site="", days=90):
    """The firewalls, and every rule with something to clean up."""
    days, t = _days(days), now()
    firewalls, found = [], []
    with db.engine.connect() as c:
        for d in _devices(c, user, site):
            one, rows = _firewall(c, d, days, t)
            firewalls.append(one)
            found += [r for r in rows if r["findings"] or r["kept"]]
    found.sort(
        key=lambda r: (
            min((RANK[f["severity"]] for f in r["findings"]), default=9),
            r["site"],
            r["firewall"],
            r["vdom"] or "",
            r["place"],
        )
    )
    counts = {
        k: sum(any(f["kind"] == k for f in r["findings"]) for r in found) for k in KINDS
    }
    return {
        "firewalls": firewalls,
        "rules": found,
        "counts": {
            **counts,
            "all": sum(bool(r["findings"]) for r in found),
            "urgent": sum(
                any(f["severity"] == "high" for f in r["findings"]) for r in found
            ),
        },
        "days": days,
        "periods": PERIODS,
        "generated": t,
    }


def listing(user, uid, days=90):
    """Every rule of one firewall in its order, with when it was last used."""
    days, t = _days(days), now()
    with db.engine.connect() as c:
        rows = _devices(c, user, uid=uid) if uid else []
        if not rows:
            raise HTTPException(404, "Firewall unavailable")
        one, found = _firewall(c, rows[0], days, t)
    return {"firewall": one, "rules": found, "days": days, "generated": t}


class Keep(BaseModel):
    rule: str = Field(min_length=1, max_length=120)
    kind: str = Field(pattern="^(hidden|open|unused|disabled)$")
    keep: bool = True
    note: str = Field(default="", max_length=200)


def keep(user, uid, data: Keep):
    """Stop showing a finding, until what the rule matches changes, or show it again."""
    from tenancy import audit

    with db.engine.begin() as c:
        rows = _devices(c, user, uid=uid) if uid else []
        rules = json.loads(rows[0]["rules"] or '{"rules":[]}')["rules"] if rows else []
        rule = next((r for r in rules if key_of(r) == data.rule), None)
        if not rule:
            raise HTTPException(404, "That rule is gone")
        run(
            c,
            "DELETE FROM firewall_rule_keeps WHERE device=:d AND rule=:r AND kind=:k",
            d=uid,
            r=data.rule,
            k=data.kind,
        )
        if data.keep:
            note = "".join(ch for ch in data.note if ch.isprintable()).strip()
            run(
                c,
                """INSERT INTO firewall_rule_keeps(device,rule,kind,digest,note,actor,stamp)
                VALUES(:d,:r,:k,:g,:n,:a,:t)""",
                d=uid,
                r=data.rule,
                k=data.kind,
                g=digest(matching(rule)),
                n=note or None,
                a=user["name"],
                t=now(),
            )
        audit(
            c,
            user,
            "keep firewall rule" if data.keep else "review firewall rule again",
            f"{rows[0]['name']} · {rule['name'] or 'Rule'} ({rule['id']}) · {data.kind}",
            rows[0]["site"],
        )
    return True
