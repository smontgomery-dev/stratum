"""Read and change the configuration of a firewall, through its own API.

Runs at whoever polls the firewall: the central worker, or the site connector, which gets
this file with its updates. firewall_config.py on the server plans a change; this module
checks every value again, reads the item, sends the change, reads it back and puts the old
settings back when the result is not what was asked for or the site lost the server.

Every vendor is one adapter with the same items, so the page, the review and the safety
checks are shared. "place" is the part of the firewall an item belongs to (a VDOM):

- address: {place, name, kind: subnet|range|fqdn|other, value, comment}
- service: {place, name, tcp, udp, comment, other}
- rule: {place, id, name, enabled, action, from, to, source, target, service, schedule,
  nat, log, comment, above, limited}. above is the ID of the rule that follows, 0 for the
  last one. limited: it has settings Stratum does not show, so only its name, state,
  comment and position can be changed.

FortiGate references (checked 2026-12-24): FortiOS cmdb firewall/policy, address, addrgrp,
vip, vipgrp, firewall.service/custom and group, firewall.schedule/recurring, onetime and
group, system/interface, zone and sdwan/zone. Create is POST, change is PUT with the
fields that differ, remove is DELETE, and the order of policies is
PUT policy/<id>?action=move&before=<id> or after=<id>. FortiOS has no undo of its own for
a change that was committed.
"""

import asyncio
import contextlib
import ipaddress
import re
from urllib.parse import quote

import drivers

FIREWALL = "(Firewall)"  # port_jobs.port of these jobs. No port has this name.
TOPICS = {"fortigate": ("rules", "addresses", "services")}
MEMBERS = 200
ROWS = 5000
# FortiOS refuses < > ( ) # ' " in names. Stratum also leaves out control characters.
NAME = re.compile(r"[^\x00-\x1f\x7f<>()#'\"\\]{1,79}")
# A name the firewall already has may hold parentheses, which older releases allowed.
KNOWN = re.compile(r"[^\x00-\x1f\x7f]{1,128}")
COMMENT = re.compile(r"[^\x00-\x1f\x7f<>#'\"\\]{0,255}")
HOST = re.compile(r"(?:\*\.)?(?:[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z0-9-]{2,63}")  # fmt: skip
PORTS = re.compile(r"(?:\d{1,5}(?:-\d{1,5})?)(?: \d{1,5}(?:-\d{1,5})?){0,31}")
LISTS = ("from", "to", "source", "target", "service")
# What may change on a rule that has settings Stratum does not show.
FREE = ("name", "enabled", "comment", "above")
LOGS = ("all", "utm", "disable")


# ---------------------------------------------------------------- items


def key(topic, item):
    """What names an item: "" for nothing."""
    if not item:
        return ""
    return f"{item['place']}|{item['id' if topic == 'rules' else 'name']}"


def find(state, topic, wanted):
    return next((x for x in state[topic] if key(topic, x) == wanted), {})


def ports_text(text):
    """Port numbers and ranges in one form: "443 8000-8010". ValueError when wrong."""
    out = []
    for part in str(text).replace(",", " ").split():
        first, _, last = part.partition("-")
        if not first.isdecimal() or (last and not last.isdecimal()):
            raise ValueError("ports")
        a, b = int(first), int(last or first)
        if not 1 <= a <= b <= 65535:
            raise ValueError("ports")
        out.append(str(a) if a == b else f"{a}-{b}")
    if len(out) > 32:
        raise ValueError("ports")
    return " ".join(out)


def _good_address(x):
    value = x["value"]
    try:
        if x["kind"] == "subnet":
            return str(ipaddress.IPv4Network(value)) == value
        if x["kind"] == "range":
            a, b = (ipaddress.IPv4Address(v) for v in value.split("-"))
            return a <= b and f"{a}-{b}" == value
    except ValueError:
        return False
    return x["kind"] == "fqdn" and len(value) <= 255 and bool(HOST.fullmatch(value))


def _good_service(x):
    try:
        return (
            x["other"] is False
            and bool(x["tcp"] or x["udp"])
            and all(ports_text(x[k]) == x[k] for k in ("tcp", "udp"))
        )
    except ValueError:
        return False


def _good_rule(x, before):
    def names(values):
        return (
            isinstance(values, list)
            and 0 < len(values) <= MEMBERS
            and all(isinstance(v, str) and KNOWN.fullmatch(v) for v in values)
            and len(set(values)) == len(values)
        )

    if type(x["id"]) is not int or not 0 < x["id"] < 2**32 - 1:
        return False
    if type(x["above"]) is not int or not 0 <= x["above"] < 2**32 or x["above"] == x["id"]:  # fmt: skip
        return False
    if type(x["enabled"]) is not bool or type(x["nat"]) is not bool:
        return False
    if x["limited"]:
        return bool(before) and all(x[k] == before[k] for k in x if k not in FREE)
    return (
        all(names(x[k]) for k in LISTS)
        and x["action"] in ("accept", "deny")
        and x["log"] in LOGS
        and not (x["action"] == "deny" and (x["nat"] or x["log"] == "utm"))
        and isinstance(x["schedule"], str)
        and bool(KNOWN.fullmatch(x["schedule"]))
    )


SHAPES = {
    "addresses": {"place", "name", "kind", "value", "comment"},
    "services": {"place", "name", "tcp", "udp", "comment", "other"},
    "rules": {"place", "id", "name", "enabled", "action", *LISTS, "schedule", "nat", "log", "comment", "above", "limited"},
}  # fmt: skip


def valid(platform, topic, before, after):
    """Whether Stratum sends this change. The last word, whatever the server asked."""
    if topic not in TOPICS.get(platform, ()) or before == after:
        return False
    if not all(isinstance(x, dict) and (not x or set(x) == SHAPES[topic]) for x in (before, after)):  # fmt: skip
        return False
    if before and after and key(topic, before) != key(topic, after):
        return False
    if not after:
        # A rule is switched off before it goes, so a mistake shows while it is easy to fix.
        return bool(before) and not (topic == "rules" and before["enabled"])
    try:
        fixed = not before or after["name"] != before["name"]
        if fixed and not (topic == "rules" and not after["name"]):
            if not NAME.fullmatch(after["name"]):
                return False
            if topic == "rules" and len(after["name"]) > 35:
                return False
        if (not before or after["comment"] != before["comment"]) and not COMMENT.fullmatch(after["comment"]):  # fmt: skip
            return False
        if not KNOWN.fullmatch(after["place"]):
            return False
        if topic == "addresses":
            return _good_address(after)
        if topic == "services":
            return _good_service(after)
        return _good_rule(after, before)
    except (KeyError, TypeError, AttributeError):
        return False


# ---------------------------------------------------------------- FortiGate


def _refs(names):
    return [{"name": n} for n in names]


def _switch(on):
    return "enable" if on else "disable"


RULE_FIELDS = {
    "name": ("name", str),
    "enabled": ("status", _switch),
    "action": ("action", str),
    "from": ("srcintf", _refs),
    "to": ("dstintf", _refs),
    "source": ("srcaddr", _refs),
    "target": ("dstaddr", _refs),
    "service": ("service", _refs),
    "schedule": ("schedule", str),
    "nat": ("nat", _switch),
    "log": ("logtraffic", str),
    "comment": ("comments", str),
}


def fortigate_body(topic, before, after):
    """The cmdb fields of a change: all of them for a new item, else what differs."""
    if topic == "rules":
        return {
            name: turn(after[k])
            for k, (name, turn) in RULE_FIELDS.items()
            if not before or before[k] != after[k]
        }
    out = {}
    if topic == "addresses":
        if not before or (before["kind"], before["value"]) != (after["kind"], after["value"]):  # fmt: skip
            if after["kind"] == "subnet":
                net = ipaddress.IPv4Network(after["value"])
                out = {
                    "type": "ipmask",
                    "subnet": f"{net.network_address} {net.netmask}",
                }
            elif after["kind"] == "range":
                first, last = after["value"].split("-")
                out = {"type": "iprange", "start-ip": first, "end-ip": last}
            else:
                out = {"type": "fqdn", "fqdn": after["value"]}
    else:
        if not before:
            out["protocol"] = "TCP/UDP/SCTP"
        for k in ("tcp", "udp"):
            if not before or before[k] != after[k]:
                out[f"{k}-portrange"] = after[k]
    if after["comment"] if not before else before["comment"] != after["comment"]:
        out["comment"] = after["comment"]
    return out


PATHS = {
    "rules": "cmdb/firewall/policy",
    "addresses": "cmdb/firewall/address",
    "services": "cmdb/firewall.service/custom",
}


def lines(platform, topic, before, after, places=1):
    """The change as the firewall's own command line has it, for the review."""

    def said(value):
        if isinstance(value, list):
            return " ".join(f'"{v["name"]}"' for v in value)
        text = str(value)
        return (
            text if re.fullmatch(r"[\w./: -]+", text) and topic != "x" else f'"{text}"'
        )

    head = {
        "rules": "config firewall policy",
        "addresses": "config firewall address",
        "services": "config firewall service custom",
    }[topic]
    item = after or before
    name = str(item["id"]) if topic == "rules" else f'"{item["name"]}"'
    out = [head]
    if not after:
        out.append(f"    delete {name}")
    else:
        body = fortigate_body(topic, before, after)
        quoted = ("name", "comment", "comments", "fqdn", "schedule")
        if body:
            out.append(f"    edit {name}")
            for k, v in body.items():
                if v == "":
                    out.append(f"        unset {k}")
                else:
                    out.append(f"        set {k} " + (f'"{v}"' if k in quoted else said(v)))  # fmt: skip
            out.append("    next")
        if topic == "rules" and after["above"] and after["above"] != before.get("above", 0):  # fmt: skip
            out.append(f"    move {name} before {after['above']}")
        elif topic == "rules" and before and before["above"] and not after["above"]:
            out.append(f"    move {name} to the end")
    out.append("end")
    if places > 1:
        out = ["config vdom", f'edit "{item["place"]}"', *out, "end"]
    return out


MORE = {
    "groups": "cmdb/firewall/addrgrp",
    "vips": "cmdb/firewall/vip",
    "vipgroups": "cmdb/firewall/vipgrp",
    "bundles": "cmdb/firewall.service/group",
    "interface": "cmdb/system/interface",
    "zone": "cmdb/system/zone",
    "wan": "cmdb/system/sdwan/zone",
    "always": "cmdb/firewall.schedule/recurring",
    "once": "cmdb/firewall.schedule/onetime",
    "schedules": "cmdb/firewall.schedule/group",
}


class FortiGate(drivers._Undo):
    """One item of a FortiGate, as drivers._port_guarded reads and writes it."""

    text = staticmethod(lambda v, n=128: drivers.FortiFabric.text(v, n) or "")

    def __init__(self, api, job):
        self.api, self.topic = api, job.get("topic")
        self.before, self.wanted = job.get("before") or {}, job.get("after") or {}
        self.state: dict = {}
        self.rows: dict = {}
        self.first: dict = {}  # The item as the firewall had it, for putting it back.
        self.seen = False

    def follow(self, earlier):
        self.first, self.seen = earlier.first, earlier.seen

    async def confirm(self):
        """Nothing to confirm: FortiOS holds no undo."""

    # ---- reading

    def place(self, row):
        return self.text(row.get("_vdom"), 64) or "root"

    def names(self, value):
        out = []
        for item in value if isinstance(value, list) else []:
            name = self.text(item.get("name")) if isinstance(item, dict) else ""
            if name and name not in out:
                out.append(name)
        return out

    async def load(self):
        rules = await self.api.rows(PATHS["rules"])
        if rules is None:
            raise drivers.PortProblem("refused" if self.api.denied else "unreadable")
        tables = {
            **{k: PATHS[k] for k in ("addresses", "services")},
            **MORE,
        }
        found = await asyncio.gather(*(self.api.rows(p) for p in tables.values()))
        rows = dict(zip(tables, found, strict=True))
        if rows["addresses"] is None or rows["services"] is None:
            raise drivers.PortProblem("refused" if self.api.denied else "unreadable")
        if len(rules) > ROWS or any(len(r or ()) > ROWS for r in rows.values()):
            # A list that is cut could hide a rule a change has to respect.
            raise drivers.PortProblem("unsupported")
        self.rows = {**rows, "rules": rules}
        self.state = self.read_state()

    def read_state(self):
        def named(*tables):
            return [
                [self.place(r), n]
                for t in tables
                for r in self.rows[t] or []
                if (n := self.text(r.get("name")))
            ]

        rules = [x for x in (self.rule(r) for r in self.rows["rules"]) if x]
        after: dict = {}
        for rule in reversed(rules):
            rule["above"] = after.get(rule["place"], 0)
            after[rule["place"]] = rule["id"]
        inside = {
            (self.place(r), n)
            for r in self.rows["zone"] or []
            for m in [r.get("interface")]
            for n in [
                self.text(i.get("interface-name") or i.get("name"))
                for i in (m if isinstance(m, list) else [])
                if isinstance(i, dict)
            ]
        }
        links = [x for x in named("interface") if tuple(x) not in inside]
        return {
            "rules": rules,
            "addresses": [x for x in map(self.address, self.rows["addresses"]) if x],
            "services": [x for x in map(self.service, self.rows["services"]) if x],
            # What a rule can name besides its own objects.
            "links": links + named("zone", "wan"),
            "groups": named("groups"),
            "published": named("vips", "vipgroups"),
            "bundles": named("bundles"),
            "schedules": named("always", "once", "schedules"),
        }

    def address(self, row):
        name = self.text(row.get("name"))
        if not name:
            return None
        kind, value = "other", self.text(row.get("type"), 40)
        try:
            if value == "ipmask":
                net = "/".join(str(row.get("subnet")).split())
                kind, value = "subnet", str(ipaddress.IPv4Network(net, strict=False))
            elif value == "iprange":
                first, last = (
                    ipaddress.IPv4Address(str(row.get(k)))
                    for k in ("start-ip", "end-ip")
                )
                kind, value = "range", f"{first}-{last}"
            elif value == "fqdn" and HOST.fullmatch(str(row.get("fqdn"))):
                kind, value = "fqdn", str(row["fqdn"])
        except ValueError:
            pass
        return {
            "place": self.place(row),
            "name": name,
            "kind": kind,
            "value": value,
            "comment": self.text(row.get("comment"), 255),
        }

    def service(self, row):
        name = self.text(row.get("name"))
        if not name:
            return None
        ports, other = {}, False
        for k in ("tcp", "udp"):
            try:
                ports[k] = ports_text(row.get(f"{k}-portrange") or "")
            except ValueError:  # With source ports ("443:1024-65535").
                ports[k], other = "", True
        if (
            row.get("protocol") not in ("TCP/UDP/SCTP", "TCP/UDP/UDP-Lite/SCTP")
            or row.get("sctp-portrange")
            or row.get("fqdn")
            or row.get("iprange") not in (None, "", "0.0.0.0", "0.0.0.0-0.0.0.0")
            or not (ports["tcp"] or ports["udp"])
        ):
            other = True
        return {
            "place": self.place(row),
            "name": name,
            **ports,
            "comment": self.text(row.get("comment"), 255),
            "other": other,
        }

    def rule(self, row):
        number = drivers.FortiFabric.whole(row.get("policyid"), 1, 2**32)
        if number is None:
            return None
        # Whatever else narrows or steers the rule: IPv6, users, internet services,
        # negated lists, tunnels. The check is the one the clean-up page uses.
        narrow = drivers.FortiRules().extras(row)
        action = str(row.get("action") or "deny")
        deny = action == "deny"
        item = {
            "place": self.place(row),
            "id": number,
            "name": self.text(row.get("name")),
            "enabled": row.get("status") != "disable",
            "action": action if action in ("accept", "deny") else "other",
            "from": self.names(row.get("srcintf")),
            "to": self.names(row.get("dstintf")),
            "source": self.names(row.get("srcaddr")),
            "target": self.names(row.get("dstaddr")),
            "service": self.names(row.get("service")),
            "schedule": self.text(row.get("schedule")),
            "nat": row.get("nat") == "enable" and not deny,
            "log": self.logged(row, deny),
            "comment": self.text(row.get("comments"), 255),
            "above": 0,
        }
        item["limited"] = bool(
            narrow
            or item["action"] == "other"
            or not all(item[k] and len(item[k]) <= MEMBERS for k in LISTS)
            or not item["schedule"]
            or any(
                v == "enable"
                for k, v in row.items()
                if k.endswith("-negate") or k.startswith(("internet-service", "network-service")) or k in ("ippool", "learning-mode")
            )
            or any(
                row.get(k)
                for k in ("srcaddr6", "dstaddr6", "poolname", "poolname6", "vpntunnel", *drivers.FortiRules.WHO)
            )
        )  # fmt: skip
        return item

    @staticmethod
    def logged(row, deny):
        value = row.get("logtraffic")
        if deny:
            return "all" if value == "all" else "disable"
        return value if value in LOGS else "utm"

    def raw(self, item):
        wanted = key(self.topic, item)
        for row in self.rows[self.topic] or []:
            name = row.get("policyid") if self.topic == "rules" else self.text(row.get("name"))  # fmt: skip
            if f"{self.place(row)}|{name}" == wanted:
                return row
        return {}

    async def read(self):
        await self.load()
        item = self.before or self.wanted
        if not self.seen:
            self.first, self.seen = self.raw(item), True
        return find(self.state, self.topic, key(self.topic, item))

    # ---- changing

    def path(self, item):
        name = item["id"] if self.topic == "rules" else item["name"]
        return f"{PATHS[self.topic]}/{quote(str(name), safe='')}"

    async def send(self, method, path, place, body=None, **params):
        r = await self.api.client.request(
            method,
            "/api/v2/" + path,
            params={"vdom": place, **params},
            json=body,
            timeout=30,
        )
        if r.status_code in (401, 403):
            raise drivers.PortProblem("refused")
        try:
            good = r.status_code == 200 and r.json().get("status") == "success"
        except (ValueError, AttributeError):
            good = False
        if not good:
            raise drivers.PortProblem("rejected")

    async def move(self, item, above):
        """Put a rule right above another one, or at the end."""
        if above:
            where = {"before": above}
        else:
            last = next(
                (
                    x["id"]
                    for x in reversed(self.state["rules"])
                    if x["place"] == item["place"] and x["id"] != item["id"]
                ),
                None,
            )
            if last is None:
                return
            where = {"after": last}
        await self.send("PUT", self.path(item), item["place"], action="move", **where)

    async def apply(self, before, after):
        place = (after or before)["place"]
        if not after:
            return await self.send("DELETE", self.path(before), place)
        body = fortigate_body(self.topic, before, after)
        if not before:
            if self.topic != "rules":
                return await self.send("POST", PATHS[self.topic], place, {"name": after["name"], **body})  # fmt: skip
            # Switched off until it is in its place, so it never applies elsewhere.
            await self.send("POST", PATHS["rules"], place, {"policyid": after["id"], **body, "status": "disable"})  # fmt: skip
            if after["above"]:
                await self.move(after, after["above"])
            if after["enabled"]:
                await self.send("PUT", self.path(after), place, {"status": "enable"})
            return None
        if self.topic == "rules" and before["above"] != after["above"]:
            await self.move(after, after["above"])
        if body:
            await self.send("PUT", self.path(after), place, body)
        return None

    async def restore(self, before, after):
        """after is what the firewall holds now. The old values come from its own answer."""
        item = before or self.wanted
        place = item["place"]
        if not before:
            if after:
                await self.send("DELETE", self.path(after), place)
            return
        keep = {k: v for k, v in self.first.items() if k not in ("_vdom", "q_origin_key")}  # fmt: skip
        if not after:
            await self.send("POST", PATHS[self.topic], place, keep)
        else:
            body = {k: keep[k] for k in fortigate_body(self.topic, after, before) if k in keep}  # fmt: skip
            if body:
                await self.send("PUT", self.path(before), place, body)
        if self.topic == "rules" and (after or {}).get("above") != before["above"]:
            await self.move(before, before["above"])


# ---------------------------------------------------------------- one job


@contextlib.asynccontextmanager
async def _adapter(platform, address, account, job, transport):
    token, port, pin = drivers.api_login(*account)
    if not token:
        raise drivers.PortProblem("refused")
    async with drivers.FortiApi(address, token, port, pin, transport, 15) as api:
        yield FortiGate(api, job)


async def run_job(platform, address, account, job, transport=None, alive=None):
    """Read a firewall, or change one item of it.

    job: {"op": "read"|"apply", "topic", "before", "after", "undo"}. Returns the shape of
    drivers.port_job with every item under "settings", and never raises."""
    before, after = job.get("before"), job.get("after")
    last: list = []

    @contextlib.asynccontextmanager
    async def connect():
        async with _adapter(platform, address, account, job, transport) as at:
            last.append(at)
            yield at

    def finish(result):
        state = next((x.state for x in reversed(last) if x.state), None)
        if result["code"] in ("unconfirmed", "refused", "unreachable"):
            state = None  # Read before the change, or not at all.
        return {**result, "config": None, "settings": state}

    if platform not in TOPICS:
        return finish({"code": "unsupported"})
    if not drivers.permitted(address):
        return finish({"code": "outside"})
    if job.get("op") == "apply":
        topic = job.get("topic")
        if not valid(platform, topic, before, after):
            return finish({"code": "unsupported"})
        # FortiOS holds no undo, so this side keeps the old settings and puts them back
        # when the server cannot be reached any more (alive, at a connector site).
        return finish(
            await drivers._port_guarded(
                platform,
                connect,
                {**job, "undo": "skip"},
                before,
                after,
                alive,
                valid=lambda p, b, a: valid(p, topic, b, a),
                whole=False,
            )
        )
    try:
        async with asyncio.timeout(drivers.PORT_TIMEOUT), connect() as at:
            await at.load()
            return finish({"code": "read"})
    except Exception as exc:  # noqa: BLE001 - outcome codes only, no device replies
        return finish({"code": drivers._port_failure(exc)})
