"""Site documentation: one PDF that describes a site as Stratum knows it now.

The document is made to be handed to somebody outside Stratum, so it is built from a short
list of named fields and never from whole records: the devices, the cables between them,
the VLANs, the IP ranges and the ports. Three things keep secrets out:

- Nothing that holds one is a source: no sign-ins, no SNMP settings, no configuration text.
  Of a backup only VLAN names and the VLAN settings of ports are read.
- Text that people typed (names, port descriptions) goes through ``Cleaner``. What reads
  like a password, or contains one that Stratum itself keeps for this organization, is
  replaced as a whole by ``LEFT_OUT``.
- Notes and the names of clients are left out, and the document says so.

``gather`` collects, ``documentation_layout.py`` draws. The file is made when it is asked
for and is not kept. No device is contacted.
"""

from __future__ import annotations

import json
import logging
import re
from collections import defaultdict
from datetime import datetime

from cryptography.fernet import InvalidToken
from fastapi import HTTPException

import backups
import db
import drivers
import impact
import ipam
import issues
import netsearch
import platforms
import reboots
import replacement
from db import now, run
from tenancy import audit, require_admin

LOG = logging.getLogger(__name__)

LEFT_OUT = "[left out]"
ROLES = (  # the order of the document
    ("firewall", "Firewalls and gateways"),
    ("switch", "Switches"),
    ("controller", "Wireless controllers"),
    ("host", "Virtual hosts"),
    ("ups", "UPS units"),
)

# ------------------------------------------------------------------ secrets

# A word that is about a secret, in text a person typed. Such a text is left out whole: the
# secret can stand before the word as well as after it.
SECRET_WORD = re.compile(
    r"pass(?:word|wort|wd|phrase|code)|(?<![a-z])(?:pwd|psk|secrets?|credentials?"
    r"|api[-_ ]?key|private[-_ ]?key|(?:pre-?)?shared[-_ ]?key|wpa[23]?[-_ ]?key"
    r"|community[-_ ]?(?:string|name)|bearer)(?![a-z])"
    r"|(?<![a-z])(?:pass|pw|pin|key|token|login|logon|community|cred)\s*(?:is\b|[:=])"
    r"|(?<![a-z])(?:pass|pw|pin|community)\s+\S*\d"
    r"|snmp\S*\s+(?:ro|rw|community|string|user|key|v[123]c?)(?![a-z])"
    r"|[a-z][a-z0-9+.-]*://[^/\s@]*@"
    r"|\bENC \S|\$(?:1|5|6|8|9|14|sha512)\$",
    re.IGNORECASE,
)


def _parts(value):
    """Every text in a decrypted secret. A login is [user, password], where an SNMP
    password is up to three lines (drivers.snmp_login)."""
    if isinstance(value, dict):
        value = list(value.values())
    if isinstance(value, list):
        for item in value:
            yield from _parts(item)
    elif isinstance(value, str):
        yield from (line.strip() for line in value.split("\n"))


# The secrets of an organization that people could have written in a name as well:
# (query, whether the first text is a user name).
KEPT = (
    ("SELECT secret FROM devices WHERE tenant=:t", True),
    (
        """SELECT a.secret FROM console_access a JOIN devices d ON d.id=a.device
        WHERE d.tenant=:t""",
        True,
    ),
    (
        """SELECT a.secret FROM firewall_accounts a JOIN devices d ON d.id=a.device
        WHERE d.tenant=:t""",
        True,
    ),
    (
        """SELECT a.pending FROM firewall_accounts a JOIN devices d ON d.id=a.device
        WHERE d.tenant=:t""",
        False,
    ),
    ("SELECT pending FROM managed_logins WHERE tenant=:t", False),
    ("SELECT secret FROM snmp_credentials WHERE tenant=:t", False),
    ("SELECT pending FROM snmp_credentials WHERE tenant=:t", False),
    ("SELECT secret FROM radius_sites WHERE tenant=:t", False),
)


def kept_secrets(c, tenant):
    found: set[str] = set()
    vault = db.vault()
    for query, login in KEPT:
        for sealed in {r[0] for r in run(c, query, t=tenant) if r[0]}:
            try:
                text = vault.decrypt(sealed.encode()).decode()
            except (InvalidToken, ValueError):
                continue
            try:
                value = json.loads(text)
            except ValueError:
                value = text
            if not isinstance(value, (list, dict)):
                value = text
            if login and isinstance(value, list):
                value = value[1:]
            found.update(p for p in _parts(value) if len(p) >= 4)
    return found


class Cleaner:
    """Text typed by people, without control characters and without secrets."""

    def __init__(self, known=()):
        self.left_out = 0
        # A long secret counts anywhere in a text, a short one only as a word of its own.
        self.long = [s for s in known if len(s) >= 8]
        self.short = {s for s in known if len(s) < 8}

    def __call__(self, value, limit=160):
        if value is None or isinstance(value, (dict, list)):
            return ""
        text = " ".join(
            "".join(ch if ch.isprintable() else " " for ch in str(value)).split()
        )
        if not text or text == LEFT_OUT:
            return text
        if (
            SECRET_WORD.search(text)
            or any(s in text for s in self.long)
            or any(
                re.search(rf"(?<!\w){re.escape(s)}(?!\w)", text)
                for s in self.short
                if s in text
            )
        ):
            self.left_out += 1
            return LEFT_OUT
        return text[:limit]

    def sweep(self, value):
        """The finished data once more, with what the devices themselves reported: a model
        or a port name that holds a secret Stratum keeps is left out as well."""
        if isinstance(value, dict):
            return {k: self.sweep(v) for k, v in value.items()}
        if isinstance(value, (list, tuple)):
            return type(value)(self.sweep(v) for v in value)
        if isinstance(value, str) and any(s in value for s in self.long):
            self.left_out += 1
            return LEFT_OUT
        return value


# ------------------------------------------------------------------ devices and cables


class SiteNetwork(impact.Network):
    """The devices of one site with their last good poll, and the cables between them."""

    def __init__(self, c, tenant, site):
        self.parents: dict[str, str | None] = {}
        super().__init__(c, tenant, [site])
        self.place(impact._seen(c, self))

    def _load(self, sites):
        t = self.t
        for site in sites:
            self.sites.append(site)
            for row in (
                run(
                    self.c,
                    """SELECT id,name,site,address,platform,parent,due,latest FROM devices
                    WHERE tenant=:t AND site=:s""",
                    t=self.tenant,
                    s=site,
                )
                .mappings()
                .all()
            ):
                asked = impact.Node(row, t)
                node = asked
                if asked.offline or not asked.latest.get("ports"):
                    good = replacement.last_good(self.c, row["id"], row["latest"])
                    if isinstance(good, dict) and good is not asked.latest:
                        node = impact.Node(
                            {**row, "latest": json.dumps({**asked.latest, **good})}, t
                        )
                        node.offline = asked.offline
                self.parents[row["id"]] = row["parent"]
                self.nodes[row["id"]] = node

    def _beyond(self):
        return []  # Another site is not part of this document.


def _group(node):
    return (
        "firewall" if node.gateway else node.role if node.role != "member" else "switch"
    )


def _software(node):
    known = platforms.REGISTRY.get(node.platform)
    release = str(node.latest.get("release") or "")
    name = known.name if known else node.platform
    if not release or name.lower() in release.lower():
        return release
    return release if node.role == "member" else f"{name} {release}"


def _natural(text):
    return [
        (0, int(x), "") if x.isdecimal() else (1, 0, x)
        for x in re.split(r"(\d+)", str(text or "").lower())
        if x
    ]


def _fact(value, limit=80):
    """What a device says about itself: a model, a release, a serial number."""
    if value is None or isinstance(value, (dict, list)):
        return ""
    return " ".join(
        "".join(ch if ch.isprintable() else " " for ch in str(value)).split()
    )[:limit]


SHORT = (  # as diagram.js shortPort writes them
    (r"^ethernet", "Eth"),
    (r"^gigabitethernet", "Gi"),
    (r"^fastethernet", "Fa"),
    (r"^tengigabitethernet", "Te"),
    (r"^twogigabitethernet", "Tw"),
    (r"^fivegigabitethernet", "Fi"),
    (r"^twentyfivegig(?:e|abitethernet)", "Twe"),
    (r"^fortygigabitethernet", "Fo"),
    (r"^hundredgig(?:e|abitethernet)", "Hu"),
    (r"^port-channel", "Po"),
)


def short(port):
    text = str(port or "")
    for pattern, name in SHORT:
        text = re.sub(pattern, name, text, flags=re.IGNORECASE)
    return text


def _neighbors(net, node):
    """{port: (device or None, the name and port it gives)}. Clients are left out."""
    out: dict[str, list] = {}
    for cable in net.cables:
        for end, port, far in cable.ends():
            if end == node.id and port:
                far_port = cable.pb if end == cable.a else cable.pa
                out.setdefault(impact.port_key(port), []).append(
                    (net.nodes[far].name, far_port)
                )
    for n in node.neighbors:
        roles = {str(r).lower() for r in n.get("capabilities") or []}
        key = impact.port_key(n["port"])
        if key in out or net.peer(node, n) or roles == {"station"}:
            continue
        name = n.get("remote_name") or n.get("remote_address")
        if name:
            out[key] = [(name, n.get("remote_port"))]
    return out


def _access_points(net, clean):
    wired: dict = {}
    for d in net.nodes.values():
        for n in d.neighbors if d.role != "controller" else ():
            for key in (n.get("remote_address"), netsearch._host(n.get("remote_name"))):
                if key:
                    held = wired.setdefault(key, (d.id, n["port"]))
                    if held and held[0] != d.id:
                        wired[key] = None  # heard by two switches
    out = []
    for ctl in net.nodes.values():
        members = {
            (m.get("name"), m.get("address")): m
            for m in (ctl.latest.get("unifi") or {}).get("devices") or []
            if isinstance(m, dict)
        }
        for ap in ctl.latest.get("access_points") or []:
            if not isinstance(ap, dict):
                continue
            more = members.get((ap.get("name"), ap.get("address"))) or {}
            at = wired.get(ap.get("address")) or wired.get(
                netsearch._host(ap.get("name"))
            )
            out.append(
                {
                    "name": clean(ap.get("name")) or "Access point",
                    "model": _fact(ap.get("model") or more.get("model")),
                    "address": _fact(ap.get("address")),
                    "software": _fact(more.get("firmware") or ap.get("release")),
                    "controller": clean(ctl.name),
                    "device": at[0] if at else None,
                    "at": f"{clean(net.nodes[at[0]].name)} · {_fact(short(at[1]))}"
                    if at
                    else "",
                }
            )
    return sorted(out, key=lambda a: _natural(a["name"]))


# ------------------------------------------------------------------ VLANs and ports


def _backup(c, node):
    """(VLAN names, {port: its VLAN settings}, when) from the newest backup.

    The text of the backup goes no further than this function."""
    if node.platform not in drivers.VLAN_SETS:
        return {}, {}, None
    row = run(
        c,
        """SELECT stamp,encrypted FROM site_versions WHERE device=:i
        ORDER BY sequence_no DESC LIMIT 1""",
        i=node.id,
    ).first()
    if not row:
        return {}, {}, None
    try:
        text = backups.text_of(row.encrypted)
        ports = (
            replacement._xe_ports(text)[0]
            if node.platform == "iosxe"
            else replacement._cli_ports(node.platform, text)
        )
        names = replacement._known_vlans(node.platform, text)
    except Exception as exc:  # noqa: BLE001 - without it the last poll still counts
        LOG.warning("Backup not used for site documentation: %s", type(exc).__name__)
        return {}, {}, None
    kept = {
        name: {k: p.get(k) for k in replacement.VLAN_FIELDS}
        for name, p in ports.items()
    }
    return names, kept, row.stamp


def _vid(value):
    text = str(value)
    return int(text) if text.isdecimal() and 1 <= int(text) <= 4094 else None


def _members(text):
    try:
        return drivers.vlan_members(text)
    except ValueError:
        return set()


def _vlans_of(item, config):
    """(what the port list says, the VLANs the port names, the one it is an access port of).

    The poll is newer than the backup, so the backup only adds what a poll does not say."""
    config = config or {}
    polled = _vid(item.get("vlan"))
    trunk = (
        str(item.get("vlan") or "").lower() == "trunk" or item.get("mode") == "trunk"
    )
    if not trunk and polled is None and config.get("mode") in ("access", "trunk"):
        trunk = config["mode"] == "trunk"
        polled = None if trunk else _vid(config.get("access_vlan"))
    if trunk:
        same = config.get("mode") == "trunk"
        native = _vid(item.get("native_vlan")) or (
            _vid(config.get("native_vlan")) if same else None
        )
        tagged = item.get("tagged")
        if isinstance(tagged, list):
            allowed = drivers.vlan_text({v for v in map(_vid, tagged) if v})
        else:
            allowed = str(config.get("allowed_vlans") or "") if same else ""
        words = ["Trunk"]
        if allowed:
            words.append(f"VLANs {allowed}" if allowed != "none" else "no VLANs")
        if native:
            words.append(f"native {native}")
        used = set() if allowed in ("", "all") else _members(allowed)
        return ", ".join(words), used | ({native} if native else set()), None
    if polled is None:
        return "Routed" if config.get("mode") == "routed" else "", set(), None
    voice = _vid(config.get("voice_vlan")) if config.get("mode") == "access" else None
    return (
        f"{polled}, voice {voice}" if voice else str(polled),
        {polled, voice} - {None},
        polled,
    )


def _speed(item):
    if item.get("speed"):
        return _fact(item["speed"], 16)
    mbps = item.get("speed_mbps")
    if not isinstance(mbps, (int, float)) or mbps <= 0:
        return ""
    return f"{mbps / 1000:g}G" if mbps >= 1000 else f"{mbps:g}M"


def _ports(net, node, configs, clean, vlans):
    """The port list of one device. Neighboring ports with nothing on them are one row."""
    peers = _neighbors(net, node)
    out: list[dict] = []
    for item in (node.ports or {}).values():
        name = _fact(short(item["port"]))
        config = configs.get(drivers.port_name(node.platform, item["port"]) or "")
        text, used, access = _vlans_of(item, config)
        for vid in used:
            vlans[vid]["devices"].add(node.name)
        if access:
            vlans[access]["ports"] += 1
        far = peers.get(impact.port_key(item["port"])) or []
        up = issues.port_state(item.get("state")) == "up"
        row = {
            "port": name,
            "last": name,
            "count": 1,
            "description": clean(item.get("description"), 240),
            "vlan": text,
            "speed": _speed(item) if up else "",
            "to": ", ".join(
                f"{clean(who)} · {clean(short(port))}" if port else clean(who)
                for who, port in far
            ),
            "up": up,
        }
        before = out[-1] if out else None
        if (
            before
            and not (before["up"] or before["description"] or before["to"])
            and not (row["up"] or row["description"] or row["to"])
            and before["vlan"] == row["vlan"]
            and _stem(before["port"]) == _stem(name)
        ):
            before["last"] = name
            before["count"] += 1
            continue
        out.append(row)
    return out


def _stem(port):
    """The name without its last number: Gi1/0/5 and Gi1/0/6 are neighbors."""
    return re.sub(r"\d+$", "", port)


def _vlan_names(node, backed_up):
    """{VLAN: name} of one switch, from its poll or else its backup."""
    out = {v: n for v, n in backed_up.items() if n}
    for v in node.latest.get("vlans") or []:
        vid = _vid(v.get("id", v.get("vlan"))) if isinstance(v, dict) else _vid(v)
        if vid:
            name = v.get("name") if isinstance(v, dict) else ""
            out[vid] = str(name or out.get(vid) or "")
    # What a switch calls a VLAN that nobody named says nothing.
    return {
        v: "" if re.fullmatch(rf"(?i)vlan[-_ ]?0*{v}|default", n) else n
        for v, n in {**dict.fromkeys(backed_up, ""), **out}.items()
    }


# ------------------------------------------------------------------ IP ranges


def _ranges(user, site, clean):
    """Subnets and what DHCP hands out in them, or None when they could not be read."""
    try:
        found = ipam.overview({**user, "scope": site}, site)["subnets"]
    except Exception as exc:  # noqa: BLE001 - the document says that it is missing
        LOG.warning("IP ranges missing in site documentation: %s", type(exc).__name__)
        return None
    return [
        {
            "prefix": s["prefix"],
            "name": clean(s["name"]),
            "vlan": _vid(s["vlan"]),
            "gateway": _fact(s["gateway"]),
            "size": s["size"],
            "dhcp": [
                {
                    "range": f"{_fact(x['first_ip'])} to {_fact(x['last_ip'])}",
                    "server": clean(x["server_name"]),
                }
                for x in s["scopes"]
                if x["active"]
            ],
        }
        for s in found
    ]


# ------------------------------------------------------------------ all of it


def _site(c, user, site):
    if (user["scope"] and site != user["scope"]) or not (
        row := run(
            c,
            """SELECT s.name,s.location,s.timezone,o.name AS organization,o.display_name,
            o.timezone AS zone FROM sites s JOIN organizations o ON o.id=s.tenant
            WHERE s.tenant=:t AND s.name=:s""",
            t=user["tenant"],
            s=site,
        ).first()
    ):
        raise HTTPException(404, "Site not found")
    return row


def _zone(*names):
    return next((n for n in names if n and reboots.zone(n) is not None), "UTC")


def gather(c, user, site, timezone=""):
    row = _site(c, user, site)
    clean = Cleaner(kept_secrets(c, user["tenant"]))
    net = SiteNetwork(c, user["tenant"], site)
    nodes = sorted(net.nodes.values(), key=lambda n: _natural(n.name))
    points = _access_points(net, clean)
    vlans: dict[int, dict] = defaultdict(
        lambda: {"names": defaultdict(set), "devices": set(), "ports": 0}
    )
    devices, ports, oldest = [], [], None
    for node in nodes:
        named, configs, stamp = _backup(c, node)
        oldest = min(filter(None, (oldest, stamp)), default=None)
        for vid, name in _vlan_names(node, named).items():
            vlans[vid]["devices"].add(node.name)
            if name:
                vlans[vid]["names"][clean(name)].add(node.name)
        rows = _ports(net, node, configs, clean, vlans)
        parent = net.nodes.get(net.parents[node.id] or "")
        devices.append(
            {
                "id": node.id,
                "group": _group(node),
                "name": clean(node.name),
                "model": _fact(node.latest.get("model")),
                "address": _fact(node.address),
                "software": _fact(_software(node)),
                "serial": _fact(node.latest.get("serial")),
                "parent": clean(parent.name) if parent else "",
                "stamp": node.stamp or None,
                "offline": node.offline,
                "points": sum(p["device"] == node.id for p in points),
            }
        )
        if rows:
            ports.append(
                {"name": clean(node.name), "group": _group(node), "rows": rows}
            )
    ranges = _ranges(user, site, clean)
    for r in ranges or []:
        if r["vlan"]:
            vlans[r["vlan"]]
    data = {
        "site": clean(row.name),
        "location": clean(row.location),
        "organization": clean(row.display_name or row.organization),
        "timezone": _zone(row.timezone, row.zone, timezone),
        "created": now(),
        "devices": devices,
        "points": points,
        "cables": _cables(net, clean),
        "places": _places(c, user, site, net),
        "vlans": _vlan_rows(vlans, ranges or [], clean),
        "ranges": ranges,
        "ports": ports,
        "backup": oldest,
    }
    return {**clean.sweep(data), "left_out": clean.left_out}


def _cables(net, clean):
    out = []
    for x in net.cables:
        a, b, pa, pb = net.nodes[x.a], net.nodes[x.b], x.pa, x.pb
        if _natural(b.name) < _natural(a.name):
            a, b, pa, pb = b, a, pb, pa
        ends = [e for e in (a.port(pa), b.port(pb)) if e]
        out.append(
            {
                "a": a.id,
                "b": b.id,
                "names": (clean(a.name), clean(b.name)),
                "ports": (clean(short(pa)), clean(short(pb))),
                "speed": next((s for s in map(_speed, ends) if s), ""),
                "down": any(issues.port_state(e.get("state")) != "up" for e in ends),
            }
        )
    return sorted(out, key=lambda x: [_natural(t) for t in (*x["names"], *x["ports"])])


def _places(c, user, site, net):
    """Where an administrator put the devices in the network diagram, if all have a place."""
    text = run(
        c,
        "SELECT layout FROM site_diagrams WHERE tenant=:t AND site=:s",
        t=user["tenant"],
        s=site,
    ).scalar()
    held = json.loads(text)["nodes"] if text else {}
    if not net.nodes or not net.nodes.keys() <= held.keys():
        return None
    return {i: (held[i]["x"], held[i]["y"]) for i in net.nodes}


def _vlan_rows(vlans, ranges, clean):
    out = []
    for vid in sorted(vlans):
        v = vlans[vid]
        mine = [r for r in ranges if r["vlan"] == vid]
        if 1002 <= vid <= 1005 and not mine:
            continue  # Cisco keeps these for itself, on every switch.
        names = sorted(v["names"], key=lambda n: (-len(v["names"][n]), n))
        out.append(
            {
                "id": vid,
                "name": names[0]
                if names
                else next((r["name"] for r in mine if r["name"]), ""),
                "also": names[1:],
                "subnets": [r["prefix"] for r in mine],
                "gateways": [r["gateway"] for r in mine if r["gateway"]],
                "ports": v["ports"],
                "devices": [clean(n) for n in sorted(v["devices"], key=_natural)],
            }
        )
    return out


def make(user, site, timezone=""):
    """(file name, PDF) of the site's documentation as it stands now."""
    import documentation_layout

    require_admin(user)
    with db.engine.connect() as c:
        data = gather(c, user, site, timezone)
    content = documentation_layout.draw(data)
    with db.engine.begin() as c:
        audit(c, user, "export site documentation", site, site)
    day = datetime.fromtimestamp(data["created"], reboots.zone(data["timezone"]))
    plain = re.sub(r"[^A-Za-z0-9]+", "-", data["site"]).strip("-")[:60] or "site"
    return f"{plain}-documentation-{day:%Y-%m-%d}.pdf", content
