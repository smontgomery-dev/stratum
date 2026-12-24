"""Put a failed switch's ports back on its replacement, then check every link.

Replace on a device page (offboard.replace) points the device record at the new unit.
This module does what used to be left to the administrator:

1. At the swap, capture() reads the settings of every port and the VLANs from the last
   backup of the old unit, and the links it had up from its last good poll.
2. start() creates the missing VLANs and then sets each port, one job after another,
   through port_config: the port is read first, only what differs is sent, and it is
   read back and restored on a mismatch. The poll worker drives it, so the page can be
   closed. A switch that stops answering or refuses pauses it.
3. view() compares the new unit with the old one: is every link that was up, up again,
   at the same speed and with the same neighbor.

A backup holds no passwords and the rest of a configuration (addresses, routing, port-
channel membership, users) can cut the switch off, so that part is never sent. rest()
gives the lines for an administrator to paste.

A port that Stratum may be reaching the new switch through is held back until the
administrator includes it. Starting follows Settings › Device writes › Port changes and
the organization's approvals.
"""

import json
import re
import secrets
from typing import Any

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field

import acl
import approvals
import backups
import config_restore
import config_save
import db
import drivers
import platforms
import port_config
from config_reader import REDACTED
from db import now, run
from port_config import VLANSET
from tenancy import log, require_admin

# The new unit must have answered a poll this recently before anything is sent.
FRESH = 15 * 60
OPEN = ("ready", "asked", "running", "paused")
# Outcomes that would repeat on every other port: stop and say why.
STOP = (
    "refused",
    "unreachable",
    "unconfirmed",
    "outside",
    "off",
    "busy",
    "lost",
    "expired",
    "old",
)
VLAN_FIELDS = ("mode", "access_vlan", "voice_vlan", "native_vlan", "allowed_vlans")
LABELS = port_config.LABELS


class Start(BaseModel):
    model_config = ConfigDict(extra="forbid")
    # Old port name to new port name, for ports without a match. "" leaves one out.
    map: dict[str, str] = Field(default_factory=dict, max_length=1000)
    # Also set the ports Stratum may be reaching the switch through, last.
    links: bool = False
    reason: str = Field("", max_length=300)


# ---------------------------------------------------------------- the old unit

# Where the ports of a replacement are matched by name and can be loaded. Junos,
# OS10, SONiC and ArubaOS-Switch are only checked, as before.
MATCHED = frozenset(drivers.PORT_FEATURES) - frozenset(drivers.PORT_OTHERS)


def _aruba(name, text):
    """One interface of an AOS-CX backup, which port_parse does not read."""
    section, inside = [], False
    for raw in text.splitlines():
        head = re.match(r"interface (\S+(?: \d+)?)\s*$", raw)
        if head:
            inside = head[1].replace(" ", "") == name.replace(" ", "")
        elif inside and raw[:1].isspace():
            section.append(raw.strip())
        elif raw.strip():
            inside = False
    c = drivers.port_defaults("aoscx")
    allowed: set[int] | None = None
    switched = routed = False
    c["enabled"] = "no shutdown" in section
    for line in section:
        if line.startswith("description "):
            c["description"] = line[12:].strip().strip('"')
        elif found := re.fullmatch(r"vlan access (\d+)", line):
            switched, c["access_vlan"] = True, int(found[1])
        elif found := re.fullmatch(r"vlan trunk native (\d+)( tag)?", line):
            switched, c["mode"] = True, "other" if found[2] else "trunk"
            c["native_vlan"] = int(found[1])
        elif found := re.fullmatch(r"vlan trunk allowed (\S+)", line):
            switched = True
            if c["mode"] == "access":
                c["mode"] = "trunk"
            allowed = (allowed or set()) | drivers.vlan_members(found[1])
        elif found := re.fullmatch(r"lag (\d+)", line):
            c["channel"] = int(found[1])
        elif line == "no routing":
            switched = True
        elif line == "routing" or line.startswith(("ip address ", "vrf attach ")):
            routed = True
    if allowed is not None:
        c["allowed_vlans"] = drivers.vlan_text(allowed)
    if routed or not switched and c["channel"] is None:
        c["mode"] = "routed"
    return drivers.port_settled("aoscx", c)


def _cli_ports(platform, text):
    """Each switch port in a CLI backup with its settings."""
    out = {}
    lines = text.splitlines()
    heads = [
        m[1] for m in (re.match(r"interface (\S+(?: \d+)?)\s*$", x) for x in lines) if m
    ]
    layer3 = "no system default switchport" in lines or (
        platform == "eos" and "switchport default mode routed" in lines
    )
    shut = "system default switchport shutdown" in lines
    for head in heads:
        name = drivers.port_name(platform, head.replace(" ", ""))
        if not name:
            continue
        if platform == "aoscx":
            out[name] = _aruba(name, text)
            continue
        c = drivers.port_parse(platform, name, text)
        section = _section(head, lines)
        if layer3 and "switchport" not in section:
            c["mode"] = "routed"
        # A routed port is shut down until "no shutdown", which is then shown.
        if (
            platform == "nxos"
            and not drivers.port_channel(name)
            and (c["mode"] == "routed" or shut)
        ):
            c["enabled"] = "no shutdown" in section
        out[name] = c
    return out


def _section(head, lines):
    out, inside = [], False
    for raw in lines:
        if raw.startswith("interface "):
            inside = raw[10:].strip() == head
        elif inside and raw[:1].isspace():
            out.append(raw.strip())
        elif raw.strip():
            inside = False
    return out


def _xe_ports(text):
    """The ports of an IOS XE backup (flattened RESTCONF), and whether it keeps empty
    containers. Backups from before 2026-12-24 dropped them, and with them the mode of a
    port and plain PortFast."""
    doc = acl.unflatten(text)
    native = doc.get("Cisco-IOS-XE-native:native")
    interfaces = native.get("interface") if isinstance(native, dict) else None
    whole = " = {}" in text
    out = {}
    for kind, rows in (interfaces or {}).items():
        for row in rows if isinstance(rows, list) else [rows]:
            if not isinstance(row, dict) or "name" not in row:
                continue
            name = drivers.port_name("iosxe", f"{kind}{row['name']}")
            if not name:
                continue
            try:
                out[name] = drivers.port_from_xe(row)
            except (ValueError, TypeError, AttributeError, KeyError):
                continue
    return out, whole


def _redacted(platform, text):
    """Ports whose description looked like a secret and was not stored."""
    found = set()
    if platform == "iosxe":
        doc = acl.unflatten(text)
        names = doc.get("Cisco-IOS-XE-native:native", {})
        names = names.get("interface", {}) if isinstance(names, dict) else {}
        for m in re.finditer(
            r"(?m)^/[^/]+/interface/([^/\[]+)(?:\[(\d+)\])?/description \[redacted\]$",
            text.replace(" = " + REDACTED, " " + REDACTED),
        ):
            rows = names.get(m[1])
            row = rows[int(m[2])] if isinstance(rows, list) and m[2] else rows
            if isinstance(row, dict) and "name" in row:
                found.add(drivers.port_name(platform, f"{m[1]}{row['name']}"))
        return found
    head = ""
    for raw in text.splitlines():
        if raw.startswith("interface "):
            head = raw[10:].strip().replace(" ", "")
        elif raw.strip().startswith("description") and raw.endswith(REDACTED):
            found.add(drivers.port_name(platform, head))
    return found


def _known_vlans(platform, text):
    """{VLAN ID: name} the old unit had, as far as its backup says."""
    out: dict[int, str] = {}
    if platform == "iosxe":
        native = acl.unflatten(text).get("Cisco-IOS-XE-native:native", {})
        held = native.get("vlan") if isinstance(native, dict) else None
        for row in (held or {}).get("Cisco-IOS-XE-vlan:vlan-list") or []:
            if not isinstance(row, dict):
                continue
            try:
                members = drivers.vlan_members(row.get("id"))
            except ValueError:
                continue
            for vid in members:
                out[vid] = str(row.get("name") or "") if len(members) == 1 else ""
        return out
    ids: set[int] = set()
    for raw in text.splitlines():
        line = raw.strip()
        if found := re.fullmatch(r"vlan ([\d,-]+)", line):
            try:
                ids = drivers.vlan_members(found[1])
            except ValueError:
                ids = set()
            for vid in ids:
                out.setdefault(vid, "")
        elif found := re.fullmatch(r"interface vlan ?(\d+)", line, re.IGNORECASE):
            # Cisco Business names a VLAN here. Elsewhere this is a routed interface.
            ids = {int(found[1])} if platform == "cbs" else set()
        elif len(ids) == 1 and raw[:1].isspace() and line.startswith("name "):
            out[next(iter(ids))] = line[5:].strip().strip('"')
        elif not raw[:1].isspace():
            ids = set()
    return out


def last_good(c, uid, latest):
    """The newest poll the device answered. A failed poll carries no ports."""
    try:
        data = json.loads(latest or "{}")
    except ValueError:
        data = {}
    if data.get("ports"):
        return data
    row = run(
        c,
        """SELECT payload FROM samples WHERE device=:i AND status IN ('online','partial')
        ORDER BY stamp DESC LIMIT 1""",
        i=uid,
    ).scalar()
    try:
        return json.loads(row) if row else data
    except ValueError:
        return data


def _text(value, limit=80):
    return str(value)[:limit] if value not in (None, "") else ""


def _links(platform, data):
    """What the last good poll said about each port, by configuration name."""
    peers: dict[str, dict] = {}
    for n in data.get("neighbors") or []:
        if isinstance(n, dict) and n.get("port"):
            peers.setdefault(_name(platform, n["port"]), n)
    out = {}
    for p in data.get("ports") or []:
        if not isinstance(p, dict) or not p.get("port"):
            continue
        name = drivers.port_name(platform, p["port"])
        if platform in MATCHED:
            if not name:
                continue  # VLAN interfaces, loopbacks and tunnels.
        elif re.match(r"(?i)(vl|lo|tu|nve|irb|me|mgmt|null)", str(p["port"])):
            continue
        name = name or str(p["port"])
        peer = peers.get(name) or {}
        out[name] = {
            "up": p.get("state") == "connected",
            "speed": _text(p.get("speed"), 16),
            "neighbor": _text(
                peer.get("remote_name")
                or peer.get("remote_address")
                or p.get("neighbor")
            ),
            "roles": [str(r).lower() for r in peer.get("capabilities") or []][:12],
            "description": _text(p.get("description"), 240),
            "vlan": p.get("vlan"),
            "mode": p.get("mode"),
        }
    return out


def _name(platform, port):
    return drivers.port_name(platform, port) or str(port)


def _infrastructure(link):
    """Whether what is on this port looks like the way to the rest of the network. A
    neighbor that does not say what it is counts, an access point or phone does not."""
    roles = set(link["roles"])
    if roles & {"access-point", "telephone", "station"}:
        return False
    return bool(link["neighbor"])


def _plain(platform, config):
    """True for a port that was never configured."""
    blank = drivers.port_defaults(platform)
    blank["mode"] = config["mode"] if config["mode"] == "dynamic" else blank["mode"]
    return config == blank


def capture(c, user, device, data, rename=()):
    """Called by offboard.replace while the record still describes the old unit. data is
    last_good(). Returns the backup used as {"id", "stamp"}, or None."""
    platform = device["platform"]
    row = run(
        c,
        """SELECT id,stamp,encrypted FROM site_versions WHERE device=:i
        ORDER BY sequence_no DESC LIMIT 1""",
        i=device["id"],
    ).first()
    links = _links(platform, data)
    ports: dict[str, dict] = {}
    vlans: dict[int, str] = {}
    lost: dict[str, list[str]] = {}
    if row and platform in drivers.VLAN_SETS:
        text = backups.text_of(row.encrypted)
        whole = True
        if platform == "iosxe":
            ports, whole = _xe_ports(text)
        else:
            ports = _cli_ports(platform, text)
        vlans = _known_vlans(platform, text)
        for name in _redacted(platform, text) & ports.keys():
            ports[name]["description"] = links.get(name, {}).get("description", "")
        for name, config in ports.items():
            if not whole:
                _infer(config, links.get(name), lost.setdefault(name, []))
    if platform == "cbs":
        # A port with factory settings has no section.
        for name in links:
            ports.setdefault(name, drivers.port_defaults(platform))
    items: list[dict[str, Any]] = [
        {
            "old": name,
            "target": config,
            "lost": lost.get(name, []),
            "new": None,
            "state": "todo",
            "note": "",
            "hand": [],
        }
        for name, config in ports.items()
        # Module ports that were not fitted are in the configuration too.
        if name in links or not _plain(platform, config)
    ]
    used = set(vlans)
    for item in items:
        t = item["target"]
        if t["mode"] in ("access", "dynamic"):
            used.add(t["access_vlan"])
        if t["mode"] == "trunk":
            used.add(t["native_vlan"])
        if isinstance(t["voice_vlan"], int):
            used.add(t["voice_vlan"])
    work: dict[str, Any] = {
        "ports": items,
        "vlans": [
            {
                "id": v,
                "name": vlans.get(v, "")
                if drivers.VLAN_LABEL.fullmatch(vlans.get(v, ""))
                and vlans.get(v) != f"VLAN{v:04}"
                else "",
            }
            for v in sorted(used)
            if 1 < v <= 4094 and not 1002 <= v <= 1005
        ],
        # VLAN names with characters Stratum does not send.
        "names": [
            f"VLAN {v} was named “{n}”"
            for v, n in sorted(vlans.items())
            if n and not drivers.VLAN_LABEL.fullmatch(n)
        ],
        "vlan_state": "todo",
        "vlan_done": 0,
        # True when an older backup did not keep which ports were edge ports.
        "partial": any(lost.values()),
        "links": links,
        "rename": [dict(r) for r in rename],
        "try": 0,
    }
    if not work["vlans"]:
        work["vlan_state"] = "done"
    t = now()
    run(c, "DELETE FROM replacements WHERE device=:i", i=device["id"])
    run(
        c,
        """INSERT INTO replacements(device,id,state,actor,created,updated,version,backup,
        platform,old_unit,work) VALUES(:d,:id,'ready',:a,:t,:t,:v,:b,:p,:o,:w)""",
        d=device["id"],
        id=secrets.token_hex(12),
        a=user["name"],
        t=t,
        v=row.id if row else None,
        b=row.stamp if row else None,
        p=platform,
        o=json.dumps(
            {
                "model": data.get("model"),
                "serial": data.get("serial"),
                "address": device["address"],
                "seen": data.get("stamp"),
            }
        ),
        w=json.dumps(work),
    )
    if row:
        # The new unit's own backups must not push this one out.
        run(
            c,
            """INSERT INTO version_details(version,note,kept) VALUES(:v,:n,1)
            ON CONFLICT(version) DO UPDATE SET kept=1,note=COALESCE(version_details.note,:n)""",
            v=row.id,
            n="Last backup before the hardware was replaced",
        )
        return {"id": row.id, "stamp": row.stamp}
    return None


def _infer(config, link, lost):
    """Fill in what an older IOS XE backup did not keep, from the last poll."""
    if config["mode"] == "dynamic":
        vlan = str((link or {}).get("vlan") or "")
        if vlan == "trunk" or (link or {}).get("mode") == "trunk":
            config["mode"] = "trunk"
        elif (link or {}).get("mode") == "access" or config["access_vlan"] != 1:
            config["mode"] = "access"
        elif config["allowed_vlans"] != "all" or config["native_vlan"] != 1:
            config["mode"] = "trunk"
    if not config["edge"] and config["mode"] == "access":
        lost.append("edge")


# ---------------------------------------------------------------- matching the new unit


def _device(c, user, uid):
    require_admin(user)
    return port_config._device(c, user, uid)


def _row(c, uid):
    row = run(c, "SELECT * FROM replacements WHERE device=:i", i=uid).mappings().first()
    return dict(row) if row else None


def _tail(name):
    found = re.search(r"\d+(?:/\d+)*$", name)
    return (drivers.port_channel(name), found[0]) if found else None


def match(items, names, platform, rename=(), chosen=None):
    """{old port: new port or ""}. The same name first, then the renaming given at the
    swap, then the same number when only one free port on each side has it."""
    chosen = chosen or {}
    out, free = {}, set(names)
    for item in items:
        old = item["old"]
        want = chosen.get(old)
        if want is None:
            want = old
            for r in rename:
                a = drivers.xe_port(r["old"]), drivers.xe_port(r["new"])
                short = drivers.xe_port(old)
                if short.startswith(a[0]):
                    want = drivers.port_name(platform, a[1] + short[len(a[0]) :]) or old
                    break
            want = drivers.port_name(platform, want) or ""
        if want in free:
            out[old] = want
            free.discard(want)
    left = [i["old"] for i in items if i["old"] not in out and i["old"] not in chosen]
    tails: dict = {}
    for name in left:
        tails.setdefault(_tail(name), []).append(name)
    open_: dict = {}
    for name in free:
        open_.setdefault(_tail(name), []).append(name)
    for tail, olds in tails.items():
        if tail and len(olds) == 1 and len(open_.get(tail, ())) == 1:
            out[olds[0]] = open_[tail][0]
    return {i["old"]: out.get(i["old"], "") for i in items}


def wanted(platform, live, target, lost=()):
    """(settings the port should end with, what is left to do by hand). live is what the
    new unit's port holds now."""
    allowed = port_config.editable(platform, live)
    after, hand = dict(live), []
    channel = target["channel"]
    if channel is not None and live["channel"] is None:
        hand.append(f"add it to port-channel {channel}")
        allowed = [f for f in allowed if f in ("description", "enabled")]
    routed = target["mode"] in ("routed", "other")
    if routed and live["mode"] != target["mode"]:
        hand.append(
            "it was a routed port: set its address"
            if target["mode"] == "routed"
            else "its mode has to be set on the switch"
        )
    if target["mode"] in ("access", "trunk") and live["mode"] in ("routed", "other"):
        hand.append("make it a switched port first, then try again")
    for field in drivers.PORT_FEATURES[platform]:
        value = target.get(field)
        if value is None or value == live[field] or field in lost:
            continue
        if field in VLAN_FIELDS and (
            routed or channel is not None or live["mode"] in ("routed", "other")
        ):
            continue
        # Settings of the mode the port is not in.
        if (
            field == "access_vlan"
            and target["mode"] == "trunk"
            and platform in drivers.ONE_TAG
        ):
            continue
        if field == "mode" and value not in ("access", "trunk"):
            continue
        if field not in allowed or not drivers.port_valid(
            platform, live, {**live, field: value}
        ):
            if channel is None or field == "description":
                hand.append(f"{LABELS[field]}: {port_config._show(field, value)}")
            continue
        after[field] = value
    if (
        platform == "aoscx"
        and after["mode"] == "trunk"
        and after["allowed_vlans"] != "all"
        and after["native_vlan"] not in drivers.vlan_members(after["allowed_vlans"])
    ):
        hand.append("its native VLAN is not one of its allowed VLANs")
        for field in ("mode", "native_vlan", "allowed_vlans", "access_vlan"):
            after[field] = live[field]
    return drivers.port_settled(platform, after), hand


def _latest(c, uid):
    text = run(c, "SELECT latest FROM devices WHERE id=:i", i=uid).scalar()
    try:
        return json.loads(text or "{}")
    except ValueError:
        return {}


def _answered(row, latest):
    """The new unit's newest poll, when it answered since the swap."""
    return (
        latest.get("status") in ("online", "partial")
        and bool(latest.get("ports"))
        and (latest.get("stamp") or 0) >= row["created"]
    )


def _path(old, new, target):
    """Whether Stratum may be reaching the new switch through this port: it already has
    a link there, and it leads, or led, to other network equipment."""
    if not new or not new["up"]:
        return False
    if _infrastructure(new):
        return True
    if set(new["roles"]) & {"access-point", "telephone", "station"}:
        return False
    return bool(
        target["mode"] == "trunk"
        or target["channel"] is not None
        or old
        and _infrastructure(old)
    )


def _assign(work, platform, latest, chosen=None, links=False):
    """Match every port that is still to do with one of the new unit."""
    here = _links(platform, latest)
    todo = [i for i in work["ports"] if i["state"] not in ("ok", "same")]
    held = {i["new"] for i in work["ports"] if i["state"] in ("ok", "same")}
    pairs = match(todo, here.keys() - held, platform, work["rename"], chosen)
    for item in todo:
        item["new"] = pairs[item["old"]] or None
        item["note"], item["hand"] = "", []
        old = work["links"].get(item["old"])
        if not item["new"]:
            item["state"] = "missing"
        elif not links and _path(old, here.get(item["new"]), item["target"]):
            item["state"] = "held"
        else:
            item["state"] = "todo"


def _order(work, latest, platform):
    """Edge ports first, then trunks and port-channels, the way to Stratum last."""
    here = _links(platform, latest)

    def risk(item):
        old = work["links"].get(item["old"])
        target = item["target"]
        if _path(old, here.get(item["new"]), target):
            return 2
        return int(target["mode"] == "trunk" or target["channel"] is not None)

    work["ports"].sort(key=risk)


def _blank(platform, target):
    """Port settings as a new unit has them, for the lines shown before the start."""
    c = drivers.port_defaults(platform)
    if platform in ("ios", "iosxe") and target["mode"] in ("access", "trunk"):
        c["mode"] = "dynamic"
    if target["channel"] is not None:
        c["channel"] = target["channel"]
    if target["mode"] in ("routed", "other"):
        c["mode"] = target["mode"]
    return c


def _lines(work, platform):
    """About what is sent, as configuration lines. The exact lines depend on what each
    port holds when it is read."""
    out = []
    if work["vlan_state"] != "done" and work["vlans"]:
        out += drivers.vlan_set_lines(platform, work["vlans"])
    for item in work["ports"]:
        if item["state"] != "todo":
            continue
        blank = _blank(platform, item["target"])
        after, _ = wanted(platform, blank, item["target"], item["lost"])
        out += drivers.port_lines(platform, item["new"], blank, after)
    return out


# ---------------------------------------------------------------- running


def _store(c, row, state=None, job=None, note=None, **times):
    fields = {"work": json.dumps(row["work"]), "updated": now(), "job": job, **times}
    if state:
        fields["state"] = state
    if note is not None:
        fields["note"] = note[:300]
    run(
        c,
        f"UPDATE replacements SET {','.join(f'{k}=:{k}' for k in fields)} WHERE id=:id",
        id=row["id"],
        **fields,
    )


def _message(platform, job):
    return (
        port_config._job(platform, job)["message"]
        if job
        else port_config.MESSAGES["lost"]
    )


def _absorb(work, platform, job):
    """Take in the outcome of the job that ran. Returns why to pause, or ""."""
    code = job["code"] if job else "lost"
    message = _message(platform, job)
    if job is None or job["port"] == VLANSET:
        if code in ("applied", "unchanged"):
            work["vlan_done"] += drivers.VLAN_SET_MAX
            if work["vlan_done"] >= len(work["vlans"]):
                work["vlan_state"] = "done"
            return ""
        if code in STOP or job is None:
            return message
        # Ports can still be set. The ones that need a missing VLAN say so.
        work["vlan_state"] = "failed"
        work["vlan_note"] = message
        return ""
    item = next(
        (i for i in work["ports"] if i["state"] in ("reading", "applying")), None
    )
    if item is None:
        return ""
    if code in ("applied", "unchanged"):
        item["state"], work["try"] = "ok", 0
        return ""
    if code == "read":
        live = json.loads(job["result"])
        after, item["hand"] = wanted(platform, live, item["target"], item["lost"])
        if not drivers.port_diff(platform, live, after):
            item["state"] = "same"
            return ""
        item["state"], item["job"] = "apply", {"before": live, "after": after}
        return ""
    if code == "changed" and work["try"] < 2:
        # Something else set the port between the read and the change: read it again.
        item["state"], work["try"] = "todo", work["try"] + 1
        return ""
    item["state"], item["note"], work["try"] = "failed", message, 0
    return message if code in STOP else ""


def step(c, device):
    """Take in what finished and queue the next request. Safe to call at any time."""
    if not run(
        c,
        "UPDATE replacements SET updated=updated WHERE device=:d AND state='running'",
        d=device,
    ).rowcount:
        return
    row = _row(c, device)
    row["work"] = work = json.loads(row["work"])
    unit = run(c, "SELECT * FROM devices WHERE id=:i", i=device).mappings().first()
    platform = unit["platform"]
    if row["job"]:
        port_config._expire(c, device)
        job = run(c, "SELECT * FROM port_jobs WHERE id=:i", i=row["job"])
        job = job.mappings().first()
        if job and job["state"] in port_config.PENDING:
            return
        why = _absorb(work, platform, job)
        if why:
            _store(c, row, "paused", note=why)
            _said(c, row, unit, "paused")
            return
    user = approvals._requester(
        c, {"actor": row["actor"], "tenant": unit["tenant"], "site": unit["site"]}
    )
    if not user:
        _store(
            c,
            row,
            "paused",
            note=f"{row['actor']} no longer has administrator access here.",
        )
        return
    blocked = port_config._blocked(c, user, unit)
    if blocked:
        _store(c, row, "paused", note=blocked)
        return
    if port_config.busy(c, device):
        # Somebody else's change is on its way. advance() comes back.
        _store(c, row)
        return
    if work["vlan_state"] == "todo" and work["vlans"]:
        at = work["vlan_done"]
        chunk = work["vlans"][at : at + drivers.VLAN_SET_MAX]
        ref = port_config._queue(
            c, user, unit, VLANSET, "apply", {"kind": "vlans", "vlans": chunk}
        )
        _store(c, row, job=ref)
        return
    item = next((i for i in work["ports"] if i["state"] == "apply"), None)
    if item:
        item["state"] = "applying"
        job = {**item.pop("job"), "save": False}
        fields = drivers.port_diff(platform, job["before"], job["after"])
        ref = port_config._send(c, user, unit, item["new"], job, fields)
        _store(c, row, job=ref)
        return
    item = next((i for i in work["ports"] if i["state"] == "todo"), None)
    if item:
        item["state"] = "reading"
        ref = port_config._queue(c, user, unit, item["new"], "read", {})
        _store(c, row, job=ref)
        return
    _finish_load(c, row, user, unit)


def _finish_load(c, row, user, unit):
    """Every port was tried: save to startup, take a backup and poll again."""
    t, uid = now(), unit["id"]
    note = ""
    if config_save.support(unit["platform"])[0] == "send":
        if config_save.enabled(c):
            run(c, "DELETE FROM config_saves WHERE device=:i", i=uid)
            run(
                c,
                """INSERT INTO config_saves(device,state,actor,requested)
                VALUES(:i,'queued',:a,:t)""",
                i=uid,
                a=user["name"],
                t=t,
            )
        else:
            note = (
                "Save to startup is off, so save the configuration on the switch "
                "before it restarts."
            )
    if backups.supported(unit["platform"]):
        backups._plan(c, unit, backups.Schedule(immediate=True), t)
    _store(c, row, "loaded", note=note, finished=t)
    _said(c, row, unit, "finished")


def _said(c, row, unit, what):
    log(
        c,
        "stratum",
        f"Port restore {what}",
        unit["id"],
        unit["tenant"],
        unit["site"],
        _tally(row["work"]),
    )


def job_done(c, jid):
    """A port job finished (port_config.record). Most belong to nobody here."""
    device = run(c, "SELECT device FROM replacements WHERE job=:j", j=jid).scalar()
    if device:
        step(c, device)


def advance(c):
    """Pick up restores that wait: a busy switch, or a request nobody answered."""
    for device in (
        run(c, "SELECT device FROM replacements WHERE state='running'").scalars().all()
    ):
        step(c, device)
    # An approval that was rejected, withdrawn or ran out frees the restore again.
    run(
        c,
        """UPDATE replacements SET state='ready' WHERE state='asked' AND NOT EXISTS
        (SELECT 1 FROM change_requests r WHERE r.device=replacements.device
         AND r.kind='replace' AND r.state IN ('pending','approved') AND r.expires>:t)""",
        t=now(),
    )


# ---------------------------------------------------------------- what the browser shows


def _tally(work):
    states = [i["state"] for i in work["ports"]]
    return {
        "ports": len(states),
        "done": sum(s in ("ok", "same") for s in states),
        "failed": states.count("failed"),
        "left": states.count("held") + states.count("missing"),
    }


def _speed(text):
    found = re.fullmatch(
        r"([\d.]+)\s*([KMG]?).*", str(text or "").strip(), re.IGNORECASE
    )
    scale = {"": 1, "K": 1e3, "M": 1e6, "G": 1e9}
    return float(found[1]) * scale[found[2].upper()] if found else None


def check(work, platform, latest):
    """Each link the old unit had up, compared with the new unit now."""
    here = _links(platform, latest)
    pairs = {i["old"]: i["new"] for i in work["ports"]}
    rest = [{"old": n} for n in work["links"] if n not in pairs]
    pairs |= (
        match(rest, here.keys() - set(pairs.values()), platform, work["rename"])
        if platform in MATCHED
        else {i["old"]: i["old"] if i["old"] in here else "" for i in rest}
    )
    out = []
    for old, was in work["links"].items():
        if not was["up"]:
            continue
        new = pairs.get(old)
        is_ = here.get(new) if new else None
        result = "back"
        if is_ is None:
            result = "missing"
        elif not is_["up"]:
            result = "down"
        elif (
            was["neighbor"]
            and is_["neighbor"]
            and was["neighbor"].split(".")[0].lower()
            != is_["neighbor"].split(".")[0].lower()
        ):
            result = "neighbor"
        elif (_speed(is_["speed"]) or 0) < (_speed(was["speed"]) or 0) and is_["speed"]:
            result = "slower"
        out.append(
            {
                "old": old,
                "new": new or "",
                "result": result,
                "was": {k: was[k] for k in ("speed", "neighbor", "description")},
                "now": {k: is_[k] for k in ("speed", "neighbor")} if is_ else None,
            }
        )
    return out


def _view(c, user, unit):
    row = _row(c, unit["id"])
    if not row:
        return {"active": False}
    work = json.loads(row["work"])
    latest = _latest(c, unit["id"])
    platform = unit["platform"]
    answered = _answered(row, latest)
    sends = (
        bool(work["ports"])
        and platform in drivers.VLAN_SETS
        and port_config.support(platform)[0]
    )
    if sends and row["state"] == "ready" and answered:
        _assign(work, platform, latest)
    names = sorted(_links(platform, latest)) if answered else []
    taken = {i["new"] for i in work["ports"] if i["new"]}
    return {
        "active": row["state"] != "closed",
        "device": {"id": unit["id"], "name": unit["name"]},
        "state": row["state"],
        "actor": row["actor"],
        "created": row["created"],
        "finished": row["finished"],
        "backup": row["backup"],
        "note": row["note"],
        "old": json.loads(row["old_unit"]),
        "new": {
            "answered": answered,
            "model": latest.get("model"),
            "serial": latest.get("serial"),
            "stamp": latest.get("stamp"),
            "status": latest.get("status"),
            "reason": _text(latest.get("reason"), 200),
        },
        # False: nothing Stratum can put back, only the link check.
        "sends": sends,
        "same_platform": row["platform"] == platform,
        "blocked": port_config._blocked(c, user, unit) if sends else "",
        "approval": approvals.required(c, unit["tenant"]),
        "vlans": {
            "total": len(work["vlans"]),
            "state": work["vlan_state"],
            "note": work.get("vlan_note", ""),
        },
        "names": work["names"],
        "partial": work["partial"],
        "ports": [
            {k: i[k] for k in ("old", "new", "state", "note", "hand")}
            for i in work["ports"]
        ],
        "free": [n for n in names if n not in taken],
        "tally": _tally(work),
        "lines": _lines(work, platform)
        if sends and answered and row["state"] == "ready"
        else [],
        "check": check(work, platform, latest) if answered else [],
        "had_links": sum(x["up"] for x in work["links"].values()),
    }


def view(user, uid):
    with db.engine.connect() as c:
        return _view(c, user, _device(c, user, uid))


def start(user, uid, data):
    """Start, or carry on after a pause. Ports that failed are tried again."""
    require_admin(user)
    with db.engine.begin() as c:
        # The lock first, so two administrators cannot start it together.
        run(c, "UPDATE replacements SET updated=updated WHERE device=:i", i=uid)
        unit = _device(c, user, uid)
        row = _row(c, uid)
        if not row or row["state"] == "closed":
            raise HTTPException(404, "This switch has no replacement to finish.")
        if row["state"] in ("running", "asked"):
            raise HTTPException(409, "This is already on its way.")
        platform = unit["platform"]
        row["work"] = work = json.loads(row["work"])
        if not work["ports"] or platform not in drivers.VLAN_SETS:
            raise HTTPException(409, "There are no ports Stratum can put back here.")
        blocked = port_config._blocked(c, user, unit)
        if blocked:
            raise HTTPException(409, blocked)
        latest = _latest(c, uid)
        if not _answered(row, latest) or latest["stamp"] < now() - FRESH:
            raise HTTPException(
                409,
                "Stratum has not reached the new switch yet. Wait for its next poll.",
            )
        olds = {i["old"] for i in work["ports"]}
        here = _links(platform, latest).keys()
        picked = [v for v in data.map.values() if v]
        if (
            set(data.map) - olds
            or set(picked) - set(here)
            or len(picked) != len(set(picked))
        ):
            raise HTTPException(
                422, "Choose a different port of the new switch for each."
            )
        _assign(work, platform, latest, data.map, data.links)
        _order(work, latest, platform)
        if work["vlan_state"] == "failed":
            work["vlan_state"] = "todo"
        work["vlan_note"] = ""
        todo = sum(i["state"] == "todo" for i in work["ports"])
        if not todo and work["vlan_state"] == "done":
            raise HTTPException(409, "There is nothing left to put back.")
        row["actor"] = user["name"]
        if approvals.required(c, unit["tenant"]):
            approvals.ask(
                c,
                user,
                "replace",
                target=uid,
                device=unit,
                reason=data.reason,
                core={"replacement": row["id"]},
                payload={
                    "replacement": row["id"],
                    "title": "Put back VLANs and ports",
                    "changes": [
                        {"label": k, "before": "", "after": str(n)}
                        for k, n in (
                            ("VLANs", len(work["vlans"])),
                            ("Ports", todo),
                        )
                    ],
                    "devices": [
                        {"name": unit["name"], "lines": _lines(work, platform)}
                    ],
                    "warnings": [
                        "This sets a replacement switch's ports as the last backup has them."
                    ]
                    + (
                        [
                            "It includes the way Stratum reaches the switch, which can cut it off."
                        ]
                        if data.links
                        else []
                    ),
                },
            )
            _store(c, row, "asked", note="", actor=user["name"])
            return _view(c, user, unit)
        begin(c, user, unit, row)
        return _view(c, user, unit)


def begin(c, user, unit, row):
    _store(c, row, "running", note="", actor=user["name"], started=now())
    log(
        c,
        user["name"],
        "Port restore started",
        unit["id"],
        unit["tenant"],
        unit["site"],
        _tally(row["work"]),
    )
    step(c, unit["id"])


def send_approved(c, user, unit, payload):
    """Start exactly the restore a second administrator approved."""
    row = _row(c, unit["id"])
    if not row or row["id"] != payload["replacement"] or row["state"] != "asked":
        return None
    row["work"] = json.loads(row["work"])
    begin(c, user, unit, row)
    return row["id"]


def outcome(c, ref):
    """What approvals shows for a restore: (state, sentence, still running)."""
    row = run(c, "SELECT state,note,work FROM replacements WHERE id=:i", i=ref).first()
    if not row:
        return "sent", "", False
    tally = _tally(json.loads(row.work))
    words = f"{tally['done']} of {tally['ports']} ports are as they were."
    if row.state == "running":
        return "sent", words, True
    if row.state == "paused":
        return "failed", f"Paused. {row.note}", False
    return "done", words, False


def stop(user, uid):
    """Pause. A request already on its way to the switch still finishes."""
    with db.engine.begin() as c:
        if run(
            c, "UPDATE replacements SET updated=updated WHERE device=:i", i=uid
        ).rowcount:
            unit = _device(c, user, uid)
            row = _row(c, uid)
            if row["state"] == "running":
                row["work"] = json.loads(row["work"])
                for item in row["work"]["ports"]:
                    if item["state"] in ("reading", "applying", "apply"):
                        item["state"] = "todo"
                        item.pop("job", None)
                _store(c, row, "paused", note="Paused by " + user["name"] + ".")
                log(
                    c,
                    user["name"],
                    "Port restore paused",
                    uid,
                    unit["tenant"],
                    unit["site"],
                )
            return _view(c, user, unit)
    raise HTTPException(404, "This switch has no replacement to finish.")


def close(user, uid):
    """The administrator is done with the check."""
    with db.engine.begin() as c:
        unit = _device(c, user, uid)
        row = _row(c, uid)
        if not row:
            raise HTTPException(404, "This switch has no replacement to finish.")
        if row["state"] in ("running", "asked"):
            raise HTTPException(
                409, "Pause it, or withdraw the approval request, first."
            )
        run(
            c,
            "UPDATE replacements SET state='closed',updated=:t WHERE id=:i",
            t=now(),
            i=row["id"],
        )
        log(
            c,
            user["name"],
            "Replacement finished",
            uid,
            unit["tenant"],
            unit["site"],
        )
        return {"active": False}


def rest(user, uid):
    """What the old unit's backup has beyond ports and VLANs, against the newest backup
    of the new unit: lines to paste, or for structured backups the two versions to
    compare. Nothing is sent."""
    with db.engine.connect() as c:
        unit = _device(c, user, uid)
        row = _row(c, uid)
        if not row or not row["version"]:
            raise HTTPException(404, "There is no backup of the old switch.")
        newest = run(
            c,
            """SELECT id,stamp FROM site_versions WHERE device=:i AND stamp>=:t
            ORDER BY sequence_no DESC LIMIT 1""",
            i=uid,
            t=max(row["created"], row["finished"] or 0),
        ).first()
    base = {"old": row["version"], "new": newest.id if newest else None}
    if row["platform"] != unit["platform"]:
        label = platforms.REGISTRY[row["platform"]].label or row["platform"]
        return {
            **base,
            "ready": True,
            "supported": False,
            "lines": [],
            "manual": [],
            "notes": [
                f"The old switch was {label}, so its lines do not fit this one. "
                + "Open its backup and carry over what you need."
            ],
        }
    if not newest or newest.id == row["version"]:
        return {**base, "ready": False}
    target = backups.version(user, uid, row["version"])
    current = backups.version(user, uid, newest.id)
    plan = config_restore.plan(unit["platform"], current, target)
    return {**base, "ready": True, **plan}
