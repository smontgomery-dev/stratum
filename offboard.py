"""Offboard a switch, or swap it for new hardware (RMA).

Offboarding removes a switch from Stratum in one transaction: its stored credentials,
poll state, open issues, alert state and syslog matching go with it. History is either
deleted or kept as an encrypted archive that administrators can read and delete later.
A configuration that undoes what Switch setup added (SNMPv3 user, syslog and trap
hosts aimed at the site connector, optionally the management API) is generated for
the administrator to paste. Stratum never pushes it, so a switch that is already
unplugged can be offboarded too.

Replacement keeps the device record (name, site, config backups and issue history)
and points it at the new unit's address and credentials. The old unit's identity is
archived, and its VLANs and port settings are kept for the new unit: replacement.py
puts them back. For platforms it cannot write to, the port descriptions the old unit
last reported are turned into lines to paste.
"""

import json
import re
import secrets
from ipaddress import IPv4Address
from typing import Literal

from fastapi import HTTPException
from pydantic import BaseModel, Field, SecretStr

import backups
import db
import firewall_logs
import platforms
import receiver_ports
import replacement
from db import now, run, vault
from tenancy import audit, enrollment_target, require_admin, scope
from wizard_reference import NAMES

# Archives hold enough to answer "what was this switch and what did it do", not every poll.
KEEP_VERSIONS = 50
KEEP_ISSUES = 2000
KEEP_MESSAGES = 5000
PLATFORMS = platforms.ENROLLABLE


class Offboard(BaseModel):
    history: Literal["archive", "delete"] = "archive"
    snmp: Literal["keep", "rotate"] = "keep"
    # The administrator types the switch name to confirm.
    confirm: str = Field(min_length=1, max_length=64)


class PortRename(BaseModel):
    old: str = Field(min_length=1, max_length=40)
    new: str = Field(min_length=1, max_length=40)


class Replace(BaseModel):
    # Either an address with credentials, or a switch already enrolled at the same site.
    address: IPv4Address | None = None
    username: str | None = Field(default=None, min_length=1, max_length=100)
    password: SecretStr | None = Field(default=None, min_length=1, max_length=512)
    platform: Literal[PLATFORMS] | None = None  # type: ignore[valid-type]
    device: str | None = Field(default=None, pattern=r"^[0-9a-f]{24}$")
    rename: list[PortRename] = Field(default_factory=list, max_length=8)
    confirm: str = Field(min_length=1, max_length=64)


# ------------------------------------------------------------------ configuration


def _clean(text):
    """A port description safe to put inside one quoted configuration value."""
    return re.sub(r"[\"'\\\r\n\t]", " ", str(text or "")).strip()[:80]


STANDARD_PORTS = {"syslog": 514, "traps": 162}


def undo(platform, collectors, *, vrf="", api_off=False, ports=None):
    """Lines that remove what Switch setup added. Returns (lines, notes).

    ports are the connectors' own, by address (receiver_ports.by_address): some
    releases remove a log or trap host only when its port is named too."""
    out, notes = [], []
    v = f" vrf {vrf}" if vrf else ""
    hosts = list(dict.fromkeys(collectors))

    def at(host, name, words):
        port = (ports or {}).get(host, {}).get(name)
        return words.format(port) if port not in (None, STANDARD_PORTS[name]) else ""

    def trap(host):
        return at(host, "traps", " udp-port {}")

    if not hosts:
        notes.append(
            "No Stratum Relay address is on record for this site, so syslog and trap host lines are left out. Remove any host that points at a former Stratum Relay."
        )
    if platform in ("iosxe", "ios"):
        out += [
            f"no snmp-server host {h}{v} version 3 priv stratum{trap(h)}" for h in hosts
        ]
        out += [
            "no snmp-server user stratum STRATUM v3",
            "no snmp-server group STRATUM v3 priv",
            "no ip access-list standard STRATUM-SNMP",
        ]
        out += [
            f"no logging host {h}{v}{at(h, 'syslog', ' transport udp port {}')}"
            for h in hosts
        ]
        if api_off and platform == "iosxe":
            out += ["no restconf", "no ip http secure-server"]
            notes.append(
                "no ip http secure-server also turns off the web interface. Leave it on if anything else uses it."
            )
        elif api_off:
            notes.append(
                "Classic IOS is read over SSH. Leave SSH on if you still manage the switch remotely."
            )
    elif platform == "nxos":
        use = f" use-vrf {vrf}" if vrf else ""
        out += [
            f"no snmp-server host {h} traps version 3 priv stratum{trap(h)}"
            for h in hosts
        ]
        out.append("no snmp-server user stratum")
        out += [f"no logging server {h} 6{use}" for h in hosts]
        if api_off:
            out.append("no feature nxapi")
    elif platform == "eos":
        out += [
            f"no snmp-server host {h}{v} version 3 priv stratum{trap(h)}" for h in hosts
        ]
        out += [
            "no snmp-server user stratum STRATUM v3",
            "no snmp-server group STRATUM v3 priv",
        ]
        out += [
            f"no logging{v} host {h}{at(h, 'syslog', ' {} protocol udp')}"
            for h in hosts
        ]
        if api_off:
            out += ["management api http-commands", " shutdown", " exit"]
    elif platform == "junos":
        out += [
            "delete snmp v3 usm local-engine user stratum",
            "delete snmp v3 vacm security-to-group security-model usm security-name stratum",
            "delete snmp v3 vacm access group STRATUM",
            "delete snmp v3 target-address STRATUM",
            "delete snmp v3 target-parameters STRATUM",
            "delete snmp v3 notify STRATUM",
        ]
        out += [f"delete system syslog host {h}" for h in hosts]
        if api_off:
            out.append("delete system services rest")
        notes.append("Run commit check, then commit, in configuration mode.")
    elif platform == "os10":
        out += [
            f"no snmp-server host {h} traps version 3 priv stratum{trap(h)}"
            for h in hosts
        ]
        out += [
            "no snmp-server user stratum STRATUM 3",
            "no snmp-server group STRATUM 3 priv",
        ]
        out += [f"no logging server {h}" for h in hosts]
        if api_off:
            out.append("no rest api restconf")
    elif platform == "aoscx":
        out.append("no snmpv3 user stratum")
        out += [f"no logging {h}{at(h, 'syslog', ' udp {}')}{v}" for h in hosts]
        if api_off:
            out.append("https-server rest access-mode read-only")
            notes.append(
                "AOS-CX serves its web interface and REST API from the same https-server. Remove https-server vrf only if nothing else uses it."
            )
    elif platform == "aoss":
        out += [
            "no snmpv3 group operatorauth user stratum sec-model ver3",
            "no snmpv3 user stratum",
        ]
        out += [f"no logging {h}{at(h, 'syslog', ' udp {}')}" for h in hosts]
        if api_off:
            out.append("no rest-interface")
    elif platform == "sonic":
        out.append("sudo config snmp user del stratum")
        out += [f"sudo config syslog del {h}" for h in hosts]
        out.append("sudo config save -y")
    else:
        return [], [
            f"{NAMES.get(platform, platform)} is managed through its controller. Remove or forget it there."
        ]
    notes.append(
        "Run these in configuration mode, then save. A line for something that is not configured only prints a warning."
    )
    notes.append(
        "Neighbor protocols (LLDP, CDP) and NTP stay on. They are useful without Stratum."
    )
    return out, notes


def descriptions(platform, ports, rename=()):
    """Configuration that puts the old unit's port descriptions on the new one."""
    pairs = []
    for p in ports or []:
        text = _clean(p.get("description"))
        name = str(p.get("port") or "")
        if not text or not name or not re.fullmatch(r"[\w./:-]{1,40}", name):
            continue
        for r in rename:
            if name.startswith(r["old"]):
                name = r["new"] + name[len(r["old"]) :]
                break
        pairs.append((name, text))
    out = []
    for name, text in pairs:
        if platform == "junos":
            out.append(f'set interfaces {name} description "{text}"')
        elif platform == "aoss":
            out.append(f'interface {name} name "{text}"')
        elif platform == "sonic":
            out.append(f'sudo config interface description {name} "{text}"')
        elif platform in ("iosxe", "ios", "nxos", "eos", "os10", "aoscx"):
            out += [f"interface {name}", f" description {text}", " exit"]
    if platform == "sonic" and out:
        out.append("sudo config save -y")
    return out


# ------------------------------------------------------------------ helpers


def _device(c, user, uid, *, lock=False):
    row = (
        run(
            c,
            f"""{"UPDATE devices SET site=site" if lock else "SELECT id,name,address,site,platform,latest,parent,until_at FROM devices"}
            WHERE id=:i AND tenant=:tenant AND (:scope='' OR site=:scope)
            {"RETURNING id,name,address,site,platform,latest,parent,until_at" if lock else ""}""",
            i=uid,
            **scope(user),
        )
        .mappings()
        .first()
    )
    if not row:
        raise HTTPException(404, "Device unavailable")
    if row["parent"]:
        raise HTTPException(
            409,
            "This device is read through another device: its UniFi console, FortiGate or Meraki organization. Offboard that one.",
        )
    return dict(row)


def _idle(c, uid):
    t = now()
    busy = run(
        c,
        """SELECT 1 FROM devices WHERE (id=:i OR parent=:i) AND until_at>:t
        UNION ALL SELECT 1 FROM reserved_devices WHERE device=:i
        UNION ALL SELECT 1 FROM console_sessions WHERE device=:i AND expires>:t""",
        i=uid,
        t=t,
    ).first()
    if busy:
        raise HTTPException(
            409,
            "A poll, console session, vPC change or Stratum ChangeGuard run is active for this switch. Try again when it ends.",
        )


def site_collectors(c, tenant, site):
    """Every LAN address a connector at this site has reported, current ones first."""
    return [
        r.lan_address
        for r in run(
            c,
            """SELECT lan_address FROM site_connectors WHERE tenant=:t AND site=:s
            AND lan_address IS NOT NULL
            ORDER BY CASE WHEN revoked IS NULL THEN 0 ELSE 1 END,priority,id""",
            t=tenant,
            s=site,
        )
    ]


def _snapshot(latest):
    d = json.loads(latest or "{}")
    return {
        k: d.get(k)
        for k in ("model", "serial", "release", "hostname", "stamp", "status")
        if d.get(k) is not None
    }


def _counts(c, uid):
    def n(sql):
        return run(c, sql, i=uid).scalar() or 0

    return {
        "backups": n("SELECT COUNT(*) FROM config_versions WHERE device=:i"),
        "issues_open": n(
            "SELECT COUNT(*) FROM issues WHERE device=:i AND closed IS NULL"
        ),
        "issues": n("SELECT COUNT(*) FROM issues WHERE device=:i"),
        "messages": n("SELECT COUNT(*) FROM syslog_messages WHERE device=:i"),
        "members": n("SELECT COUNT(*) FROM devices WHERE parent=:i"),
    }


def _history(c, uid):
    """What an archive keeps. Config text is decrypted here and encrypted again as one blob."""
    versions = []
    for v in run(
        c,
        """SELECT id,stamp,release,digest,encrypted FROM config_versions WHERE device=:i
        ORDER BY stamp DESC LIMIT :n""",
        i=uid,
        n=KEEP_VERSIONS,
    ):
        versions.append(
            {
                "id": v.id,
                "stamp": v.stamp,
                "release": v.release,
                "digest": v.digest,
                "config": backups.text_of(v.encrypted),
            }
        )
    issues = [
        dict(r._mapping)
        for r in run(
            c,
            """SELECT kind,subject,severity,detail,source,opened,seen,closed,changes
            FROM issues WHERE device=:i ORDER BY opened DESC LIMIT :n""",
            i=uid,
            n=KEEP_ISSUES,
        )
    ]
    messages = [
        dict(r._mapping)
        for r in run(
            c,
            """SELECT stamp,source,host,severity,tag,kind,subject,message,transport
            FROM syslog_messages WHERE device=:i ORDER BY stamp DESC LIMIT :n""",
            i=uid,
            n=KEEP_MESSAGES,
        )
    ]
    return {"versions": versions, "issues": issues, "messages": messages}


def _archive(c, user, d, reason, history, extra=None):
    uid = secrets.token_hex(12)
    latest = json.loads(d["latest"] or "{}")
    body = {
        "latest": {
            k: latest.get(k)
            for k in ("model", "serial", "release", "hostname", "stamp", "ports")
            if latest.get(k) is not None
        },
        **history,
        **(extra or {}),
    }
    summary = {
        **_snapshot(d["latest"]),
        "versions": len(history.get("versions", [])),
        "issues": len(history.get("issues", [])),
        "messages": len(history.get("messages", [])),
        **{k: v for k, v in (extra or {}).items() if k in ("replaced_by",)},
    }
    run(
        c,
        """INSERT INTO device_archives(id,tenant,site,device,name,address,platform,reason,actor,stamp,summary,encrypted)
        VALUES(:id,:t,:s,:d,:n,:a,:p,:r,:actor,:now,:sum,:enc)""",
        id=uid,
        t=user["tenant"],
        s=d["site"],
        d=d["id"],
        n=d["name"],
        a=d["address"],
        p=d["platform"],
        r=reason,
        actor=user["name"],
        now=now(),
        sum=json.dumps(summary),
        enc=vault().encrypt(json.dumps(body).encode()).decode(),
    )
    return uid


def _clear_alert_state(c, tenant, site, uid):
    """Drop the switch's keys from alert snapshots so no false down or recovered alert follows."""
    for r in run(
        c,
        "SELECT kind,snapshot FROM alert_rules WHERE tenant=:t AND site=:s",
        t=tenant,
        s=site,
    ).all():
        state = json.loads(r.snapshot or "{}")
        kept = {
            k: v
            for k, v in state.items()
            if k.lstrip("~") != uid and not k.lstrip("~").startswith(uid + "/")
        }
        if kept != state:
            run(
                c,
                "UPDATE alert_rules SET snapshot=:v WHERE tenant=:t AND site=:s AND kind=:k",
                v=json.dumps(kept),
                t=tenant,
                s=site,
                k=r.kind,
            )


def purge(c, uid):
    """Delete a device row and everything that refers to it. Caller checked it is idle."""
    for child in run(c, "SELECT id FROM devices WHERE parent=:i", i=uid).all():
        purge(c, child.id)
    run(c, "DELETE FROM samples WHERE device=:i", i=uid)
    run(c, "DELETE FROM syslog_messages WHERE device=:i", i=uid)
    run(c, "UPDATE discovery_found SET device=NULL WHERE device=:i", i=uid)
    run(c, "DELETE FROM maintenance_targets WHERE device=:i", i=uid)
    firewall_logs.forget_device(c, uid)
    # The rest cascade, but explicit deletes keep both engines and older schemas alike.
    for table in (
        "wlan_reports",
        "wireless_insights",
        "wifi_access",
        "firewall_tunnels",
        "vpn_sessions",
        "vpn_reads",
        "firewall_access",
        "firewall_accounts",
        "service_accounts",
        "firewall_rules",
        "firewall_rule_use",
        "firewall_rule_keeps",
        "wan_links",
        "wan_history",
        "history",
        "link_state",
        "link_history",
        "link_resets",
        "fabric_state",
        "client_traffic",
        "client_names",
        "client_places",
        "ap_reports",
        "client_observations",
        "routing_views",
        "console_sessions",
        "console_access",
        "wired_reports",
        "backup_jobs",
        "config_versions",
        "compliance_results",
        "compliance_exceptions",
        "device_assets",
        "contract_devices",
        "notes",
        "replacements",
        "issue_changes",
        "issues",
        "talker_usage",
        "talker_counters",
    ):
        run(c, f"DELETE FROM {table} WHERE device=:i", i=uid)
    run(c, "DELETE FROM devices WHERE id=:i", i=uid)


# ------------------------------------------------------------------ API


def plan(user, uid, vrf="", api_off=False):
    """What offboarding would do, with the undo configuration. Changes nothing."""
    require_admin(user)
    if vrf and not re.fullmatch(r"[\w.-]{1,32}", vrf):
        raise HTTPException(422, "Use a VRF name of letters, digits, dots and dashes.")
    with db.engine.connect() as c:
        d = _device(c, user, uid)
        collectors = site_collectors(c, user["tenant"], d["site"])
        lines, notes = undo(
            d["platform"],
            collectors,
            vrf=vrf,
            api_off=api_off,
            ports=receiver_ports.by_address(c, user["tenant"], d["site"]),
        )
        others = (
            run(
                c,
                """SELECT COUNT(*) FROM devices WHERE tenant=:t AND site=:s AND id<>:i
                AND parent IS NULL""",
                t=user["tenant"],
                s=d["site"],
                i=uid,
            ).scalar()
            or 0
        )
        snmp = bool(
            run(
                c,
                "SELECT 1 FROM snmp_credentials WHERE tenant=:t AND site=:s",
                t=user["tenant"],
                s=d["site"],
            ).first()
        )
        backup = (
            run(
                c,
                "SELECT id,stamp FROM config_versions WHERE device=:i ORDER BY stamp DESC LIMIT 1",
                i=uid,
            )
            .mappings()
            .first()
        )
        return {
            "device": {
                "id": d["id"],
                "name": d["name"],
                "address": d["address"],
                "site": d["site"],
                "platform": d["platform"],
                **_snapshot(d["latest"]),
            },
            "counts": _counts(c, uid),
            "collectors": collectors,
            "config": lines,
            "notes": notes,
            "snmp": {"site_user": snmp, "other_switches": others},
            "backup": dict(backup) if backup else None,
        }


def offboard(user, uid, data: Offboard):
    require_admin(user)
    with db.engine.begin() as c:
        d = _device(c, user, uid, lock=True)
        if data.confirm != d["name"]:
            raise HTTPException(422, "Type the switch name exactly to confirm.")
        _idle(c, uid)
        counts = _counts(c, uid)
        archive = None
        if data.history == "archive":
            archive = _archive(c, user, d, "offboarded", _history(c, uid))
        _clear_alert_state(c, user["tenant"], d["site"], uid)
        # The stored credentials go with the row; nothing else holds them.
        purge(c, uid)
        rotated = False
        if data.snmp == "rotate":
            import syslog_intake

            if run(
                c,
                "SELECT 1 FROM snmp_credentials WHERE tenant=:t AND site=:s",
                t=user["tenant"],
                s=d["site"],
            ).first():
                syslog_intake.rotate_snmp(c, user["tenant"], d["site"])
                rotated = True
                audit(c, user, "rotate site SNMP user", d["site"], d["site"])
        audit(
            c,
            user,
            "offboard device (" + ("archived" if archive else "history deleted") + ")",
            d["name"],
            d["site"],
        )
    return {"archive": archive, "removed": counts, "snmp_rotated": rotated}


def release(c, tenant, uid, actor):
    """Offboard a device that its controller no longer has. History is archived.

    Runs inside the controller's poll, for no signed-in user. Returns False, and
    changes nothing, while the device is in use; the next poll tries again.
    """
    d = (
        run(
            c,
            """SELECT id,name,address,site,platform,latest FROM devices
            WHERE id=:i AND tenant=:t AND parent IS NOT NULL""",
            i=uid,
            t=tenant,
        )
        .mappings()
        .first()
    )
    if not d:
        return False
    try:
        _idle(c, uid)
    except HTTPException:
        return False
    if run(
        c,
        "SELECT 1 FROM port_jobs WHERE device=:i AND state IN ('queued','sending')",
        i=uid,
    ).first():
        return False
    user = {"tenant": tenant, "name": actor}
    _archive(c, user, d, "offboarded", _history(c, uid))
    _clear_alert_state(c, tenant, d["site"], uid)
    purge(c, uid)
    audit(c, user, "release device removed from UniFi (archived)", d["name"], d["site"])
    return True


def replace(user, uid, data: Replace):
    require_admin(user)
    rename = [r.model_dump() for r in data.rename]
    with db.engine.begin() as c:
        d = _device(c, user, uid, lock=True)
        if data.confirm != d["name"]:
            raise HTTPException(422, "Type the switch name exactly to confirm.")
        _idle(c, uid)
        if data.device:
            if data.device == uid:
                raise HTTPException(422, "Choose a different switch.")
            new = (
                run(
                    c,
                    """SELECT id,name,address,secret,platform,latest,parent FROM devices
                    WHERE id=:i AND tenant=:t AND site=:s""",
                    i=data.device,
                    t=user["tenant"],
                    s=d["site"],
                )
                .mappings()
                .first()
            )
            if not new or new["parent"]:
                raise HTTPException(
                    404, "Choose a switch already added at the same site."
                )
            _idle(c, new["id"])
            address, secret, platform = new["address"], new["secret"], new["platform"]
            # The new unit's own entry goes; its identity is read again at the first poll.
            purge(c, new["id"])
            enrollment_target(c, user, d["site"], address)
            source = new["name"]
        else:
            if not (data.address and data.username and data.password):
                raise HTTPException(
                    422, "Enter the new switch's address, username and password."
                )
            address = str(data.address)
            platform = data.platform or d["platform"]
            if (
                address != d["address"]
                and run(c, "SELECT 1 FROM devices WHERE address=:a", a=address).first()
            ):
                raise HTTPException(
                    409,
                    "That address is already added. Choose it under Use a switch already added.",
                )
            enrollment_target(c, user, d["site"], address)
            secret = (
                vault()
                .encrypt(
                    json.dumps(
                        [data.username, data.password.get_secret_value()]
                    ).encode()
                )
                .decode()
            )
            source = None
        if (platform == "unifi") != (d["platform"] == "unifi"):
            raise HTTPException(
                422, "A UniFi console and a switch cannot replace each other."
            )
        # A switch that failed has no ports in its newest poll: use the last good one.
        known = replacement.last_good(c, uid, d["latest"])
        d["latest"] = json.dumps(known)
        restore = descriptions(platform, known.get("ports"), rename)
        backup = replacement.capture(c, user, d, known, rename)
        archive = _archive(
            c,
            user,
            d,
            "replaced",
            {},
            {
                "replaced_by": address,
                "restore": restore,
                "rename": rename,
                "backup": backup,
            },
        )
        _clear_alert_state(c, user["tenant"], d["site"], uid)
        t = now()
        # Open issues were about the old hardware. Closed history stays with the record.
        run(
            c,
            "UPDATE issues SET closed=:t WHERE device=:i AND closed IS NULL",
            t=t,
            i=uid,
        )
        for table in (
            "wired_reports",
            "routing_views",
            "wlan_reports",
            "wireless_insights",
            "wifi_access",
            "firewall_tunnels",
            "vpn_reads",
            "firewall_rules",
            "firewall_rule_use",
            "firewall_rule_keeps",
            "wan_links",
            "wan_history",
            "ap_reports",
            "client_observations",
            "talker_counters",
            # New hardware has a new SSH host key: confirm it again.
            "console_access",
        ):
            run(c, f"DELETE FROM {table} WHERE device=:i", i=uid)
        for child in run(c, "SELECT id FROM devices WHERE parent=:i", i=uid).all():
            purge(c, child.id)
        run(
            c,
            """UPDATE devices SET address=:a,secret=:k,platform=:p,latest=NULL,due=0,
            lease=NULL,until_at=0,remote_owner=NULL,ssh_key=NULL,
            offline_at=NULL,offline_by=NULL,offline_note=NULL WHERE id=:i""",
            a=address,
            k=secret,
            p=platform,
            i=uid,
        )
        # Take a first backup of the new unit when backups were scheduled for the old one.
        run(c, "UPDATE backup_jobs SET due=:t WHERE device=:i AND hours>0", t=t, i=uid)
        audit(
            c,
            user,
            "replace device hardware" + (f" with {source}" if source else ""),
            d["name"],
            d["site"],
        )
    return {
        "archive": archive,
        "restore": restore,
        "backup": backup,
        "address": address,
        "platform": platform,
    }


def archives(user, site=""):
    require_admin(user)
    with db.engine.connect() as c:
        rows = run(
            c,
            """SELECT id,site,device,name,address,platform,reason,actor,stamp,summary
            FROM device_archives WHERE tenant=:tenant AND (:scope='' OR site=:scope)
            AND (:site='' OR site=:site) ORDER BY stamp DESC LIMIT 500""",
            site=site,
            **scope(user),
        ).mappings()
        return [{**r, "summary": json.loads(r["summary"])} for r in rows]


def _archive_row(c, user, aid):
    row = (
        run(
            c,
            """SELECT * FROM device_archives WHERE id=:i AND tenant=:tenant
            AND (:scope='' OR site=:scope)""",
            i=aid,
            **scope(user),
        )
        .mappings()
        .first()
    )
    if not row:
        raise HTTPException(404, "Archive unavailable")
    return row


def archive(user, aid):
    """An archive without config text. Versions are read one at a time and audited."""
    require_admin(user)
    with db.engine.connect() as c:
        row = _archive_row(c, user, aid)
    body = json.loads(vault().decrypt(row["encrypted"].encode()))
    for v in body.get("versions", []):
        v.pop("config", None)
    return {
        **{k: v for k, v in row.items() if k not in ("encrypted", "summary")},
        "summary": json.loads(row["summary"]),
        **body,
    }


def archived_config(user, aid, vid):
    require_admin(user)
    with db.engine.begin() as c:
        row = _archive_row(c, user, aid)
        body = json.loads(vault().decrypt(row["encrypted"].encode()))
        for v in body.get("versions", []):
            if v["id"] == vid:
                audit(c, user, "Read archived config version", vid, row["site"])
                return v["config"]
    raise HTTPException(404, "Version unavailable")


def delete_archive(user, aid):
    require_admin(user)
    with db.engine.begin() as c:
        row = _archive_row(c, user, aid)
        run(c, "DELETE FROM device_archives WHERE id=:i", i=aid)
        audit(c, user, "delete device archive", row["name"], row["site"])
    return True
