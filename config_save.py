"""Save a switch's running configuration to its startup configuration.

An administrator queues a save from the device page. It is sent on the device's next
poll by whoever polls it: the central worker, or the site connector at a connector
site. The device calls live in drivers.save_startup (connectors ship drivers.py) and
return an outcome code only; this module turns codes into fixed sentences, so no
device or connector text reaches the database or the browser.

Writes stay off by default, except port changes and the configure-mode console
(DEFAULT_ON). A platform administrator turns each on or off in Settings › Device writes;
STRATUM_CHANGEGUARD=1 also allows them, because that already turns device writes
on for the installation.

Vendor references (checked 2026-12-19):
- NX-OS: `copy running-config startup-config` through NX-API CLI (Cisco NX-API
  reference "Copy Running-Config Startup-Config"; Ansible's nxapi save sends the
  same command).
- EOS: eAPI `runCmds` with `enable` first, then `copy running-config
  startup-config` (EOS Configuration Files guide).
- IOS XE and Catalyst 9800: RESTCONF RPC `POST /restconf/operations/cisco-ia:save-config`
  (Cisco-IA YANG model, the RESTCONF equivalent of `write memory`).
- Classic IOS: `write memory` over SSH with the pinned host key.
- Cisco Business 250/350: `write memory` over SSH, answering its overwrite question
  (Cisco Business 350 CLI Guide, File System Commands).
- AOS-CX: `PUT /rest/v10.08/fullconfigs/startup-config?from=/rest/v10.08/fullconfigs/running-config`
  (AOS-CX REST "Copy to/from running-config or startup-config"). Needs
  `https-server rest access-mode read-write`.
- AOS-S: `write memory` through the fixed REST v7 /cli resource (manager account).
- Junos commits are already persistent; UniFi saves on its own. Nothing to send.
- Dell OS10, SONiC and ArubaOS 8: no documented API save was verified, so the console
  shows the command to run in the Remote console instead.
"""

import os
from typing import Literal

from fastapi import HTTPException
from pydantic import BaseModel

import db
from db import now, run
from drivers import SAVE_CALLS, SAVE_NOT_NEEDED
from tenancy import audit, log, require_admin, scope

SENT = tuple(SAVE_CALLS)
NOT_NEEDED = {
    "junos": "Junos keeps every committed change across reboots. Nothing to save.",
    "unifi": "UniFi saves changes on its own. Nothing to save.",
    "unifi-device": "UniFi saves changes on its own. Nothing to save.",
    **dict.fromkeys(
        (
            "fortigate",
            "asa",
            "ftd",
            "panos",
            "watchguard",
            "sonicwall",
            "sophos",
            "pfsense",
            "opnsense",
            "checkpoint",
            "srx",
            "mikrotik",
            "barracuda",
            "firewall",
        ),
        "Stratum only reads this firewall over SNMP and never changes it. Nothing to save.",
    ),
    "proxmox": "Stratum only reads this Proxmox VE host and never changes it. Nothing to save.",
    "esxi": "Stratum only reads this ESXi host and never changes it. Nothing to save.",
    "hyperv": "Stratum only reads this Hyper-V host and never changes it. Nothing to save.",
    **dict.fromkeys(
        ("fortiswitch", "fortiap"),
        "The FortiGate keeps this device's configuration and saves changes on its own. Nothing to save.",
    ),
    "ups": "Stratum only reads this UPS over SNMP and never changes it. Nothing to save.",
    **dict.fromkeys(
        ("meraki", "meraki-ms", "meraki-mx"),
        "Meraki keeps the configuration in the Dashboard cloud. Nothing to save.",
    ),
}
# Shown instead of a button. Each line is the vendor's documented save command.
MANUAL = {
    "os10": "write memory",
    "sonic": "sudo config save -y",
    "aos8": "write memory",
    # Polled over SNMP, which only reads: save with the switch's own command.
    "snmp": "write memory",
}
# A save request that no poll picked up in this time is reported as failed.
EXPIRY = 15 * 60
SETTING = "save_startup"

HINTS = {
    "nxos": "network-admin role",
    "eos": "privilege 15 or a role that allows copy",
    "iosxe": "privilege 15",
    "c9800": "privilege 15",
    "ios": "privilege 15",
    "cbs": "privilege 15",
    "aoscx": "administrators group and https-server rest access-mode read-write",
    "aoss": "manager account",
}
SAVED = "Running configuration saved to the startup configuration."
UNREACHABLE = "The switch could not be reached, so nothing was saved."
OLD_CONNECTOR = "The Stratum Relay is too old to save. It updates itself to this server's version; try again after it has."
EXPIRED = "No poll picked up the save in 15 minutes. Nothing was sent."
MESSAGES = {
    "saved": SAVED,
    "not_needed": "Nothing to save on this platform.",
    "refused": "The switch refused the save. The account needs write access ({hint}).",
    "unconfirmed": "The switch did not confirm the save. The startup configuration may be unchanged.",
    "unreachable": UNREACHABLE,
    "outside": "The switch is outside the permitted management networks.",
    "unsupported": "Stratum cannot save this platform's configuration.",
}
PENDING = ("queued", "sending")


class Setting(BaseModel):
    enabled: bool
    # Each device write has its own switch in Settings › Device writes.
    name: Literal[
        "save_startup",
        "restart",
        "firmware",
        "console",
        "ports",
        "capture",
        "quarantine",
        "logins",
        "service_accounts",
    ] = "save_startup"


WRITE_NAMES = {
    "save_startup": "Save to startup",
    "restart": "Scheduled restarts",
    "firmware": "Scheduled software updates",
    "console": "Configure-mode console",
    "ports": "Port changes",
    "capture": "Packet capture on switches",
    "quarantine": "Block clients on controllers and firewalls",
    "logins": "Password changes on switches",
    "service_accounts": "Stratum's own accounts on devices",
}
# On until a platform administrator turns them off: port changes (port_config.py),
# and the remote console, which is how administrators work on their switches. So are
# Stratum's own accounts (service_accounts.py): each one is asked for by an administrator.
DEFAULT_ON = {"ports", "console", "service_accounts"}


def support(platform):
    """('send'|'not_needed'|'manual'|None, detail) for a platform."""
    if platform in SENT:
        return "send", ""
    if platform in SAVE_NOT_NEEDED:
        return "not_needed", NOT_NEEDED[platform]
    if platform in MANUAL:
        return "manual", MANUAL[platform]
    return None, ""


# ---------------------------------------------------------------- on/off


def forced():
    """Device writes turned on for the whole installation (ChangeGuard)."""
    return os.getenv("STRATUM_CHANGEGUARD") == "1"


def enabled(c, name=SETTING):
    """True when the named device write is on (or ChangeGuard turns every write on)."""
    if forced():
        return True
    value = run(c, "SELECT enabled FROM write_settings WHERE name=:n", n=name).scalar()
    return name in DEFAULT_ON if value is None else bool(value)


def _setting(c, name):
    row = (
        run(
            c,
            "SELECT enabled,actor,updated FROM write_settings WHERE name=:n",
            n=name,
        )
        .mappings()
        .first()
    )
    return {
        "enabled": forced() or (bool(row["enabled"]) if row else name in DEFAULT_ON),
        "forced": forced(),
        "actor": row["actor"] if row else None,
        "updated": row["updated"] if row else None,
    }


def setting(user):
    """Save to startup at the top level (older consoles read it there), and every
    device write under "writes"."""
    require_admin(user, platform=True)
    with db.engine.connect() as c:
        writes = {name: _setting(c, name) for name in WRITE_NAMES}
    return dict(writes[SETTING], writes=writes)


def save_setting(user, data):
    require_admin(user, platform=True)
    with db.engine.begin() as c:
        t = now()
        values = {"n": data.name, "e": int(data.enabled), "a": user["name"], "t": t}
        if not run(
            c,
            "UPDATE write_settings SET enabled=:e,actor=:a,updated=:t WHERE name=:n",
            **values,
        ).rowcount:
            run(
                c,
                "INSERT INTO write_settings(name,enabled,actor,updated) VALUES(:n,:e,:a,:t)",
                **values,
            )
        log(
            c,
            user["name"],
            WRITE_NAMES[data.name] + (" turned on" if data.enabled else " turned off"),
            "Settings",
        )
    return setting(user)


# ---------------------------------------------------------------- queue


def holding(c, uid):
    """Whether a port change is on its way or being undone. The running configuration
    may then hold the switch's undo timer, which must not be saved or backed up."""
    return bool(
        run(
            c,
            """SELECT 1 FROM port_jobs WHERE device=:i AND kind='apply'
            AND (state='sending' OR (state='queued' AND code='undoing'))""",
            i=uid,
        ).first()
    )


def claim(c, uid):
    """True when a queued save rides on this poll. Marks it as sent."""
    if holding(c, uid):
        return False
    if not enabled(c):
        # Turned off after it was queued: never send it.
        run(
            c,
            """UPDATE config_saves SET state='failed',finished=:t,
            reason='Save to startup was turned off before it was sent.'
            WHERE device=:i AND state='queued'""",
            i=uid,
            t=now(),
        )
        return False
    return bool(
        run(
            c,
            """UPDATE config_saves SET state='sending' WHERE device=:i AND state='queued'
            AND requested>:t""",
            i=uid,
            t=now() - EXPIRY,
        ).rowcount
    )


def sending(c, uid):
    return bool(
        run(
            c,
            "SELECT 1 FROM config_saves WHERE device=:i AND state='sending'",
            i=uid,
        ).first()
    )


def outcome(platform, code):
    """(state, reason) from an outcome code. None means the poller never tried."""
    if code is None:
        return "failed", OLD_CONNECTOR
    if code not in MESSAGES:
        code = "unconfirmed"
    state = {"saved": "saved", "not_needed": "not_needed"}.get(code, "failed")
    return state, MESSAGES[code].format(hint=HINTS.get(platform, "write access"))


def record(c, uid, state, reason):
    """Store a finished save. Called inside the poll's transaction."""
    if not run(
        c,
        """UPDATE config_saves SET state=:s,reason=:r,finished=:t
        WHERE device=:i AND state='sending'""",
        s=state,
        r=reason[:300],
        t=now(),
        i=uid,
    ).rowcount:
        return
    row = run(c, "SELECT tenant,site FROM devices WHERE id=:i", i=uid).first()
    if row:
        log(
            c,
            "stratum",
            "Save to startup: "
            + {"saved": "saved", "not_needed": "not needed"}.get(state, "failed"),
            uid,
            row[0],
            row[1],
        )


def _device(c, user, uid):
    row = (
        run(
            c,
            """SELECT id,site,platform,parent FROM devices WHERE id=:i
            AND tenant=:tenant AND (:scope='' OR site=:scope)""",
            i=uid,
            **scope(user),
        )
        .mappings()
        .first()
    )
    if not row:
        raise HTTPException(404, "Device not found")
    return row


def _view(c, user, row):
    kind, detail = support(row["platform"])
    last = (
        run(
            c,
            "SELECT state,reason,actor,requested,finished FROM config_saves WHERE device=:i",
            i=row["id"],
        )
        .mappings()
        .first()
    )
    last = dict(last) if last else None
    if last and last["state"] in PENDING and last["requested"] <= now() - EXPIRY:
        last.update(state="failed", reason=EXPIRED)
    on = enabled(c)
    blocked = ""
    if user["role"] != "admin":
        blocked = "Administrator access required."
    elif kind == "send" and not on:
        blocked = (
            "Save to startup is off. A platform administrator can turn it on in "
            "Settings › Device writes."
        )
    elif kind == "send" and row["parent"]:
        blocked = "This device is read through its console."
    return {
        "support": kind,
        "detail": detail,
        "enabled": on,
        "blocked": blocked,
        "last": last,
    }


def status(user, uid):
    with db.engine.begin() as c:
        return _view(c, user, _device(c, user, uid))


def request(user, uid):
    require_admin(user)
    with db.engine.begin() as c:
        row = _device(c, user, uid)
        view = _view(c, user, row)
        if view["support"] != "send":
            raise HTTPException(
                409,
                view["detail"]
                if view["support"] == "not_needed"
                else "Stratum cannot save this platform's configuration through its API.",
            )
        if view["blocked"]:
            raise HTTPException(409, view["blocked"])
        if view["last"] and view["last"]["state"] in PENDING:
            raise HTTPException(409, "A save is already on its way to this switch.")
        t = now()
        run(c, "DELETE FROM config_saves WHERE device=:i", i=uid)
        run(
            c,
            """INSERT INTO config_saves(device,state,actor,requested)
            VALUES(:i,'queued',:a,:t)""",
            i=uid,
            a=user["name"],
            t=t,
        )
        # Poll now unless a poll is running; the next poll picks it up.
        run(c, "UPDATE devices SET due=0 WHERE id=:i AND until_at<=:t", i=uid, t=t)
        audit(c, user, "Save to startup requested", uid, row["site"])
        return _view(c, user, row)
