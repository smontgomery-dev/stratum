"""Save a switch's running configuration to its startup configuration.

One fixed, documented call per platform and nothing else: no configuration lines, no
command input. The request is queued by an administrator and sent on the device's
next poll by the central worker, with the device's stored credentials, like
Config backups. Sites polled by a site connector are not supported yet.

Writes stay off by default. The installation turns this on with
STRATUM_CONFIG_SAVE=1 (./stratumctl config-save on); STRATUM_CHANGEGUARD=1 also
allows it, because that already turns device writes on.

Vendor references (checked 2026-12-19):
- NX-OS: `copy running-config startup-config` through NX-API CLI (the Cisco NX-API
  reference "Copy Running-Config Startup-Config"; Ansible's nxapi save sends the
  same command).
- EOS: eAPI `runCmds` with `enable` first, then `copy running-config
  startup-config` (EOS Configuration Files guide; eAPI needs `enable` for
  privileged commands).
- IOS XE and Catalyst 9800: RESTCONF RPC `POST /restconf/operations/cisco-ia:save-config`
  (Cisco-IA YANG model, the RESTCONF equivalent of `write memory`).
- Classic IOS: `write memory` over SSH with the pinned host key.
- AOS-CX: `PUT /rest/v10.08/fullconfigs/startup-config?from=/rest/v10.08/fullconfigs/running-config`
  (AOS-CX REST "Copy to/from running-config or startup-config"). Needs
  `https-server rest access-mode read-write`.
- AOS-S: `write memory` through the fixed REST v7 /cli resource (manager account).
- Junos commits are already persistent; UniFi saves on its own. Nothing to send.
- Dell OS10, SONiC and ArubaOS 8: no documented API save was verified, so the console
  shows the command to run in the Remote console instead.
"""

import asyncio
import os
import re

from fastapi import HTTPException

import db
from db import now, run
from drivers import ArubaCX, ArubaOS, HttpsMonitor, permitted, ssh_connect
from tenancy import audit, log, require_admin, scope

NXOS = "copy running-config startup-config"
EOS = ("enable", "copy running-config startup-config")
XE = "/restconf/operations/cisco-ia:save-config"
IOS = "write memory"
AOSS = "write memory"
AOSCX = "/fullconfigs/startup-config?from={api}/fullconfigs/running-config"

SENT = ("nxos", "eos", "iosxe", "c9800", "ios", "aoscx", "aoss")
NOT_NEEDED = {
    "junos": "Junos keeps every committed change across reboots. Nothing to save.",
    "unifi": "UniFi saves changes on its own. Nothing to save.",
    "unifi-device": "UniFi saves changes on its own. Nothing to save.",
}
# Shown instead of a button. Each line is the vendor's documented save command.
MANUAL = {
    "os10": "write memory",
    "sonic": "sudo config save -y",
    "aos8": "write memory",
}
# A save request that no poll picked up in this time is reported as failed.
EXPIRY = 15 * 60
TIMEOUT = 30

# Fixed outcomes. Raw device replies never reach the database or the browser.
FAILED = (
    "The switch did not confirm the save. The startup configuration may be unchanged."
)
REFUSED = "The switch refused the save. The account needs write access ({hint})."
UNREACHABLE = "The switch could not be reached, so nothing was saved."
HINTS = {
    "nxos": "network-admin role",
    "eos": "privilege 15 or a role that allows copy",
    "iosxe": "privilege 15",
    "c9800": "privilege 15",
    "ios": "privilege 15",
    "aoscx": "administrators group and https-server rest access-mode read-write",
    "aoss": "manager account",
}


def enabled():
    return "1" in (os.getenv("STRATUM_CONFIG_SAVE"), os.getenv("STRATUM_CHANGEGUARD"))


def support(platform):
    """('send'|'not_needed'|'manual'|None, detail) for a platform."""
    if platform in SENT:
        return "send", ""
    if platform in NOT_NEEDED:
        return "not_needed", NOT_NEEDED[platform]
    if platform in MANUAL:
        return "manual", MANUAL[platform]
    return None, ""


# ---------------------------------------------------------------- device calls


async def _nxos(addr, username, password, transport):
    async with HttpsMonitor(transport).client(addr, username, password) as client:
        r = await client.post(
            "/ins",
            json={
                "ins_api": {
                    "version": "1.0",
                    "type": "cli_show_ascii",
                    "chunk": "0",
                    "sid": "1",
                    "input": NXOS,
                    "output_format": "json",
                }
            },
            timeout=TIMEOUT,
        )
        r.raise_for_status()
        out = r.json()["ins_api"]["outputs"]["output"]
        if str(out.get("code")) != "200":
            raise (
                PermissionError()
                if str(out.get("code")) in ("401", "403")
                else ValueError()
            )
        if re.search(r"(?i)\b(?:fail|error|denied)", str(out.get("body") or "")):
            raise ValueError()


async def _eos(addr, username, password, transport):
    async with HttpsMonitor(transport).client(addr, username, password) as client:
        r = await client.post(
            "/command-api",
            json={
                "jsonrpc": "2.0",
                "method": "runCmds",
                "id": 1,
                "params": {"version": 1, "cmds": list(EOS), "format": "text"},
            },
            timeout=TIMEOUT,
        )
        r.raise_for_status()
        reply = r.json()
        if reply.get("error"):
            message = str(reply["error"].get("message") or "")
            raise (
                PermissionError()
                if re.search(r"(?i)authoriz|privilege|denied", message)
                else ValueError()
            )
        if len(reply.get("result") or []) != len(EOS):
            raise ValueError()


async def _iosxe(addr, username, password, transport):
    async with HttpsMonitor(transport).client(addr, username, password) as client:
        r = await client.post(
            XE,
            headers={
                "Accept": "application/yang-data+json",
                "Content-Type": "application/yang-data+json",
            },
            timeout=TIMEOUT,
        )
        r.raise_for_status()
        if r.status_code == 204 or not r.content:
            return
        result = str((r.json().get("cisco-ia:output") or {}).get("result") or "")
        if not re.search(r"(?i)success", result):
            raise ValueError()


async def _ios(addr, username, password, transport):
    async with ssh_connect(
        addr,
        username=username,
        password=password,
        known_hosts=os.environ["DEVICE_KNOWN_HOSTS"],
        config=None,
        agent_path=None,
        client_keys=None,
        preferred_auth="password",
    ) as session:
        output = await session.run(IOS, check=True, timeout=TIMEOUT, encoding="utf-8")
        if "[OK]" not in str(output.stdout):
            raise ValueError()


async def _aoscx(addr, username, password, transport):
    driver = ArubaCX(transport)
    async with driver.client(addr, username, password) as client:
        r = await client.put(driver.API + AOSCX.format(api=driver.API), timeout=TIMEOUT)
        r.raise_for_status()


async def _aoss(addr, username, password, transport):
    driver = ArubaOS(transport)
    async with driver.client(addr, username, password) as client:
        await driver.cli(client, AOSS)


CALLS = {
    "nxos": _nxos,
    "eos": _eos,
    "iosxe": _iosxe,
    "c9800": _iosxe,
    "ios": _ios,
    "aoscx": _aoscx,
    "aoss": _aoss,
}


async def save(platform, addr, account, transport=None):
    """Send the platform's one save call. Returns (state, reason); never raises."""
    kind, detail = support(platform)
    if kind == "not_needed":
        return "not_needed", detail
    if kind != "send":
        return "failed", "Stratum cannot save this platform's configuration."
    if not permitted(addr):
        return "failed", "The switch is outside the permitted management networks."
    username, password = account
    try:
        await asyncio.wait_for(
            CALLS[platform](addr, username, password, transport), TIMEOUT + 5
        )
    except PermissionError:
        return "failed", REFUSED.format(hint=HINTS[platform])
    except Exception as exc:  # noqa: BLE001 - fixed outcomes only, no raw replies
        status = getattr(getattr(exc, "response", None), "status_code", None)
        if status in (401, 403):
            return "failed", REFUSED.format(hint=HINTS[platform])
        if status is None and not isinstance(exc, (ValueError, KeyError, TypeError)):
            return "failed", UNREACHABLE
        return "failed", FAILED
    return "saved", "Running configuration saved to the startup configuration."


# ---------------------------------------------------------------- queue


def due(c, uid):
    return bool(
        run(
            c,
            "SELECT 1 FROM config_saves WHERE device=:i AND state='queued' AND requested>:t",
            i=uid,
            t=now() - EXPIRY,
        ).scalar()
    )


def record(c, uid, state, reason):
    """Store a finished save. Called inside the poll's transaction."""
    run(
        c,
        "UPDATE config_saves SET state=:s,reason=:r,finished=:t WHERE device=:i AND state='queued'",
        s=state,
        r=reason[:300],
        t=now(),
        i=uid,
    )
    row = run(c, "SELECT tenant,site,name FROM devices WHERE id=:i", i=uid).first()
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
            """SELECT id,site,platform,parent,until_at FROM devices WHERE id=:i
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


def _remote(c, user, site):
    return bool(
        run(
            c,
            "SELECT 1 FROM remote_sites WHERE tenant=:t AND site=:s",
            t=user["tenant"],
            s=site,
        ).first()
    )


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
    if last and last["state"] == "queued" and last["requested"] <= now() - EXPIRY:
        last.update(
            state="failed",
            reason="No poll picked up the save in 15 minutes. Nothing was sent.",
        )
    blocked = ""
    if user["role"] != "admin":
        blocked = "Administrator access required."
    elif kind == "send" and not enabled():
        blocked = "Device writes are off on this server. Turn them on with: sudo ./stratumctl config-save on"
    elif kind == "send" and _remote(c, user, row["site"]):
        blocked = "This site is polled by a site connector. Saving through a connector is not available yet; use the Remote console."
    elif kind == "send" and row["parent"]:
        blocked = "This device is read through its console."
    return {
        "support": kind,
        "detail": detail,
        "enabled": enabled(),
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
        if view["last"] and view["last"]["state"] == "queued":
            raise HTTPException(409, "A save is already queued for this switch.")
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
        # Poll now unless a poll is running; the running poll's next turn picks it up.
        run(c, "UPDATE devices SET due=0 WHERE id=:i AND until_at<=:t", i=uid, t=t)
        audit(c, user, "Save to startup requested", uid, row["site"])
        return _view(c, user, row)
