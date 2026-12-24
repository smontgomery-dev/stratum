"""List a switch's VRFs from the console and add one.

Requests ride on the same jobs as port changes (port_config.py): whoever polls the
switch sends them, centrally or at the site, with the login stored for it. The device
calls live in drivers.vrf_job and report an outcome code and normalized VRFs only.

Safety:
- A VRF is only ever added. The switch is read first, and a name it already has is
  refused, so no existing VRF or interface is touched.
- The exact lines are shown first. The request names that plan by its digest.
- The switch is read again afterwards. A VRF it did not take as asked is removed again.
- It follows Settings › Device writes › Port changes and the organization's approvals.
- Junos, Dell OS10 and SONiC get the lines to paste. Nothing is sent to them.
"""

import hashlib
import json
import secrets

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field

import approvals
import config_save
import db
import drivers
import platforms
import port_config
from db import run
from port_config import VRFS
from tenancy import log, require_admin

NONE = {
    "aoss": "ArubaOS-Switch has no VRFs.",
    "cbs": "Cisco Business switches have no VRFs.",
    "fortiswitch": "VRFs of a FortiSwitch are not available through its FortiGate.",
    "snmp": "This switch is polled over SNMP, which cannot add VRFs.",
    "unifi-device": "UniFi switches have no VRFs to add from Stratum.",
    "meraki-ms": "Meraki switches are managed in the Meraki dashboard.",
}


class NewVrf(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    name: str = Field(min_length=1, max_length=32)
    description: str = Field("", max_length=drivers.VRF_TEXT)
    rd: str = Field("", max_length=32)
    ipv4: bool = True
    ipv6: bool = False
    save: bool = False
    # The digest of the reviewed plan. Without it the plan is returned, nothing is sent.
    approve: str | None = Field(None, max_length=64)
    # For the second administrator, when the organization requires approvals.
    reason: str = Field("", max_length=300)


def _known(c, uid):
    """The newest list a poller reported: (VRFs, when), or (None, None)."""
    row = run(
        c,
        """SELECT result,finished FROM port_jobs WHERE device=:i AND port=:p
        AND result IS NOT NULL ORDER BY seq DESC LIMIT 1""",
        i=uid,
        p=VRFS,
    ).first()
    return (json.loads(row[0])["vrfs"], row[1]) if row else (None, None)


def _can_save(c, platform):
    return config_save.support(platform)[0] == "send" and config_save.enabled(c)


def _view(c, user, row):
    platform = row["platform"]
    sends = platform in drivers.VRF_PLATFORMS and not row["parent"]
    listed = platform in drivers.VRF_FIELDS and not row["parent"]
    port_config._expire(c, row["id"])
    known, read_at = _known(c, row["id"])
    job = port_config._job(platform, port_config._latest(c, row["id"], VRFS))
    if job:
        job.pop("config")
    on = port_config.enabled(c)
    if sends:
        blocked = port_config._blocked(c, user, row)
    elif listed:
        blocked = ""
    else:
        blocked = NONE.get(platform, "This device has no VRFs Stratum can add.")
    if listed and user["role"] != "admin":
        blocked = "Administrator access is required to add a VRF."
    return {
        "supported": listed,
        # False: the lines are shown for an administrator to paste.
        "sends": sends,
        "platform": platforms.REGISTRY[platform].label or platform,
        "fields": list(drivers.VRF_FIELDS.get(platform, ())),
        "vrfs": known,
        "read": read_at,
        "blocked": blocked,
        "can_enable": bool(sends and not on and user.get("platform_admin")),
        "can_save": bool(sends and _can_save(c, platform)),
        "approval": approvals.required(c, row["tenant"]),
        "job": job,
    }


def view(user, uid):
    with db.engine.begin() as c:
        return _view(c, user, port_config._device(c, user, uid))


def read(user, uid):
    """Queue a read of the switch's VRFs."""
    require_admin(user)
    with db.engine.begin() as c:
        row = port_config._device(c, user, uid)
        if row["platform"] not in drivers.VRF_PLATFORMS or row["parent"]:
            raise HTTPException(409, "Stratum cannot read VRFs from this device.")
        port_config._queue(c, user, row, VRFS, "read", {"kind": "vrfs"})
        return _view(c, user, row)


def _wanted(platform, data):
    """The VRF as the driver takes it. 422 with a plain sentence for a bad value."""
    fields = drivers.VRF_FIELDS[platform]
    families = "ipv4" in fields
    vrf = {
        "name": data.name,
        "description": data.description,
        "rd": data.rd.lower(),
        "ipv4": data.ipv4 if families else None,
        "ipv6": data.ipv6 if families else None,
    }
    if drivers.vrf_valid(platform, vrf):
        return vrf
    name = data.name
    if not drivers.VRF_NAME.fullmatch(name):
        why = "The name can use letters, numbers and . _ -, and starts with a letter or number."
    elif name.lower() in drivers.VRF_RESERVED:
        why = f"{name} is a built-in name. Choose another one."
    elif platform == "sonic" and not (name.startswith("Vrf") and 3 < len(name) <= 15):
        why = "On SONiC the name starts with Vrf and has at most 15 characters, such as VrfGuest."
    elif vrf["description"] and "description" not in fields:
        why = "This platform has no description for a VRF."
    elif not drivers.PORT_TEXT.fullmatch(vrf["description"]):
        why = "The description can use letters, numbers, spaces and . _ - : / ( ) [ ] , # & + @ = *."
    elif vrf["rd"] and "rd" not in fields:
        why = "Stratum does not set a route distinguisher on this platform."
    elif vrf["rd"] and not drivers.rd_valid(platform, vrf["rd"]):
        why = "The route distinguisher looks like 65000:10 or 192.0.2.1:10" + (
            ", or auto." if platform == "nxos" else "."
        )
    else:
        why = "Choose IPv4, IPv6 or both."
    raise HTTPException(422, why)


def _plan(row, vrf, save, known):
    platform = row["platform"]
    for item in known or []:
        if item["name"].lower() == vrf["name"].lower():
            raise HTTPException(409, f"{row['name']} already has VRF {item['name']}.")
        if vrf["rd"] not in ("", "auto") and item["rd"] == vrf["rd"]:
            raise HTTPException(
                409, f"VRF {item['name']} already uses route distinguisher {vrf['rd']}."
            )
    fields = drivers.VRF_FIELDS[platform]
    families = [n for n, f in (("IPv4", "ipv4"), ("IPv6", "ipv6")) if vrf[f]]
    return {
        "changes": [
            {"label": label, "before": "", "after": value}
            for label, value in (
                ("VRF", vrf["name"]),
                ("Description", vrf["description"]),
                ("Route distinguisher", vrf["rd"]),
                (
                    "Address families",
                    " and ".join(families) if "ipv4" in fields else "",
                ),
            )
            if value
        ],
        "lines": drivers.vrf_lines(platform, vrf),
        "save": save,
        "digest": hashlib.sha256(
            json.dumps([row["id"], vrf, save], sort_keys=True).encode()
        ).hexdigest(),
    }


def add(user, uid, data):
    """Return the plan for a new VRF, or queue it once the plan is approved."""
    require_admin(user)
    with db.engine.begin() as c:
        row = port_config._device(c, user, uid)
        state = _view(c, user, row)
        if state["blocked"]:
            raise HTTPException(409, state["blocked"])
        vrf = _wanted(row["platform"], data)
        save = bool(data.save and state["can_save"])
        plan = _plan(row, vrf, save, state["vrfs"])
        if data.approve is None:
            return {"plan": plan}
        if not state["sends"]:
            raise HTTPException(409, "Paste these lines on the switch yourself.")
        if not secrets.compare_digest(data.approve, plan["digest"]):
            raise HTTPException(
                409, "The VRF differs from the one you reviewed. Review it again."
            )
        payload = {"vrf": vrf, "save": save}
        if state["approval"]:
            asked = approvals.ask(
                c,
                user,
                "vrf",
                target=f"{row['id']} {vrf['name'].lower()}",
                device=row,
                reason=data.reason,
                payload={
                    **payload,
                    "title": f"VRF {vrf['name']}",
                    "changes": plan["changes"],
                    "devices": [{"name": row["name"], "lines": plan["lines"]}],
                },
            )
            return {**_view(c, user, row), "asked": asked}
        send(c, user, row, payload)
        return _view(c, user, row)


def send(c, user, row, payload):
    """Queue exactly the VRF that was reviewed, or approved by a second administrator."""
    vrf, save = payload["vrf"], payload["save"]
    ref = port_config._queue(
        c, user, row, VRFS, "apply", {"kind": "vrf", "vrf": vrf, "save": save}
    )
    log(
        c,
        user["name"],
        "VRF requested",
        row["id"],
        row["tenant"],
        row["site"],
        {"vrf": vrf["name"], "save": save},
    )
    return ref
