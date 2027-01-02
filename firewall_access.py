"""What an administrator allowed Stratum to do on one firewall, off until turned on.

A firewall is only read until an administrator turns on one of these, for that firewall:

- config: change its rules, addresses and services (firewall_config.py),
- quarantine: ban the IP addresses of a client in quarantine (firewall_ban.py),
- web: open its own web page through Stratum (firewall_web.py), for named people.

It is a second lock: a change also needs an API token that may write, and the page needs
the firewall's own sign-in. Turning either on or off is in the audit log.
"""

import json

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field

import config_save
import db
import drivers
import platforms
import port_config
from db import now, run
from tenancy import log, require_admin

# Makes that can ban a client's address (firewall_ban.py).
HOLDS = ("fortigate",)
# Where the page of a make is when its sign-in here names no port.
PORTS = {"watchguard": 8080, "sophos": 4444}
# What to look at when no page answers.
HINTS = {
    "watchguard": "A Firebox has its page on 8080, for the networks in its policy "
    "WatchGuard Web UI: the Stratum Relay's network has to be one of them.",
}
NONE = {
    "config": False,
    "quarantine": False,
    "web": False,
    "web_users": [],
    "web_port": None,  # Not chosen yet: the port of the API, or 443.
    "actor": None,
    "stamp": None,
}


def of(c, uid):
    row = (
        run(c, "SELECT * FROM firewall_access WHERE device=:i", i=uid)
        .mappings()
        .first()
    )
    if not row:
        return dict(NONE)
    return {
        "config": bool(row["config"]),
        "quarantine": bool(row["quarantine"]),
        "web": bool(row["web"]),
        "web_users": json.loads(row["web_users"]),
        "web_port": row["web_port"],
        "actor": row["actor"],
        "stamp": row["stamp"],
    }


def firewall(c, user, uid):
    """The device row of a firewall in this person's scope, or 404."""
    row = port_config._device(c, user, uid)
    if not platforms.is_firewall(row["platform"]) or row["parent"]:
        raise HTTPException(404, "Firewall not found")
    return row


def port(c, uid):
    """Where the firewall's page most likely is: where its API is."""
    secret, platform = run(
        c, "SELECT secret,platform FROM devices WHERE id=:i", i=uid
    ).one()
    usual = PORTS.get(platform, 443)
    try:
        login = json.loads(db.vault().decrypt(secret.encode()))
        found = drivers.api_login(*login)[1]
    except Exception:  # noqa: BLE001 - an unreadable sign-in says no port
        return usual
    return usual if found == 443 else found


def administrators(c, tenant, site):
    """Who may be named for the web page: administrators of this firewall's site."""
    import tenancy

    out = []
    for name, role in run(
        c, "SELECT name,role FROM users WHERE disabled IS NULL ORDER BY name"
    ).all():
        try:
            user = tenancy.context(c, {"name": name, "role": role}, tenant, None)
        except HTTPException:
            continue
        if user["role"] == "admin" and user["scope"] in ("", None, site):
            out.append(name)
    return out


class Access(BaseModel):
    model_config = ConfigDict(extra="forbid")
    config: bool | None = None
    quarantine: bool | None = None
    web: bool | None = None
    web_users: list[str] | None = Field(None, max_length=200)


def change(user, uid, data: Access):
    # The switch itself is for administrators of the whole organization.
    require_admin(user, organization=True)
    import firewall_device
    import firewall_web

    with db.engine.begin() as c:
        row = firewall(c, user, uid)
        old = of(c, uid)
        new = {
            k: old[k] if getattr(data, k) is None else getattr(data, k)
            for k in ("config", "quarantine", "web", "web_users")
        }
        if new["quarantine"] and not old["quarantine"] and row["platform"] not in HOLDS:
            raise HTTPException(409, "Stratum cannot hold clients at this make of firewall yet.")  # fmt: skip
        if old["quarantine"] and not new["quarantine"]:
            held = run(
                c,
                """SELECT COUNT(*) FROM quarantines WHERE device=:i AND method='firewall'
                AND state IN ('waiting','applying','active','releasing')""",
                i=uid,
            ).scalar()
            if held:
                raise HTTPException(
                    409,
                    f"This firewall holds {held} client{'s' * (held > 1)} in quarantine. "
                    "Release them first under Security › Quarantine.",
                )
        if new["config"] and not old["config"] and row["platform"] not in firewall_device.TOPICS:  # fmt: skip
            raise HTTPException(409, "Stratum cannot change this make of firewall yet.")
        if new["web"] and not old["web"]:
            why = firewall_web.unready(row)
            if why:
                raise HTTPException(409, why)
        known = administrators(c, row["tenant"], row["site"])
        # Somebody who lost access is dropped without an error.
        if data.web_users is not None and set(data.web_users) - set(known) - set(old["web_users"]):  # fmt: skip
            raise HTTPException(422, "Choose administrators of this site.")
        new["web_users"] = sorted(set(new["web_users"]) & set(known))
        if new["web"] and not new["web_users"]:
            raise HTTPException(422, "Choose who may open the firewall's web page.")
        changed = [k for k in new if new[k] != old[k]]
        if changed:
            # The page's port and its confirmed certificate stay as they are.
            run(
                c,
                """INSERT INTO firewall_access(device,config,quarantine,web,web_users,web_port,actor,stamp)
                VALUES(:i,:config,:hold,:web,:u,:p,:a,:t) ON CONFLICT(device) DO UPDATE SET
                config=excluded.config,quarantine=excluded.quarantine,web=excluded.web,web_users=excluded.web_users,
                actor=excluded.actor,stamp=excluded.stamp""",
                i=uid,
                config=int(new["config"]),
                hold=int(new["quarantine"]),
                web=int(new["web"]),
                u=json.dumps(new["web_users"]),
                p=port(c, uid),
                a=user["name"],
                t=now(),
            )
            log(
                c,
                user["name"],
                "Firewall access changed",
                uid,
                row["tenant"],
                row["site"],
                {k: {"before": old[k], "after": new[k]} for k in changed},
            )
    if changed:
        firewall_web.recheck(uid)
    return view(user, uid)


def view(user, uid):
    require_admin(user)
    import firewall_device
    import firewall_web

    with db.engine.connect() as c:
        row = firewall(c, user, uid)
        found = of(c, uid)
        return {
            **found,
            "web_port": found["web_port"] or port(c, uid),
            "can_config": row["platform"] in firewall_device.TOPICS,
            "can_quarantine": row["platform"] in HOLDS,
            "quarantine_ready": config_save.enabled(c, "quarantine"),
            "can_change": user["role"] == "admin" and not user["scope"],
            "web_problem": firewall_web.unready(row),
            "web_address": firewall_web.address(user),
            "me": user["name"],
            "web_open": bool(found["web"] and user["name"] in found["web_users"]),
            "people": administrators(c, row["tenant"], row["site"]),
        }
