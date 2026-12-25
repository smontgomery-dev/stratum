"""Change a UniFi console's networks and Wi-Fi networks from Stratum.

The way of firewall_config.py: Stratum reads the controller, a form changes one item, the
review says what it does, and the change goes out only when the item is still what the
review showed. Requests ride on port_jobs (port_config.py) and are carried out by
unifi_config.py, always as requests to the controller and never over SSH.

A console is only read until an administrator allows changes for it. That one switch
(firewall_access.py keeps it, with those of the firewalls) covers the ports of its
switches too. Settings > Device writes and approvals count on top.

A Wi-Fi password is encrypted in the request, taken out when the request is done, and is
never in an answer, a review or the audit log.
"""

import hashlib
import hmac
import json
import secrets
from typing import Annotated, Literal

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field

import approvals
import db
import firewall_access
import port_config
import unifi_config as device
from db import now, run, vault
from tenancy import log, require_admin

SETTINGS = device.SETTINGS
Ref = Annotated[str, Field(max_length=64)]
OFF = (
    "Stratum only reads this UniFi controller. An administrator can allow changes for it "
    "under Networks and Wi-Fi on the console's page."
)
# What the page says cannot be done, and why. Each line was checked on 2026-12-24.
LIMITS = (
    (
        "Networks with addresses, DHCP or firewall rules",
        (
            "Adding, renaming and removing VLANs works. A network UniFi also routes has "
            "settings that depend on each other, so change those in UniFi."
        ),
    ),
    (
        "Ports with a port profile, link aggregation or mirroring",
        "Only their description can change here. The rest is set in UniFi.",
    ),
    (
        "A switch's own uplink",
        (
            "Turning it off or moving its VLAN would cut the switch off from its "
            "controller, which could then not put it back."
        ),
    ),
    (
        "Switches that are offline",
        "The controller would keep the change and apply it later, unseen.",
    ),
    (
        "Spanning tree, MTU, port isolation and access point radios",
        "Not in Stratum yet. Change them in UniFi.",
    ),
)


class Item(BaseModel):
    model_config = ConfigDict(extra="forbid")


# ---- what a poller reports. A connector is not trusted, so every field is bounded.


class Place(Item):
    ref: Ref
    name: Ref


class Network(Item):
    id: Ref
    site: Ref
    name: str = Field(max_length=128)
    vlan: Annotated[int, Field(ge=1, le=4094)] | None
    fixed: bool


class Wifi(Item):
    id: Ref
    site: Ref
    name: Ref
    enabled: bool
    hidden: bool
    security: Literal["open", "wpa2", "wpa2wpa3", "wpa3", "other"]
    network: Ref


class State(Item):
    sites: list[Place] = Field(max_length=20)
    networks: list[Network] = Field(max_length=20 * device.ROWS)
    wifi: list[Wifi] = Field(max_length=20 * device.ROWS)


def clean(outcome):
    """What is stored of a result: {"settings"} or None."""
    if outcome.settings is None:
        return None
    found = State.model_validate(outcome.settings, strict=True)
    return {"settings": found.model_dump()}


# ---- what the forms send


class Values(BaseModel):
    model_config = ConfigDict(extra="forbid")
    site: Ref = ""
    name: str = Field("", max_length=64)
    vlan: Annotated[int, Field(ge=1, le=4094)] | None = None
    enabled: bool = True
    hidden: bool = False
    security: Literal["open", "wpa2", "wpa2wpa3", "wpa3", "other"] = "wpa2"
    network: Ref = ""
    # Empty keeps the password there is.
    password: str = Field("", max_length=64)


class Change(BaseModel):
    model_config = ConfigDict(extra="forbid")
    topic: Literal["networks", "wifi"]
    # The item to change or remove. Empty adds one.
    item: Ref = ""
    remove: bool = False
    values: Values = Field(default_factory=Values)
    confirm: bool = False
    # The digest of the reviewed plan. Without it the plan is returned, nothing is sent.
    approve: str | None = Field(None, max_length=64)
    reason: str = Field("", max_length=300)


class Access(BaseModel):
    model_config = ConfigDict(extra="forbid")
    config: bool


def bad(why):
    return HTTPException(422, why)


# ---------------------------------------------------------------- the switch


def allowed(c, console):
    """Whether an administrator allowed changes through this console."""
    return firewall_access.of(c, console)["config"]


def console_of(c, user, uid):
    """The console row for a console or one of its devices, in this person's scope."""
    row = port_config._device(c, user, uid)
    if row["platform"] == device.PLATFORM and row["parent"]:
        row = port_config._device(c, user, row["parent"])
    if row["platform"] != "unifi" or row["parent"]:
        raise HTTPException(404, "UniFi controller not found")
    return row


def allow(user, uid, data: Access):
    """Allow changes through one console, or go back to reading only."""
    require_admin(user, organization=True)
    with db.engine.begin() as c:
        row = console_of(c, user, uid)
        old = allowed(c, row["id"])
        if old != data.config:
            run(
                c,
                """INSERT INTO firewall_access(device,config,web,web_users,web_port,actor,stamp)
                VALUES(:i,:config,0,'[]',443,:a,:t) ON CONFLICT(device) DO UPDATE SET
                config=excluded.config,actor=excluded.actor,stamp=excluded.stamp""",
                i=row["id"],
                config=int(data.config),
                a=user["name"],
                t=now(),
            )
            log(
                c,
                user["name"],
                "UniFi changes allowed" if data.config else "UniFi changes turned off",
                row["id"],
                row["tenant"],
                row["site"],
            )
        return _view(c, user, row)


# ---------------------------------------------------------------- what the page shows


def _known(c, uid):
    row = run(
        c,
        """SELECT result,finished FROM port_jobs WHERE device=:i AND port=:p
        AND result IS NOT NULL ORDER BY seq DESC LIMIT 1""",
        i=uid,
        p=SETTINGS,
    ).first()
    return (json.loads(row[0])["settings"], row[1]) if row else (None, None)


def blocked(c, user, row, write=False):
    """Why nothing can be read, or with write changed, now. "" when it can."""
    if user["role"] != "admin":
        return "Administrator access is required to configure a UniFi controller."
    if not write:
        return ""
    if not allowed(c, row["id"]):
        return "Stratum only reads this controller."
    if not port_config.enabled(c):
        return (
            "Device changes are turned off. A platform administrator can turn them on "
            "in Settings › Device writes."
        )
    return ""


def _view(c, user, row):
    port_config._expire(c, row["id"])
    state = read_at = None
    if user["role"] == "admin":
        state, read_at = _known(c, row["id"])
    job = port_config._job(row["platform"], port_config._latest(c, row["id"], SETTINGS))
    if job:
        job.pop("config")
    return {
        "id": row["id"],
        "name": row["name"],
        "state": state,
        "read": read_at,
        "blocked": blocked(c, user, row),
        # Why it can be looked at and not changed, or "".
        "read_only": blocked(c, user, row, True),
        "config": allowed(c, row["id"]),
        "can_allow": user["role"] == "admin" and not user["scope"],
        "approval": approvals.required(c, row["tenant"]),
        "limits": [{"what": a, "why": b} for a, b in LIMITS],
        "job": job,
    }


def view(user, uid):
    require_admin(user)
    with db.engine.begin() as c:
        return _view(c, user, console_of(c, user, uid))


def read(user, uid):
    require_admin(user)
    with db.engine.begin() as c:
        row = console_of(c, user, uid)
        if why := blocked(c, user, row):
            raise HTTPException(409, why)
        port_config._queue(
            c, user, row, SETTINGS, "read", {"kind": "unifi", "op": "read"}
        )
        return _view(c, user, row)


# ---------------------------------------------------------------- from a form to an item


def _site(state, wanted):
    refs = [s["ref"] for s in state["sites"]]
    if wanted in refs:
        return wanted
    if not wanted and len(refs) == 1:
        return refs[0]
    raise bad("Choose the UniFi site.")


def _network(state, form, before):
    item = {
        "site": before["site"] if before else _site(state, form.site),
        "name": form.name.strip(),
        "vlan": form.vlan,
    }
    if not item["name"] or not item["name"].isprintable():
        raise bad("Give the network a name.")
    if not item["vlan"] or item["vlan"] < 2:
        raise bad("The VLAN is a number from 2 to 4094.")
    others = [
        n
        for n in state["networks"]
        if n["site"] == item["site"] and n["id"] != (before or {}).get("id")
    ]
    # UniFi takes a second network of the same name, and nobody can tell them apart.
    if any(n["name"].lower() == item["name"].lower() for n in others):
        raise HTTPException(409, "Another network already has this name.")
    if any(n["vlan"] == item["vlan"] for n in others):
        raise HTTPException(409, f"VLAN {item['vlan']} already exists.")
    return item


def _wifi(state, form, before):
    name = form.name if before and form.name == before["name"] else form.name.strip()
    item = {
        "site": before["site"] if before else _site(state, form.site),
        "name": name,
        "enabled": form.enabled,
        "hidden": form.hidden,
        "security": form.security,
        "network": form.network,
    }
    if not device.ssid(name):
        raise bad("The Wi-Fi name has 1 to 32 characters.")
    if any(
        w["name"] == name and w["site"] == item["site"]
        for w in state["wifi"]
        if w["id"] != (before or {}).get("id")
    ):
        raise HTTPException(409, "Another Wi-Fi network already has this name.")
    known = {n["id"] for n in state["networks"] if n["site"] == item["site"]}
    if item["network"] not in known | {(before or {}).get("network")}:
        raise bad("Choose the network its clients join.")
    if item["security"] == "other" and (before or {}).get("security") != "other":
        raise bad("Choose the security.")
    if form.password:
        if item["security"] in ("open", "other"):
            raise bad("This kind of security has no password here.")
        if not device.SSID_KEY.fullmatch(form.password):
            raise bad(
                "A Wi-Fi password has 8 to 63 letters, digits, spaces or common symbols."
            )
    elif item["security"] not in ("open", (before or {}).get("security")) and (
        not before or before["security"] in ("open", "other")
    ):
        raise bad("Give the Wi-Fi network a password.")
    return item


BUILD = {"networks": _network, "wifi": _wifi}
WORDS = {"networks": "network", "wifi": "Wi-Fi network"}


def _wanted(state, data):
    """(the item as it is, before, after): before and after without what UniFi adds."""
    topic, found = data.topic, {}
    if data.item:
        found = next((x for x in state[topic] if x["id"] == data.item), None)
        if not found:
            raise HTTPException(
                409, "This is no longer on the controller. Read it again."
            )
        if found.get("fixed"):
            raise HTTPException(
                409, "UniFi routes this network, so it is changed in UniFi."
            )
    before = device.compared(topic, found)
    if data.remove:
        if not found:
            raise bad("Choose what to remove.")
        return found, before, {}
    after = BUILD[topic](state, data.values, found)
    if after == before and not data.values.password:
        raise HTTPException(409, "Nothing would change.")
    return found, before, after


# ---------------------------------------------------------------- the review


SECURITY = {
    "open": "Open, no password",
    "wpa2": "WPA2",
    "wpa2wpa3": "WPA2 and WPA3",
    "wpa3": "WPA3 only",
    "other": "Set in UniFi",
}


def _shown(state, topic, item):
    if not item:
        return {}
    several = len(state["sites"]) > 1
    place = next((s["name"] for s in state["sites"] if s["ref"] == item["site"]), "")
    where = {"UniFi site": place} if several else {}
    if topic == "networks":
        return {**where, "Name": item["name"], "VLAN": str(item["vlan"] or "None")}
    net = next((n for n in state["networks"] if n["id"] == item["network"]), None)
    return {
        **where,
        "Name": item["name"],
        "State": "On" if item["enabled"] else "Off",
        "Security": SECURITY[item["security"]],
        "Network": net["name"] if net else "Default",
        "Name is broadcast": "No" if item["hidden"] else "Yes",
    }


def _changes(state, data, before, after):
    old, new = (_shown(state, data.topic, x) for x in (before, after))
    if not after:
        return [{"label": k, "before": v, "after": "Removed"} for k, v in old.items()]
    out = [
        {"label": k, "before": old.get(k, ""), "after": v}
        for k, v in new.items()
        if old.get(k) != v
    ]
    if data.values.password:
        out.append(
            {"label": "Password", "before": "Set" if before else "", "after": "New"}
        )
    return out


def _judge(state, data, found, before, after):
    """(warnings, whether they have to be confirmed)."""
    warn = []
    if data.topic == "networks":
        users = [w["name"] for w in state["wifi"] if found and w["network"] == found["id"]]  # fmt: skip
        if not after:
            if users:
                raise HTTPException(
                    409, f"Still used by the Wi-Fi network {', '.join(users[:3])}."
                )
            return ["The controller refuses this while a port still uses the network."], True  # fmt: skip
        if before and before["vlan"] != after["vlan"]:
            warn.append(
                "Every port and Wi-Fi network that uses it moves to the new VLAN at "
                "once, on every switch and access point of this UniFi site."
            )
            return warn, True
        if not before:
            warn.append(
                "UniFi only carries this VLAN. Its addresses, DHCP and internet access "
                "come from your router or firewall."
            )
        return warn, False
    on = bool(before and before["enabled"])
    if not after:
        if on:
            warn.append("Everyone on this Wi-Fi network is disconnected.")
        warn.append("Stratum cannot bring its password back.")
        return warn, True
    if on and not after["enabled"]:
        warn.append("Everyone on this Wi-Fi network is disconnected.")
    elif on or after["enabled"]:
        warn.append(
            "Access points can restart their radios, so all Wi-Fi may drop for some seconds."
        )
    if on and (data.values.password or before["name"] != after["name"]):
        warn.append("Every device has to join again with the new name or password.")
    if after["security"] == "open" and (before or {}).get("security") != "open":
        warn.append("Anybody nearby can join it.")
    if after["security"] == "wpa3" and (before or {}).get("security") != "wpa3":
        warn.append("Devices without WPA3 cannot join.")
    if on and before["network"] != after["network"]:
        warn.append("Its clients move to another network and get new addresses.")
    return warn, on or after["security"] == "open"


def _digest(row, data, before, after):
    """The password counts, under the installation's key: a digest reaches the browser
    and must not help anyone to guess it."""
    key = data.values.password if after else ""
    mark = hmac.new(db.installation_key(), key.encode(), "sha256").hexdigest()
    whole = [row["id"], data.topic, data.item, before, after, mark if key else ""]
    return hashlib.sha256(json.dumps(whole, sort_keys=True).encode()).hexdigest()


def _plan(row, state, data):
    found, before, after = _wanted(state, data)
    warnings, serious = _judge(state, data, found, before, after)
    key = data.values.password if after else ""
    if not device.valid(data.topic, before, after, key):
        raise HTTPException(
            409, "This has a value Stratum does not send. Change it in UniFi."
        )
    word = "Remove" if not after else "Change" if before else "Add"
    return {
        "before": before,
        "after": after,
        "title": f"{word} {WORDS[data.topic]} {(before or after)['name']}",
        "changes": _changes(state, data, before, after),
        "warnings": warnings,
        "needs_confirm": serious,
        "digest": _digest(row, data, before, after),
    }


def change(user, uid, data: Change):
    """Return the plan of a change, or queue it once the plan is approved."""
    require_admin(user)
    with db.engine.begin() as c:
        row = console_of(c, user, uid)
        if why := blocked(c, user, row, True):
            raise HTTPException(409, why)
        state, _ = _known(c, row["id"])
        if not state:
            raise HTTPException(409, "Read the controller first.")
        plan = _plan(row, state, data)
        if data.approve is None:
            return {"plan": plan}
        if not secrets.compare_digest(data.approve, plan["digest"]):
            raise HTTPException(
                409, "The change differs from the one you reviewed. Review it again."
            )
        if plan["needs_confirm"] and not data.confirm:
            raise HTTPException(409, "Confirm that you have read the warnings.")
        key = data.values.password if plan["after"] else ""
        payload = {
            "unifi": {
                "topic": data.topic,
                "item": data.item,
                "before": plan["before"],
                "after": plan["after"],
                "sealed": vault().encrypt(key.encode()).decode() if key else "",
            },
            "title": plan["title"],
        }
        if approvals.required(c, row["tenant"]):
            asked = approvals.ask(
                c,
                user,
                "unifi",
                target=f"{row['id']} {data.topic} {(plan['before'] or plan['after'])['name']}"[
                    :300
                ],
                device=row,
                reason=data.reason,
                payload={
                    **payload,
                    "changes": plan["changes"],
                    "devices": [{"name": row["name"], "lines": []}],
                    "warnings": plan["warnings"],
                },
            )
            return {**_view(c, user, row), "asked": asked}
        send(c, user, row, payload)
        return _view(c, user, row)


def send(c, user, row, payload):
    """Queue exactly the change that was reviewed, or approved by a second person."""
    job = payload["unifi"]
    ref = port_config._queue(
        c,
        user,
        row,
        SETTINGS,
        "apply",
        # "undo": at a site with a connector, also check that it still answers.
        {"kind": "unifi", "op": "apply", "undo": "skip", **job},
    )
    log(
        c,
        user["name"],
        "UniFi change requested",
        row["id"],
        row["tenant"],
        row["site"],
        {
            "topic": job["topic"],
            "item": (job["after"] or job["before"])["name"],
            "action": "remove"
            if not job["after"]
            else "change"
            if job["before"]
            else "add",
            "password": bool(job["sealed"]),
        },
    )
    return ref


def unseal(job):
    """The job as the poller gets it, on its way out."""
    sealed = job.pop("sealed", "")
    if sealed:
        job["key"] = vault().decrypt(sealed.encode()).decode()
    return job


def scrub(c, uid):
    """A request that has ended no longer needs its password, however it ended."""
    for row in run(
        c,
        """SELECT id,job FROM port_jobs WHERE device=:i AND port=:p AND kind='apply'
        AND state IN ('done','failed') AND job LIKE '%"sealed": "g%'""",
        i=uid,
        p=SETTINGS,
    ).all():
        job = json.loads(row[1])
        job["sealed"] = ""
        run(c, "UPDATE port_jobs SET job=:j WHERE id=:i", j=json.dumps(job, sort_keys=True), i=row[0])  # fmt: skip
