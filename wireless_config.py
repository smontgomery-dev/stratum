"""Configure the Wi-Fi of a Cisco Catalyst 9800 from the console.

An administrator opens a controller, and Stratum reads what it has: Wi-Fi networks, the
policy profiles that place their clients, the tags and RF profiles that decide which
access points broadcast them and how, and the access points themselves. A form changes one
of them. Requests ride on the same jobs as port changes (port_config.py): whoever polls the
controller sends them, centrally or at the site, with the login stored for it. The device
calls live in drivers.wifi_job, which reports an outcome code and plain items only.

Safety:
- A controller is read-only until an administrator of the whole organization allows
  changes to it (table wifi_access). It also follows Settings > Device writes > Port
  changes and the organization's approvals. All three are checked again when it is sent.
- A change names one item. Its form is turned into a whole item here and checked against
  what the controller has, and the driver checks every value again before it sends any.
- The exact requests are shown first. The request names that plan by its digest, which
  includes the item as it was read. The driver reads it again and stops when it differs,
  and puts it back when the controller did not take all of it.
- Whatever disconnects devices or restarts an access point says so, with how many devices
  were on it at the last poll, and has to be confirmed.
- A passphrase goes one way. It is encrypted until it is sent, and never read back, shown,
  logged or put in the audit trail.
"""

import hashlib
import hmac
import json
import secrets
from collections import Counter
from typing import Annotated, Literal

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field, StringConstraints, ValidationError

import approvals
import config_save
import db
import drivers
import platforms
import port_config
import wireless
from db import now, run, vault
from port_config import WIFI
from tenancy import log, require_admin

Topic = Literal[
    "wlans", "policies", "policy_tags", "site_tags", "rf_tags", "rf_profiles", "aps"
]
LABELS = {
    "wlans": "Wi-Fi network",
    "policies": "policy profile",
    "policy_tags": "policy tag",
    "site_tags": "site tag",
    "rf_tags": "RF tag",
    "rf_profiles": "RF profile",
    "aps": "access point",
}
SECURITY = {
    "open": "Open, no password",
    "owe": "Open, encrypted (Enhanced Open)",
    "psk2": "Password (WPA2)",
    "psk23": "Password (WPA2 and WPA3)",
    "sae": "Password (WPA3 only)",
    "dot1x2": "User sign-in (WPA2 Enterprise)",
    "dot1x23": "User sign-in (WPA2 and WPA3 Enterprise)",
    "dot1x3": "User sign-in (WPA3 Enterprise only)",
    "other": "Set on the controller",
}
MASK = "••••••••"
DEFAULTS = drivers.WIFI_DEFAULTS
# The default policy tag pairs the networks with these numbers by itself.
FIRST_FREE = 17
MOVED = "This is no longer on the controller. Read it again."

Text = Annotated[str, Field(max_length=256)]
Name = Annotated[str, Field(min_length=1, max_length=32)]
Mac = Annotated[str, Field(pattern=r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")]
Band = Literal["2.4", "5", "6"]


class Item(BaseModel):
    model_config = ConfigDict(extra="forbid")


# ---- what a poller reports. A connector is not trusted, so every field is bounded.


class WlanItem(Item):
    name: Name
    id: Annotated[int, Field(ge=0, le=4096)]
    ssid: str = Field(max_length=32)
    description: Text
    enabled: bool
    hidden: bool
    isolate: Literal["none", "drop", "other"]
    security: Literal[tuple(SECURITY)]
    has_key: bool
    auth: Text
    portal: bool
    bands: list[Band] = Field(max_length=3)
    extra: list[Literal[drivers._WIFI_EXTRA]] = Field(max_length=4)
    h2e: bool


class PolicyItem(Item):
    name: Name
    description: Text
    enabled: bool
    vlan: str = Field(max_length=32)
    session: Annotated[int, Field(ge=0, le=86400)]
    idle: Annotated[int, Field(ge=15, le=100000)]


class Pair(Item):
    wlan: str = Field(max_length=32)
    policy: str = Field(max_length=32)


class PolicyTagItem(Item):
    name: Name
    description: Text
    maps: list[Pair] = Field(max_length=64)


class SiteTagItem(Item):
    name: Name
    description: Text
    join: str = Field(max_length=32)
    local: bool
    flex: str = Field(max_length=32)


class RfTagItem(Item):
    name: Name
    description: Text
    rf24: str = Field(max_length=32)
    rf5: str = Field(max_length=32)
    rf6: str = Field(max_length=32)


class RfProfileItem(Item):
    name: Name
    description: Text
    band: Literal["2.4", "5", "6", ""]
    enabled: bool
    power_min: Annotated[int, Field(ge=-10, le=30)]
    power_max: Annotated[int, Field(ge=-10, le=30)]
    width: Literal["20", "40", "80", "160", "best", "other"]


class RadioItem(Item):
    slot: Annotated[int, Field(ge=0, le=3)]
    band: Literal["2.4", "5", "6"]
    flexible: bool
    enabled: bool
    channel: Annotated[int, Field(ge=1, le=233)] | Literal["auto"]
    power: Annotated[int, Field(ge=1, le=8)] | Literal["auto"]
    levels: Annotated[int, Field(ge=1, le=8)]
    on_channel: Annotated[int, Field(ge=1, le=233)] | None
    width: Annotated[int, Field(ge=20, le=320)] | None
    dbm: Annotated[int, Field(ge=-30, le=40)] | None


class ApItem(Item):
    id: Mac
    wired: Mac | Literal[""]
    name: str = Field(min_length=1, max_length=64)
    model: str = Field(max_length=64)
    location: Text
    enabled: bool
    policy_tag: str = Field(max_length=32)
    site_tag: str = Field(max_length=32)
    rf_tag: str = Field(max_length=32)
    pinned: bool
    radios: list[RadioItem] = Field(max_length=4)


class State(Item):
    wlans: list[WlanItem] = Field(max_length=4096)
    policies: list[PolicyItem] = Field(max_length=1000)
    policy_tags: list[PolicyTagItem] = Field(max_length=6000)
    site_tags: list[SiteTagItem] = Field(max_length=6000)
    rf_tags: list[RfTagItem] = Field(max_length=6000)
    rf_profiles: list[RfProfileItem] = Field(max_length=1000)
    joins: list[Name] = Field(max_length=6000)
    # None when the controller did not say.
    aps: list[ApItem] | None = Field(max_length=6500)


def clean(outcome):
    """What a poller's outcome may store, or None."""
    if outcome.settings is None:
        return None
    return {"settings": State.model_validate(outcome.settings).model_dump()}


# ---- what the forms send


class Form(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


Exact = Annotated[str, StringConstraints(strip_whitespace=False)]
Label = Annotated[str, Field(min_length=1, max_length=32)]


class WlanForm(Form):
    name: Label = ""
    id: Annotated[int, Field(ge=1, le=4096)] | None = None
    # Spaces at the ends of its name and passphrase count, so both are taken as they are.
    ssid: Annotated[Exact, Field(min_length=1, max_length=32)]
    description: str = Field("", max_length=128)
    enabled: bool = True
    hidden: bool = False
    isolate: Literal["none", "drop", "other"] = "none"
    security: Literal[tuple(SECURITY)]
    # Empty keeps the passphrase the network has.
    key: Annotated[Exact, Field(max_length=64)] = ""
    auth: str = Field("", max_length=64)


class PolicyForm(Form):
    name: Label = ""
    description: str = Field("", max_length=128)
    enabled: bool = True
    vlan: str = Field(min_length=1, max_length=32)
    session: Annotated[int, Field(ge=0, le=86400)] = 1800
    idle: Annotated[int, Field(ge=15, le=100000)] = 300


class PolicyTagForm(Form):
    name: Label = ""
    description: str = Field("", max_length=128)
    maps: list[Pair] = Field(max_length=16)


class SiteTagForm(Form):
    name: Label = ""
    description: str = Field("", max_length=128)
    join: Label
    local: bool = True
    flex: str = Field("", max_length=32)


class RfTagForm(Form):
    name: Label = ""
    description: str = Field("", max_length=128)
    rf24: Label
    rf5: Label
    rf6: str = Field("", max_length=32)


class RfProfileForm(Form):
    name: Label = ""
    description: str = Field("", max_length=128)
    band: Band = "5"
    enabled: bool = True
    power_min: Annotated[int, Field(ge=-10, le=30)] = -10
    power_max: Annotated[int, Field(ge=-10, le=30)] = 30
    width: Literal["20", "40", "80", "160", "best", "other"] = "best"


class RadioForm(Form):
    slot: Annotated[int, Field(ge=0, le=3)]
    enabled: bool
    channel: Annotated[int, Field(ge=1, le=233)] | Literal["auto"]
    power: Annotated[int, Field(ge=1, le=8)] | Literal["auto"]


class ApForm(Form):
    """Its name, place and radios, or its tags. Fields left out stay as they are."""

    name: str | None = Field(None, max_length=64)
    location: str | None = Field(None, max_length=256)
    enabled: bool | None = None
    radios: list[RadioForm] | None = Field(None, max_length=4)
    policy_tag: str | None = Field(None, max_length=32)
    site_tag: str | None = Field(None, max_length=32)
    rf_tag: str | None = Field(None, max_length=32)


FORMS = {
    "wlans": WlanForm,
    "policies": PolicyForm,
    "policy_tags": PolicyTagForm,
    "site_tags": SiteTagForm,
    "rf_tags": RfTagForm,
    "rf_profiles": RfProfileForm,
    "aps": ApForm,
}


class Change(BaseModel):
    model_config = ConfigDict(extra="forbid")
    topic: Topic
    # Which one: its name, or the radio address of an access point. Empty adds one.
    key: str = Field("", max_length=64)
    remove: bool = False
    # Restart this access point. Nothing in its settings changes.
    restart: bool = False
    values: dict = Field(default_factory=dict)
    save: bool = False
    confirm: bool = False
    # The digest of the reviewed plan. Without it the plan is returned, nothing is sent.
    approve: str | None = Field(None, max_length=64)
    # For the second administrator, when the organization requires approvals.
    reason: str = Field("", max_length=300)


class Access(BaseModel):
    model_config = ConfigDict(extra="forbid")
    config: bool


def bad(why):
    return HTTPException(422, why)


# ---------------------------------------------------------------- who may change it


def allowed(c, uid):
    """Whether an administrator allowed changes to this controller."""
    found = run(c, "SELECT config FROM wifi_access WHERE device=:i", i=uid).scalar()
    return bool(found)


def allow(user, uid, data):
    """Let administrators change this controller, or make it read-only again."""
    require_admin(user, organization=True)
    with db.engine.begin() as c:
        row = _controller(c, user, uid)
        if allowed(c, uid) != data.config:
            values = {"i": uid, "v": int(data.config), "a": user["name"], "t": now()}
            run(c, "DELETE FROM wifi_access WHERE device=:i", i=uid)
            run(
                c,
                """INSERT INTO wifi_access(device,config,actor,stamp)
                VALUES(:i,:v,:a,:t)""",
                **values,
            )
            log(
                c,
                user["name"],
                f"Wi-Fi changes {'allowed' if data.config else 'turned off'}",
                uid,
                row["tenant"],
                row["site"],
            )
        return _view(c, user, row)


def forget(c, uid):
    """At another site, or as other hardware, a controller is read-only again."""
    run(c, "DELETE FROM wifi_access WHERE device=:i", i=uid)


def _controller(c, user, uid):
    row = port_config._device(c, user, uid)
    if row["platform"] not in drivers.WIFI_PLATFORMS:
        raise HTTPException(
            409, "Stratum configures Wi-Fi on Cisco Catalyst 9800 controllers."
        )
    return row


def refused(c, user, row):
    """Why no change can be sent now, or an empty text."""
    if user["role"] != "admin":
        return "Administrator access is required to change Wi-Fi."
    if not port_config.enabled(c):
        return (
            "Port changes are turned off, and Wi-Fi changes follow them. A platform "
            "administrator can turn them on in Settings › Device writes."
        )
    if not allowed(c, row["id"]):
        return "This controller is read-only in Stratum."
    if run(c, "SELECT 1 FROM reserved_devices WHERE device=:i", i=row["id"]).first():
        return (
            "A guided change is running on this controller. Try again when it has "
            "finished."
        )
    return ""


# ---------------------------------------------------------------- the page


def _known(c, uid):
    """The newest state a poller reported: (state, when), or (None, None)."""
    row = run(
        c,
        """SELECT result,finished FROM port_jobs WHERE device=:i AND port=:p
        AND result IS NOT NULL ORDER BY seq DESC LIMIT 1""",
        i=uid,
        p=WIFI,
    ).first()
    return (json.loads(row[0])["settings"], row[1]) if row else (None, None)


def _release(row):
    try:
        return json.loads(row["latest"] or "{}").get("release")
    except ValueError:
        return None


def pairs(state, tag):
    """The networks a policy tag broadcasts, each with its policy profile."""
    own = next((x["maps"] for x in state["policy_tags"] if x["name"] == tag), [])
    if tag != DEFAULTS["policy_tags"] or own:
        return own
    return [
        {"wlan": x["name"], "policy": DEFAULTS["policies"]}
        for x in state["wlans"]
        if 0 < x["id"] < FIRST_FREE
    ]


def _uses(state):
    """For each item, how many access points have it now."""
    points = state["aps"]
    if points is None:
        return None
    out: dict[str, Counter] = {t: Counter() for t in LABELS if t != "aps"}
    tags = {x["name"]: x for x in state["rf_tags"]}
    for tag, n in Counter(p["policy_tag"] for p in points).items():
        out["policy_tags"][tag] = n
        on = pairs(state, tag)
        for side, topic in (("wlan", "wlans"), ("policy", "policies")):
            for name in {x[side] for x in on}:
                out[topic][name] += n
    for tag, n in Counter(p["rf_tag"] for p in points).items():
        out["rf_tags"][tag] = n
        for field in ("rf24", "rf5", "rf6"):
            if tag in tags:
                out["rf_profiles"][tags[tag][field]] += n
    out["site_tags"].update(p["site_tag"] for p in points)
    return out


def _can_save(c, platform):
    return config_save.support(platform)[0] == "send" and config_save.enabled(c)


def _view(c, user, row):
    port_config._expire(c, row["id"])
    admin = user["role"] == "admin"
    state, read_at = _known(c, row["id"]) if admin else (None, None)
    job = port_config._job(row["platform"], port_config._latest(c, row["id"], WIFI))
    if job:
        job.pop("config")
    on, access = port_config.enabled(c), allowed(c, row["id"])
    last = run(c, "SELECT actor,stamp FROM wifi_access WHERE device=:i", i=row["id"])
    actor, stamp = last.first() or (None, None)
    release = _release(row)
    return {
        "platform": platforms.REGISTRY[row["platform"]].label,
        "state": state,
        "read": read_at,
        "uses": _uses(state) if state else None,
        # Whether an administrator allowed changes, and may this one.
        "access": access,
        "can_allow": admin and not user["scope"],
        "actor": actor if admin else None,
        "stamp": stamp,
        # Why the page shows and does not change.
        "locked": refused(c, user, row),
        "can_enable": bool(not on and user.get("platform_admin")),
        "blocked": "" if admin else "Administrator access is required to open this.",
        "can_save": _can_save(c, row["platform"]),
        "approval": approvals.required(c, row["tenant"]),
        # 6 GHz came with 17.6. The call that sets such a radio with 17.12.
        "six": drivers._release_at_least(release, 17, 6),
        "six_radios": drivers._release_at_least(release, 17, 12),
        "security": SECURITY,
        "channels": drivers.WIFI_CHANNELS,
        "defaults": DEFAULTS,
        "job": job,
    }


def view(user, uid):
    with db.engine.begin() as c:
        return _view(c, user, _controller(c, user, uid))


def read(user, uid):
    """Queue a read of everything the page shows."""
    require_admin(user)
    with db.engine.begin() as c:
        row = _controller(c, user, uid)
        port_config._queue(c, user, row, WIFI, "read", {"kind": "wifi", "op": "read"})
        return _view(c, user, row)


# ---------------------------------------------------------------- the wanted item


def _count(n, one, many=None):
    return f"{n:,} {one if n == 1 else many or one + 's'}"


def _short(names, most=4):
    names = list(names)
    if len(names) > most:
        return f"{', '.join(names[:most])} and {len(names) - most:,} more"
    return " and ".join(filter(None, [", ".join(names[:-1]), *names[-1:]]))


def _has(rows, name):
    return any(x["name"] == name for x in rows)


def _wlan_item(state, form, before, release):
    ids = {x["id"] for x in state["wlans"]}
    if before:
        number = before["id"]
        if form.id not in (None, number):
            raise bad("A network keeps its number. Add a new one to use another.")
    else:
        number = form.id or next(n for n in range(FIRST_FREE, 4097) if n not in ids)
        if number in ids:
            raise bad(f"Another network already has number {number}.")
    if form.ssid != before.get("ssid") and not drivers.WIFI_SSID.fullmatch(form.ssid):
        raise bad(
            "The Wi-Fi name can use letters, numbers, spaces and signs of a US keyboard."
        )
    if "other" in (form.security, before.get("security")) and (
        form.security != before.get("security")
    ):
        raise bad(
            "This network has security options Stratum does not set. Change its "
            "security on the controller."
        )
    keyed = form.security in drivers.WIFI_KEYED
    if form.key:
        if not keyed:
            raise bad("This kind of security has no Wi-Fi password.")
        if not drivers.WIFI_KEY.fullmatch(form.key):
            raise bad("The Wi-Fi password has 8 to 63 characters.")
    elif keyed and not before.get("has_key"):
        raise bad("Give the network a Wi-Fi password.")
    if form.isolate == "other" and before.get("isolate") != "other":
        raise bad("Choose whether devices may reach each other.")
    signed = form.security in drivers.WIFI_SIGNED
    return {
        "portal": False,
        "bands": [],
        "extra": [],
        "h2e": False,
        **before,
        "id": number,
        "ssid": form.ssid,
        "enabled": form.enabled,
        "hidden": form.hidden,
        "isolate": form.isolate,
        "security": form.security,
        "has_key": bool(form.key) or before.get("has_key", False),
        "auth": form.auth if signed else before.get("auth", ""),
    }


def _policy_item(state, form, before, release):
    vlan = form.vlan
    if vlan != before.get("vlan"):
        if vlan.isdecimal():
            if not 1 <= int(vlan) <= 4094:
                raise bad("A VLAN is a number from 1 to 4094, or its name.")
            vlan = str(int(vlan))
        elif not drivers.WIFI_NAME.fullmatch(vlan):
            raise bad("A VLAN is a number from 1 to 4094, or its name.")
    return {
        "enabled": form.enabled,
        "vlan": vlan,
        "session": form.session,
        "idle": form.idle,
    }


def _policy_tag_item(state, form, before, release):
    maps = [x.model_dump() for x in form.maps]
    names = [x["wlan"] for x in maps]
    if twice := [n for n, k in Counter(names).items() if k > 1]:
        raise bad(f"{twice[0]} is in this tag twice.")
    for x in maps:
        if x in before.get("maps", []):
            continue
        if not _has(state["wlans"], x["wlan"]):
            raise bad(f"The controller has no network {x['wlan']}.")
        known = _has(state["policies"], x["policy"])
        if not known and x["policy"] != DEFAULTS["policies"]:
            raise bad(f"The controller has no policy profile {x['policy']}.")
    return {"maps": sorted(maps, key=lambda x: x["wlan"])}


def _site_tag_item(state, form, before, release):
    joins = {"default-ap-profile", before.get("join"), *state["joins"]}
    if form.join not in joins:
        raise bad(f"The controller has no AP join profile {form.join}.")
    if not form.local and not form.flex:
        raise bad("Name the flex profile for access points at a remote site.")
    return {
        "join": form.join,
        "local": form.local,
        "flex": "" if form.local else form.flex,
    }


def _rf_tag_item(state, form, before, release):
    six = form.rf6 or before.get("rf6") or drivers._WIFI_RF_LEAVES["6"][1]
    if six != before.get("rf6", drivers._WIFI_RF_LEAVES["6"][1]) and not (
        drivers._release_at_least(release, 17, 6)
    ):
        raise bad("This release has no 6 GHz.")
    item = {"rf24": form.rf24, "rf5": form.rf5, "rf6": six}
    for field, band in (("rf24", "2.4"), ("rf5", "5"), ("rf6", "6")):
        name = item[field]
        if name in (before.get(field), drivers._WIFI_RF_LEAVES[band][1]):
            continue
        found = next((x for x in state["rf_profiles"] if x["name"] == name), None)
        if not found:
            raise bad(f"The controller has no RF profile {name}.")
        if found["band"] != band:
            raise bad(f"RF profile {name} is not for {band} GHz.")
    return item


def _rf_profile_item(state, form, before, release):
    band = before["band"] if before else form.band
    if form.power_min > form.power_max:
        raise bad("The lowest power is above the highest.")
    if band == "6" and not before and not drivers._release_at_least(release, 17, 6):
        raise bad("This release has no 6 GHz.")
    if form.width != before.get("width", "best"):
        if band == "2.4":
            raise bad("2.4 GHz always uses 20 MHz channels.")
        if form.width == "other":
            raise bad("Choose a channel width.")
    return {
        "band": band,
        "enabled": form.enabled,
        "power_min": form.power_min,
        "power_max": form.power_max,
        "width": form.width,
    }


def _ap_item(state, form, before, release):
    sent = form.model_dump(exclude_none=True)
    tags = {k: v for k, v in sent.items() if k in drivers._WIFI_TAGS}
    if tags:
        if set(sent) - set(tags):
            raise bad("Change the tags of an access point on their own.")
        if not before["wired"]:
            raise HTTPException(
                409,
                "The controller did not say this access point's Ethernet address, "
                "which its tags are set by. Read it again.",
            )
        for field, name in tags.items():
            topic = field + "s"
            if name not in (before[field], DEFAULTS[topic]) and not _has(
                state[topic], name
            ):
                raise bad(f"The controller has no {LABELS[topic]} {name}.")
        item = {**before, **tags}
        return item if item == before else {**item, "pinned": True}
    item = {**before, **{k: v for k, v in sent.items() if k != "radios"}}
    if item["name"] != before["name"]:
        if not drivers.WIFI_AP_NAME.fullmatch(item["name"]):
            raise bad("The name can use up to 32 letters, numbers, _ and -.")
        if any(x["name"].lower() == item["name"].lower() for x in state["aps"]):
            raise bad(f"Another access point is already called {item['name']}.")
    if item["location"] != before["location"]:
        if not item["location"]:
            raise bad("The controller does not let a location go. Write another one.")
        if not drivers.WIFI_TEXT.fullmatch(item["location"]):
            raise bad(
                "The location can use letters, numbers and signs of a US keyboard."
            )
    wanted = {r["slot"]: r for r in sent.get("radios", [])}
    if wanted.keys() - {r["slot"] for r in before["radios"]}:
        raise bad("This access point has no such radio.")
    item["radios"] = [
        _radio(r, {**r, **wanted.get(r["slot"], {})}, release) for r in before["radios"]
    ]
    return item


def _radio(old, new, release):
    if new == old:
        return old
    name = f"{old['band']} GHz radio"
    if old["flexible"]:
        raise bad(f"The {name} can change its band. Set it on the controller.")
    if old["band"] == "6" and not drivers._release_at_least(release, 17, 12):
        raise bad("Changing a 6 GHz radio needs IOS XE 17.12 or later.")
    if new["channel"] not in (
        old["channel"],
        "auto",
        *drivers.WIFI_CHANNELS[old["band"]],
    ):
        raise bad(f"{new['channel']} is not a {old['band']} GHz channel.")
    if new["power"] not in (old["power"], "auto", *range(1, old["levels"] + 1)):
        raise bad(f"The {name} has power levels 1 to {old['levels']}.")
    return new


ITEMS = {
    "wlans": _wlan_item,
    "policies": _policy_item,
    "policy_tags": _policy_tag_item,
    "site_tags": _site_tag_item,
    "rf_tags": _rf_tag_item,
    "rf_profiles": _rf_profile_item,
    "aps": _ap_item,
}


def _wanted(state, data, release):
    """(the item as it was read, as it should be, the new passphrase). {} is none."""
    topic, rows = data.topic, state[data.topic]
    if rows is None:
        raise HTTPException(
            409, "The controller did not list its access points. Read it again."
        )
    before: dict = {}
    if data.key:
        found = [x for x in rows if drivers.wifi_key(topic, x) == data.key]
        if not found:
            raise HTTPException(409, MOVED)
        before = found[0]
    elif data.remove or topic == "aps":
        raise bad("Say which one.")
    if topic == "policy_tags" and before.get("name") == DEFAULTS[topic]:
        raise HTTPException(
            409,
            "The controller keeps the default policy tag itself: it always has the "
            "networks with numbers 1 to 16. Add a tag of your own for anything else.",
        )
    if data.remove:
        if topic == "aps":
            raise bad("An access point leaves the list by itself once it is gone.")
        return before, {}, ""
    try:
        form = FORMS[topic].model_validate(data.values)
    except ValidationError as exc:
        field = str(exc.errors()[0]["loc"][0]).replace("_", " ")
        raise bad(f"Check the value for {field}.") from None
    after = ITEMS[topic](state, form, before, release)
    if topic == "aps":
        return before, after, ""
    if not before:
        if not drivers.WIFI_NAME.fullmatch(form.name):
            raise bad(
                "The name can use letters, numbers, spaces and signs of a US keyboard."
            )
        if any(x["name"].lower() == form.name.lower() for x in rows):
            raise bad(f"There is already a {LABELS[topic]} called {form.name}.")
        if form.name == DEFAULTS.get(topic):
            raise bad(f"{form.name} is built in. Choose another name.")
    about = form.description
    if about != before.get("description", "") and not drivers.WIFI_TEXT.fullmatch(
        about
    ):
        raise bad(
            "The description can use letters, numbers and signs of a US keyboard."
        )
    name = before.get("name") or form.name
    return (
        before,
        {**after, "name": name, "description": about},
        getattr(form, "key", ""),
    )


# ---------------------------------------------------------------- what it does


class Crowd:
    """The devices on Wi-Fi at the last poll, by access point and network."""

    def __init__(self, c, uid, state):
        self.points = state["aps"] or []
        self.state = state
        rows = run(
            c, "SELECT ap_id,encrypted FROM ap_reports WHERE device=:i", i=uid
        ).all()
        self.seen = {}
        for r in rows:
            report = json.loads(vault().decrypt(r.encrypted.encode()))
            if report.get("clients") is not None:
                self.seen[r.ap_id] = [s.get("ssid") for s in report["clients"]]
        self.known = bool(rows)

    def on(self, points, ssids=None):
        """How many devices these access points serve, on some networks only."""
        return sum(
            ssids is None or ssid in ssids
            for p in points
            for ssid in self.seen.get(wireless.ap_id(p["id"]), ())
        )

    def under(self, side, name):
        """(access points, network names) that a network or policy profile reaches."""
        points, ssids = [], set()
        names = {x["name"]: x["ssid"] for x in self.state["wlans"]}
        for p in self.points:
            hit = [
                x
                for x in pairs(self.state, p["policy_tag"])
                if name == x["wlan" if side == "wlans" else "policy"]
            ]
            if hit:
                points.append(p)
                ssids |= {names.get(x["wlan"]) for x in hit}
        return points, ssids

    def lose(self, n, what):
        """One sentence about the devices that lose Wi-Fi."""
        if not self.known:
            return f"Devices {what}. Stratum does not know how many there are now."
        if not n:
            return f"No device was {what} at the last poll."
        return f"{_count(n, 'device')} {what} at the last poll."


def _judge_wlans(state, crowd, before, after, key):
    warn, serious = [], False
    name = (after or before)["name"]
    points, ssids = crowd.under("wlans", name)
    n = crowd.on(points, ssids)
    tags = [
        x["name"]
        for x in state["policy_tags"]
        if any(m["wlan"] == name for m in x["maps"])
        and x["name"] != DEFAULTS["policy_tags"]
    ]
    if not after:
        if tags:
            raise HTTPException(
                409,
                f"Policy tag {_short(tags)} still broadcasts this network. Take it out "
                "there first.",
            )
        if before["enabled"] and points:
            warn.append(
                f"{_count(len(points), 'access point')} stop broadcasting it. "
                + crowd.lose(n, "on it")
            )
        return warn, True, n
    if before.get("ssid") != after["ssid"]:
        same = [
            x["name"]
            for x in state["wlans"]
            if x["ssid"] == after["ssid"] and x["name"] != name
        ]
        if same:
            warn.append(
                f"Network {_short(same)} already uses this Wi-Fi name. Devices cannot "
                "tell them apart where both are broadcast."
            )
    if after["security"] != before.get("security"):
        if after["security"] == "open":
            serious = True
            warn.append(
                "Anyone in range can join, and what they send can be read by others."
            )
        elif after["security"] in ("sae", "dot1x3", "owe"):
            warn.append("Devices without WPA3 cannot join.")
        elif after["security"] in ("psk23", "dot1x23"):
            warn.append("A few old devices do not join a network that offers WPA3.")
    if after["security"] in drivers.WIFI_SIGNED and not after["auth"]:
        warn.append(
            "It names no authentication list. Unless the controller has a default one, "
            "nobody can sign in."
        )
    if not before:
        if after["id"] < FIRST_FREE:
            serious = True
            warn.append(
                "Networks with numbers 1 to 16 are also broadcast by every access point "
                "that still has the default policy tag."
            )
        else:
            warn.append(
                "No access point broadcasts it yet. Add it to a policy tag next."
            )
        return warn, serious, 0
    changed = {k for k in after if after[k] != before[k]} | ({"key"} if key else set())
    if before["enabled"]:
        if not after["enabled"]:
            serious = True
            warn.append("The network goes off. " + crowd.lose(n, "on it"))
        elif changed - {"description"}:
            serious = True
            warn.append(
                "The network goes off for a few seconds while it changes. "
                + crowd.lose(n, "on it")
            )
        if "ssid" in changed:
            warn.append("Devices see a new network and have to be joined to it again.")
        elif "security" in changed and after["enabled"]:
            warn.append("Devices may have to be joined to it again.")
    if key and before["has_key"]:
        serious = True
        warn.append("Every device needs the new Wi-Fi password.")
    if (
        after["enabled"]
        and not before["enabled"]
        and not tags
        and after["id"] >= FIRST_FREE
    ):
        warn.append("No access point broadcasts it: no policy tag has it.")
    return warn, serious, n if before["enabled"] and changed - {"description"} else 0


def _judge_policies(state, crowd, before, after, key):
    name = (after or before)["name"]
    points, ssids = crowd.under("policies", name)
    n = crowd.on(points, ssids)
    if not after:
        if name == DEFAULTS["policies"]:
            raise HTTPException(409, "The default policy profile stays.")
        tags = [
            x["name"]
            for x in state["policy_tags"]
            if any(m["policy"] == name for m in x["maps"])
        ]
        if tags:
            raise HTTPException(
                409,
                f"Policy tag {_short(tags)} uses this profile. Change it there first.",
            )
        return [], True, 0
    warn = []
    if after["vlan"] != before.get("vlan"):
        warn.append(
            f"VLAN {after['vlan']} has to exist on the controller and on the switch "
            "ports behind it."
        )
    changed = {k for k in after if after[k] != before.get(k)} - {"description"}
    if not before or not changed or not before["enabled"]:
        return warn, False, 0
    warn.insert(
        0,
        (
            "The profile goes off, and its networks stop working. "
            if not after["enabled"]
            else "The profile goes off for a few seconds while it changes. "
        )
        + crowd.lose(n, "on its networks"),
    )
    return warn, True, n


def _in_use(crowd, field, name):
    points = [p for p in crowd.points if p[field] == name]
    return points, crowd.on(points)


def _tag_gone(topic, points, before):
    if before["name"] == DEFAULTS[topic]:
        raise HTTPException(409, f"The default {LABELS[topic]} stays.")
    if points:
        raise HTTPException(
            409,
            f"{_count(len(points), 'access point')} still "
            f"{'has' if len(points) == 1 else 'have'} this tag: "
            f"{_short(p['name'] for p in points)}. Give them another one first.",
        )
    return (
        [
            "An access point that is away now and still has this tag gets the default one."
        ],
        True,
        0,
    )


def _judge_policy_tags(state, crowd, before, after, key):
    name = (after or before)["name"]
    points, _ = _in_use(crowd, "policy_tag", name)
    if not after:
        return _tag_gone("policy_tags", points, before)
    old = {x["wlan"]: x["policy"] for x in before.get("maps", [])}
    new = {x["wlan"]: x["policy"] for x in after["maps"]}
    if not points or old == new:
        return [], False, 0
    names = {x["name"]: x["ssid"] for x in state["wlans"]}
    n = crowd.on(points, {names.get(w) for w in old if old[w] != new.get(w)})
    whose = "its" if len(points) == 1 else "their"
    many = _count(len(points), "access point")
    warn = [f"{many} with this tag may restart {whose} Wi-Fi for a few seconds."]
    if gone := [names.get(w) or w for w in old if w not in new]:
        warn.append(f"They stop broadcasting {_short(gone)}.")
    if any(old[w] != new.get(w) for w in old):
        warn.append(crowd.lose(n, "on the networks that change"))
    return warn, True, crowd.on(points)


def _judge_site_tags(state, crowd, before, after, key):
    points, n = _in_use(crowd, "site_tag", (after or before)["name"])
    if not after:
        return _tag_gone("site_tags", points, before)
    changed = {k for k in after if after[k] != before.get(k)} - {"description"}
    if not points or not changed:
        return [], False, 0
    return (
        [
            f"{_count(len(points), 'access point')} with this tag can leave the controller "
            "and join again, which takes about a minute. " + crowd.lose(n, "on them")
        ],
        True,
        n,
    )


def _judge_rf_tags(state, crowd, before, after, key):
    points, n = _in_use(crowd, "rf_tag", (after or before)["name"])
    if not after:
        return _tag_gone("rf_tags", points, before)
    changed = {k for k in after if after[k] != before.get(k)} - {"description"}
    return (_radios_move(crowd, points, n)) if changed and points else ([], False, 0)


def _radios_move(crowd, points, n):
    return (
        [
            f"The radios of {_count(len(points), 'access point')} can change their channel "
            "or power, and devices join again for a moment. " + crowd.lose(n, "on them")
        ],
        True,
        n,
    )


def _judge_rf_profiles(state, crowd, before, after, key):
    name = (after or before)["name"]
    tags = [
        x["name"] for x in state["rf_tags"] if name in (x["rf24"], x["rf5"], x["rf6"])
    ]
    if not after:
        if tags:
            raise HTTPException(
                409, f"RF tag {_short(tags)} uses this profile. Change it there first."
            )
        return [], True, 0
    points = [p for p in crowd.points if p["rf_tag"] in tags]
    changed = {k for k in after if after[k] != before.get(k)} - {"description"}
    if not before or not changed or not points:
        return [], False, 0
    return _radios_move(crowd, points, crowd.on(points))


def _judge_aps(state, crowd, before, after, key):
    n = crowd.on([before])
    if any(after[t] != before[t] for t in drivers._WIFI_TAGS) or (
        after["pinned"] != before["pinned"]
    ):
        warn = [
            "The access point leaves the controller and joins again with its new tags, "
            "which takes about a minute. " + crowd.lose(n, "on it")
        ]
        if after["policy_tag"] != before["policy_tag"] and not pairs(
            state, after["policy_tag"]
        ):
            warn.append(
                f"Policy tag {after['policy_tag']} has no networks, so it broadcasts "
                "none."
            )
        return warn, True, n
    warn, serious = [], False
    names = [p["name"] for p in state["aps"]]
    if names.count(before["name"]) > 1:
        raise HTTPException(
            409,
            f"More than one access point is called {before['name']}, and the "
            "controller takes changes by name. Rename one on the controller first.",
        )
    if before["enabled"] and not after["enabled"]:
        serious = True
        warn.append("The access point stops serving Wi-Fi. " + crowd.lose(n, "on it"))
    moved = []
    for old, new in zip(before["radios"], after["radios"], strict=True):
        if new == old:
            continue
        name = f"{old['band']} GHz"
        if old["enabled"] and not new["enabled"]:
            serious = True
            warn.append(f"The {name} radio goes off.")
        elif new["enabled"]:
            moved.append(name)
        if (
            old["band"] == "5"
            and new["channel"] != old["channel"]
            and new["channel"] != "auto"
            and 52 <= new["channel"] <= 144
        ):
            warn.append(
                f"Channel {new['channel']} is shared with radar. The radio listens for "
                "at least a minute before it serves devices, and leaves the channel "
                "when it hears one."
            )
    if moved:
        serious = True
        warn.append(
            f"The {_short(moved)} radio restarts for a few seconds. "
            + crowd.lose(n, "on this access point")
        )
    return warn, serious, n if serious else 0


JUDGES = {
    "wlans": _judge_wlans,
    "policies": _judge_policies,
    "policy_tags": _judge_policy_tags,
    "site_tags": _judge_site_tags,
    "rf_tags": _judge_rf_tags,
    "rf_profiles": _judge_rf_profiles,
    "aps": _judge_aps,
}

# ---------------------------------------------------------------- the review

FIELDS = {
    "wlans": (
        ("ssid", "Wi-Fi name"),
        ("id", "Number"),
        ("enabled", "Network"),
        ("security", "Security"),
        ("auth", "Authentication list"),
        ("hidden", "Shown to devices"),
        ("isolate", "Devices reach each other"),
    ),
    "policies": (
        ("enabled", "Profile"),
        ("vlan", "VLAN"),
        ("session", "Sign in again after"),
        ("idle", "Forget a silent device after"),
    ),
    "policy_tags": (),
    "site_tags": (
        ("join", "AP join profile"),
        ("local", "Site"),
        ("flex", "Flex profile"),
    ),
    "rf_tags": (
        ("rf24", "2.4 GHz profile"),
        ("rf5", "5 GHz profile"),
        ("rf6", "6 GHz profile"),
    ),
    "rf_profiles": (
        ("band", "Band"),
        ("enabled", "Profile"),
        ("power_min", "Lowest power"),
        ("power_max", "Highest power"),
        ("width", "Channel width"),
    ),
    "aps": (
        ("name", "Name"),
        ("location", "Location"),
        ("enabled", "Access point"),
        ("policy_tag", "Policy tag"),
        ("site_tag", "Site tag"),
        ("rf_tag", "RF tag"),
    ),
}


def _say(topic, field, value):
    if field == "enabled":
        return "On" if value else "Off"
    if field == "security":
        return SECURITY[value]
    if field == "hidden":
        return "No, hidden" if value else "Yes"
    if field == "isolate":
        return {"none": "Yes", "drop": "No"}.get(value, SECURITY["other"])
    if field == "local":
        return "Local" if value else "Remote (FlexConnect)"
    if field == "band":
        return f"{value} GHz" if value else "Not reported"
    if field in ("session", "idle"):
        return _span(value)
    if field in ("power_min", "power_max"):
        return f"{value} dBm"
    if field == "width":
        return {"best": "Automatic", "other": SECURITY["other"]}.get(
            value, f"{value} MHz"
        )
    return str(value)


def _span(seconds):
    if not seconds:
        return "Never"
    for size, word in ((3600, "hour"), (60, "minute")):
        if seconds % size == 0:
            return _count(seconds // size, word)
    return _count(seconds, "second")


def _changes(topic, before, after, key):
    out = []

    def add(label, old, new):
        if old != new:
            out.append({"label": label, "before": old, "after": new})

    whole = not (before and after)
    if whole and topic != "aps":
        add("Name", before.get("name", ""), after.get("name", ""))
    for field, label in FIELDS[topic]:
        sides = [_say(topic, field, x[field]) if x else "" for x in (before, after)]
        add(label, *sides)
    about = [x.get("description", "") for x in (before, after)]
    add("Description", *about)
    if key:
        add("Wi-Fi password", MASK if before.get("has_key") else "", "A new one")
    if topic == "policy_tags":
        old, new = (
            {x["wlan"]: x["policy"] for x in side.get("maps", [])}
            for side in (before, after)
        )
        for name in sorted(old.keys() | new.keys()):
            sides = [f"with {x[name]}" if name in x else "" for x in (old, new)]
            add(f"Network {name}", sides[0] or "Not here", sides[1] or "Not here")
    for old, new in zip(before.get("radios", ()), after.get("radios", ()), strict=True):
        band = f"{old['band']} GHz"
        add(f"{band} radio", *(("Off", "On")[r["enabled"]] for r in (old, new)))
        add(f"{band} channel", *(_auto(r["channel"], "Channel") for r in (old, new)))
        add(f"{band} power", *(_auto(r["power"], "Level") for r in (old, new)))
    return out


def _auto(value, word):
    return "Automatic" if value == "auto" else f"{word} {value}"


def lines(steps):
    """The requests as the review shows them."""
    out = []
    for step in steps:
        out.append(f"{step['method']} {step['path']}")
        if step["body"] is not None:
            out += json.dumps(step["body"], indent=2, ensure_ascii=False).split("\n")
    return out


def _digest(row, topic, before, after, key, restart=False):
    """The passphrase counts, under the installation's key: a digest reaches the browser
    and must not help anyone to guess it."""
    mark = hmac.new(db.installation_key(), key.encode(), "sha256").hexdigest()
    sides = [drivers.wifi_settled(topic, x) for x in (before, after)]
    whole = [row["id"], topic, *sides, restart, mark if key else ""]
    return hashlib.sha256(json.dumps(whole, sort_keys=True).encode()).hexdigest()


def _plan(c, row, state, data):
    topic, crowd = data.topic, Crowd(c, row["id"], state)
    if data.restart:
        return _restart_plan(row, state, data, crowd)
    before, after, key = _wanted(state, data, _release(row))
    if drivers.wifi_settled(topic, before) == drivers.wifi_settled(topic, after) and (
        not key
    ):
        raise HTTPException(409, "Nothing is different yet.")
    warnings, serious, n = JUDGES[topic](state, crowd, before, after, key)
    if not drivers.wifi_valid(topic, before, after, key):
        raise HTTPException(
            409,
            "This has a value Stratum does not send. Change it on the controller.",
        )
    name = (before or after)["name"]
    verb = "Remove" if not after else "Change" if before else "Add"
    return {
        "before": before,
        "after": after,
        "key": key,
        "title": f"{verb} {LABELS[topic]} {name}",
        "changes": _changes(topic, before, after, key),
        "lines": lines(drivers.wifi_steps(topic, before, after, MASK if key else "")),
        "warnings": warnings,
        "needs_confirm": serious,
        # Devices that lose Wi-Fi for a while, as of the last poll.
        "clients": n if crowd.known else None,
        "digest": _digest(row, topic, before, after, key),
    }


def _restart_plan(row, state, data, crowd):
    point = next((x for x in state["aps"] or [] if x["id"] == data.key), None)
    if data.topic != "aps" or not point:
        raise HTTPException(409, MOVED)
    if [p["name"] for p in state["aps"]].count(point["name"]) > 1:
        _judge_aps(state, crowd, point, point, "")
    n = crowd.on([point])
    return {
        "before": point,
        "after": {},
        "key": "",
        "title": f"Restart access point {point['name']}",
        "changes": [
            {"label": "Access point", "before": "", "after": "Restarts once"},
        ],
        "lines": lines(drivers.wifi_restart(point["name"])),
        "warnings": [
            "It is away for about 5 minutes, and its settings stay the same. "
            + crowd.lose(n, "on it")
        ],
        "needs_confirm": True,
        "clients": n if crowd.known else None,
        "digest": _digest(row, "aps", point, {}, "", restart=True),
    }


# ---------------------------------------------------------------- sending


def change(user, uid, data):
    """Return the plan of a change, or queue it once the plan is approved."""
    require_admin(user)
    with db.engine.begin() as c:
        row = _controller(c, user, uid)
        shown = _view(c, user, row)
        if shown["locked"]:
            raise HTTPException(409, shown["locked"])
        if not shown["state"]:
            raise HTTPException(409, "Read the controller first.")
        plan = _plan(c, row, shown["state"], data)
        key = plan.pop("key")
        if data.approve is None:
            return {"plan": plan}
        if not secrets.compare_digest(data.approve, plan["digest"]):
            raise HTTPException(
                409, "The change differs from the one you reviewed. Review it again."
            )
        if plan["needs_confirm"] and not data.confirm:
            raise HTTPException(409, "Confirm that you have read the warnings.")
        payload = {
            "wifi": {
                "op": "restart" if data.restart else "apply",
                "topic": data.topic,
                "before": plan["before"],
                "after": plan["after"],
                "sealed": vault().encrypt(key.encode()).decode() if key else "",
                "save": bool(data.save and shown["can_save"] and not data.restart),
            },
            "title": plan["title"],
        }
        if shown["approval"]:
            item = drivers.wifi_key(data.topic, plan["before"] or plan["after"])
            asked = approvals.ask(
                c,
                user,
                "wireless",
                target=f"{row['id']} {data.topic} {item}"[:300],
                device=row,
                reason=data.reason,
                payload={
                    **payload,
                    "changes": plan["changes"],
                    "devices": [{"name": row["name"], "lines": plan["lines"]}],
                    "warnings": plan["warnings"],
                },
            )
            return {**_view(c, user, row), "asked": asked}
        send(c, user, row, payload)
        return _view(c, user, row)


def send(c, user, row, payload):
    """Queue exactly the change that was reviewed, or approved by a second
    administrator."""
    job = payload["wifi"]
    ref = port_config._queue(c, user, row, WIFI, "apply", {"kind": "wifi", **job})
    log(
        c,
        user["name"],
        "Wi-Fi change requested",
        row["id"],
        row["tenant"],
        row["site"],
        # What was changed and not to what: names and passwords stay out of the audit.
        {
            "topic": job["topic"],
            "action": "restart"
            if job["op"] == "restart"
            else "remove"
            if not job["after"]
            else "change"
            if job["before"]
            else "add",
            "password": bool(job["sealed"]),
            "save": job["save"],
        },
    )
    return ref


def unseal(job):
    """The job as the poller gets it, on its way out."""
    sealed = job.pop("sealed", "")
    if sealed:
        job["key"] = vault().decrypt(sealed.encode()).decode()
    return job


def scrub(c, row):
    """A finished job no longer needs its passphrase."""
    job = json.loads(row["job"])
    if job.pop("sealed", ""):
        run(
            c,
            "UPDATE port_jobs SET job=:j WHERE id=:i",
            j=json.dumps(job, sort_keys=True),
            i=row["id"],
        )
