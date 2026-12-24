"""Change a firewall's rules, addresses and services from the console.

The way of switch_config.py: Stratum reads the firewall, a form changes one item, the
review says what it does and shows the lines, and the change goes out only when the item is
still what the review showed. Requests ride on port_jobs (port_config.py) and are carried
out by firewall_device.py at whoever polls the firewall.

It takes three things that are all off or absent by default: the switch of this firewall
(firewall_access.py), Settings > Device writes, and an API token that may write.
"""

import hashlib
import ipaddress
import json
import secrets
from typing import Annotated, Literal

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field, ValidationError

import approvals
import db
import drivers
import firewall_access
import firewall_device as device
import port_config
from db import run
from tenancy import log, require_admin

FIREWALL = device.FIREWALL
Name = Annotated[str, Field(max_length=128)]
Text = Annotated[str, Field(max_length=255)]
Names = Annotated[list[Name], Field(max_length=5000)]
Pair = Annotated[list[Name], Field(min_length=2, max_length=2)]
Pairs = Annotated[list[Pair], Field(max_length=20000)]
WORDS = {
    "rules": "rule",
    "addresses": "address",
    "services": "service",
}


class Item(BaseModel):
    model_config = ConfigDict(extra="forbid")


# ---- what a poller reports. A connector is not trusted, so every field is bounded.


class AddressItem(Item):
    place: Name
    name: Name
    kind: Literal["subnet", "range", "fqdn", "other"]
    value: Text
    comment: Text


class ServiceItem(Item):
    place: Name
    name: Name
    tcp: str = Field(max_length=500)
    udp: str = Field(max_length=500)
    comment: Text
    other: bool


class RuleItem(Item):
    place: Name
    id: Annotated[int, Field(ge=1, lt=2**32)]
    name: Name
    enabled: bool
    action: Literal["accept", "deny", "other"]
    from_: Names = Field(alias="from")
    to: Names
    source: Names
    target: Names
    service: Names
    schedule: Name
    nat: bool
    log: Literal["all", "utm", "disable"]
    comment: Text
    above: Annotated[int, Field(ge=0, lt=2**32)]
    limited: bool


class State(Item):
    rules: list[RuleItem] = Field(max_length=device.ROWS)
    addresses: list[AddressItem] = Field(max_length=device.ROWS)
    services: list[ServiceItem] = Field(max_length=device.ROWS)
    links: Pairs
    groups: Pairs
    published: Pairs
    bundles: Pairs
    schedules: Pairs


def clean(outcome):
    """What is stored of a result: {"settings"} or None."""
    if outcome.settings is None:
        return None
    found = State.model_validate(outcome.settings, strict=True)
    return {"settings": found.model_dump(by_alias=True)}


# ---- what the forms send


class Form(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class AddressForm(Form):
    place: Name = ""
    name: str = Field(min_length=1, max_length=79)
    value: str = Field(min_length=1, max_length=255)
    comment: Text = ""


class ServiceForm(Form):
    place: Name = ""
    name: str = Field(min_length=1, max_length=79)
    tcp: str = Field("", max_length=300)
    udp: str = Field("", max_length=300)
    comment: Text = ""


class RuleForm(Form):
    place: Name = ""
    name: str = Field("", max_length=128)
    enabled: bool = True
    action: Literal["accept", "deny", "other"] = "accept"
    from_: list[Name] = Field(default_factory=list, max_length=device.MEMBERS, alias="from")  # fmt: skip
    to: list[Name] = Field(default_factory=list, max_length=device.MEMBERS)
    source: list[Name] = Field(default_factory=list, max_length=device.MEMBERS)
    target: list[Name] = Field(default_factory=list, max_length=device.MEMBERS)
    service: list[Name] = Field(default_factory=list, max_length=device.MEMBERS)
    schedule: Name = "always"
    nat: bool = False
    log: Literal["all", "utm", "disable"] = "utm"
    comment: Text = ""
    # The rule it goes above, 0 for the end of the list.
    above: Annotated[int, Field(ge=0, lt=2**32)] = 0


FORMS: dict[str, type[Form]] = {
    "rules": RuleForm,
    "addresses": AddressForm,
    "services": ServiceForm,
}


class Change(BaseModel):
    model_config = ConfigDict(extra="forbid")
    topic: Literal["rules", "addresses", "services"]
    # The item to change or remove. Empty adds one.
    key: str = Field("", max_length=300)
    remove: bool = False
    values: dict = Field(default_factory=dict)
    confirm: bool = False
    # The digest of the reviewed plan. Without it the plan is returned, nothing is sent.
    approve: str | None = Field(None, max_length=64)
    reason: str = Field("", max_length=300)


def bad(why):
    return HTTPException(422, why)


# ---------------------------------------------------------------- what the page shows


def _known(c, uid):
    row = run(
        c,
        """SELECT result,finished FROM port_jobs WHERE device=:i AND port=:p
        AND result IS NOT NULL ORDER BY seq DESC LIMIT 1""",
        i=uid,
        p=FIREWALL,
    ).first()
    return (json.loads(row[0])["settings"], row[1]) if row else (None, None)


def _login(c, uid):
    """(has a token, has a trusted certificate) of the stored sign-in."""
    secret = run(c, "SELECT secret FROM devices WHERE id=:i", i=uid).scalar()
    try:
        return drivers.api_login(*json.loads(db.vault().decrypt(secret.encode())))[0]
    except Exception:  # noqa: BLE001 - an unreadable sign-in is no token
        return None


def blocked(c, user, row, write=False):
    """Why nothing can be read, or with write changed, now. "" when it can."""
    if row["platform"] not in device.TOPICS or row["parent"]:
        return "Stratum cannot change this make of firewall yet."
    if user["role"] != "admin":
        return "Administrator access is required to configure a firewall."
    if not _login(c, row["id"]):
        return (
            "This firewall has no API token yet. Open it on Devices, choose Edit and "
            "add one."
        )
    if not write:
        return ""
    if not firewall_access.of(c, row["id"])["config"]:
        return "This firewall is read-only in Stratum."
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
    job = port_config._job(row["platform"], port_config._latest(c, row["id"], FIREWALL))
    if job:
        job.pop("config")
    supported = row["platform"] in device.TOPICS
    return {
        "supported": supported,
        "topics": list(device.TOPICS.get(row["platform"], ())),
        "state": state,
        "read": read_at,
        "blocked": blocked(c, user, row),
        # Why it can be looked at and not changed, or "".
        "read_only": blocked(c, user, row, True),
        "config": firewall_access.of(c, row["id"])["config"],
        "can_enable": user["role"] == "admin" and not user["scope"],
        "approval": approvals.required(c, row["tenant"]),
        "job": job,
    }


def view(user, uid):
    require_admin(user)
    with db.engine.begin() as c:
        return _view(c, user, firewall_access.firewall(c, user, uid))


def read(user, uid):
    require_admin(user)
    with db.engine.begin() as c:
        row = firewall_access.firewall(c, user, uid)
        if why := blocked(c, user, row):
            raise HTTPException(409, why)
        port_config._queue(
            c, user, row, FIREWALL, "read", {"kind": "firewall", "op": "read"}
        )
        return _view(c, user, row)


# ---------------------------------------------------------------- from a form to an item


def _name(text, before, limit=79):
    if text == before.get("name"):
        return text
    if not device.NAME.fullmatch(text) or len(text) > limit:
        raise bad(
            f"A name has up to {limit} characters, without < > ( ) # ' \" and \\."
        )
    return text


def _comment(text, before):
    if text == before.get("comment", "") or device.COMMENT.fullmatch(text):
        return text
    raise bad("The comment cannot have < > # ' \" or \\.")


def _place(state, wanted, before):
    if before:
        return before["place"]
    places = _places(state)
    if wanted in places:
        return wanted
    if not wanted and len(places) == 1:
        return places[0]
    raise bad("Choose the VDOM.")


def _places(state):
    # Every VDOM has the built-in services, so it is listed even without rules.
    return sorted({x["place"] for t in ("services", "addresses", "rules") for x in state[t]})  # fmt: skip


def _free(state, topic, item):
    """Names are shared by an object and the groups of its kind."""
    kin = {"addresses": ("groups", "published"), "services": ("bundles",)}[topic]
    taken = {x["name"] for x in state[topic] if x["place"] == item["place"]}
    taken |= {n for k in kin for p, n in state[k] if p == item["place"]}
    if item["name"] in taken:
        raise HTTPException(409, f"The firewall already has {item['name']}.")


def _address(state, form, before):
    text = form.value
    try:
        if "-" in text and all(p.strip().replace(".", "").isdecimal() for p in text.split("-")):  # fmt: skip
            a, b = (ipaddress.IPv4Address(p.strip()) for p in text.split("-"))
            if a > b:
                raise ValueError("order")
            kind, value = "range", f"{a}-{b}"
        elif text[-1].isdigit():
            net = "/".join(text.replace("/", " ").split())
            kind, value = "subnet", str(ipaddress.IPv4Network(net))
        else:
            raise LookupError()
    except LookupError:
        if not device.HOST.fullmatch(text):
            raise bad(
                "Write an address such as 10.0.10.5, a network such as 10.0.20.0/24, a "
                "range such as 10.0.10.5-10.0.10.9, or a name such as www.example.com."
            ) from None
        kind, value = "fqdn", text
    except ValueError:
        raise bad(f"{text} is not an IPv4 address, network or range.") from None
    item = {
        "place": _place(state, form.place, before),
        "name": _name(form.name, before),
        "kind": kind,
        "value": value,
        "comment": _comment(form.comment, before),
    }
    if not before:
        _free(state, "addresses", item)
    elif before["kind"] == "other":
        raise HTTPException(409, "Stratum does not show everything of this address. Change it on the firewall.")  # fmt: skip
    return item


def _service(state, form, before):
    try:
        ports = {k: device.ports_text(getattr(form, k)) for k in ("tcp", "udp")}
    except ValueError:
        raise bad("Ports are numbers and ranges, such as 443 8000-8010.") from None
    if not any(ports.values()):
        raise bad("Give at least one TCP or UDP port.")
    if before.get("other"):
        raise HTTPException(409, "Stratum does not show everything of this service. Change it on the firewall.")  # fmt: skip
    item = {
        "place": _place(state, form.place, before),
        "name": _name(form.name, before),
        **ports,
        "comment": _comment(form.comment, before),
        "other": False,
    }
    if not before:
        _free(state, "services", item)
    return item


def _choices(state, place):
    """What each list of a rule may name in this VDOM."""

    def of(*kinds):
        return {n for k in kinds for p, n in state[k] if p == place}

    def own(topic):
        return {x["name"] for x in state[topic] if x["place"] == place}

    links = of("links") | {"any"}
    hosts = own("addresses") | of("groups")
    return {
        "from": links,
        "to": links,
        "source": hosts,
        "target": hosts | of("published"),
        "service": own("services") | of("bundles"),
    }


LABELS = {
    "from": "From interface",
    "to": "To interface",
    "source": "Source",
    "target": "Destination",
    "service": "Service",
}


def _rule(state, form, before):
    place = _place(state, form.place, before)
    mine = [r for r in state["rules"] if r["place"] == place]
    if before:
        number = before["id"]
    else:
        number = max((r["id"] for r in mine), default=0) + 1
    if form.above and form.above not in {r["id"] for r in mine if r["id"] != number}:
        raise bad("Choose the rule it goes above again.")
    limit = 35
    name = _name(form.name, before, limit) if form.name else ""
    if name and any(r["name"] == name and r["id"] != number for r in mine):
        raise HTTPException(409, f"Another rule is already called {name}.")
    if not name and not before:
        raise bad("Give the rule a name.")
    free = {
        "name": name,
        "enabled": form.enabled,
        "comment": _comment(form.comment, before),
        "above": form.above,
    }
    if before.get("limited"):
        return {**before, **free}
    if form.action == "other":
        raise bad("Choose Allow or Block.")
    lists, choices = {}, _choices(state, place)
    for k in device.LISTS:
        values = list(dict.fromkeys(getattr(form, "from_" if k == "from" else k)))
        if not values:
            raise bad(f"{LABELS[k]}: choose at least one.")
        for v in values:
            if v not in choices[k] and v not in before.get(k, ()):
                raise bad(f"{LABELS[k]}: the firewall has no {v}.")
        if any(v.lower() in ("all", "any") for v in values) and len(values) > 1:
            raise bad(f"{LABELS[k]}: all already includes the others.")
        # The order in a list means nothing: kept as the firewall has it.
        lists[k] = before[k] if sorted(values) == sorted(before.get(k, ())) else values
    if form.schedule not in {n for p, n in state["schedules"] if p == place} | {before.get("schedule")}:  # fmt: skip
        raise bad("Choose one of the listed schedules.")
    deny = form.action == "deny"
    return {
        "place": place,
        "id": number,
        "action": form.action,
        **lists,
        "schedule": form.schedule,
        "nat": form.nat and not deny,
        "log": ("all" if form.log == "all" else "disable") if deny else form.log,
        **free,
        "limited": False,
    }


BUILD = {"rules": _rule, "addresses": _address, "services": _service}


def _wanted(state, data):
    before = device.find(state, data.topic, data.key) if data.key else {}
    if data.key and not before:
        raise HTTPException(409, "This is no longer on the firewall. Read it again.")
    if data.remove:
        if not before:
            raise bad("Choose what to remove.")
        return before, {}
    try:
        form = FORMS[data.topic].model_validate(data.values)
    except ValidationError as exc:
        field = str((exc.errors()[0]["loc"] or ("form",))[0])
        raise bad(f"Check this field: {LABELS.get(field, field)}.") from None
    after = BUILD[data.topic](state, form, before)
    if after == before:
        raise HTTPException(409, "Nothing would change.")
    return before, after


# ---------------------------------------------------------------- the review


def _title(state, topic, item):
    if topic == "rules":
        return f"rule {item['name'] or item['id']}"
    return f"{WORDS[topic]} {item['name']}"


def _shown(state, topic, item):
    if not item:
        return {}
    if topic == "addresses":
        return {"Name": item["name"], "Address": item["value"], "Comment": item["comment"]}  # fmt: skip
    if topic == "services":
        return {"Name": item["name"], "TCP ports": item["tcp"], "UDP ports": item["udp"], "Comment": item["comment"]}  # fmt: skip
    follows = device.find(state, "rules", f"{item['place']}|{item['above']}")
    return {
        "Name": item["name"],
        "State": "On" if item["enabled"] else "Off",
        "Action": {"accept": "Allow", "deny": "Block"}.get(item["action"], "Other"),
        **{LABELS[k]: ", ".join(item[k]) for k in device.LISTS},
        "Schedule": item["schedule"],
        "NAT": "On" if item["nat"] else "Off",
        "Log": {"all": "All sessions", "utm": "Security events", "disable": "Off"}[item["log"]],
        "Comment": item["comment"],
        "Position": f"Above {_title(state, 'rules', follows)}" if follows else "Last",
    }  # fmt: skip


def _changes(state, topic, before, after):
    old, new = _shown(state, topic, before), _shown(state, topic, after)
    if not before:
        return [{"label": k, "before": "", "after": v} for k, v in new.items() if v]
    if not after:
        return [{"label": k, "before": v, "after": "Removed"} for k, v in old.items() if v]  # fmt: skip
    return [
        {"label": k, "before": old[k], "after": new[k] or "None"}
        for k in old
        if old[k] != new[k]
    ]


def _all(values):
    return any(v.lower() in ("all", "any") for v in values)


def _covers(first, rule):
    """Whether an earlier rule takes everything a rule names. By name only, so it says
    yes only when that is certain."""
    return (
        first["enabled"]
        and not first["limited"]
        and first["schedule"] == "always"
        and all(_all(first[k]) or set(rule[k]) <= set(first[k]) for k in device.LISTS)
    )


def _order(state, item):
    """The rules of the VDOM with the item where it will be."""
    mine = [r for r in state["rules"] if r["place"] == item["place"] and r["id"] != item["id"]]  # fmt: skip
    at = next((i for i, r in enumerate(mine) if r["id"] == item["above"]), len(mine))
    return mine[:at], mine[at:]


def _judge_rule(state, before, after):
    warn, item = [], after or before
    if not after:
        if before["enabled"]:
            raise HTTPException(
                409,
                "Switch this rule off first and remove it once nothing is missing.",
            )
        return ["Stratum cannot bring back a removed rule by itself."], True
    if not item["enabled"]:
        if before.get("enabled"):
            warn.append(
                "Traffic that only this rule allows stops."
                if item["action"] == "accept"
                else "Traffic this rule blocked is decided by the rules after it."
            )
        return warn, bool(before.get("enabled"))
    first, rest = _order(state, item)
    if not item["limited"]:
        cover = next((r for r in first if _covers(r, item)), None)
        if cover:
            warn.append(
                f"{_title(state, 'rules', cover).capitalize()} comes first and already "
                f"{'blocks' if cover['action'] == 'deny' else 'allows'} all of this, so "
                "this rule would do nothing."
            )
        if (
            item["action"] == "accept"
            and _all(item["source"])
            and _all(item["service"])
        ):
            where = "everywhere" if _all(item["target"]) else ", ".join(item["target"][:3])  # fmt: skip
            warn.append(f"It lets everyone on {', '.join(item['from'][:3])} reach {where} on every port.")  # fmt: skip
        if item["action"] == "deny":
            behind = sum(1 for r in rest if r["enabled"] and _covers(item, r))
            if behind:
                warn.append(
                    f"{behind} rule{'s' if behind > 1 else ''} after it would no longer "
                    "do anything."
                )
            if _all(item["source"]) and _all(item["target"]) and _all(item["service"]):
                warn.append("It blocks all traffic between these interfaces that no earlier rule allows.")  # fmt: skip
        if item["action"] == "accept" and not before:
            warn.append(
                "The rule has no security profiles, such as antivirus or web filter. "
                "Add them on the firewall if you use them."
            )
    warn.append("It takes effect at once, also for connections that are open now.")
    return warn, True


def _used(state, topic, item):
    keys = ("source", "target") if topic == "addresses" else ("service",)
    return [
        r
        for r in state["rules"]
        if r["place"] == item["place"] and any(item["name"] in r[k] for k in keys)
    ]


def _judge_object(state, topic, before, after):
    if not before:
        return [], False
    used = _used(state, topic, before)
    names = ", ".join(_title(state, "rules", r) for r in used[:4])
    names += f" and {len(used) - 4} more" if len(used) > 4 else ""
    if not after:
        if used:
            raise HTTPException(409, f"Still used by {names}. Take it out there first.")
        return ["The firewall refuses this if a group or another setting still uses it."], True  # fmt: skip
    if {k for k in before if before[k] != after[k]} <= {"comment"}:
        return [], False
    if used:
        return [f"This changes what {names} matches, at once."], True
    return ["If a group uses it, the rules with that group change too."], True


LOCKOUT = (
    "If this stops the site connector from reaching Stratum, the connector puts the old "
    "settings back by itself within about two minutes."
)
NO_WAY_BACK = (
    "If this cuts Stratum off from the firewall, nothing puts the old settings back. "
    "Somebody then has to do it on the firewall."
)


def _plan(c, row, state, data):
    before, after = _wanted(state, data)
    if data.topic == "rules":
        warnings, serious = _judge_rule(state, before, after)
    else:
        warnings, serious = _judge_object(state, data.topic, before, after)
    if not device.valid(row["platform"], data.topic, before, after):
        raise HTTPException(
            409, "This has a value Stratum does not send. Change it on the firewall."
        )
    if serious:
        remote = run(
            c,
            "SELECT 1 FROM remote_sites WHERE tenant=:t AND site=:s",
            t=row["tenant"],
            s=row["site"],
        ).first()
        warnings.append(LOCKOUT if remote else NO_WAY_BACK)
    word = "Remove" if not after else "Change" if before else "Add"
    return {
        "before": before,
        "after": after,
        "title": f"{word} {_title(state, data.topic, after or before)}",
        "changes": _changes(state, data.topic, before, after),
        "lines": device.lines(
            row["platform"], data.topic, before, after, len(_places(state))
        ),
        "warnings": warnings,
        "needs_confirm": serious,
        "digest": hashlib.sha256(
            json.dumps([row["id"], data.topic, before, after], sort_keys=True).encode()
        ).hexdigest(),
    }


def change(user, uid, data: Change):
    """Return the plan of a change, or queue it once the plan is approved."""
    require_admin(user)
    with db.engine.begin() as c:
        row = firewall_access.firewall(c, user, uid)
        if why := blocked(c, user, row, True):
            raise HTTPException(409, why)
        state, _ = _known(c, uid)
        if not state:
            raise HTTPException(409, "Read the firewall first.")
        plan = _plan(c, row, state, data)
        if data.approve is None:
            return {"plan": plan}
        if not secrets.compare_digest(data.approve, plan["digest"]):
            raise HTTPException(
                409, "The change differs from the one you reviewed. Review it again."
            )
        if plan["needs_confirm"] and not data.confirm:
            raise HTTPException(409, "Confirm that you have read the warnings.")
        payload = {
            "firewall": {k: plan[k] for k in ("before", "after")}
            | {"topic": data.topic},
            "title": plan["title"],
        }
        if approvals.required(c, row["tenant"]):
            item = plan["before"] or plan["after"]
            asked = approvals.ask(
                c,
                user,
                "firewall",
                target=f"{uid} {data.topic} {device.key(data.topic, item)}"[:300],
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
    """Queue exactly the change that was reviewed, or approved by a second person."""
    job = payload["firewall"]
    ref = port_config._queue(
        c,
        user,
        row,
        FIREWALL,
        "apply",
        # "undo" makes a connector ask whether it still reaches the server.
        {"kind": "firewall", "op": "apply", "undo": "skip", **job},
    )
    log(
        c,
        user["name"],
        "Firewall change requested",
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
        },
    )
    return ref
