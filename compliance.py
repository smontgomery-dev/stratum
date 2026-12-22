"""Configuration compliance: baselines, and which devices drifted from them.

A baseline is a set of checks and lines for some sites and platforms. Every new backup is
compared with it, and a change that breaks it raises an alert. Outcomes are stored
without any configuration text; the details are read again from the encrypted backup when
an administrator opens a device. The checks are in compliance_checks.py. Stratum never
changes a device because of them. See docs/compliance.md.
"""

import hashlib
import json
import time
import uuid
from typing import Literal

from cryptography.fernet import InvalidToken
from fastapi import HTTPException
from pydantic import BaseModel, Field

import alerts
import backups
import compliance_checks
import db
import events
import platforms
from compliance_checks import CATALOG, ENGINE
from config_reader import REDACTED, sanitize
from db import now, run
from tenancy import audit, require_admin, scope

BASELINES = 50
# One request compares devices for this long and leaves the rest to the next one.
BUDGET = 2.0


class Option(BaseModel):
    values: list[str] = Field(default_factory=list, max_length=20)
    only: bool = False
    minutes: int = Field(default=15, ge=1, le=1440)
    text: str = Field(default="", max_length=500)


class Line(BaseModel):
    mode: Literal["require", "forbid"]
    text: str = Field(min_length=1, max_length=300)
    under: str = Field(default="", max_length=200)
    name: str = Field(default="", max_length=80)
    platforms: list[str] = Field(default_factory=list, max_length=40)


class Baseline(BaseModel):
    id: str = Field(default="", max_length=64)
    name: str = Field(min_length=1, max_length=80)
    everywhere: bool = False
    sites: list[str] = Field(default_factory=list, max_length=2000)
    platforms: list[str] = Field(default_factory=list, max_length=40)
    checks: dict[str, Option] = Field(default_factory=dict, max_length=len(CATALOG))
    lines: list[Line] = Field(default_factory=list, max_length=100)


class Exception_(BaseModel):
    baseline: str = Field(max_length=64)
    item: str = Field(max_length=64)
    # Empty takes the exception back.
    reason: str = Field(default="", max_length=200)


# ------------------------------------------------------------ baselines


def _options(checks):
    """Only what each check uses, so an unused field is not a different baseline."""
    out = {}
    for key, option in checks.items():
        kind = CATALOG[key][2]
        if kind == "servers":
            values = list(dict.fromkeys(v.strip() for v in option.values if v.strip()))
            if any(len(v) > 253 or set(v) & set(' "\n\t;|') for v in values):
                raise HTTPException(
                    422, f"{CATALOG[key][0]}: use addresses or host names"
                )
            out[key] = {"values": values, "only": bool(option.only and values)}
        elif kind == "minutes":
            out[key] = {"minutes": option.minutes}
        elif kind == "text":
            out[key] = {"text": " ".join(option.text.split())}
        else:
            out[key] = {}
    return out


def _lines(lines):
    out = []
    for line in lines:
        text, under = " ".join(line.text.split()), " ".join(line.under.split())
        if not text.strip("* "):
            raise HTTPException(422, "Write the line to look for")
        for part in filter(None, (text, under)):
            # A backup holds no secrets, so such a line can never be found in one.
            # Refusing it also keeps the secret out of the baseline.
            try:
                kept = sanitize(part)
            except ValueError:
                kept = REDACTED
            if kept != part:
                raise HTTPException(
                    422,
                    "Backups leave out lines with passwords, keys, communities and user names, so Stratum can't check one of these lines. Remove it from the baseline.",
                )
        rule = {
            "mode": line.mode,
            "text": text,
            "under": under,
            "name": " ".join(line.name.split()),
            "platforms": sorted(set(line.platforms)),
        }
        out.append(rule)
    return out


def _known(names):
    for name in names:
        if not backups.supported(name):
            raise HTTPException(422, "Backups are not supported for a chosen platform")


def _editable(user, row, sites):
    """An administrator of one site may change only what stays within it."""
    return not user["scope"] or (not row["everywhere"] and sites == [user["scope"]])


def save(user, data):
    require_admin(user)
    if not data.checks.keys() <= CATALOG.keys():
        raise HTTPException(422, "Unknown check")
    if not data.checks and not data.lines:
        raise HTTPException(422, "Choose at least one check or add a line")
    if not data.everywhere and not data.sites:
        raise HTTPException(422, "Choose the sites this baseline is for")
    if user["scope"] and (data.everywhere or set(data.sites) != {user["scope"]}):
        raise HTTPException(403, "You can only set baselines for your own site")
    _known([*data.platforms, *(p for line in data.lines for p in line.platforms)])
    checks, lines = _options(data.checks), _lines(data.lines)
    name = " ".join(data.name.split())
    if not name:
        raise HTTPException(422, "Give the baseline a name")
    sites = [] if data.everywhere else sorted(set(data.sites))
    with db.engine.begin() as c:
        t = user["tenant"]
        known = {r[0] for r in run(c, "SELECT name FROM sites WHERE tenant=:t", t=t)}
        if not set(sites) <= known:
            raise HTTPException(404, "Site unavailable")
        values = {
            "n": name,
            "e": int(data.everywhere),
            "p": json.dumps(sorted(set(data.platforms))),
            "k": json.dumps(checks),
            "l": json.dumps(lines),
            "at": now(),
            "who": user["name"],
        }
        bid = data.id
        if bid:
            _mine(c, user, bid)
            run(
                c,
                """UPDATE baselines SET name=:n,everywhere=:e,platforms=:p,checks=:k,
                lines=:l,edited=:at,editor=:who WHERE id=:i""",
                i=bid,
                **values,
            )
            run(c, "DELETE FROM baseline_sites WHERE baseline=:i", i=bid)
        else:
            held = run(c, "SELECT COUNT(*) FROM baselines WHERE tenant=:t", t=t)
            if held.scalar() >= BASELINES:
                raise HTTPException(409, f"An organization has at most {BASELINES}")
            bid = uuid.uuid4().hex
            run(
                c,
                """INSERT INTO baselines(id,tenant,name,everywhere,platforms,checks,lines,edited,editor)
                VALUES(:i,:t,:n,:e,:p,:k,:l,:at,:who)""",
                i=bid,
                t=t,
                **values,
            )
        for site in sites:
            run(
                c,
                "INSERT INTO baseline_sites(baseline,tenant,site) VALUES(:i,:t,:s)",
                i=bid,
                t=t,
                s=site,
            )
        audit(c, user, "Baseline saved", name, user["scope"] or None)
    return {"id": bid}


def _mine(c, user, bid):
    """A baseline this administrator may change."""
    row = (
        run(
            c,
            "SELECT id,name,everywhere FROM baselines WHERE id=:i AND tenant=:t",
            i=bid,
            t=user["tenant"],
        )
        .mappings()
        .first()
    )
    if not row:
        raise HTTPException(404, "Baseline unavailable")
    sites = [
        r[0] for r in run(c, "SELECT site FROM baseline_sites WHERE baseline=:i", i=bid)
    ]
    if user["scope"] and not row["everywhere"] and user["scope"] not in sites:
        raise HTTPException(404, "Baseline unavailable")
    if not _editable(user, row, sites):
        raise HTTPException(403, "This baseline also covers other sites")
    return row


def remove(user, bid):
    require_admin(user)
    with db.engine.begin() as c:
        row = _mine(c, user, bid)
        run(c, "DELETE FROM baselines WHERE id=:i", i=bid)
        audit(c, user, "Baseline removed", row["name"], user["scope"] or None)
    return {"removed": True}


def _load(c, tenant):
    """Every baseline of an organization."""
    sites: dict[str, list] = {}
    for r in run(
        c,
        "SELECT baseline,site FROM baseline_sites WHERE tenant=:t ORDER BY site",
        t=tenant,
    ):
        sites.setdefault(r.baseline, []).append(r.site)
    out = []
    for r in run(
        c, "SELECT * FROM baselines WHERE tenant=:t ORDER BY name,id", t=tenant
    ).mappings():
        checks = json.loads(r["checks"])
        out.append(
            {
                "id": r["id"],
                "name": r["name"],
                "everywhere": bool(r["everywhere"]),
                "sites": sites.get(r["id"], []),
                "platforms": json.loads(r["platforms"]),
                # Site templates from before baselines are a list of names.
                "checks": {k: {} for k in checks}
                if isinstance(checks, list)
                else checks,
                "lines": json.loads(r["lines"]),
                "edited": r["edited"],
                "editor": r["editor"],
            }
        )
    return out


def _for(baselines, site, platform):
    return [
        b
        for b in baselines
        if (b["everywhere"] or site in b["sites"])
        and (not b["platforms"] or platform in b["platforms"])
    ]


def _digest(baselines):
    core = [[b["id"], b["checks"], b["lines"]] for b in baselines]
    text = json.dumps([ENGINE, core], sort_keys=True)
    return hashlib.sha256(text.encode()).hexdigest()


# ------------------------------------------------------------ outcomes


def _evaluate(platform, text, baselines):
    """Outcomes, or None: a check must never stop a poll or hide the other devices."""
    try:
        return compliance_checks.evaluate(
            platform, text, backups.readable(text), baselines
        )
    except Exception as exc:  # noqa: BLE001 - never log configuration text
        events.emit(
            "alert.compliance.failed",
            "A configuration could not be compared with its baseline",
            platform=platform,
            error=type(exc).__name__,
        )
        return None


def _ref(x):
    return x["baseline"] + "/" + x["key"]


def _store(c, uid, version, digest, rules, results, t, was=False):
    """Keep outcomes. With was, only while the row still holds that digest: a backup
    recorded meanwhile knows better."""
    guard = "" if was is False else "WHERE compliance_results.digest=:w"
    run(
        c,
        f"""INSERT INTO compliance_results(device,version,digest,rules,results,stamp)
        VALUES(:i,:n,:d,:r,:o,:t) ON CONFLICT(device) DO UPDATE SET
        version=:n,digest=:d,rules=:r,results=:o,stamp=:t {guard}""",
        i=uid,
        n=version,
        d=digest,
        r=rules,
        o=json.dumps(results),
        t=t,
        **({} if was is False else {"w": was or ""}),
    )


def _merge(outcomes, old, t, before=None):
    """{check: [state, failing since, drifted]}. A check drifted when a change on the
    device broke it, not when the baseline changed or the device never met it."""
    out = {}
    for x in outcomes:
        key = _ref(x)
        since, drifted = None, False
        if x["state"] == "fail":
            was = old.get(key)
            if before is not None and before.get(key) == "pass":
                since, drifted = t, True
            elif was and was[0] == "fail":
                since, drifted = was[1], was[2]
            else:
                since = t
        out[key] = [x["state"], since, drifted]
    return out


def captured(c, uid, before, config):
    """A backup found a changed configuration (backups.record): compare it and say so
    when the change broke a baseline or fixed the last failing check."""
    d = run(
        c,
        """SELECT d.tenant,d.site,d.platform,v.id AS version,v.digest,v.stamp FROM devices d
        JOIN site_versions v ON v.device=d.id WHERE d.id=:i
        ORDER BY v.sequence_no DESC LIMIT 1""",
        i=uid,
    ).first()
    if not d:
        return
    mine = _for(_load(c, d.tenant), d.site, d.platform)
    if not mine:
        return
    outcomes = _evaluate(d.platform, config, mine)
    earlier = _evaluate(d.platform, before, mine) if before is not None else []
    if outcomes is None or earlier is None:
        return
    held = run(c, "SELECT results FROM compliance_results WHERE device=:i", i=uid)
    old = json.loads(held.scalar() or "{}")
    then = {_ref(x): x["state"] for x in earlier}
    results = _merge(outcomes, old, d.stamp, then)
    _store(c, uid, d.version, d.digest, _digest(mine), results, d.stamp)
    accepted = _accepted(c, uid)
    broke = [
        x["name"]
        for x in outcomes
        if x["state"] == "fail"
        and then.get(_ref(x)) == "pass"
        and _ref(x) not in accepted
    ]
    failing = [k for k, v in results.items() if v[0] == "fail" and k not in accepted]
    if broke:
        alerts.drift(
            c,
            uid,
            "drifted from its baseline. " + compliance_checks.shorten(broke),
            failing=True,
        )
    elif not failing and any(
        s == "fail" and k not in accepted for k, s in then.items()
    ):
        alerts.drift(c, uid, "meets its baseline again", failing=False)


def _accepted(c, uid):
    return {
        r.baseline + "/" + r.item: r
        for r in run(
            c,
            "SELECT baseline,item,reason,author,stamp FROM compliance_exceptions WHERE device=:i",
            i=uid,
        )
    }


# ------------------------------------------------------------ views


def _names(baselines):
    out = {}
    for b in baselines:
        for key in b["checks"]:
            if key in CATALOG:
                out[b["id"] + "/" + key] = CATALOG[key][0]
        for rule in b["lines"]:
            out[b["id"] + "/" + compliance_checks.line_id(rule)] = rule.get(
                "name"
            ) or compliance_checks.line_name(rule)
    return out


def _state(results, accepted):
    if results is None:
        return "waiting"
    states = {k: v[0] for k, v in results.items()}
    failing = [k for k, s in states.items() if s == "fail" and k not in accepted]
    if failing:
        return "drifted" if any(results[k][2] for k in failing) else "failing"
    if any(s == "unknown" for s in states.values()):
        return "partial"
    # Every check may be for another platform: then there was nothing to compare.
    return "ok" if any(s in ("pass", "fail") for s in states.values()) else "none"


def report(user):
    """Every device an administrator can see, compared with its baselines."""
    require_admin(user)
    with db.engine.connect() as c:
        baselines = _load(c, user["tenant"])
        accepted: dict[str, set] = {}
        for r in run(
            c,
            """SELECT e.device,e.baseline,e.item FROM compliance_exceptions e
            JOIN devices d ON d.id=e.device WHERE d.tenant=:tenant AND (:scope='' OR d.site=:scope)""",
            **scope(user),
        ):
            accepted.setdefault(r.device, set()).add(r.baseline + "/" + r.item)
        rows = [
            dict(r)
            for r in run(
                c,
                """SELECT d.id,d.name,d.site,d.platform,v.id AS version,v.stamp,v.digest,
                r.version AS seen,r.digest AS compared,r.rules,r.results FROM devices d
                LEFT JOIN site_versions v ON v.device=d.id AND v.sequence_no=
                    (SELECT MAX(sequence_no) FROM site_versions n WHERE n.device=d.id)
                LEFT JOIN compliance_results r ON r.device=d.id
                WHERE d.tenant=:tenant AND (:scope='' OR d.site=:scope) ORDER BY d.site,d.name""",
                **scope(user),
            ).mappings()
        ]
    names = _names(baselines)
    rules: dict[tuple, tuple] = {}
    devices, pending, fresh = [], 0, []
    end = time.monotonic() + BUDGET
    for d in rows:
        if not backups.supported(d["platform"]):
            continue
        kind = (d["site"], d["platform"])
        if kind not in rules:
            mine = _for(baselines, *kind)
            rules[kind] = (mine, _digest(mine))
        mine, digest = rules[kind]
        item = {k: d[k] for k in ("id", "name", "site", "platform", "stamp")}
        item |= {"baselines": [b["id"] for b in mine], "failing": [], "counts": {}}
        devices.append(item)
        if not mine:
            item["state"] = "none"
            continue
        if not d["version"]:
            item["state"] = "nobackup"
            continue
        results = json.loads(d["results"]) if d["results"] else None
        if (
            results is None
            or d["rules"] != digest
            or d["compared"] != d["digest"]
            or d["seen"] != d["version"]
        ):
            if time.monotonic() > end:
                pending += 1
                item["state"] = "waiting"
                continue
            outcomes = _read(d["version"], d["platform"], mine)
            if outcomes is None:
                item["state"] = "unreadable"
                continue
            results = _merge(outcomes, results or {}, now())
            fresh.append((d, digest, results))
        held = accepted.get(d["id"], set())
        item["state"] = _state(results, held)
        failing = [k for k, v in results.items() if v[0] == "fail" and k not in held]
        item["failing"] = [
            {
                "name": names.get(k, ""),
                "key": k.partition("/")[2],
                "baseline": k.partition("/")[0],
                "since": results[k][1],
                "drifted": results[k][2],
            }
            for k in failing
        ]
        states = [v[0] for v in results.values()]
        item["counts"] = {s: states.count(s) for s in ("pass", "unknown", "na")}
        item["counts"]["accepted"] = sum(
            v[0] == "fail" and k in held for k, v in results.items()
        )
    if fresh:
        with db.engine.begin() as c:
            alive = {
                r[0]
                for r in run(
                    c, "SELECT id FROM devices WHERE tenant=:t", t=user["tenant"]
                )
            }
            for d, digest, results in fresh:
                if d["id"] in alive:
                    _store(
                        c,
                        d["id"],
                        d["version"],
                        d["digest"],
                        digest,
                        results,
                        now(),
                        was=d["compared"],
                    )
    own = user["scope"]
    return {
        "catalog": {
            k: {"name": n, "group": g, "option": o, "why": w}
            for k, (n, g, o, w) in CATALOG.items()
        },
        "baselines": [
            dict(
                b,
                editable=_editable(user, b, b["sites"]),
                sites=[s for s in b["sites"] if not own or s == own],
            )
            for b in baselines
            if not own or b["everywhere"] or own in b["sites"]
        ],
        "platforms": list(platforms.with_capability(platforms.BACKUP)),
        "devices": devices,
        "pending": pending,
    }


def _read(version, platform, baselines):
    with db.engine.connect() as c:
        encrypted = run(
            c, "SELECT encrypted FROM config_versions WHERE id=:v", v=version
        ).scalar()
    if not encrypted:
        return None
    try:
        text = backups.text_of(encrypted)
    except InvalidToken:
        return None
    return _evaluate(platform, text, baselines)


def _device(c, user, uid):
    """(device, newest version) for an administrator of its site."""
    site = backups.authorize(c, user, uid)
    d = run(c, "SELECT id,name,site,platform FROM devices WHERE id=:i", i=uid).first()
    v = run(
        c,
        "SELECT id,stamp,encrypted FROM site_versions WHERE device=:i AND site=:s ORDER BY sequence_no DESC LIMIT 1",
        i=uid,
        s=site,
    ).first()
    return d, v


def detail(user, uid):
    """One device against its baselines, with what was found and lines that fix it."""
    with db.engine.begin() as c:
        d, v = _device(c, user, uid)
        mine = _for(_load(c, user["tenant"]), d.site, d.platform)
        held = run(c, "SELECT results FROM compliance_results WHERE device=:i", i=uid)
        old = json.loads(held.scalar() or "{}")
        accepted = _accepted(c, uid)
        if v:
            audit(c, user, "Read compliance details", uid, d.site)
    outcomes = None
    if v and mine:
        try:
            outcomes = _evaluate(d.platform, backups.text_of(v.encrypted), mine)
        except InvalidToken:
            outcomes = None
    items = []
    for x in outcomes or []:
        kept = accepted.get(_ref(x))
        was = old.get(_ref(x)) or [None, None, False]
        items.append(
            dict(
                x,
                since=was[1] if x["state"] == "fail" else None,
                drifted=x["state"] == "fail" and was[2],
                accepted={"reason": kept.reason, "by": kept.author, "at": kept.stamp}
                if kept
                else None,
            )
        )
    return {
        "device": dict(d._mapping),
        "stamp": v.stamp if v else None,
        "readable": outcomes is not None or not v or not mine,
        "baselines": [{"id": b["id"], "name": b["name"]} for b in mine],
        "items": items,
    }


def suggestion(user, uid):
    """The checks a device meets today, as a start for a baseline."""
    with db.engine.begin() as c:
        d, v = _device(c, user, uid)
        if not v:
            raise HTTPException(409, "Back this device up first")
        audit(c, user, "Read config version", v.id, d.site)
    try:
        text = backups.text_of(v.encrypted)
    except InvalidToken:
        raise HTTPException(409, "This backup can't be read") from None
    return {
        "platform": d.platform,
        "checks": compliance_checks.suggest(d.platform, text),
    }


def accept(user, uid, data):
    """Accept that a device does not meet a check, with a reason, or take it back."""
    with db.engine.begin() as c:
        d, _ = _device(c, user, uid)
        mine = _for(_load(c, user["tenant"]), d.site, d.platform)
        key = {"i": uid, "b": data.baseline, "k": data.item}
        reason = " ".join(data.reason.split())
        if reason:
            if f"{data.baseline}/{data.item}" not in _names(mine):
                raise HTTPException(404, "Check unavailable")
            run(
                c,
                """INSERT INTO compliance_exceptions(device,baseline,item,reason,author,stamp)
                VALUES(:i,:b,:k,:r,:a,:t) ON CONFLICT(device,baseline,item)
                DO UPDATE SET reason=:r,author=:a,stamp=:t""",
                r=reason,
                a=user["name"],
                t=now(),
                **key,
            )
        else:
            run(
                c,
                "DELETE FROM compliance_exceptions WHERE device=:i AND baseline=:b AND item=:k",
                **key,
            )
        audit(
            c,
            user,
            "Compliance exception " + ("accepted" if reason else "removed"),
            uid,
            d.site,
        )
    return {"saved": True}
