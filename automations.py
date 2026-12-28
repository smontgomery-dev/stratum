"""Automations: durable, tenant-scoped workflows built from fixed definitions.

An automation is WHEN (trigger) IF (conditions) THEN / OTHERWISE (actions) FINALLY
(notifications) plus ON RECOVERY. The definitions it may use are in
automation_catalog.py; nothing here runs a shell command or a script. One action changes
a device: quarantine.firewall holds a client at a FortiGate through quarantine.py.

Engine (runs in the polling worker, poll.main):

* detect() reads monitoring data Stratum already keeps (issues, device snapshots,
  connectors, backups) and keeps one automation_state row per active subject. A
  subject fires once per episode, after its duration, outside its cooldown. When it
  clears, the ON RECOVERY steps run once.
* schedules() fires daily, weekly, monthly, cron and one-off triggers in each site's
  IANA time zone (or one named zone). Every slot has a unique event key.
* Every run is a row in automation_runs with a unique (automation, event_key), so a
  repeated event, a second worker or a restart never creates a second run.
* Workers claim runs with a lease (conditional UPDATE). Each step is checkpointed in
  the same transaction as its effect, fenced by the lease. A worker that dies leaves
  an expired lease and another worker resumes at the checkpoint. Steps are reads,
  reports, notifications (queued in an outbox with a deterministic id) and a quarantine
  (one row for each client and firewall), so resuming never repeats an effect.
* Before every step the engine re-checks the platform and organization emergency
  stop, the automation's status and the owner's current access.

Execution identity: a run acts as ``automation:<id>`` within its organization and
sites. No user session or token is stored. The owner's access is re-read from the
database before each step; when it no longer covers the automation, the run stops
and the automation is suspended.
"""

import asyncio
import calendar
import json
import os
import re
import smtplib
import ssl
import uuid
from datetime import UTC, datetime, timedelta
from email.message import EmailMessage

import httpx
from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field

import automation_catalog as catalog
import db
import events
import mail as mailbox
import platforms
import security
import tenancy
from db import now, run

LEASE = 120
TICK = 15
MAX_ATTEMPTS = 5
STEP_RETRIES = 3
# Events older than this when first seen are history, not triggers.
LOOKBACK = 15 * 60
# Scheduled slots missed by more than this are recorded as skipped, not run late.
GRACE = 60 * 60
DEFAULT_LIMITS = {"concurrency": 4, "site_hour": 60, "automation_hour": 30}
DEFAULT_COOLDOWN = 30
EMAIL = re.compile(r"^[^@\s,;<>]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,}$")
TEAMS_HOSTS = (
    ".webhook.office.com",
    ".logic.azure.com",
    ".powerplatform.com",
    ".powerautomate.com",
)


def interval():
    return max(30, int(os.getenv("INTERVAL", "120")))


def fresh_after(t):
    """A device snapshot older than this is stale and satisfies no condition."""
    return t - (3 * interval() + 120)


def loads(value, default=None):
    try:
        return json.loads(value) if value else default
    except (TypeError, ValueError):
        return default


def first_upper(text):
    return text[:1].upper() + text[1:]


def dumps(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True, default=str)


# ================================================================ settings


def setting(c, tenant, name, default=None):
    value = run(
        c,
        "SELECT value FROM automation_settings WHERE tenant=:t AND name=:n",
        t=tenant,
        n=name,
    ).scalar()
    return loads(value, default) if value is not None else default


def put_setting(c, tenant, name, value):
    if value is None:
        run(
            c,
            "DELETE FROM automation_settings WHERE tenant=:t AND name=:n",
            t=tenant,
            n=name,
        )
        return
    run(
        c,
        """INSERT INTO automation_settings(tenant,name,value) VALUES(:t,:n,:v)
        ON CONFLICT(tenant,name) DO UPDATE SET value=:v""",
        t=tenant,
        n=name,
        v=dumps(value),
    )


def limits(c):
    return {**DEFAULT_LIMITS, **(setting(c, "", "limits", {}) or {})}


def stopped(c, tenant):
    """Why automations of an organization may not act now, or None."""
    if setting(c, "", "suspended"):
        return "All automations are stopped by a Global administrator."
    if setting(c, tenant, "suspended"):
        return "Automations of this organization are stopped."
    return None


# ================================================================ authority


def full_sites(c, user):
    """Sites the user administers, or None for the whole organization."""
    if user["level"] in ("global", "organization"):
        return None
    if user["level"] != "site":
        return set()
    return {
        s
        for s, p in tenancy.site_privileges(c, user["name"], user["tenant"]).items()
        if p == "full"
    }


def visible_sites(user):
    """Sites a user may see, or None for the whole organization."""
    if user["level"] in ("global", "organization", "organization-read"):
        return None
    return set(user.get("sites") or ([user["scope"]] if user["scope"] else []))


def can_view(user, sites):
    allowed = visible_sites(user)
    return allowed is None or (bool(sites) and set(sites) <= allowed)


def can_manage(c, user, sites):
    allowed = full_sites(c, user)
    if allowed is None:
        return True
    return bool(sites) and set(sites) <= allowed


def require_manage(c, user, sites):
    if not can_manage(c, user, sites):
        tenancy.denied(user, "automation")
        raise HTTPException(403, "You cannot manage automations for these sites")


def owner_allows(c, owner, tenant, sites):
    """Whether the owner's current access still covers the automation's scope."""
    account = (
        run(
            c,
            "SELECT name,role FROM users WHERE name=:n AND disabled IS NULL",
            n=owner,
        )
        .mappings()
        .first()
    )
    if not account:
        return False
    try:
        user = tenancy.context(c, dict(account), tenant)
    except HTTPException:
        return False
    return can_manage(c, user, sites)


# ================================================================ definitions


class Body(BaseModel):
    model_config = ConfigDict(extra="ignore")
    name: str = Field(min_length=1, max_length=120)
    description: str = Field(default="", max_length=1000)
    category: str = Field(default="", max_length=60)
    sites: list[str] = Field(default_factory=list, max_length=500)
    trigger: dict = Field(default_factory=dict)
    conditions: dict = Field(default_factory=dict)
    then: list[dict] = Field(default_factory=list, max_length=30)
    otherwise: list[dict] = Field(default_factory=list, max_length=30)
    final: list[dict] = Field(default_factory=list, max_length=30, alias="finally")
    recovery: list[dict] = Field(default_factory=list, max_length=30)
    options: dict = Field(default_factory=dict)
    template: str | None = Field(default=None, max_length=60)


class Status(BaseModel):
    status: str = Field(pattern="^(enabled|disabled|archived)$")
    confirm: bool = False


class Copy(BaseModel):
    name: str = Field(default="", max_length=120)


class FromTemplate(BaseModel):
    template: str = Field(max_length=60)
    name: str = Field(default="", max_length=120)
    sites: list[str] = Field(default_factory=list, max_length=500)
    destination: str = Field(default="", max_length=64)


class Destination(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)
    name: str = Field(min_length=1, max_length=80)
    kind: str = Field(pattern="^(email|teams|webhook)$")
    recipients: list[str] = Field(default_factory=list, max_length=20)
    url: str = Field(default="", max_length=2000)


class Smtp(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)
    host: str = Field(default="", max_length=255)
    port: int = Field(default=587, ge=1, le=65535)
    sender: str = Field(default="", max_length=254)
    username: str = Field(default="", max_length=254)
    password: str = Field(default="", max_length=500)
    security: str = Field(default="starttls", pattern="^(starttls|tls)$")


class PlatformSettings(BaseModel):
    suspended: bool | None = None
    concurrency: int | None = Field(default=None, ge=1, le=64)
    site_hour: int | None = Field(default=None, ge=1, le=10000)
    automation_hour: int | None = Field(default=None, ge=1, le=10000)
    webhook_hosts: list[str] | None = Field(default=None, max_length=50)
    smtp: Smtp | None = None


class OrgSettings(BaseModel):
    suspended: bool


def _value(meta, raw):
    """One parameter checked against its catalog definition."""
    kind = meta["type"]
    label = meta["label"]
    if raw is None or raw == "":
        if meta.get("optional") or kind in ("bool", "destination"):
            return meta["default"] if kind == "bool" else ""
        raw = meta["default"]
    if kind == "int":
        try:
            value = int(raw)
        except (TypeError, ValueError):
            raise HTTPException(422, f"{label}: enter a whole number") from None
        if value < meta.get("min", value) or value > meta.get("max", value):
            raise HTTPException(
                422, f"{label}: between {meta.get('min')} and {meta.get('max')}"
            )
        return value
    if kind == "bool":
        return bool(raw)
    if kind == "time":
        text = str(raw)
        try:
            hour, minute = (int(x) for x in text.split(":"))
        except ValueError:
            raise HTTPException(422, f"{label}: enter a time as HH:MM") from None
        if not (0 <= hour < 24 and 0 <= minute < 60):
            raise HTTPException(422, f"{label}: enter a time as HH:MM")
        return f"{hour:02d}:{minute:02d}"
    if kind == "datetime":
        try:
            return datetime.fromisoformat(str(raw)).strftime("%Y-%m-%dT%H:%M")
        except ValueError:
            raise HTTPException(422, f"{label}: enter a date and time") from None
    if kind == "days":
        try:
            days = sorted({int(d) for d in raw})
        except (TypeError, ValueError):
            raise HTTPException(422, f"{label}: choose weekdays") from None
        if not days or any(d < 0 or d > 6 for d in days):
            raise HTTPException(422, f"{label}: choose at least one weekday")
        return days
    if kind == "choice":
        options = [o[0] for o in meta["options"]]
        if raw not in options:
            raise HTTPException(422, f"{label}: choose one of the options")
        return raw
    if kind == "zone":
        import reboots

        if raw != "site" and reboots.zone(str(raw)) is None:
            raise HTTPException(422, f"{label}: unknown time zone")
        return str(raw)
    text = str(raw)[: meta.get("max", 200)]
    return text


def _params(defs, given):
    given = given if isinstance(given, dict) else {}
    return {d["name"]: _value(d, given.get(d["name"])) for d in defs}


def _steps(c, tenant, steps, section, trigger_type):
    out = []
    destinations = {
        r.id: r.kind
        for r in run(
            c, "SELECT id,kind FROM automation_destinations WHERE tenant=:t", t=tenant
        )
    }
    for raw in steps:
        key = raw.get("action") if isinstance(raw, dict) else None
        meta = catalog.ACTIONS.get(key)
        if not meta:
            raise HTTPException(422, f"{section}: unknown action")
        if not meta["available"]:
            raise HTTPException(
                422, f"{meta['label']} is not available: {meta['needs']}"
            )
        if meta["triggers"] and trigger_type not in meta["triggers"]:
            only = catalog._join(
                [catalog.TRIGGERS[k]["label"] for k in meta["triggers"]], "or"
            )
            raise HTTPException(422, f"{meta['label']} needs the trigger {only}")
        params = _params(meta["params"], raw.get("params"))
        for d in meta["params"]:
            if d["type"] == "destination":
                if not params[d["name"]]:
                    raise HTTPException(422, f"{meta['label']}: choose a destination")
                if destinations.get(params[d["name"]]) not in d["kinds"]:
                    raise HTTPException(
                        422, f"{meta['label']}: destination unavailable"
                    )
        if key == "backup.run" and trigger_type == "config.changed":
            # A backup can raise Configuration changed: never let a workflow feed itself.
            raise HTTPException(
                422, "A Configuration changed automation cannot take backups"
            )
        out.append({"action": key, "params": params})
    return out


def _conditions(raw):
    raw = raw if isinstance(raw, dict) else {}
    match = raw.get("match", "all")
    if match not in ("all", "any"):
        raise HTTPException(422, "Conditions: match all or any")
    rules = []
    for r in raw.get("rules") or []:
        if not isinstance(r, dict):
            raise HTTPException(422, "Conditions: unreadable rule")
        meta = catalog.CONDITIONS.get(r.get("field"))
        if not meta:
            raise HTTPException(422, "Conditions: unknown field")
        if not meta["available"]:
            raise HTTPException(
                422, f"{meta['label']} is not available: {meta['needs']}"
            )
        if r.get("op") not in meta["ops"]:
            raise HTTPException(422, f"{meta['label']}: unsupported comparison")
        value = r.get("value")
        value2 = r.get("value2")
        if isinstance(value, list):
            value = [str(v)[:120] for v in value][:50]
        else:
            value = str(value if value is not None else "")[:200].strip()
        if r["op"] in ("gt", "lt", "between") or (
            r["field"] in ("duration", "occurrences", "metric") and r["op"] == "equals"
        ):
            try:
                value = float(value)
                value2 = float(value2) if r["op"] == "between" else None
            except (TypeError, ValueError):
                raise HTTPException(422, f"{meta['label']}: enter a number") from None
        elif r["op"] == "between":
            value2 = str(value2 or "")[:20]
        if value in ("", []):
            raise HTTPException(422, f"{meta['label']}: enter a value")
        rule = {"field": r["field"], "op": r["op"], "value": value}
        if r["op"] == "between":
            rule["value2"] = value2
        rules.append(rule)
        if len(rules) > 25:
            raise HTTPException(422, "Conditions: at most 25 rules")
    return {"match": match, "rules": rules}


def validate(c, user, body: Body, *, owner=None):
    """A saved definition: every key from the catalog, every value checked."""
    tenant = user["tenant"]
    sites = sorted({s.strip() for s in body.sites if s.strip()})
    known = {r.name for r in run(c, "SELECT name FROM sites WHERE tenant=:t", t=tenant)}
    if set(sites) - known:
        raise HTTPException(404, "Site unavailable")
    require_manage(c, user, sites)
    trig = body.trigger if isinstance(body.trigger, dict) else {}
    meta = catalog.TRIGGERS.get(trig.get("type"))
    if not meta:
        raise HTTPException(422, "Choose a trigger")
    if not meta["available"]:
        raise HTTPException(422, f"{meta['label']} is not available: {meta['needs']}")
    params = _params(meta["params"], trig.get("params"))
    if trig["type"] == "schedule.cron":
        try:
            catalog.cron_parse(params["expression"])
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from None
    if trig["type"] == "schedule.once" and not params.get("at"):
        raise HTTPException(422, "Choose the date and time")
    for name in ("threshold",):
        if name in params and params.get("recovery", 0) > params[name]:
            raise HTTPException(
                422, "The recovery threshold must not be above the trigger threshold"
            )
    options = body.options if isinstance(body.options, dict) else {}
    try:
        cooldown = int(options.get("cooldown_minutes", DEFAULT_COOLDOWN))
    except (TypeError, ValueError):
        cooldown = DEFAULT_COOLDOWN
    definition = {
        "name": body.name.strip(),
        "description": body.description.strip(),
        "category": body.category.strip(),
        "sites": sites,
        "trigger": {"type": trig["type"], "params": params},
        "conditions": _conditions(body.conditions),
        "then": _steps(c, tenant, body.then, "Then", trig["type"]),
        "otherwise": _steps(c, tenant, body.otherwise, "Otherwise", trig["type"]),
        "finally": _steps(c, tenant, body.final, "Finally", trig["type"]),
        "recovery": _steps(c, tenant, body.recovery, "On recovery", trig["type"]),
        "options": {"cooldown_minutes": max(0, min(cooldown, 10080))},
    }
    if not (definition["then"] or definition["finally"] or definition["otherwise"]):
        raise HTTPException(422, "Add at least one action")
    if definition["recovery"] and trig["type"] not in catalog.RECOVERS:
        raise HTTPException(
            422, "This trigger has no recovery; remove the On recovery steps"
        )
    return definition


def preview(user, data: Body):
    """The plain-English summary of an unsaved definition, checked as on save."""
    with db.engine.connect() as c:
        definition = validate(c, user, data)
        return {
            "summary": catalog.summary(
                definition,
                destination_names(c, user["tenant"]),
                site_text(definition["sites"]),
            ),
            "definition": definition,
        }


def destination_names(c, tenant):
    return dict(
        run(
            c, "SELECT id,name FROM automation_destinations WHERE tenant=:t", t=tenant
        ).all()
    )


def site_text(sites):
    if not sites:
        return "every site"
    if len(sites) <= 3:
        return catalog._join(sites)
    return f"{len(sites)} sites"


# ================================================================ listing


def describe(c, row, user, *, full=False):
    definition = loads(row["definition"], {})
    sites = loads(row["sites"], [])
    trig = definition.get("trigger", {})
    stats = (
        run(
            c,
            """SELECT COUNT(*) AS total,
        SUM(CASE WHEN state='succeeded' THEN 1 ELSE 0 END) AS ok,
        SUM(CASE WHEN state IN ('failed','blocked') THEN 1 ELSE 0 END) AS bad
        FROM automation_runs WHERE automation=:a AND kind<>'simulation' AND created>:cut""",
            a=row["id"],
            cut=now() - 30 * 86400,
        )
        .mappings()
        .first()
    )
    done = (stats["ok"] or 0) + (stats["bad"] or 0)
    actions = [s["action"] for k in catalog.SECTIONS for s in definition.get(k) or []]
    out = {
        "id": row["id"],
        "name": row["name"],
        "category": row["category"],
        "status": row["status"],
        "organization": row["tenant"],
        "sites": sites,
        "site_text": site_text(sites),
        "trigger": trig.get("type"),
        "trigger_label": catalog.TRIGGERS.get(trig.get("type"), {}).get("label", ""),
        "actions": actions,
        "risk": max(
            (catalog.ACTIONS[a]["risk"] for a in actions if a in catalog.ACTIONS),
            key=catalog.RISKS.index,
            default="informational",
        ),
        "last_run": row["last_run"],
        "last_state": row["last_state"],
        "next_run": row["next_run"] if row["status"] == "enabled" else None,
        "success_rate": round(100 * (stats["ok"] or 0) / done) if done else None,
        "runs": stats["total"] or 0,
        "owner": row["owner"],
        "version": row["version"],
        "template": row["template"],
        "problem": row["problem"],
        "updated": row["updated"],
        "can_manage": can_manage(c, user, sites),
        "platforms": sorted(
            {
                p
                for r in (definition.get("conditions") or {}).get("rules") or []
                if r["field"] == "platform" and r["op"] == "equals"
                for p in [r["value"]]
            }
        ),
    }
    if full:
        names = destination_names(c, row["tenant"])
        out["definition"] = definition
        out["summary"] = catalog.summary(definition, names, site_text(sites))
        out["versions"] = [
            dict(v)
            for v in run(
                c,
                """SELECT version,author,stamp FROM automation_versions WHERE automation=:a
                ORDER BY version DESC LIMIT 50""",
                a=row["id"],
            ).mappings()
        ]
    return out


def _rows(c, user, *, include_archived=False):
    rows = (
        run(
            c,
            f"""SELECT * FROM automations WHERE tenant=:t
            {"" if include_archived else "AND status<>'archived'"} ORDER BY name""",
            t=user["tenant"],
        )
        .mappings()
        .all()
    )
    return [r for r in rows if can_view(user, loads(r["sites"], []))]


def _get(c, user, uid, *, manage=False):
    row = (
        run(
            c,
            "SELECT * FROM automations WHERE id=:i AND tenant=:t",
            i=uid,
            t=user["tenant"],
        )
        .mappings()
        .first()
    )
    if not row or not can_view(user, loads(row["sites"], [])):
        raise HTTPException(404, "Automation unavailable")
    if manage:
        require_manage(c, user, loads(row["sites"], []))
    return row


def listing(user, archived=False):
    with db.engine.connect() as c:
        return [describe(c, r, user) for r in _rows(c, user, include_archived=archived)]


def detail(user, uid):
    with db.engine.connect() as c:
        return describe(c, _get(c, user, uid), user, full=True)


def overview(user):
    t = now()
    cut = t - 30 * 86400
    with db.engine.connect() as c:
        rows = _rows(c, user)
        ids = [r["id"] for r in rows]
        counts = {"succeeded": 0, "failed": 0, "minutes": 0}
        recent = []
        if ids:
            marks = ",".join(f":a{i}" for i in range(len(ids)))
            params = {f"a{i}": v for i, v in enumerate(ids)}
            for state, n, minutes in run(
                c,
                f"""SELECT state,COUNT(*),SUM(saved_minutes) FROM automation_runs
                WHERE automation IN ({marks}) AND kind<>'simulation' AND created>:cut
                GROUP BY state""",
                cut=cut,
                **params,
            ):
                if state == "succeeded":
                    counts["succeeded"] += n
                    counts["minutes"] += minutes or 0
                elif state in ("failed", "blocked"):
                    counts["failed"] += n
            recent = _run_rows(c, user, f"r.automation IN ({marks})", params, limit=8)
        incidents = [
            dict(i)
            for i in run(
                c,
                """SELECT id,site,title,severity,opened,parent FROM automation_incidents
                WHERE tenant=:t AND state='open' ORDER BY opened DESC LIMIT 50""",
                t=user["tenant"],
            ).mappings()
            if can_view(user, [i["site"]] if i["site"] else [])
        ]
        return {
            "enabled": sum(r["status"] == "enabled" for r in rows),
            "total": len(rows),
            "succeeded": counts["succeeded"],
            "failed": counts["failed"],
            "pending_approvals": 0,
            "scheduled": sum(
                1 for r in rows if r["status"] == "enabled" and r["next_run"]
            ),
            "minutes_saved": counts["minutes"],
            "recent": recent,
            "incidents": incidents[:10],
            "stopped": stopped(c, user["tenant"]),
            "level": user["level"],
        }


# ================================================================ writes


def _version(c, uid, version, definition, author):
    run(
        c,
        """INSERT INTO automation_versions(automation,version,definition,author,stamp)
        VALUES(:a,:v,:d,:u,:t)""",
        a=uid,
        v=version,
        d=dumps(definition),
        u=author,
        t=now(),
    )


def create(user, body: Body):
    if user["level"] not in ("global", "organization", "site"):
        tenancy.denied(user, "automation")
        raise HTTPException(403, "Read-only access cannot create automations")
    with db.engine.begin() as c:
        definition = validate(c, user, body)
        uid = uuid.uuid4().hex
        t = now()
        run(
            c,
            """INSERT INTO automations(id,tenant,name,category,status,sites,trigger_type,
            definition,template,version,owner,created,updated)
            VALUES(:i,:t,:n,:cat,'disabled',:s,:tr,:d,:tpl,1,:o,:now,:now)""",
            i=uid,
            t=user["tenant"],
            n=definition["name"],
            cat=definition["category"],
            s=dumps(definition["sites"]),
            tr=definition["trigger"]["type"],
            d=dumps(definition),
            tpl=body.template if body.template in catalog.TEMPLATE_IDS else None,
            o=user["name"],
            now=t,
        )
        _version(c, uid, 1, definition, user["name"])
        tenancy.audit(c, user, "Automation created", definition["name"])
        return {"id": uid}


def update(user, uid, body: Body):
    with db.engine.begin() as c:
        row = _get(c, user, uid, manage=True)
        if row["status"] == "archived":
            raise HTTPException(409, "Restore the automation before editing it")
        definition = validate(c, user, body)
        version = row["version"] + 1
        status = row["status"]
        # A changed scope or trigger is enabled again only by a person who reviews it.
        if status == "enabled" and (
            definition["sites"] != loads(row["sites"], [])
            or definition["trigger"] != loads(row["definition"], {}).get("trigger")
        ):
            status = "disabled"
        run(
            c,
            """UPDATE automations SET name=:n,category=:cat,sites=:s,trigger_type=:tr,
            definition=:d,version=:v,updated=:t,status=:st,next_run=NULL,problem=NULL WHERE id=:i""",
            n=definition["name"],
            cat=definition["category"],
            s=dumps(definition["sites"]),
            tr=definition["trigger"]["type"],
            d=dumps(definition),
            v=version,
            t=now(),
            st=status,
            i=uid,
        )
        run(
            c,
            "DELETE FROM automation_state WHERE automation=:i AND subject LIKE 'slot:%'",
            i=uid,
        )
        _version(c, uid, version, definition, user["name"])
        if status == "enabled":
            plan_schedule(c, uid, now())
        tenancy.audit(
            c, user, f"Automation edited (version {version})", definition["name"]
        )
        return {"id": uid, "version": version, "status": status}


def duplicate(user, uid, data: Copy):
    with db.engine.begin() as c:
        row = _get(c, user, uid, manage=True)
    definition = loads(row["definition"], {})
    body = Body.model_validate(
        {
            **definition,
            "name": (data.name or f"{row['name']} (copy)")[:120],
            "template": row["template"],
        }
    )
    return create(user, body)


def set_status(user, uid, data: Status):
    with db.engine.begin() as c:
        row = _get(c, user, uid, manage=True)
        t = now()
        if data.status == "enabled":
            if not data.confirm:
                raise HTTPException(409, "Review the summary and confirm to enable")
            reason = stopped(c, user["tenant"])
            if reason:
                raise HTTPException(409, reason)
        run(
            c,
            """UPDATE automations SET status=:s,updated=:t,problem=NULL,next_run=NULL,
            enabled_at=CASE WHEN :s='enabled' THEN :t ELSE enabled_at END,
            owner=CASE WHEN :s='enabled' THEN :u ELSE owner END WHERE id=:i""",
            s=data.status,
            t=t,
            u=user["name"],
            i=uid,
        )
        # Episodes start fresh: an issue that was already open is not news.
        run(c, "DELETE FROM automation_state WHERE automation=:i", i=uid)
        if data.status == "enabled":
            plan_schedule(c, uid, t)
            definition = loads(row["definition"], {})
            if (
                definition.get("trigger", {}).get("type") in catalog.TRIGGERS
                and catalog.TRIGGERS[definition["trigger"]["type"]]["kind"] == "event"
            ):
                _baseline(c, {**dict(row), "status": "enabled", "enabled_at": t}, t)
        else:
            run(
                c,
                """UPDATE automation_runs SET state='cancelled',finished=:t,error='Automation disabled',
                lease=NULL WHERE automation=:i AND state IN ('queued','waiting')""",
                t=t,
                i=uid,
            )
        tenancy.audit(c, user, f"Automation {data.status}", row["name"])
        return {"id": uid, "status": data.status}


def from_template(user, data: FromTemplate):
    template = catalog.TEMPLATE_IDS.get(data.template)
    if not template:
        raise HTTPException(404, "Template unavailable")
    definition = json.loads(json.dumps(template["definition"]))
    for section in catalog.SECTIONS:
        for s in definition.get(section) or []:
            if "destination" in s["params"]:
                s["params"]["destination"] = data.destination
    body = Body.model_validate(
        {
            **definition,
            "name": data.name or template["name"],
            "description": template["description"],
            "category": template["category"],
            "sites": data.sites,
            "template": template["id"],
        }
    )
    return create(user, body)


# ================================================================ runs (history)


STEP_PUBLIC = (
    "seq",
    "section",
    "action",
    "label",
    "state",
    "started",
    "finished",
    "attempts",
)


def _run_rows(c, user, where, params, *, limit=100):
    rows = (
        run(
            c,
            f"""SELECT r.id,r.automation,a.name AS automation_name,r.tenant,r.site,r.kind,r.state,
            r.trigger_text,r.created,r.started,r.finished,r.result,r.error,r.branch,r.actor,r.devices
            FROM automation_runs r JOIN automations a ON a.id=r.automation
            WHERE {where} ORDER BY r.created DESC LIMIT {int(limit)}""",
            **params,
        )
        .mappings()
        .all()
    )
    out = []
    for r in rows:
        if (
            user["level"] != "global" or r["tenant"] == user["tenant"]
        ) and not can_view(
            user, [r["site"]] if r["site"] else loads_sites(c, r["automation"])
        ):
            continue
        item = dict(r)
        item["devices"] = len(loads(r["devices"], []))
        item["duration"] = (
            (r["finished"] - r["started"]) if r["finished"] and r["started"] else None
        )
        out.append(item)
    return out


def loads_sites(c, automation):
    return loads(
        run(c, "SELECT sites FROM automations WHERE id=:i", i=automation).scalar(), []
    )


def history(user, automation="", state="", every=False, limit=200):
    clauses, params = [], {}
    if every and user["level"] == "global":
        clauses.append("1=1")
    else:
        clauses.append("r.tenant=:t")
        params["t"] = user["tenant"]
    if automation:
        clauses.append("r.automation=:a")
        params["a"] = automation
    if state in (
        "succeeded",
        "failed",
        "running",
        "waiting",
        "queued",
        "skipped",
        "cancelled",
        "blocked",
    ):
        clauses.append("r.state=:s")
        params["s"] = state
    with db.engine.connect() as c:
        return _run_rows(
            c, user, " AND ".join(clauses), params, limit=max(1, min(limit, 500))
        )


def _visible_run(c, user, rid):
    row = (
        run(
            c,
            """SELECT r.*,a.name AS automation_name,a.sites AS automation_sites FROM automation_runs r
            JOIN automations a ON a.id=r.automation WHERE r.id=:i""",
            i=rid,
        )
        .mappings()
        .first()
    )
    if not row:
        raise HTTPException(404, "Run unavailable")
    if not (user["level"] == "global" or row["tenant"] == user["tenant"]):
        raise HTTPException(404, "Run unavailable")
    if row["tenant"] == user["tenant"] and not can_view(
        user, [row["site"]] if row["site"] else loads(row["automation_sites"], [])
    ):
        raise HTTPException(404, "Run unavailable")
    return row


def run_detail(user, rid):
    sanitized = user["level"] in ("read", "monitor", "organization-read")
    with db.engine.connect() as c:
        row = _visible_run(c, user, rid)
        steps = []
        for s in run(
            c, "SELECT * FROM automation_steps WHERE run=:r ORDER BY seq", r=rid
        ).mappings():
            item = {k: s[k] for k in STEP_PUBLIC}
            detail = loads(s["detail"], {})
            item["summary"] = detail.get("summary", "")
            item["lines"] = [] if sanitized else detail.get("lines", [])[:40]
            item["preview"] = None if sanitized else detail.get("preview")
            steps.append(item)
        context = loads(row["context"], {})
        trig = context.get("trigger", {})
        return {
            "id": row["id"],
            "automation": row["automation"],
            "automation_name": row["automation_name"],
            "organization": row["tenant"],
            "site": row["site"],
            "kind": row["kind"],
            "state": row["state"],
            "trigger_text": row["trigger_text"],
            "created": row["created"],
            "started": row["started"],
            "finished": row["finished"],
            "duration": (row["finished"] - row["started"])
            if row["finished"] and row["started"]
            else None,
            "branch": row["branch"],
            "result": row["result"],
            "error": row["error"],
            "actor": row["actor"],
            "version": row["version"],
            "devices": [] if sanitized else loads(row["devices"], []),
            "conditions": [] if sanitized else context.get("evaluated", []),
            "approval": "Not required",
            "rollback": "A block at the firewall ends by itself, or with Release under "
            "Security › Quarantine"
            if any(s["action"] == "quarantine.firewall" for s in steps)
            else "Not applicable: no configuration was changed",
            "subject": "" if sanitized else trig.get("label", ""),
            "steps": steps,
            "retry": row["state"] in ("failed", "blocked")
            and row["kind"] != "simulation"
            and can_manage(c, user, loads(row["automation_sites"], [])),
        }


def cancel(user, rid):
    with db.engine.begin() as c:
        row = _visible_run(c, user, rid)
        require_manage(c, user, loads(row["automation_sites"], []))
        changed = run(
            c,
            """UPDATE automation_runs SET state='cancelled',finished=:t,lease=NULL,
            error='Cancelled by ' || :u WHERE id=:i AND state IN ('queued','waiting','running')""",
            t=now(),
            u=user["name"],
            i=rid,
        ).rowcount
        run(
            c,
            "UPDATE automation_steps SET state='cancelled' WHERE run=:i AND state IN ('pending','running','waiting')",
            i=rid,
        )
        tenancy.audit(c, user, "Automation run cancelled", row["automation_name"])
        return {"cancelled": bool(changed)}


def retry(user, rid):
    """A new run from the first failed step, with the same trigger context."""
    with db.engine.begin() as c:
        row = _visible_run(c, user, rid)
        require_manage(c, user, loads(row["automation_sites"], []))
        if row["state"] not in ("failed", "blocked") or row["kind"] == "simulation":
            raise HTTPException(409, "Only failed runs can be retried")
        failed = run(
            c,
            "SELECT MIN(seq) FROM automation_steps WHERE run=:i AND state='failed'",
            i=rid,
        ).scalar()
        plan = loads(row["plan"], [])
        start = failed if failed is not None else row["step"]
        context = loads(row["context"], {})
        context["retry_of"] = rid
        # The new run counts its own failures, and its steps are numbered from 0 again.
        context.pop("failures", None)
        context.pop("steps", None)
        new = _enqueue(
            c,
            {
                "id": row["automation"],
                "tenant": row["tenant"],
                "version": row["version"],
            },
            event_key="retry:" + uuid.uuid4().hex,
            kind="retry",
            site=row["site"],
            trigger_text=row["trigger_text"] + " · retry",
            context=context,
            plan=plan[start:],
            actor=user["name"],
            branch=row["branch"],
        )
        tenancy.audit(c, user, "Automation run retried", row["automation_name"])
        return {"id": new}


# ================================================================ destinations


def _require_org_admin(user):
    if user["level"] not in ("global", "organization"):
        tenancy.denied(user, "automation settings")
        raise HTTPException(403, "Organization administrators manage destinations")


def _allowed_host(c, host, kind):
    host = (host or "").lower()
    if kind == "teams" and not host.endswith(TEAMS_HOSTS):
        raise HTTPException(
            422,
            "Use the address of a Teams Workflows (Power Automate) or Teams incoming webhook",
        )
    approved = setting(c, "", "webhook_hosts", []) or []
    if approved and not any(host == a or host.endswith("." + a) for a in approved):
        raise HTTPException(422, "This address is not on the approved destination list")


def destinations(user):
    if user["level"] in ("read", "monitor", "organization-read"):
        return []
    with db.engine.connect() as c:
        return [
            dict(r)
            for r in run(
                c,
                """SELECT id,name,kind,hint,creator,created,delivered,failed,problem
                FROM automation_destinations WHERE tenant=:t ORDER BY name""",
                t=user["tenant"],
            ).mappings()
        ]


def save_destination(user, data: Destination):
    _require_org_admin(user)
    import read_api

    secret = {}
    if data.kind == "email":
        recipients = sorted({r.strip().lower() for r in data.recipients if r.strip()})
        if not recipients or any(not EMAIL.match(r) for r in recipients):
            raise HTTPException(422, "Enter one or more email addresses")
        secret = {"to": recipients}
        hint = ", ".join(recipients)[:120]
    else:
        url = read_api.check_url(data.url)
        parsed = httpx.URL(url)
        if parsed.scheme != "https":
            raise HTTPException(422, "Use an https:// address")
        with db.engine.connect() as c:
            _allowed_host(c, parsed.host, data.kind)
        secret = {"url": url}
        if data.kind == "webhook":
            secret["signing"] = "whsec_" + uuid.uuid4().hex + uuid.uuid4().hex
        hint = parsed.host
    uid = uuid.uuid4().hex
    with db.engine.begin() as c:
        if run(
            c,
            "SELECT 1 FROM automation_destinations WHERE tenant=:t AND name=:n",
            t=user["tenant"],
            n=data.name,
        ).first():
            raise HTTPException(409, "A destination with this name exists")
        run(
            c,
            """INSERT INTO automation_destinations(id,tenant,name,kind,secret,hint,creator,created)
            VALUES(:i,:t,:n,:k,:s,:h,:u,:now)""",
            i=uid,
            t=user["tenant"],
            n=data.name,
            k=data.kind,
            s=db.vault().encrypt(dumps(secret).encode()).decode(),
            h=hint,
            u=user["name"],
            now=now(),
        )
        tenancy.audit(c, user, "Automation destination added", data.name)
    out = {"id": uid}
    if data.kind == "webhook":
        out["signing_secret"] = secret["signing"]
    return out


def remove_destination(user, uid):
    _require_org_admin(user)
    with db.engine.begin() as c:
        row = run(
            c,
            "SELECT name FROM automation_destinations WHERE id=:i AND tenant=:t",
            i=uid,
            t=user["tenant"],
        ).first()
        if not row:
            raise HTTPException(404, "Destination unavailable")
        for a in run(
            c,
            "SELECT name,definition FROM automations WHERE tenant=:t AND status<>'archived'",
            t=user["tenant"],
        ):
            if uid in a.definition:
                raise HTTPException(409, f"Used by the automation {a.name}")
        run(c, "DELETE FROM automation_destinations WHERE id=:i", i=uid)
        run(
            c,
            "UPDATE automation_outbox SET outcome='cancelled' WHERE destination=:i AND outcome='queued'",
            i=uid,
        )
        tenancy.audit(c, user, "Automation destination removed", row.name)
    return {"removed": True}


def test_destination(user, uid):
    _require_org_admin(user)
    with db.engine.begin() as c:
        row = run(
            c,
            "SELECT name FROM automation_destinations WHERE id=:i AND tenant=:t",
            i=uid,
            t=user["tenant"],
        ).first()
        if not row:
            raise HTTPException(404, "Destination unavailable")
        _outbox(
            c,
            "test:" + uuid.uuid4().hex,
            None,
            user["tenant"],
            uid,
            "Stratum test notification",
            f"This is a test notification from Stratum, sent by {user['name']}. "
            "Automations will deliver here.",
        )
        tenancy.audit(c, user, "Automation destination tested", row.name)
    return {"queued": True}


# ================================================================ settings API


def settings_view(user):
    with db.engine.connect() as c:
        out = {
            "organization": {
                "suspended": bool(setting(c, user["tenant"], "suspended"))
            },
            "can_manage": user["level"] in ("global", "organization"),
            "level": user["level"],
        }
        if user["level"] == "global":
            smtp = setting(c, "", "smtp")
            if smtp:
                smtp = loads(db.vault().decrypt(smtp.encode()).decode(), {})
            out["platform"] = {
                "suspended": bool(setting(c, "", "suspended")),
                **limits(c),
                "webhook_hosts": setting(c, "", "webhook_hosts", []) or [],
                "smtp": {
                    "host": (smtp or {}).get("host", ""),
                    "port": (smtp or {}).get("port", 587),
                    "sender": (smtp or {}).get("sender", ""),
                    "username": (smtp or {}).get("username", ""),
                    "security": (smtp or {}).get("security", "starttls"),
                    "password_set": bool((smtp or {}).get("password")),
                },
            }
        return out


def save_org_settings(user, data: OrgSettings):
    _require_org_admin(user)
    with db.engine.begin() as c:
        put_setting(
            c,
            user["tenant"],
            "suspended",
            {"by": user["name"], "at": now()} if data.suspended else None,
        )
        tenancy.audit(
            c,
            user,
            "Automations stopped" if data.suspended else "Automations resumed",
            user["tenant"],
        )
    return {"suspended": data.suspended}


def save_platform_settings(user, data: PlatformSettings):
    tenancy.require_admin(user, platform=True)
    with db.engine.begin() as c:
        if data.suspended is not None:
            put_setting(
                c,
                "",
                "suspended",
                {"by": user["name"], "at": now()} if data.suspended else None,
            )
            tenancy.audit(
                c,
                user,
                "Automations emergency stop"
                if data.suspended
                else "Automations emergency stop lifted",
                "platform",
            )
        current = limits(c)
        for key in DEFAULT_LIMITS:
            if getattr(data, key) is not None:
                current[key] = getattr(data, key)
        put_setting(c, "", "limits", current)
        if data.webhook_hosts is not None:
            hosts = sorted(
                {h.strip().lower().lstrip(".") for h in data.webhook_hosts if h.strip()}
            )
            put_setting(c, "", "webhook_hosts", hosts)
        if data.smtp is not None:
            old = setting(c, "", "smtp")
            old = loads(db.vault().decrypt(old.encode()).decode(), {}) if old else {}
            value = data.smtp.model_dump()
            if not value["password"]:
                value["password"] = old.get("password", "")
            if not value["host"]:
                put_setting(c, "", "smtp", None)
            else:
                put_setting(
                    c, "", "smtp", db.vault().encrypt(dumps(value).encode()).decode()
                )
            tenancy.audit(
                c, user, "Automation email server saved", value["host"] or "removed"
            )
    return settings_view(user)


# ================================================================ scheduling


def _zone(name):
    import reboots

    return reboots.zone(name) or UTC


def _at(day, hour, minute, tz):
    """Unix time of a wall time. A time skipped by daylight saving runs at the
    first moment after the gap; a repeated time runs once, at its first occurrence."""
    return int(
        datetime(
            day.year, day.month, day.day, hour, minute, tzinfo=tz, fold=0
        ).timestamp()
    )


def next_fire(trigger, zone_name, after):
    """The first slot strictly after ``after`` (Unix time), or None."""
    kind = trigger["type"]
    v = trigger["params"]
    tz = _zone(zone_name)
    if kind == "schedule.once":
        local = datetime.fromisoformat(v["at"])
        slot = _at(local, local.hour, local.minute, tz)
        return slot if slot > after else None
    start = datetime.fromtimestamp(after, tz).date()
    if kind == "schedule.cron":
        (minutes, hours, doms, months, dows), dom_set, dow_set = catalog.cron_parse(
            v["expression"]
        )
        times = sorted((h, m) for h in hours for m in minutes)
        for offset in range(400):
            day = start + timedelta(days=offset)
            cron_dow = (day.weekday() + 1) % 7
            if day.month not in months:
                continue
            if dom_set and dow_set:
                if day.day not in doms and cron_dow not in dows:
                    continue
            elif day.day not in doms or cron_dow not in dows:
                continue
            for h, m in times:
                slot = _at(day, h, m, tz)
                if slot > after:
                    return slot
        return None
    hour, minute = (int(x) for x in v["time"].split(":"))
    for offset in range(70):
        day = start + timedelta(days=offset)
        if kind == "schedule.weekly" and day.weekday() not in v["days"]:
            continue
        if kind == "schedule.monthly":
            last = calendar.monthrange(day.year, day.month)[1]
            if day.day != min(v["day"], last):
                continue
        slot = _at(day, hour, minute, tz)
        if slot > after:
            return slot
    return None


def _schedule_targets(c, row):
    """[(site or '', zone)] the automation's schedule fires for."""
    definition = loads(row["definition"], {})
    zone = definition["trigger"]["params"].get("timezone", "site")
    sites = loads(row["sites"], [])
    if zone != "site":
        return [("", zone)]
    if not sites:
        sites = [
            r.name
            for r in run(
                c,
                "SELECT name FROM sites WHERE tenant=:t ORDER BY name",
                t=row["tenant"],
            )
        ]
    zones = dict(
        run(c, "SELECT name,timezone FROM sites WHERE tenant=:t", t=row["tenant"]).all()
    )
    return [(s, zones.get(s) or "UTC") for s in sites]


def plan_schedule(c, uid, t):
    row = run(c, "SELECT * FROM automations WHERE id=:i", i=uid).mappings().first()
    definition = loads(row["definition"], {})
    if (
        catalog.TRIGGERS.get(definition.get("trigger", {}).get("type"), {}).get("kind")
        != "schedule"
    ):
        return
    slots = []
    for site, zone in _schedule_targets(c, row):
        slot = next_fire(definition["trigger"], zone, t)
        if slot:
            slots.append(slot)
            _state(c, uid, "slot:" + site, site or None, slot, t)
    run(
        c,
        "UPDATE automations SET next_run=:n WHERE id=:i",
        n=min(slots) if slots else None,
        i=uid,
    )


def _state(c, uid, subject, site, since, t, value=None):
    run(
        c,
        """INSERT INTO automation_state(automation,subject,site,since,seen,value)
        VALUES(:a,:s,:site,:since,:t,:v)
        ON CONFLICT(automation,subject) DO UPDATE SET since=:since,seen=:t,value=:v,fired=NULL,run=NULL""",
        a=uid,
        s=subject,
        site=site,
        since=since,
        t=t,
        v=value,
    )


def schedules(t=None):
    """Fire every due scheduled slot. Safe to run on several workers at once."""
    t = t or now()
    fired = 0
    with db.engine.begin() as c:
        due = (
            run(
                c,
                """SELECT * FROM automations WHERE status='enabled' AND next_run IS NOT NULL
                AND next_run<=:t""",
                t=t,
            )
            .mappings()
            .all()
        )
        for row in due:
            definition = loads(row["definition"], {})
            if stopped(c, row["tenant"]):
                continue
            slots = []
            for site, zone in _schedule_targets(c, row):
                subject = "slot:" + site
                state = run(
                    c,
                    "SELECT since FROM automation_state WHERE automation=:a AND subject=:s",
                    a=row["id"],
                    s=subject,
                ).scalar()
                slot = state or next_fire(
                    definition["trigger"], zone, (row["enabled_at"] or t) - 1
                )
                if slot and slot <= t:
                    late = t - slot > GRACE
                    created = _enqueue(
                        c,
                        row,
                        event_key=f"schedule:{site}:{slot}",
                        kind="schedule",
                        site=site or None,
                        trigger_text=first_upper(
                            catalog.trigger_sentence(definition["trigger"])
                        )
                        + (f" · {site}" if site else ""),
                        context={
                            "trigger": {
                                "type": definition["trigger"]["type"],
                                "slot": slot,
                                "site": site,
                                "label": site,
                            }
                        },
                        state="skipped" if late else "queued",
                        error="Missed: the scheduled time passed while workers were unavailable"
                        if late
                        else None,
                    )
                    fired += bool(created)
                    slot = next_fire(
                        definition["trigger"], zone, max(slot, t - 1) if late else slot
                    )
                if slot:
                    slots.append(slot)
                    _state(c, row["id"], subject, site or None, slot, t)
                else:
                    run(
                        c,
                        "DELETE FROM automation_state WHERE automation=:a AND subject=:s",
                        a=row["id"],
                        s=subject,
                    )
            run(
                c,
                "UPDATE automations SET next_run=:n WHERE id=:i",
                n=min(slots) if slots else None,
                i=row["id"],
            )
    return fired


def scheduled(user):
    """Upcoming slots of enabled scheduled automations, per site."""
    with db.engine.connect() as c:
        out = []
        for row in _rows(c, user):
            if row["status"] != "enabled":
                continue
            definition = loads(row["definition"], {})
            if (
                catalog.TRIGGERS.get(definition["trigger"]["type"], {}).get("kind")
                != "schedule"
            ):
                continue
            zones = dict(_schedule_targets(c, row))
            for subject, site, since in run(
                c,
                "SELECT subject,site,since FROM automation_state WHERE automation=:a AND subject LIKE 'slot:%' ORDER BY since",
                a=row["id"],
            ):
                import reboots

                zone = zones.get(site or "", "UTC")
                out.append(
                    {
                        "automation": row["id"],
                        "name": row["name"],
                        "site": site,
                        "at": since,
                        "zone": zone,
                        **reboots.describe(since, zone),
                        "trigger": catalog.trigger_sentence(definition["trigger"]),
                    }
                )
        return sorted(out, key=lambda x: x["at"])


# ================================================================ detection


def _scope_sql(row, alias="d"):
    sites = loads(row["sites"], [])
    if not sites:
        return f"{alias}.tenant=:tenant", {"tenant": row["tenant"]}
    marks = ",".join(f":s{i}" for i in range(len(sites)))
    return (
        f"{alias}.tenant=:tenant AND {alias}.site IN ({marks})",
        {"tenant": row["tenant"], **{f"s{i}": s for i, s in enumerate(sites)}},
    )


def _issue_subjects(c, row, kind, *, subject_prefix=None, closed=False, t):
    where, params = _scope_sql(row)
    extra = " AND i.subject LIKE :pre" if subject_prefix else ""
    if closed:
        q = f"""SELECT i.id,i.device,i.subject,i.opened,i.closed,i.severity,i.detail,i.changes,
        d.name,d.site FROM issues i JOIN devices d ON d.id=i.device
        WHERE {where} AND d.offline_at IS NULL AND i.kind=:k AND i.closed IS NOT NULL AND i.closed>:cut{extra}"""
    else:
        q = f"""SELECT i.id,i.device,i.subject,i.opened,i.closed,i.severity,i.detail,i.changes,
        d.name,d.site FROM issues i JOIN devices d ON d.id=i.device
        WHERE {where} AND i.kind=:k AND i.closed IS NULL{extra}"""
    rows = run(
        c, q, k=kind, pre=(subject_prefix or "") + "%", cut=t - LOOKBACK, **params
    ).mappings()
    out = []
    for r in rows:
        label = r["name"] + (f" · {r['subject']}" if r["subject"] else "")
        out.append(
            {
                "subject": f"{kind}:{r['device']}:{r['subject']}",
                "site": r["site"],
                "device": r["device"],
                "interface": r["subject"]
                if kind in ("link_down", "port_flap", "err_disabled")
                else "",
                "since": r["closed"] if closed else r["opened"],
                "label": label,
                "severity": r["severity"],
                "occurrences": r["changes"],
                "detail": r["detail"] or "",
            }
        )
    return out


def _devices(c, row, extra=""):
    where, params = _scope_sql(row)
    return (
        run(
            c,
            f"SELECT d.id,d.name,d.site,d.platform,d.latest FROM devices d WHERE {where} AND d.offline_at IS NULL{extra}",
            **params,
        )
        .mappings()
        .all()
    )


def _rate_subjects(c, row, params, t, existing):
    threshold, recovery = params["threshold"], params["recovery"]
    direction = params.get("direction", "either")
    out = []
    import recommendations

    for d in _devices(c, row):
        latest = loads(d["latest"], {})
        if (
            not latest
            or (latest.get("stamp") or 0) < fresh_after(t)
            or latest.get("status") == "error"
        ):
            continue
        for p_ in latest.get("ports") or []:
            if not isinstance(p_, dict):
                continue
            speed = p_.get("speed_mbps") or p_.get("speed")
            bps = recommendations.speed_bps(speed)
            if not bps:
                continue
            rates = {"in": p_.get("rx_bps"), "out": p_.get("tx_bps")}
            used = {
                k: 100 * float(v) / bps
                for k, v in rates.items()
                if isinstance(v, (int, float))
            }
            if direction != "either":
                used = {k: v for k, v in used.items() if k == direction}
            if not used:
                continue
            way, value = max(used.items(), key=lambda kv: kv[1])
            subject = f"util:{d['id']}:{p_.get('port')}"
            limit = recovery if subject in existing else threshold
            if value > limit:
                out.append(
                    {
                        "subject": subject,
                        "site": d["site"],
                        "device": d["id"],
                        "interface": str(p_.get("port")),
                        "since": t,
                        "label": f"{d['name']} · {p_.get('port')} · {value:.0f}% {'receive' if way == 'in' else 'transmit'}",
                        "metric": round(value, 1),
                        "direction": way,
                    }
                )
    return out


def _health_subjects(c, row, key, params, t, existing):
    out = []
    for d in _devices(c, row):
        latest = loads(d["latest"], {})
        if not latest or (latest.get("stamp") or 0) < fresh_after(t):
            continue
        value = (latest.get("health") or {}).get(key)
        if not isinstance(value, (int, float)):
            continue
        subject = f"{key}:{d['id']}"
        limit = params["recovery"] if subject in existing else params["threshold"]
        if value > limit:
            out.append(
                {
                    "subject": subject,
                    "site": d["site"],
                    "device": d["id"],
                    "since": t,
                    "label": f"{d['name']} · {key.upper() if key == 'cpu' else key} {value}%",
                    "metric": value,
                }
            )
    return out


def connector_sites(c, tenant, t):
    """{site: (connected, last_seen)} for every remote site of the organization."""
    from connectors import OFFLINE_SECONDS

    out = {}
    for site in run(
        c, "SELECT site FROM remote_sites WHERE tenant=:t", t=tenant
    ).scalars():
        rows = run(
            c,
            """SELECT session_id,last_seen FROM site_connectors WHERE tenant=:t AND site=:s
            AND revoked IS NULL AND uninstall_requested IS NULL""",
            t=tenant,
            s=site,
        ).all()
        live = any(
            r.session_id and (r.last_seen or 0) > t - OFFLINE_SECONDS for r in rows
        )
        last = max([r.last_seen or 0 for r in rows], default=0)
        out[site] = (live, last)
    return out


def _site_down(c, tenant, site):
    """(down devices [(id,name,opened)], polled devices) at a site."""
    down = run(
        c,
        """SELECT d.id,d.name,MIN(i.opened) AS opened FROM issues i JOIN devices d ON d.id=i.device
        WHERE d.tenant=:t AND d.site=:s AND i.kind='device_down' AND i.closed IS NULL
        AND d.parent IS NULL GROUP BY d.id,d.name ORDER BY opened""",
        t=tenant,
        s=site,
    ).all()
    total = run(
        c,
        "SELECT COUNT(*) FROM devices WHERE tenant=:t AND site=:s AND parent IS NULL AND offline_at IS NULL",
        t=tenant,
        s=site,
    ).scalar()
    return down, total or 0


def _outage_subjects(c, row, params, t):
    sites = loads(row["sites"], []) or [
        r.name
        for r in run(c, "SELECT name FROM sites WHERE tenant=:t", t=row["tenant"])
    ]
    connectors = connector_sites(c, row["tenant"], t)
    out = []
    for site in sites:
        down, total = _site_down(c, row["tenant"], site)
        live, last = connectors.get(site, (True, 0))
        if site in connectors and not live and last:
            out.append(
                {
                    "subject": f"outage:{site}",
                    "site": site,
                    "since": last,
                    "label": f"{site} · Stratum Sensor offline, device data stale",
                    "cause": "connector",
                    "down": [n for _, n, _ in down],
                    "total": total,
                }
            )
            continue
        if (
            total
            and len(down) >= params["count"]
            and 100 * len(down) / total >= params["percent"]
        ):
            out.append(
                {
                    "subject": f"outage:{site}",
                    "site": site,
                    "since": down[params["count"] - 1][2],
                    "label": f"{site} · {len(down)} of {total} devices unreachable",
                    "down": [n for _, n, _ in down],
                    "total": total,
                    "metric": len(down),
                }
            )
    return out


def _connector_subjects(c, row, t, restored=False):
    sites = set(loads(row["sites"], []))
    out = []
    for site, (live, last) in connector_sites(c, row["tenant"], t).items():
        if sites and site not in sites or not last:
            continue
        if restored and live:
            out.append(
                {
                    "subject": f"connector:{site}",
                    "site": site,
                    "since": last,
                    "label": f"{site} · Stratum Sensor connected",
                }
            )
        elif not restored and not live:
            out.append(
                {
                    "subject": f"connector:{site}",
                    "site": site,
                    "since": last,
                    "label": f"{site} · no live Stratum Sensor",
                }
            )
    return out


def _event_subjects(c, row, kind, t):
    where, params = _scope_sql(row)
    since = max(row["enabled_at"] or t, t - LOOKBACK)
    if kind == "config.changed":
        rows = run(
            c,
            f"""SELECT v.id,v.device,v.stamp,d.name,d.site FROM config_versions v
            JOIN version_sites s ON s.version=v.id JOIN devices d ON d.id=v.device
            WHERE {where} AND v.stamp>=:since AND s.sequence_no>1""",
            since=since,
            **params,
        ).mappings()
        return [
            {
                "subject": f"config:{r['id']}",
                "site": r["site"],
                "device": r["device"],
                "since": r["stamp"],
                "label": f"{r['name']} · configuration changed",
            }
            for r in rows
        ]
    if kind == "backup.failed":
        rows = run(
            c,
            f"""SELECT b.device,COALESCE(b.failing_since,b.checked) AS since,d.name,d.site
            FROM backup_jobs b JOIN devices d ON d.id=b.device
            WHERE {where} AND b.outcome='unavailable'
            AND COALESCE(b.failing_since,b.checked)>=:since""",
            since=since,
            **params,
        ).mappings()
        return [
            {
                # Retries of one failure are one event.
                "subject": f"backup:{r['device']}:{r['since']}",
                "site": r["site"],
                "device": r["device"],
                "since": r["since"],
                "label": f"{r['name']} · configuration backup failed",
            }
            for r in rows
        ]
    if kind == "device.online":
        return [
            s | {"label": s["label"] + " · back online"}
            for s in _issue_subjects(c, row, "device_down", closed=True, t=t)
            if s["since"] >= since
        ]
    return []


def _client_subjects(c, row, params):
    """Clients recommended for quarantine (auto_quarantine.py). One that is held stays a
    subject, so that holding it does not make it news again. The label has no name and
    only the end of the MAC address: viewers without client details read it too."""
    import auto_quarantine
    import client_identity

    where, values = _scope_sql(row, "q")
    if params.get("threat", "any") != "any":
        where += " AND q.kind=:threat"
        values["threat"] = params["threat"]
    if params.get("certainty") != "any":
        # A quarantine that began keeps its case, whatever is found out later.
        where += " AND (q.clear=1 OR q.state<>'open')"
    return [
        {
            "subject": f"client:{r['id']}:{r['found']}",
            "advice": r["id"],
            "site": r["site"],
            "since": r["found"],
            "severity": "critical" if r["severity"] == "high" else "warning",
            "label": f"{auto_quarantine.KINDS[r['kind']]} · client "
            f"{client_identity._mask(r['mac'])}",
        }
        for r in run(
            c,
            f"""SELECT q.id,q.site,q.mac,q.kind,q.severity,q.found FROM quarantine_advice q
            WHERE {where} AND q.state IN ('open','acting','held')
            ORDER BY CASE WHEN q.state='open' THEN 0 ELSE 1 END,q.found,q.id""",
            **values,
        ).mappings()
    ]


def _reboot_subjects(c, row, t, existing_values):
    """Uptime that went back means a restart. The state row keeps the boot time."""
    out, values = [], {}
    for d in _devices(c, row):
        latest = loads(d["latest"], {})
        uptime, stamp = latest.get("uptime_seconds"), latest.get("stamp")
        if not isinstance(uptime, int) or not stamp or stamp < fresh_after(t):
            continue
        booted = stamp - uptime
        key = f"boot:{d['id']}"
        values[key] = booted
        before = existing_values.get(key)
        if before is not None and booted > int(before) + 300:
            out.append(
                {
                    "subject": f"reboot:{d['id']}:{booted}",
                    "site": d["site"],
                    "device": d["id"],
                    "since": booted,
                    "label": f"{d['name']} · restarted",
                }
            )
    return out, values


def subjects(c, row, t, existing=()):
    """Active subjects of an automation's trigger right now."""
    definition = loads(row["definition"], {})
    kind = definition["trigger"]["type"]
    params = definition["trigger"]["params"]
    existing = set(existing)
    if kind == "device.offline":
        return _issue_subjects(c, row, "device_down", t=t)
    if kind == "interface.down":
        return _issue_subjects(c, row, "link_down", t=t)
    if kind == "interface.flapping":
        return _issue_subjects(c, row, "port_flap", t=t)
    if kind == "interface.err_disabled":
        return _issue_subjects(c, row, "err_disabled", t=t)
    if kind == "device.hardware":
        return _issue_subjects(c, row, "hardware", t=t)
    if kind == "env.ups_battery":
        return _issue_subjects(c, row, "ups_on_battery", t=t)
    if kind == "env.ups_fault":
        return _issue_subjects(c, row, "ups_battery", t=t)
    if kind == "routing.bgp_down":
        return _issue_subjects(c, row, "neighbor_down", subject_prefix="BGP", t=t)
    if kind == "routing.ospf_down":
        return _issue_subjects(c, row, "neighbor_down", subject_prefix="OSPF", t=t)
    if kind == "interface.utilization":
        return _rate_subjects(c, row, params, t, existing)
    if kind == "device.cpu":
        return _health_subjects(c, row, "cpu", params, t, existing)
    if kind == "device.memory":
        return _health_subjects(c, row, "memory", params, t, existing)
    if kind == "site.outage":
        return _outage_subjects(c, row, params, t)
    if kind == "connector.offline":
        return _connector_subjects(c, row, t)
    if kind == catalog.CLIENT_THREAT:
        return _client_subjects(c, row, params)
    if kind in ("config.changed", "backup.failed", "device.online"):
        return _event_subjects(c, row, kind, t)
    return []


ONE_SHOT = {
    "config.changed",
    "backup.failed",
    "device.online",
    "device.rebooted",
    "connector.restored",
    catalog.CLIENT_THREAT,
}


def _baseline(c, row, t):
    """Remember what is already true when an automation is enabled, so it reacts
    only to what happens afterwards (restored connectors, boot times)."""
    definition = loads(row["definition"], {})
    kind = definition["trigger"]["type"]
    if kind == "connector.restored":
        for s in _connector_subjects(c, row, t, restored=False):
            _state(
                c, row["id"], s["subject"], s["site"], s["since"], t, value="offline"
            )
    if kind == "device.rebooted":
        _, values = _reboot_subjects(c, row, t, {})
        for key, booted in values.items():
            _state(c, row["id"], key, None, t, t, value=str(booted))


def _cooldown_ok(c, row, subject, t, minutes):
    if not minutes:
        return True
    return not run(
        c,
        """SELECT 1 FROM automation_runs WHERE automation=:a AND kind='event'
        AND event_key LIKE :k AND created>:cut LIMIT 1""",
        a=row["id"],
        k=subject + "@%",
        cut=t - minutes * 60,
    ).first()


def _rate_ok(c, row, site, t, lim):
    hour = t - 3600
    if (
        run(
            c,
            "SELECT COUNT(*) FROM automation_runs WHERE automation=:a AND kind='event' AND created>:h",
            a=row["id"],
            h=hour,
        ).scalar()
        >= lim["automation_hour"]
    ):
        return False
    return (
        run(
            c,
            "SELECT COUNT(*) FROM automation_runs WHERE tenant=:t AND site=:s AND kind='event' AND created>:h",
            t=row["tenant"],
            s=site,
            h=hour,
        ).scalar()
        < lim["site_hour"]
    )


def detect(t=None):
    """Reconcile every enabled event automation with monitoring data."""
    t = t or now()
    fired = 0
    with db.engine.begin() as c:
        lim = limits(c)
        rows = (
            run(
                c,
                """SELECT * FROM automations WHERE status='enabled' AND trigger_type NOT LIKE 'schedule.%'
                AND trigger_type<>'manual'""",
            )
            .mappings()
            .all()
        )
        for row in rows:
            if stopped(c, row["tenant"]):
                continue
            fired += _reconcile(c, row, t, lim)
    return fired


def _reconcile(c, row, t, lim):
    definition = loads(row["definition"], {})
    kind = definition["trigger"]["type"]
    params = definition["trigger"]["params"]
    state = {
        r.subject: r
        for r in run(
            c,
            "SELECT * FROM automation_state WHERE automation=:a AND subject NOT LIKE 'slot:%'",
            a=row["id"],
        )
    }
    if kind == "device.rebooted":
        found, values = _reboot_subjects(
            c, row, t, {k: v.value for k, v in state.items() if k.startswith("boot:")}
        )
        for key, booted in values.items():
            _state(c, row["id"], key, None, t, t, value=str(booted))
    elif kind == "connector.restored":
        offline = {s["subject"] for s in _connector_subjects(c, row, t)}
        found = [
            s
            for s in _connector_subjects(c, row, t, restored=True)
            if s["subject"] in state and state[s["subject"]].value == "offline"
        ]
        for s in _connector_subjects(c, row, t):
            if s["subject"] not in state:
                _state(
                    c,
                    row["id"],
                    s["subject"],
                    s["site"],
                    s["since"],
                    t,
                    value="offline",
                )
        for key in list(state):
            if (
                key.startswith("connector:")
                and key not in offline
                and key not in {f["subject"] for f in found}
            ):
                run(
                    c,
                    "DELETE FROM automation_state WHERE automation=:a AND subject=:s",
                    a=row["id"],
                    s=key,
                )
        for s in found:
            run(
                c,
                "DELETE FROM automation_state WHERE automation=:a AND subject=:s",
                a=row["id"],
                s=s["subject"],
            )
            state.pop(s["subject"], None)
        found = [dict(f, since=t) for f in found]
    else:
        found = subjects(c, row, t, state)
    active = {s["subject"]: s for s in found}
    fired = 0
    minutes = int(params.get("minutes") or 0)
    cooldown = definition.get("options", {}).get("cooldown_minutes", DEFAULT_COOLDOWN)
    for subject, s in active.items():
        prior = state.get(subject)
        since = prior.since if prior else s["since"]
        if not prior:
            run(
                c,
                """INSERT INTO automation_state(automation,subject,site,since,seen,value)
                VALUES(:a,:s,:site,:since,:t,:v) ON CONFLICT(automation,subject) DO NOTHING""",
                a=row["id"],
                s=subject,
                site=s.get("site"),
                since=since,
                t=t,
                v=dumps(s),
            )
        else:
            run(
                c,
                "UPDATE automation_state SET seen=:t,value=:v WHERE automation=:a AND subject=:s",
                t=t,
                v=dumps(s),
                a=row["id"],
                s=subject,
            )
        if prior and prior.fired:
            continue
        if kind not in ONE_SHOT and t - since < minutes * 60:
            continue
        # Telemetry that was already old when the automation was enabled is not an event.
        if kind in ONE_SHOT and since < (row["enabled_at"] or t) - 1:
            continue
        if not _cooldown_ok(c, row, subject, t, cooldown):
            run(
                c,
                "UPDATE automation_state SET fired=:t WHERE automation=:a AND subject=:s",
                t=t,
                a=row["id"],
                s=subject,
            )
            continue
        if not _rate_ok(c, row, s.get("site"), t, lim):
            run(
                c,
                "UPDATE automations SET problem=:p WHERE id=:i",
                p="Run limit reached: further events this hour are held back",
                i=row["id"],
            )
            continue
        trigger = dict(s, type=kind, duration=round((t - since) / 60, 1), first=since)
        created = _enqueue(
            c,
            row,
            event_key=f"{subject}@{since}",
            kind="event",
            site=s.get("site"),
            trigger_text=s["label"],
            context={"trigger": trigger},
            devices=[s["device"]] if s.get("device") else [],
        )
        run(
            c,
            "UPDATE automation_state SET fired=:t,run=:r WHERE automation=:a AND subject=:s",
            t=t,
            r=created,
            a=row["id"],
            s=subject,
        )
        fired += bool(created)
    for subject, prior in state.items():
        if (
            subject in active
            or subject.startswith(("boot:", "connector:"))
            and kind in ONE_SHOT
        ):
            continue
        run(
            c,
            "DELETE FROM automation_state WHERE automation=:a AND subject=:s",
            a=row["id"],
            s=subject,
        )
        if (
            prior.fired
            and prior.run
            and kind in catalog.RECOVERS
            and definition.get("recovery")
        ):
            origin = run(
                c, "SELECT context FROM automation_runs WHERE id=:r", r=prior.run
            ).scalar()
            context = loads(origin, {})
            context["recovered_at"] = t
            context["origin"] = prior.run
            last = loads(prior.value, {})
            _enqueue(
                c,
                row,
                event_key=f"recover:{subject}@{prior.since}",
                kind="recovery",
                site=prior.site,
                trigger_text=(last.get("label") or subject) + " · recovered",
                context=context,
                plan=_plan(definition, "recovery"),
                devices=[last["device"]] if last.get("device") else [],
            )
    return fired


# ================================================================ queue


def _plan(definition, branch):
    if branch == "recovery":
        sections = ["recovery"]
    elif branch == "otherwise":
        sections = ["otherwise", "finally"]
    else:
        sections = ["then", "finally"]
    return [
        {"section": section, **s}
        for section in sections
        for s in definition.get(section) or []
    ]


def _enqueue(
    c,
    row,
    *,
    event_key,
    kind,
    site,
    trigger_text,
    context,
    plan=None,
    devices=(),
    actor=None,
    state="queued",
    error=None,
    branch=None,
):
    """Insert a run once per (automation, event key). Returns its id, or None."""
    rid = uuid.uuid4().hex
    t = now()
    inserted = run(
        c,
        """INSERT INTO automation_runs(id,automation,tenant,site,version,event_key,kind,state,
        trigger_text,actor,created,due,plan,context,devices,error,branch,finished)
        VALUES(:i,:a,:t,:site,:v,:k,:kind,:state,:text,:actor,:now,:now,:plan,:ctx,:dev,:err,:branch,:fin)
        ON CONFLICT(automation,event_key) DO NOTHING""",
        i=rid,
        a=row["id"],
        t=row["tenant"],
        site=site,
        v=row["version"],
        k=event_key[:400],
        kind=kind,
        state=state,
        text=trigger_text[:300],
        actor=actor or f"automation:{row['id']}",
        now=t,
        plan=dumps(plan) if plan is not None else "null",
        ctx=dumps(context),
        dev=dumps(list(devices)),
        err=error,
        branch=branch,
        fin=t if state != "queued" else None,
    ).rowcount
    if not inserted:
        return None
    run(
        c,
        "UPDATE automations SET last_run=:t,last_state=:s WHERE id=:a",
        t=t,
        s=state,
        a=row["id"],
    )
    return rid


def run_now(user, uid, *, simulate=False):
    with db.engine.begin() as c:
        row = _get(c, user, uid, manage=True)
        if row["status"] == "archived":
            raise HTTPException(409, "Archived automations do not run")
        if not simulate:
            reason = stopped(c, row["tenant"])
            if reason:
                raise HTTPException(409, reason)
        definition = loads(row["definition"], {})
        t = now()
        kind = definition["trigger"]["type"]
        context = {"trigger": {"type": kind, "label": "Run by " + user["name"]}}
        site = None
        devices = []
        if catalog.TRIGGERS[kind]["kind"] == "event":
            found = subjects(c, row, t)
            if found:
                s = found[0]
                site = s.get("site")
                devices = [s["device"]] if s.get("device") else []
                context["trigger"] = dict(
                    s,
                    type=kind,
                    duration=round((t - s["since"]) / 60, 1),
                    first=s["since"],
                )
            elif simulate:
                context["trigger"]["label"] = (
                    "No subject matches the trigger now; conditions use the first device in scope"
                )
                sample = _devices(
                    c, row, " AND d.parent IS NULL ORDER BY d.name LIMIT 1"
                )
                if sample:
                    site = sample[0]["site"]
                    devices = [sample[0]["id"]]
                    context["trigger"].update(device=sample[0]["id"], site=site)
        if site is None and len(loads(row["sites"], [])) == 1:
            site = loads(row["sites"], [])[0]
        rid = _enqueue(
            c,
            row,
            event_key=("simulation:" if simulate else "manual:") + uuid.uuid4().hex,
            kind="simulation" if simulate else "manual",
            site=site,
            trigger_text=("Simulation · " if simulate else "Run now · ")
            + context["trigger"]["label"],
            context=context,
            devices=devices,
            actor=user["name"],
        )
        tenancy.audit(
            c,
            user,
            "Automation simulated" if simulate else "Automation run now",
            row["name"],
        )
    if simulate:
        # Simulations take no lease on devices and wait for nothing: run inline.
        execute(rid, simulate=True)
        return run_detail(user, rid)
    return {"id": rid}


def claim(worker, t=None):
    t = t or now()
    lim_ = None
    with db.engine.begin() as c:
        if setting(c, "", "suspended"):
            return None
        lim_ = limits(c)
        row = (
            run(
                c,
                """UPDATE automation_runs SET state='running',lease=:k,lease_until=:until,
                attempts=attempts+1,started=COALESCE(started,:t) WHERE id=(
                SELECT r.id FROM automation_runs r WHERE r.kind<>'simulation' AND (
                  (r.state IN ('queued','waiting') AND r.due<=:t) OR (r.state='running' AND r.lease_until<:t))
                AND r.tenant NOT IN (SELECT tenant FROM automation_settings WHERE name='suspended')
                AND (SELECT COUNT(*) FROM automation_runs x WHERE x.tenant=r.tenant
                     AND x.state='running' AND x.lease_until>=:t) < :limit
                ORDER BY r.due,r.created LIMIT 1)
                AND ((state IN ('queued','waiting') AND due<=:t) OR (state='running' AND lease_until<:t))
                RETURNING id,attempts""",
                k=worker,
                until=t + LEASE,
                t=t,
                limit=lim_["concurrency"],
            )
            .mappings()
            .first()
        )
    return dict(row) if row else None


# ================================================================ execution


class Lost(Exception):
    """The lease moved to another worker or the run was cancelled."""


def _outbox(c, oid, rid, tenant, destination, subject, body):
    run(
        c,
        """INSERT INTO automation_outbox(id,run,tenant,destination,subject,body,stamp,outcome,attempts,due)
        VALUES(:i,:r,:t,:d,:s,:b,:now,'queued',0,0) ON CONFLICT(id) DO NOTHING""",
        i=oid,
        r=rid,
        t=tenant,
        d=destination,
        s=subject[:200],
        b=body[:20000],
        now=now(),
    )


def execute(rid, *, worker=None, simulate=False):
    """Run (or resume) one run until it finishes or waits."""
    t = now()
    with db.engine.begin() as c:
        r = (
            run(c, "SELECT * FROM automation_runs WHERE id=:i", i=rid)
            .mappings()
            .first()
        )
        a = (
            run(c, "SELECT * FROM automations WHERE id=:i", i=r["automation"])
            .mappings()
            .first()
        )
        if simulate:
            run(
                c,
                "UPDATE automation_runs SET state='running',started=:t WHERE id=:i",
                t=t,
                i=rid,
            )
    context = loads(r["context"], {})
    definition = loads(
        run_scalar(
            "SELECT definition FROM automation_versions WHERE automation=:a AND version=:v",
            a=r["automation"],
            v=r["version"],
        ),
        None,
    ) or loads(a["definition"], {})
    plan = loads(r["plan"], None)
    if r["attempts"] > MAX_ATTEMPTS and not simulate:
        _finish(
            rid,
            worker,
            "failed",
            "Stopped after repeated worker interruptions",
            context,
        )
        return
    if plan is None:
        with db.engine.connect() as c:
            matched, evaluated = evaluate_conditions(c, a, definition, context, t)
        context["evaluated"] = evaluated
        branch = "then" if matched else "otherwise"
        plan = _plan(definition, branch)
        if not plan:
            with db.engine.begin() as c:
                _save(c, rid, worker, context=context, plan=plan, branch=branch)
            _finish(
                rid,
                worker,
                "skipped",
                "Conditions not met and nothing to do otherwise",
                context,
            )
            return
        with db.engine.begin() as c:
            _save(c, rid, worker, context=context, plan=plan, branch=branch)
            for seq, s in enumerate(plan):
                run(
                    c,
                    """INSERT INTO automation_steps(run,seq,section,action,label,state)
                    VALUES(:r,:s,:sec,:a,:l,'pending') ON CONFLICT(run,seq) DO NOTHING""",
                    r=rid,
                    s=seq,
                    sec=s["section"],
                    a=s["action"],
                    l=first_upper(catalog.step_sentence(s, None))[:200],
                )
    elif not run_scalar("SELECT 1 FROM automation_steps WHERE run=:r LIMIT 1", r=rid):
        with db.engine.begin() as c:
            for seq, s in enumerate(plan):
                run(
                    c,
                    """INSERT INTO automation_steps(run,seq,section,action,label,state)
                    VALUES(:r,:s,:sec,:a,:l,'pending') ON CONFLICT(run,seq) DO NOTHING""",
                    r=rid,
                    s=seq,
                    sec=s["section"],
                    a=s["action"],
                    l=first_upper(catalog.step_sentence(s, None))[:200],
                )
    seq = r["step"]
    failures = context.get("failures", 0)
    try:
        while seq < len(plan):
            s = plan[seq]
            with db.engine.begin() as c:
                if not simulate:
                    _hold(c, rid, worker)
                    reason = stopped(c, r["tenant"])
                    status = run(
                        c,
                        "SELECT status,owner,sites FROM automations WHERE id=:i",
                        i=a["id"],
                    ).first()
                    if reason:
                        raise Stop("cancelled", reason)
                    if (
                        r["kind"] not in ("manual", "retry")
                        and status.status != "enabled"
                    ):
                        raise Stop("cancelled", "The automation was disabled")
                    if not owner_allows(
                        c, status.owner, r["tenant"], loads(status.sites, [])
                    ):
                        raise Stop(
                            "blocked",
                            "The owner's access no longer covers this automation",
                        )
                step_state = context.setdefault("steps", {}).setdefault(str(seq), {})
                run(
                    c,
                    """UPDATE automation_steps SET state='running',started=COALESCE(started,:t),
                    attempts=attempts+1 WHERE run=:r AND seq=:s""",
                    t=now(),
                    r=rid,
                    s=seq,
                )
                when = s["params"].get("when", "always")
                recovered = bool(context.get("recovered"))
                if when == "recovered" and not recovered:
                    outcome = {"state": "skipped", "summary": "Skipped: not recovered"}
                elif when == "not_recovered" and recovered:
                    outcome = {"state": "skipped", "summary": "Skipped: recovered"}
                else:
                    try:
                        outcome = STEPS[s["action"]](
                            c,
                            Step(r, a, context, s["params"], step_state, seq, simulate),
                        )
                    except Stop:
                        raise
                    except Exception as exc:  # noqa: BLE001 - recorded on the step, never raw data
                        tries = run(
                            c,
                            "SELECT attempts FROM automation_steps WHERE run=:r AND seq=:s",
                            r=rid,
                            s=seq,
                        ).scalar()
                        if tries < STEP_RETRIES and not simulate:
                            outcome = {
                                "state": "retry",
                                "summary": f"Attempt {tries} failed ({type(exc).__name__}); retrying",
                                "wait": now() + 30 * 2**tries,
                            }
                        else:
                            outcome = {
                                "state": "failed",
                                "summary": f"Failed: {type(exc).__name__}",
                            }
                        events.emit(
                            "alert.automation.step.failed",
                            "Automation step failed",
                            automation=a["id"],
                            action=s["action"],
                            error=type(exc).__name__,
                            tenant=r["tenant"],
                        )
                if outcome["state"] in ("wait", "retry") and simulate:
                    outcome = {
                        "state": "simulated",
                        "summary": outcome.get("summary", "")
                        + " (simulation does not wait)",
                    }
                detail = {
                    k: outcome[k]
                    for k in ("summary", "lines", "preview")
                    if k in outcome
                }
                if outcome["state"] in ("wait", "retry"):
                    run(
                        c,
                        "UPDATE automation_steps SET state='waiting',detail=:d WHERE run=:r AND seq=:s",
                        d=dumps(detail),
                        r=rid,
                        s=seq,
                    )
                    _save(c, rid, worker, context=context, step=seq)
                    run(
                        c,
                        """UPDATE automation_runs SET state='waiting',due=:due,lease=NULL,lease_until=0
                        WHERE id=:i""",
                        due=outcome["wait"],
                        i=rid,
                    )
                    return
                if outcome["state"] == "failed":
                    failures += 1
                    context["failures"] = failures
                saved = (
                    catalog.ACTIONS[s["action"]]["minutes"]
                    if outcome["state"] == "done"
                    else 0
                )
                context["saved"] = context.get("saved", 0) + saved
                run(
                    c,
                    "UPDATE automation_steps SET state=:st,finished=:t,detail=:d WHERE run=:r AND seq=:s",
                    st=outcome["state"],
                    t=now(),
                    d=dumps(detail),
                    r=rid,
                    s=seq,
                )
                seq += 1
                _save(c, rid, worker, context=context, step=seq)
        state = "failed" if failures else "succeeded"
        result = (
            f"{failures} step{'s' if failures > 1 else ''} failed"
            if failures
            else "Completed"
        ) + (" (simulation: nothing was sent or changed)" if simulate else "")
        _finish(rid, worker, state, result, context)
    except Stop as stop:
        if stop.state == "blocked":
            # Its own transaction: the step's transaction rolled back with the Stop.
            with db.engine.begin() as c:
                run(
                    c,
                    "UPDATE automations SET status='suspended',problem=:p WHERE id=:i",
                    p="Suspended: the owner no longer administers every site of this automation",
                    i=a["id"],
                )
                tenancy.log(
                    c,
                    f"automation:{a['id']}",
                    "Automation suspended",
                    a["name"],
                    r["tenant"],
                )
        _finish(rid, worker, stop.state, stop.reason, context)
    except Lost:
        return


class Stop(Exception):
    def __init__(self, state, reason):
        super().__init__(reason)
        self.state, self.reason = state, reason


def run_scalar(q, **kw):
    with db.engine.connect() as c:
        return run(c, q, **kw).scalar()


def _hold(c, rid, worker):
    """Renew the lease; lose the run if another worker or a cancel took it."""
    if worker is None:
        return
    if not run(
        c,
        """UPDATE automation_runs SET lease_until=:u WHERE id=:i AND lease=:k AND state='running'""",
        u=now() + LEASE,
        i=rid,
        k=worker,
    ).rowcount:
        raise Lost()


def _save(c, rid, worker, *, context=None, plan=None, step=None, branch=None):
    sets, params = [], {"i": rid, "k": worker}
    if context is not None:
        sets.append("context=:ctx")
        params["ctx"] = dumps(context)
    if plan is not None:
        sets.append("plan=:plan")
        params["plan"] = dumps(plan)
    if step is not None:
        sets.append("step=:step")
        params["step"] = step
    if branch is not None:
        sets.append("branch=:branch")
        params["branch"] = branch
    fence = " AND lease=:k" if worker else ""
    if not run(
        c, f"UPDATE automation_runs SET {','.join(sets)} WHERE id=:i{fence}", **params
    ).rowcount:
        raise Lost()


def _finish(rid, worker, state, result, context):
    with db.engine.begin() as c:
        fence = " AND lease=:k" if worker else ""
        done = run(
            c,
            f"""UPDATE automation_runs SET state=:s,finished=:t,result=:res,error=:err,lease=NULL,
            lease_until=0,saved_minutes=:m WHERE id=:i AND state NOT IN ('cancelled'){fence}""",
            s=state,
            t=now(),
            res=result if state in ("succeeded", "skipped") else None,
            err=None if state in ("succeeded", "skipped") else result,
            m=context.get("saved", 0) if state == "succeeded" else 0,
            i=rid,
            k=worker,
        ).rowcount
        if done:
            if state in ("cancelled", "blocked", "failed"):
                run(
                    c,
                    "UPDATE automation_steps SET state='cancelled' WHERE run=:r AND state IN ('pending','waiting')",
                    r=rid,
                )
            row = run(
                c, "SELECT automation,kind FROM automation_runs WHERE id=:i", i=rid
            ).first()
            if row.kind != "simulation":
                run(
                    c,
                    "UPDATE automations SET last_state=:s WHERE id=:a",
                    s=state,
                    a=row.automation,
                )
            run(c, "DELETE FROM automation_locks WHERE run=:r", r=rid)
    events.emit(
        "alert.automation.finished",
        state=state,
        run=rid,
    )


# ================================================================ conditions


def _site_row(c, tenant, site):
    return (
        run(
            c,
            "SELECT name,tags,timezone FROM sites WHERE tenant=:t AND name=:s",
            t=tenant,
            s=site,
        )
        .mappings()
        .first()
        if site
        else None
    )


def facts(c, automation, context, t):
    """What conditions can see, with None for anything unknown or stale."""
    trig = context.get("trigger", {})
    site = trig.get("site")
    out = {
        "site": site,
        "duration": trig.get("duration"),
        "occurrences": trig.get("occurrences"),
        "metric": trig.get("metric"),
        "severity": trig.get("severity"),
        "interface": trig.get("interface"),
    }
    srow = _site_row(c, automation["tenant"], site)
    if srow:
        out["site_tag"] = (srow["tags"] or "").split()
        local = datetime.fromtimestamp(t, _zone(srow["timezone"] or "UTC"))
        out["time_of_day"] = local.strftime("%H:%M")
        out["day_of_week"] = local.strftime("%a")
        down, total = _site_down(c, automation["tenant"], site)
        outage = run(
            c,
            """SELECT 1 FROM automation_incidents WHERE tenant=:t AND site=:s AND kind='site.outage'
            AND state='open' LIMIT 1""",
            t=automation["tenant"],
            s=site,
        ).first()
        out["site_outage"] = (
            "yes"
            if outage or (len(down) >= 3 and total and len(down) * 100 >= 30 * total)
            else "no"
        )
    device_id = trig.get("device")
    if device_id:
        d = (
            run(
                c,
                "SELECT name,platform,latest FROM devices WHERE id=:i AND tenant=:t",
                i=device_id,
                t=automation["tenant"],
            )
            .mappings()
            .first()
        )
        if d:
            latest = loads(d["latest"], {})
            fresh = (latest.get("stamp") or 0) >= fresh_after(t)
            meta = platforms.get(d["platform"])
            out.update(
                device=d["name"],
                platform=d["platform"],
                vendor=meta.vendor if meta else None,
                device_role=meta.role if meta else None,
                model=latest.get("model") if fresh else None,
                release=latest.get("release") if fresh else None,
                device_health=(latest.get("status") if fresh else "stale") or None,
            )
            if trig.get("interface") and fresh:
                for p_ in latest.get("ports") or []:
                    if isinstance(p_, dict) and p_.get("port") == trig["interface"]:
                        out["interface_description"] = p_.get("description")
                        out["vlan"] = p_.get("vlan")
    return out


def check(rule, value):
    """(passed, note). Unknown values never pass."""
    op, want = rule["op"], rule.get("value")
    if value is None or value == "" or value == []:
        return False, "no current data"
    if rule["field"] == "time_of_day":
        low, high = str(want), str(rule.get("value2"))
        inside = low <= value < high if low <= high else value >= low or value < high
        return inside, value
    if isinstance(value, list):
        values = [str(v).lower() for v in value]
        hit = str(want).lower() in values
        return (hit if op == "equals" else not hit), ", ".join(values)
    if op in ("gt", "lt", "between") or isinstance(want, float):
        try:
            number = float(value)
        except (TypeError, ValueError):
            return False, "not a number"
        if op == "gt":
            return number > want, value
        if op == "lt":
            return number < want, value
        if op == "between":
            return want <= number <= float(rule["value2"]), value
        return number == want, value
    text = str(value).lower()
    wants = (
        [str(w).lower().strip() for w in want]
        if isinstance(want, list)
        else [w.strip() for w in str(want).lower().split(",")]
    )
    if op == "equals":
        return text == str(want).lower(), value
    if op == "not_equals":
        return text != str(want).lower(), value
    if op == "contains":
        return str(want).lower() in text, value
    if op == "not_contains":
        return str(want).lower() not in text, value
    if op == "in":
        return text in wants, value
    return False, "unsupported"


def evaluate_conditions(c, automation, definition, context, t):
    rules = (definition.get("conditions") or {}).get("rules") or []
    match = (definition.get("conditions") or {}).get("match", "all")
    if not rules:
        return True, []
    known = facts(c, automation, context, t)
    evaluated = []
    for rule in rules:
        passed, seen = check(rule, known.get(rule["field"]))
        evaluated.append(
            {
                "rule": catalog.rule_sentence(rule),
                "passed": passed,
                "value": str(seen)[:80],
            }
        )
    results = [e["passed"] for e in evaluated]
    return (all(results) if match == "all" else any(results)), evaluated


# ================================================================ steps


class Step:
    def __init__(self, r, automation, context, params, state, seq, simulate):
        self.run, self.automation, self.context = r, automation, context
        self.params, self.state, self.seq, self.simulate = params, state, seq, simulate
        self.trigger = context.get("trigger", {})
        self.tenant = r["tenant"]
        self.site = r["site"] or self.trigger.get("site")
        self.device = self.trigger.get("device")

    def collect(self, title, lines):
        self.context.setdefault("collected", []).append(
            {"title": title, "lines": [str(x)[:300] for x in lines][:30]}
        )


def _device_row(c, s):
    if not s.device:
        return None
    return (
        run(
            c,
            "SELECT id,name,site,platform,latest,due,until_at FROM devices WHERE id=:i AND tenant=:t",
            i=s.device,
            t=s.tenant,
        )
        .mappings()
        .first()
    )


def _ago(seconds):
    seconds = max(0, int(seconds))
    if seconds < 90:
        return f"{seconds} s"
    if seconds < 5400:
        return f"{seconds // 60} min"
    if seconds < 172800:
        return f"{seconds // 3600} h"
    return f"{seconds // 86400} days"


def _lock(c, resource, s, minutes=10):
    """Per-device lock between runs. True if this run holds it."""
    t = now()
    run(c, "DELETE FROM automation_locks WHERE until_at<:t", t=t)
    run(
        c,
        "INSERT INTO automation_locks(resource,run,until_at) VALUES(:r,:k,:u) ON CONFLICT(resource) DO NOTHING",
        r=resource,
        k=s.run["id"],
        u=t + minutes * 60,
    )
    return (
        run(
            c, "SELECT run FROM automation_locks WHERE resource=:r", r=resource
        ).scalar()
        == s.run["id"]
    )


def step_poll(c, s):
    d = _device_row(c, s)
    if not d:
        return {"state": "skipped", "summary": "No device in this run"}
    if s.simulate:
        return {
            "state": "simulated",
            "summary": f"Would poll {d['name']} now and wait for the result",
        }
    t = now()
    if "requested" not in s.state:
        if not _lock(c, "device:" + d["id"], s, s.params.get("wait", 3) + 1):
            return {
                "state": "wait",
                "summary": "Another automation is reading this device; waiting",
                "wait": t + 30,
            }
        run(c, "UPDATE devices SET due=0 WHERE id=:i AND until_at<=:t", i=d["id"], t=t)
        s.state["requested"] = t
        return {
            "state": "wait",
            "summary": f"Poll of {d['name']} requested",
            "wait": t + 20,
        }
    latest = loads(d["latest"], {})
    if (latest.get("stamp") or 0) >= s.state["requested"]:
        status = latest.get("status", "unknown")
        reason = f" ({latest.get('reason')})" if latest.get("reason") else ""
        line = f"{d['name']}: {status}{reason}"
        s.collect("Poll now", [line])
        if status in ("online", "partial"):
            s.context["recovered"] = True
        return {
            "state": "done",
            "summary": "Polled: " + status + reason,
            "lines": [line],
        }
    if t > s.state["requested"] + s.params.get("wait", 3) * 60:
        s.collect(
            "Poll now",
            [f"{d['name']}: no result within {s.params.get('wait', 3)} minutes"],
        )
        return {"state": "done", "summary": "No poll result in time"}
    return {"state": "wait", "summary": "Waiting for the poll result", "wait": t + 20}


def step_connector(c, s):
    if not s.site:
        return {"state": "skipped", "summary": "No site in this run"}
    t = now()
    remote = run(
        c,
        "SELECT 1 FROM remote_sites WHERE tenant=:t AND site=:s",
        t=s.tenant,
        s=s.site,
    ).first()
    if not remote:
        line = (
            f"{s.site} is polled by the central worker; no Stratum Sensor is involved."
        )
        s.collect("Stratum Sensor", [line])
        return {"state": "done", "summary": "Polled centrally", "lines": [line]}
    from connectors import OFFLINE_SECONDS

    lines = []
    live = False
    for r in run(
        c,
        """SELECT name,session_id,last_seen,code_version FROM site_connectors WHERE tenant=:t AND site=:s
        AND revoked IS NULL AND uninstall_requested IS NULL ORDER BY name""",
        t=s.tenant,
        s=s.site,
    ):
        up = bool(r.session_id) and (r.last_seen or 0) > t - OFFLINE_SECONDS
        live = live or up
        seen = (
            f"last seen {_ago(t - r.last_seen)} ago"
            if r.last_seen
            else "never connected"
        )
        lines.append(
            f"{r.name}: {'connected' if up else 'offline'}, {seen}"
            + (f", release {r.code_version}" if r.code_version else "")
        )
    if not lines:
        lines = ["No Stratum Sensor is installed for this site."]
    verdict = (
        "Confirmed: no Stratum Sensor is connected, so device data from this site is stale."
        if not live
        else "A Stratum Sensor is connected."
    )
    s.context["connector_live"] = live
    s.collect("Stratum Sensor", [verdict, *lines])
    return {"state": "done", "summary": verdict, "lines": lines}


def step_site(c, s):
    if not s.site:
        return {"state": "skipped", "summary": "No site in this run"}
    t = now()
    rows = run(
        c,
        "SELECT id,name,latest FROM devices WHERE tenant=:t AND site=:s AND parent IS NULL AND offline_at IS NULL ORDER BY name",
        t=s.tenant,
        s=s.site,
    ).mappings()
    counts = {"online": 0, "down": 0, "stale": 0}
    down = []
    for d in rows:
        latest = loads(d["latest"], {})
        if (latest.get("stamp") or 0) < fresh_after(t):
            counts["stale"] += 1
        elif latest.get("status") == "error":
            counts["down"] += 1
            if d["id"] != s.device:
                down.append(d["name"])
        else:
            counts["online"] += 1
    head = f"{s.site}: {counts['online']} reachable, {counts['down']} unreachable, {counts['stale']} without recent data"
    lines = [head] + (
        [f"Also unreachable: {', '.join(down[:20])}"]
        if down
        else ["No other device at the site is unreachable."]
    )
    s.context["site_down"] = down
    s.collect("Other devices at the site", lines)
    return {"state": "done", "summary": head, "lines": lines}


def _neighbor_names(latest):
    return [
        (
            str(n.get("port") or ""),
            str(n.get("remote_name") or ""),
            str(n.get("remote_port") or ""),
        )
        for n in latest.get("neighbors") or []
        if isinstance(n, dict) and n.get("remote_name")
    ]


def step_upstream(c, s):
    """Devices linked to the subject by LLDP/CDP, from the last known reports."""
    t = now()
    site_devices = {
        d["name"].lower(): d
        for d in run(
            c,
            "SELECT id,name,latest FROM devices WHERE tenant=:t AND site=:s",
            t=s.tenant,
            s=s.site or "",
        ).mappings()
    }
    subjects = []
    if s.device:
        d = _device_row(c, s)
        if d:
            subjects = [d]
    elif s.trigger.get("down"):
        subjects = [
            site_devices[n.lower()]
            for n in s.trigger["down"]
            if n.lower() in site_devices
        ]
    if not subjects:
        return {"state": "skipped", "summary": "No device in this run"}
    lines, suspects = [], []
    for subject in subjects[:10]:
        name = subject["name"]
        links = []
        for other in site_devices.values():
            if other["id"] == subject["id"]:
                continue
            for port, remote, remote_port in _neighbor_names(
                loads(other["latest"], {})
            ):
                if remote.lower().split(".")[0] == name.lower().split(".")[0]:
                    links.append((other, port, remote_port))
        for port, remote, remote_port in _neighbor_names(loads(subject["latest"], {})):
            other = site_devices.get(remote.lower()) or site_devices.get(
                remote.lower().split(".")[0]
            )
            if other and all(o["id"] != other["id"] for o, _, _ in links):
                links.append((other, remote_port, port))
        if not links:
            lines.append(f"{name}: no LLDP/CDP link to a managed device is known.")
            continue
        for other, port, their in links[:6]:
            latest = loads(other["latest"], {})
            state = (
                "stale"
                if (latest.get("stamp") or 0) < fresh_after(t)
                else latest.get("status", "unknown")
            )
            port_state = next(
                (
                    p_.get("state")
                    for p_ in latest.get("ports") or []
                    if isinstance(p_, dict) and p_.get("port") == port
                ),
                None,
            )
            lines.append(
                f"{name} links to {other['name']} {port}"
                + (f" (port {port_state})" if port_state else "")
                + f"; {other['name']} is {state}."
            )
            if state == "error":
                suspects.append(other["name"])
    if suspects:
        lines.insert(
            0,
            "Suspected cause: linked device "
            + ", ".join(sorted(set(suspects)))
            + " is also unreachable.",
        )
    s.context["suspects"] = sorted(set(suspects))
    s.collect("Topology", lines)
    return {"state": "done", "summary": lines[0][:200], "lines": lines}


def _rate_text(bps):
    if not isinstance(bps, (int, float)):
        return "—"
    for unit, scale in (("Gb/s", 1e9), ("Mb/s", 1e6), ("kb/s", 1e3)):
        if bps >= scale:
            return f"{bps / scale:.1f} {unit}"
    return f"{bps:.0f} b/s"


def step_interfaces(c, s):
    d = _device_row(c, s)
    if not d:
        return {"state": "skipped", "summary": "No device in this run"}
    latest = loads(d["latest"], {})
    if (latest.get("stamp") or 0) < fresh_after(now()):
        line = f"{d['name']}: no recent interface data (last poll {_ago(now() - (latest.get('stamp') or 0))} ago)."
        s.collect("Interfaces", [line])
        return {"state": "done", "summary": "No recent interface data", "lines": [line]}
    ports = [p_ for p_ in latest.get("ports") or [] if isinstance(p_, dict)]
    want = s.trigger.get("interface")
    lines = []
    if want:
        ports = [p_ for p_ in ports if p_.get("port") == want]
    else:
        up = sum(
            str(p_.get("state", "")).lower() in ("up", "connected") for p_ in ports
        )
        lines.append(f"{d['name']}: {up} of {len(ports)} ports up.")
        uplinks = {n[0] for n in _neighbor_names(latest)}
        ports = [p_ for p_ in ports if p_.get("port") in uplinks]
    for p_ in ports[:15]:
        bits = [f"{p_.get('port')}: {p_.get('state', 'unknown')}"]
        if p_.get("speed") or p_.get("speed_mbps"):
            bits.append(
                f"speed {p_.get('speed') or str(p_.get('speed_mbps')) + ' Mb/s'}"
            )
        if p_.get("rx_bps") is not None or p_.get("tx_bps") is not None:
            bits.append(
                f"in {_rate_text(p_.get('rx_bps'))}, out {_rate_text(p_.get('tx_bps'))}"
            )
        if p_.get("vlan"):
            bits.append(f"VLAN {p_.get('vlan')}")
        if p_.get("description"):
            bits.append(f"“{str(p_.get('description'))[:60]}”")
        lines.append(", ".join(bits))
    if len(lines) == (0 if want else 1):
        lines.append("No matching interface in the last poll.")
    s.collect("Interfaces", lines)
    return {"state": "done", "summary": lines[0][:200], "lines": lines}


def step_trend(c, s):
    d = _device_row(c, s)
    port = s.trigger.get("interface")
    if not d or not port:
        return {"state": "skipped", "summary": "No interface in this run"}
    import recommendations

    hours = s.params.get("hours", 24)
    rows = run(
        c,
        "SELECT stamp,payload FROM samples WHERE device=:d AND stamp>:cut ORDER BY stamp",
        d=d["id"],
        cut=now() - hours * 3600,
    ).all()
    step_every = max(1, len(rows) // 240)
    values = []
    for stamp, payload in rows[::step_every]:
        data = loads(payload, {})
        for p_ in data.get("ports") or []:
            if isinstance(p_, dict) and p_.get("port") == port:
                bps = recommendations.speed_bps(p_.get("speed_mbps") or p_.get("speed"))
                rates = [
                    v
                    for v in (p_.get("rx_bps"), p_.get("tx_bps"))
                    if isinstance(v, (int, float))
                ]
                if bps and rates:
                    values.append((stamp, 100 * max(rates) / bps))
    if not values:
        line = f"{d['name']} {port}: no rate history in the last {hours} hours."
        s.collect("Utilization history", [line])
        return {"state": "done", "summary": "No rate history", "lines": [line]}
    peak = max(values, key=lambda v: v[1])
    average = sum(v for _, v in values) / len(values)
    above = (
        sum(1 for _, v in values if v >= s.trigger.get("metric", 80) * 0.9)
        * 100
        // len(values)
    )
    lines = [
        (
            f"{d['name']} {port}, last {hours} h: average {average:.0f}%, peak {peak[1]:.0f}% "
            f"at {datetime.fromtimestamp(peak[0], UTC):%Y-%m-%d %H:%M} UTC"
        ),
        f"Near the current level {above}% of the time ({len(values)} samples).",
    ]
    s.collect("Utilization history", lines)
    return {"state": "done", "summary": lines[0][:200], "lines": lines}


def step_events(c, s):
    d = _device_row(c, s)
    if not d:
        return {"state": "skipped", "summary": "No device in this run"}
    import issues

    lines = []
    for r in run(
        c,
        """SELECT kind,subject,opened,closed FROM issues WHERE device=:d AND (closed IS NULL OR closed>:cut)
        ORDER BY opened DESC LIMIT 10""",
        d=d["id"],
        cut=now() - 86400,
    ):
        title = issues.KINDS.get(r.kind, ("", r.kind))[1]
        lines.append(
            f"{title}{' ' + r.subject if r.subject else ''}: opened {_ago(now() - r.opened)} ago"
            + (f", closed {_ago(now() - r.closed)} ago" if r.closed else ", open")
        )
    if not lines:
        lines = [f"No issues recorded for {d['name']} in the last 24 hours."]
    s.collect("Recent events", lines)
    return {"state": "done", "summary": f"{len(lines)} recent event(s)", "lines": lines}


def _scope_devices(c, s, extra=""):
    sites = [s.run["site"]] if s.run["site"] else loads(s.automation["sites"], [])
    row = {"tenant": s.tenant, "sites": dumps(sites)}
    where, params = _scope_sql(row)
    return (
        run(
            c,
            f"SELECT d.id,d.name,d.site,d.platform,d.latest FROM devices d WHERE {where} AND d.offline_at IS NULL{extra} ORDER BY d.site,d.name",
            **params,
        )
        .mappings()
        .all()
    )


def step_backup(c, s):
    only = (s.params.get("platform") or "").strip()
    devices = [
        d
        for d in _scope_devices(c, s)
        if platforms.has(d["platform"], platforms.BACKUP)
        and (not only or d["platform"] == only)
    ]
    if s.simulate:
        return {
            "state": "simulated",
            "summary": f"Would request encrypted backups of {len(devices)} device(s), {s.params.get('stagger', 20)} s apart",
            "lines": [f"{d['site']} · {d['name']}" for d in devices[:30]],
        }
    if "requested" in s.state:
        return {
            "state": "done",
            "summary": f"Backups requested for {len(s.state['requested'])} device(s)",
        }
    t = now()
    stagger = s.params.get("stagger", 20)
    requested = {}
    for i, d in enumerate(devices):
        due = t + i * stagger
        run(
            c,
            """INSERT INTO backup_jobs(device,hours,due) VALUES(:i,0,:d)
            ON CONFLICT(device) DO UPDATE SET due=:d""",
            i=d["id"],
            d=due,
        )
        requested[d["id"]] = due
        # The backup is read on the device's next poll: bring that poll to the slot.
        run(
            c,
            "UPDATE devices SET due=:d WHERE id=:i AND due>:d AND until_at<=:t",
            d=due,
            i=d["id"],
            t=t,
        )
    s.state["requested"] = requested
    s.context["backups"] = requested
    run(
        c,
        "UPDATE automation_runs SET devices=:d WHERE id=:i",
        d=dumps(list(requested)),
        i=s.run["id"],
    )
    tenancy.log(
        c,
        f"automation:{s.automation['id']}",
        f"Configuration backups requested ({len(requested)})",
        s.automation["name"],
        s.tenant,
        s.run["site"],
    )
    return {
        "state": "done",
        "summary": f"Backups requested for {len(requested)} device(s)",
    }


def step_verify(c, s):
    requested = s.context.get("backups") or {}
    t = now()
    if s.simulate:
        return {
            "state": "simulated",
            "summary": "Would wait for the backups and report failures and missing backups",
        }
    names = {d["id"]: (d["site"], d["name"]) for d in _scope_devices(c, s)}
    results = {
        r.device: (r.checked, r.outcome)
        for r in run(c, "SELECT device,checked,outcome FROM backup_jobs").all()
        if r.device in requested
    }
    pending = [
        i for i, due in requested.items() if (results.get(i, (0, ""))[0] or 0) < due
    ]
    deadline = s.state.setdefault("deadline", t + s.params.get("timeout", 60) * 60)
    if pending and t < deadline:
        return {
            "state": "wait",
            "summary": f"{len(requested) - len(pending)} of {len(requested)} backups done",
            "wait": t + 60,
        }
    tally = {"changed": 0, "unchanged": 0, "baseline": 0}
    failed = []
    for i in requested:
        outcome = results.get(i, (0, ""))[1]
        if i in pending:
            continue
        if outcome in tally:
            tally[outcome] += 1
        else:
            failed.append(i)
    cut = t - s.params.get("missing_hours", 48) * 3600
    recent = {
        r[0]
        for r in run(
            c, "SELECT device FROM config_versions WHERE stamp>:cut", cut=cut
        ).all()
    } | {
        r.device
        for r in run(
            c,
            "SELECT device FROM backup_jobs WHERE checked>:cut AND outcome<>'unavailable'",
            cut=cut,
        ).all()
    }
    missing = [
        i
        for i in names
        if i not in recent
        and platforms.has(
            next((d["platform"] for d in _scope_devices(c, s) if d["id"] == i), ""),
            platforms.BACKUP,
        )
    ]

    def label(i):
        site, name = names.get(i, ("", i))
        return f"{site} · {name}"

    lines = [
        (
            f"{len(requested)} backups: {tally['changed']} changed, {tally['unchanged']} unchanged, "
            f"{tally['baseline']} first backups, {len(failed)} failed, {len(pending)} with no result in time."
        )
    ]
    lines += [f"Failed: {label(i)}" for i in failed[:20]]
    lines += [f"No result: {label(i)}" for i in pending[:20]]
    lines += [
        f"No backup for {s.params.get('missing_hours', 48)} h: {label(i)}"
        for i in missing[:20]
    ]
    s.context["backup_problems"] = len(failed) + len(pending)
    s.collect("Configuration backups", lines)
    return {"state": "done", "summary": lines[0], "lines": lines}


def step_report(c, s):
    """An organization health report from data Stratum keeps. Nothing estimated."""
    t = now()
    hours = s.params.get("hours", 24)
    cut = t - hours * 3600
    devices = _scope_devices(c, s, " AND d.parent IS NULL")
    sites = {}
    stats = {"online": 0, "down": 0, "stale": 0}
    busy = []
    wireless = {"controllers": 0, "aps": 0}
    import recommendations

    for d in devices:
        latest = loads(d["latest"], {})
        state = (
            "stale"
            if (latest.get("stamp") or 0) < fresh_after(t)
            else ("down" if latest.get("status") == "error" else "online")
        )
        stats[state] += 1
        sites.setdefault(d["site"], {"online": 0, "down": 0, "stale": 0})[state] += 1
        if platforms.is_controller(d["platform"]) and state == "online":
            wireless["controllers"] += 1
            aps = latest.get("access_points")
            if isinstance(aps, list):
                wireless["aps"] += len(aps)
        if state == "online":
            for p_ in latest.get("ports") or []:
                if not isinstance(p_, dict):
                    continue
                bps = recommendations.speed_bps(p_.get("speed_mbps") or p_.get("speed"))
                rates = [
                    v
                    for v in (p_.get("rx_bps"), p_.get("tx_bps"))
                    if isinstance(v, (int, float))
                ]
                if bps and rates:
                    busy.append((100 * max(rates) / bps, d["name"], p_.get("port")))
    ids = [d["id"] for d in devices] or ["-"]
    marks = ",".join(f":d{i}" for i in range(len(ids)))
    params = {f"d{i}": v for i, v in enumerate(ids)}
    open_issues = run(
        c,
        f"SELECT severity,COUNT(*) FROM issues WHERE closed IS NULL AND device IN ({marks}) GROUP BY severity",
        **params,
    ).all()
    failed_backups = run(
        c,
        f"SELECT COUNT(*) FROM backup_jobs WHERE outcome='unavailable' AND checked>:cut AND device IN ({marks})",
        cut=cut,
        **params,
    ).scalar()
    changes = run(
        c,
        f"""SELECT COUNT(*) FROM config_versions v JOIN version_sites s ON s.version=v.id
        WHERE v.stamp>:cut AND s.sequence_no>1 AND v.device IN ({marks})""",
        cut=cut,
        **params,
    ).scalar()
    connectors = connector_sites(c, s.tenant, t)
    scope_sites = set(sites) | set(loads(s.automation["sites"], []))
    offline = [
        site
        for site, (live, _) in connectors.items()
        if not live and (site in scope_sites)
    ]
    total = sum(stats.values())
    site_up = sum(1 for v in sites.values() if v["online"])
    lines = [
        f"Devices: {stats['online']} of {total} reachable"
        + (f", {stats['down']} unreachable" if stats["down"] else "")
        + (f", {stats['stale']} without recent data" if stats["stale"] else ""),
        f"Sites: {site_up} of {len(sites)} with reachable devices",
        "Open issues: " + (", ".join(f"{n} {sev}" for sev, n in open_issues) or "none"),
    ]
    busy.sort(reverse=True)
    if busy:
        lines.append(
            "Busiest interfaces: "
            + "; ".join(f"{name} {port} {pct:.0f}%" for pct, name, port in busy[:5])
        )
    else:
        lines.append("Interface utilization: no platform in scope reports port rates.")
    lines.append(
        f"Wireless: {wireless['controllers']} controllers reporting {wireless['aps']} joined access points"
        if wireless["controllers"]
        else "Wireless: no wireless controller in scope."
    )
    lines.append("Environmental warnings: not collected yet (Phase 3).")
    lines.append(f"Failed configuration backups ({hours} h): {failed_backups or 0}")
    lines.append(f"Configuration changes ({hours} h): {changes or 0}")
    lines.append(
        "Stratum Sensors: "
        + (
            f"offline at {', '.join(sorted(offline))}"
            if offline
            else "all connected"
            if connectors
            else "none in use"
        )
    )
    for site, v in sorted(sites.items())[:40]:
        if v["down"] or v["stale"]:
            lines.append(
                f"  {site}: {v['online']} reachable, {v['down']} unreachable, {v['stale']} stale"
            )
    s.collect(f"Network health, last {hours} hours", lines)
    return {"state": "done", "summary": lines[0], "lines": lines}


def step_incident(c, s):
    trig = s.trigger
    subject = trig.get("subject") or f"run:{s.run['id']}"
    severity = s.params.get("severity", "major")
    title = trig.get("label") or s.automation["name"]
    parent = None
    if s.params.get("correlate") and s.site and trig.get("type") != "site.outage":
        parent = run(
            c,
            """SELECT id FROM automation_incidents WHERE tenant=:t AND site=:s AND kind='site.outage'
            AND state='open' ORDER BY opened LIMIT 1""",
            t=s.tenant,
            s=s.site,
        ).scalar()
    if s.simulate:
        return {
            "state": "simulated",
            "summary": f"Would open a {severity} incident: {title}"
            + (" under the open site outage incident" if parent else ""),
        }
    existing = run(
        c,
        "SELECT id FROM automation_incidents WHERE tenant=:t AND subject=:s AND state='open' AND automation=:a",
        t=s.tenant,
        s=subject,
        a=s.automation["id"],
    ).scalar()
    if existing:
        s.context["incident"] = existing
        return {"state": "done", "summary": "Incident already open; linked"}
    iid = "inc_" + uuid.uuid4().hex[:16]
    detail = {
        "collected": s.context.get("collected", []),
        "suspects": s.context.get("suspects", []),
        "confirmed": ["Stratum Sensor offline"]
        if s.context.get("connector_live") is False
        else [],
        "devices": trig.get("down")
        or ([trig.get("device")] if trig.get("device") else []),
    }
    run(
        c,
        """INSERT INTO automation_incidents(id,tenant,site,automation,run,parent,subject,kind,title,severity,
        state,opened,detail) VALUES(:i,:t,:site,:a,:r,:p,:s,:k,:title,:sev,'open',:now,:d)""",
        i=iid,
        t=s.tenant,
        site=s.site,
        a=s.automation["id"],
        r=s.run["id"],
        p=parent,
        s=subject,
        k=trig.get("type", "manual"),
        title=title[:200],
        sev=severity,
        now=now(),
        d=dumps(detail),
    )
    s.context["incident"] = iid
    if parent:
        s.context["correlated"] = parent
    return {
        "state": "done",
        "summary": f"Incident {iid} opened ({severity})"
        + (f", attached to site outage {parent}" if parent else ""),
    }


def step_resolve(c, s):
    iid = s.context.get("incident")
    if not iid:
        return {"state": "skipped", "summary": "No incident to resolve"}
    if s.simulate:
        return {"state": "simulated", "summary": f"Would resolve incident {iid}"}
    run(
        c,
        "UPDATE automation_incidents SET state='resolved',resolved=:t WHERE (id=:i OR parent=:i) AND tenant=:tn AND state='open'",
        t=now(),
        i=iid,
        tn=s.tenant,
    )
    return {"state": "done", "summary": f"Incident {iid} resolved"}


HOLD_WAIT = 600  # how long a run waits for the firewall to confirm


def step_quarantine(c, s):
    """Hold the client of this run at the site's firewall, for a limited time."""
    import auto_quarantine
    import quarantine

    hours, t = s.params["hours"], now()
    text = f"for {hours} hour{'s' * (hours != 1)}"
    actor = quarantine.AUTOMATION + s.automation["id"]
    title = "Block at the firewall"
    # A retry says what is true now, not what the first try found.
    s.context["collected"] = [
        b for b in s.context.get("collected", []) if b["title"] != title
    ]

    def refused(why):
        s.state.pop("quarantine", None)
        s.collect(title, ["Not blocked. " + why])
        return {"state": "failed", "summary": "Not blocked. " + why}

    begun = s.state.get("quarantine")
    if begun:
        q = quarantine._row(c, begun)
        if not q or q["state"] in ("failed", "cancelled"):
            return refused((q or {}).get("result") or "The quarantine is gone.")
        if q["state"] == "applying":
            if t > q["created"] + HOLD_WAIT:
                s.collect(title, ["The firewall has not confirmed the block yet."])
                return {
                    "state": "failed",
                    "summary": "The firewall has not confirmed the block yet. See "
                    "Security › Quarantine",
                }
            return {
                "state": "wait",
                "summary": "Waiting for the firewall",
                "wait": t + 10,
            }
        line = f"{q['name'] or 'Client'} ({q['ip']}) is blocked at {q['device_name']} {text}"
        s.collect(title, [line])
        return {
            "state": "done",
            "summary": f"Blocked at {q['device_name']} {text}",
            "lines": [line],
        }
    if not s.trigger.get("advice"):
        if s.simulate:
            return {
                "state": "simulated",
                "summary": f"Would block the client at the firewall {text}. No client "
                "is recommended for quarantine now",
            }
        return refused("No client is recommended for quarantine now.")
    # One at a time for each automation, so that the limit counts every client.
    run(c, "UPDATE automations SET id=id WHERE id=:i", i=s.automation["id"])
    why, advice, at, wall = auto_quarantine.for_automation(
        c, s.trigger["advice"], s.tenant, actor, s.params["limit"], t
    )
    held = (
        advice
        and run(
            c,
            f"""SELECT id,device_name FROM quarantines WHERE tenant=:t AND site=:s AND mac=:m
        AND method='firewall' AND {quarantine.OPEN_SQL} LIMIT 1""",
            t=s.tenant,
            s=advice["site"],
            m=advice["mac"],
        ).first()
    )
    if held:
        s.collect(title, [f"Already blocked at {held.device_name}"])
        return {"state": "done", "summary": f"Already blocked at {held.device_name}"}
    if why:
        if s.simulate:
            return {"state": "simulated", "summary": "Would not block it. " + why}
        return refused(why)
    user = auto_quarantine.robot(s.tenant, advice["site"]) | {"name": actor}
    ask = quarantine.Start(
        site=advice["site"],
        mac=advice["mac"],
        method="firewall",
        device=wall["id"],
        hours=hours,
        reason=f"{s.automation['name']}: {auto_quarantine.KINDS[advice['kind']]}"[:300],
    )
    try:
        with c.begin_nested():
            plan = quarantine.begin(c, user, ask)["plan"]
            if s.simulate:
                return {
                    "state": "simulated",
                    "summary": f"Would block it at {wall['name']} {text}; nothing was sent",
                    "lines": [
                        f"{at['name'] or 'Client'}: {', '.join(at['addresses'])}"
                    ],
                }
            sent = quarantine.begin(
                c, user, ask.model_copy(update={"approve": plan["digest"]})
            )["quarantine"]
    except HTTPException as stop:
        return refused(str(stop.detail))
    s.state["quarantine"] = sent["id"]
    return {
        "state": "wait",
        "summary": f"Sent to {wall['name']}",
        "wait": t + 5,
    }


def step_delay(c, s):
    t = now()
    until = s.state.setdefault("until", t + s.params.get("minutes", 5) * 60)
    if s.simulate:
        return {
            "state": "simulated",
            "summary": f"Would wait {s.params.get('minutes')} minutes",
        }
    if t < until:
        return {
            "state": "wait",
            "summary": f"Waiting until {datetime.fromtimestamp(until, UTC):%H:%M} UTC",
            "wait": until,
        }
    return {"state": "done", "summary": "Waited"}


def step_wait_recovery(c, s):
    t = now()
    if s.simulate:
        active = {x["subject"] for x in subjects(c, s.automation, t)}
        recovered = s.trigger.get("subject") not in active
        s.context["recovered"] = recovered
        return {
            "state": "simulated",
            "summary": "Currently " + ("recovered" if recovered else "not recovered"),
        }
    deadline = s.state.setdefault("deadline", t + s.params.get("minutes", 10) * 60)
    active = {x["subject"] for x in subjects(c, s.automation, t)}
    if s.trigger.get("subject") and s.trigger["subject"] not in active:
        s.context["recovered"] = True
        return {"state": "done", "summary": "Recovered"}
    if t >= deadline:
        s.context["recovered"] = False
        return {
            "state": "done",
            "summary": f"Not recovered after {s.params.get('minutes')} minutes",
        }
    return {
        "state": "wait",
        "summary": "Waiting for recovery",
        "wait": min(deadline, t + 30),
    }


def message(c, s):
    trig = s.trigger
    head = s.run["trigger_text"]
    if s.run["kind"] == "recovery":
        subject = f"Recovered · {head}"
    else:
        subject = f"{s.automation['name']} · {head}"
    org = (
        run(c, "SELECT name FROM organizations WHERE id=:i", i=s.tenant).scalar()
        or s.tenant
    )
    lines = []
    custom = (s.params.get("message") or "").strip()
    if custom:
        values = {
            "automation": s.automation["name"],
            "site": s.site or "",
            "device": trig.get("label", ""),
            "subject": head,
            "duration": trig.get("duration", ""),
        }
        try:
            custom = custom.format_map(_Safe(values))
        except (ValueError, IndexError):
            pass
        lines.append(custom)
        lines.append("")
    lines.append(f"Automation: {s.automation['name']}")
    if s.site:
        lines.append(f"Site: {s.site}")
    if trig.get("first"):
        lines.append(
            f"Since: {datetime.fromtimestamp(trig['first'], UTC):%Y-%m-%d %H:%M} UTC ({_ago(now() - trig['first'])} ago)"
        )
    if s.run["kind"] == "recovery" and s.context.get("recovered_at"):
        lines.append(
            f"Recovered: {datetime.fromtimestamp(s.context['recovered_at'], UTC):%Y-%m-%d %H:%M} UTC"
        )
    if s.context.get("incident"):
        lines.append(f"Incident: {s.context['incident']}")
    for block in s.context.get("collected", []):
        lines.append("")
        lines.append(block["title"])
        lines.extend("- " + x for x in block["lines"])
    lines.append("")
    lines.append(f"Organization {org} · Stratum automation run {s.run['id'][:12]}")
    return subject[:200], "\n".join(lines)


class _Safe(dict):
    def __missing__(self, key):
        return "{" + key + "}"


def step_notify(c, s):
    if s.params.get("suppress_correlated") and s.context.get("correlated"):
        return {
            "state": "skipped",
            "summary": f"Suppressed: part of site outage incident {s.context['correlated']}",
        }
    dest = run(
        c,
        "SELECT id,name,kind FROM automation_destinations WHERE id=:i AND tenant=:t",
        i=s.params.get("destination"),
        t=s.tenant,
    ).first()
    if not dest:
        return {"state": "failed", "summary": "The destination was removed"}
    subject, body = message(c, s)
    if s.simulate:
        return {
            "state": "simulated",
            "summary": f"Would send to {dest.name} ({dest.kind}); nothing was sent",
            "preview": {"subject": subject, "body": body},
        }
    _outbox(c, f"{s.run['id']}:{s.seq}", s.run["id"], s.tenant, dest.id, subject, body)
    return {
        "state": "done",
        "summary": f"Queued for {dest.name}",
        "preview": {"subject": subject, "body": body},
    }


STEPS = {
    "diag.poll": step_poll,
    "diag.connector": step_connector,
    "diag.site": step_site,
    "diag.upstream": step_upstream,
    "diag.interfaces": step_interfaces,
    "diag.trend": step_trend,
    "diag.events": step_events,
    "backup.run": step_backup,
    "backup.verify": step_verify,
    "report.health": step_report,
    "incident.open": step_incident,
    "incident.resolve": step_resolve,
    "quarantine.firewall": step_quarantine,
    "flow.delay": step_delay,
    "flow.wait_recovery": step_wait_recovery,
    "notify.email": step_notify,
    "notify.teams": step_notify,
    "notify.webhook": step_notify,
}
assert {k for k, v in catalog.ACTIONS.items() if v["available"]} == set(STEPS)


# ================================================================ delivery


def mail(settings, recipients, subject, body):
    msg = EmailMessage()
    msg["From"] = settings["sender"]
    msg["To"] = ", ".join(recipients)
    msg["Subject"] = subject
    msg.set_content(body)
    context = ssl.create_default_context()
    if settings.get("security") == "tls":
        smtp = smtplib.SMTP_SSL(
            settings["host"],
            int(settings.get("port", 465)),
            timeout=15,
            context=context,
        )
    else:
        smtp = smtplib.SMTP(
            settings["host"], int(settings.get("port", 587)), timeout=15
        )
    with smtp:
        if settings.get("security") != "tls":
            smtp.starttls(context=context)
        if settings.get("username"):
            smtp.login(settings["username"], settings["password"])
        smtp.send_message(msg)


def teams_payload(subject, body):
    return {
        "type": "message",
        "attachments": [
            {
                "contentType": "application/vnd.microsoft.card.adaptive",
                "content": {
                    "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                    "type": "AdaptiveCard",
                    "version": "1.4",
                    "body": [
                        {
                            "type": "TextBlock",
                            "text": subject,
                            "weight": "Bolder",
                            "wrap": True,
                        },
                        {
                            "type": "TextBlock",
                            "text": body.replace("\n", "\n\n"),
                            "wrap": True,
                        },
                    ],
                },
            }
        ],
    }


async def deliver(transport=None):
    t = now()
    with db.engine.begin() as c:
        row = (
            run(
                c,
                """UPDATE automation_outbox SET attempts=attempts+1,due=:lease WHERE id=(
                SELECT id FROM automation_outbox WHERE outcome='queued' AND due<=:t ORDER BY stamp LIMIT 1)
                AND outcome='queued' AND due<=:t RETURNING *""",
                t=t,
                lease=t + 90,
            )
            .mappings()
            .first()
        )
        dest = (
            run(
                c,
                "SELECT kind,secret,tenant FROM automation_destinations WHERE id=:i",
                i=row["destination"],
            )
            .mappings()
            .first()
            if row
            else None
        )
        smtp = setting(c, "", "smtp") if row else None
        site = (
            run(
                c, "SELECT site FROM automation_runs WHERE id=:i", i=row["run"]
            ).scalar()
            if row and row["run"]
            else None
        )
        approved = setting(c, "", "webhook_hosts", []) if row else []
    if not row:
        return False
    outcome, problem = "sent", None
    try:
        # Never another organization's destination, even if a row was tampered with.
        if not dest or dest["tenant"] != row["tenant"]:
            problem = "Destination unavailable"
            raise LookupError(problem)
        secret = loads(db.vault().decrypt(dest["secret"].encode()).decode(), {})
        if dest["kind"] == "email":
            # The organization's (or site's) Google Workspace or Microsoft 365
            # mailbox first (mail.py); the platform SMTP server is the fallback.
            if not await asyncio.to_thread(
                mailbox.deliver,
                row["tenant"],
                site,
                row["subject"],
                row["body"],
                secret["to"],
            ):
                settings = (
                    loads(db.vault().decrypt(smtp.encode()).decode(), {})
                    if smtp
                    else None
                )
                if not settings or not settings.get("host"):
                    problem = "No mailbox is set up (Alerts › Email delivery)"
                    raise LookupError(problem)
                await asyncio.to_thread(
                    mail, settings, secret["to"], row["subject"], row["body"]
                )
        else:
            url = httpx.URL(secret["url"])
            if url.scheme != "https" or url.userinfo:
                problem = "Address refused"
                raise ValueError(problem)
            if approved and not any(
                url.host == a or url.host.endswith("." + a) for a in approved
            ):
                problem = "Address not on the approved list"
                raise ValueError(problem)
            if transport is None and await asyncio.to_thread(
                security.internal_target, url.host
            ):
                problem = "Address refused"
                raise ValueError(problem)
            if dest["kind"] == "teams":
                body = json.dumps(teams_payload(row["subject"], row["body"])).encode()
                headers = {"content-type": "application/json"}
            else:
                import read_api

                body = json.dumps(
                    {
                        "id": row["id"],
                        "event": "automation.notification",
                        "subject": row["subject"],
                        "text": row["body"],
                        "stamp": row["stamp"],
                    },
                    separators=(",", ":"),
                ).encode()
                stamp = now()
                headers = {
                    "content-type": "application/json",
                    "user-agent": "Stratum-Automation/1",
                    "x-stratum-delivery": row["id"],
                    "x-stratum-timestamp": str(stamp),
                    "x-stratum-signature": read_api.sign(
                        secret["signing"], stamp, body
                    ),
                }
            async with transport or httpx.AsyncHTTPTransport(trust_env=False) as sender:
                request = httpx.Request("POST", url, content=body, headers=headers)
                async with asyncio.timeout(15):
                    response = await sender.handle_async_request(request)
                    await response.aclose()
            if not 200 <= response.status_code < 300:
                problem = f"HTTP {response.status_code}"
                raise ValueError(problem)
    except Exception as exc:  # noqa: BLE001 - never log addresses, tokens or SMTP replies
        outcome = "failed" if row["attempts"] >= 5 or not dest else "queued"
        if isinstance(exc, mailbox.MailError):
            problem = str(exc)[:200]
        problem = problem or {
            "ConnectError": "Could not connect",
            "ConnectTimeout": "Timed out connecting",
            "TimeoutError": "No answer in time",
            "SMTPAuthenticationError": "The email server refused the sign-in",
            "SMTPRecipientsRefused": "The email server refused the recipients",
        }.get(type(exc).__name__, type(exc).__name__)
        events.emit(
            "alert.automation.delivery.failed",
            "Automation notification failed"
            + (", giving up" if outcome == "failed" else ", will retry"),
            tenant=row["tenant"],
            attempt=row["attempts"],
            error=problem,
        )
    with db.engine.begin() as c:
        run(
            c,
            """UPDATE automation_outbox SET outcome=:o,due=:n,problem=:p WHERE id=:i AND attempts=:a
            AND outcome='queued'""",
            o=outcome,
            n=now() + 30 * 2 ** min(row["attempts"], 6),
            p=problem,
            i=row["id"],
            a=row["attempts"],
        )
        if dest:
            run(
                c,
                f"UPDATE automation_destinations SET {'delivered' if outcome == 'sent' else 'failed'}=:t,problem=:p WHERE id=:i",
                t=now(),
                p=None if outcome == "sent" else problem,
                i=row["destination"],
            )
        run(
            c,
            "DELETE FROM automation_outbox WHERE outcome<>'queued' AND stamp<:cut",
            cut=now() - 30 * 86400,
        )
    return True


def outbox(user, limit=100):
    if user["level"] not in ("global", "organization"):
        return []
    with db.engine.connect() as c:
        return [
            dict(r)
            for r in run(
                c,
                f"""SELECT o.id,o.run,o.subject,o.stamp,o.outcome,o.attempts,o.problem,d.name AS destination
                FROM automation_outbox o LEFT JOIN automation_destinations d ON d.id=o.destination
                WHERE o.tenant=:t ORDER BY o.stamp DESC LIMIT {int(limit)}""",
                t=user["tenant"],
            ).mappings()
        ]


def prune(t=None):
    """Keep 90 days of finished runs and resolved incidents."""
    t = t or now()
    with db.engine.begin() as c:
        run(
            c,
            "DELETE FROM automation_runs WHERE finished IS NOT NULL AND finished<:cut",
            cut=t - 90 * 86400,
        )
        run(
            c,
            "DELETE FROM automation_incidents WHERE state='resolved' AND resolved<:cut",
            cut=t - 90 * 86400,
        )


# ================================================================ worker


async def worker(name=None):
    worker_id = name or f"w-{uuid.uuid4().hex[:12]}"
    last_detect = 0
    last_prune = 0
    while True:
        busy = False
        try:
            t = now()
            if t - last_detect >= TICK:
                last_detect = t
                await asyncio.to_thread(schedules, t)
                await asyncio.to_thread(detect, t)
            if t - last_prune >= 3600:
                last_prune = t
                await asyncio.to_thread(prune, t)
            claimed = await asyncio.to_thread(claim, worker_id)
            if claimed:
                busy = True
                await asyncio.to_thread(execute, claimed["id"], worker=worker_id)
            if await deliver():
                busy = True
        except Exception as exc:  # noqa: BLE001 - the next turn retries
            events.emit(
                "alert.automation.worker.failed",
                "Automation engine turn failed",
                error=type(exc).__name__,
            )
        if not busy:
            await asyncio.sleep(3)
