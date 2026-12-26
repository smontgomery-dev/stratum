"""Read-only API v1 for other applications (docs/read-api.md).

- **Tokens**: a platform administrator creates one in Settings › API access,
  limited to one organization or one site. The token is shown once; only its
  SHA-256 hash is stored. It authenticates ``GET /api/v1/...`` with
  ``Authorization: Bearer <token>`` and nothing else, so it can never change
  anything, and it does not use the sign-in rate limit or a session.
- **Summary**: one row per device with the status, staleness and counts the
  console computes, so other applications agree with Stratum on "stale".
- **Webhooks**: when a device in a webhook's scope goes online → error,
  error → online or becomes stale (and back), Stratum POSTs a small JSON body,
  signed with HMAC-SHA256, through an at-least-once outbox like alerts.py.

Everything under /api/v1 is a contract: fields may be added, but none are
removed or renamed without moving to /api/v2. docs/api-v1.openapi.json holds the
published schema and test_read_api.py fails when the routes drift from it.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import secrets
import uuid
from typing import Literal

import httpx
from fastapi import HTTPException
from pydantic import BaseModel, Field

import db
import events
import offline
import platforms
import security
from db import now, run
from tenancy import log

PREFIX = "stm_"
# A device is stale when its next poll is this many seconds overdue (app.js status()).
STALE_GRACE = 60
USED_EVERY = 60
EXPIRY_DAYS = (0, 7, 30, 90, 180, 365)
UP = frozenset({"up", "connected"})
# Administratively shut down. err-disabled is a fault and counts as down.
DISABLED = frozenset(
    {"disabled", "admin-down", "admin down", "administratively down", "shutdown"}
)
ATTEMPTS = 6


def digest(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()


# ---------------------------------------------------------------- tokens


class NewToken(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    organization: str = Field(min_length=1, max_length=64)
    site: str | None = Field(default=None, max_length=120)
    days: int = Field(default=90)


class NewWebhook(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    url: str = Field(min_length=8, max_length=500)
    organization: str = Field(min_length=1, max_length=64)
    site: str | None = Field(default=None, max_length=120)


def _target(c, organization, site):
    if not run(c, "SELECT 1 FROM organizations WHERE id=:t", t=organization).first():
        raise HTTPException(404, "Organization unavailable")
    if (
        site
        and not run(
            c, "SELECT 1 FROM sites WHERE tenant=:t AND name=:s", t=organization, s=site
        ).first()
    ):
        raise HTTPException(404, "Site unavailable")
    return organization, site or None


def create_token(c, user, data: NewToken):
    if data.days not in EXPIRY_DAYS:
        raise HTTPException(422, "Choose an expiry from the list")
    tenant, site = _target(c, data.organization, data.site)
    raw = PREFIX + secrets.token_urlsafe(32)
    t = now()
    row = {
        "id": uuid.uuid4().hex,
        "name": data.name.strip(),
        "hash": digest(raw),
        "hint": raw[-4:],
        "tenant": tenant,
        "site": site,
        "creator": user["name"],
        "created": t,
        "expires": t + data.days * 86400 if data.days else None,
    }
    run(
        c,
        """INSERT INTO api_tokens(id,name,hash,hint,tenant,site,creator,created,expires)
        VALUES(:id,:name,:hash,:hint,:tenant,:site,:creator,:created,:expires)""",
        **row,
    )
    log(c, user["name"], "API token created", row["name"], tenant, site)
    return {"token": raw, **describe_token(row, t)}


def describe_token(row, t=None):
    t = t or now()
    state = (
        "revoked"
        if row.get("revoked")
        else "expired"
        if row.get("expires") and row["expires"] <= t
        else "active"
    )
    return {
        "id": row["id"],
        "name": row["name"],
        "hint": "…" + row["hint"],
        "organization": row["tenant"],
        "site": row["site"],
        "creator": row["creator"],
        "created": row["created"],
        "expires": row["expires"],
        "used": row.get("used"),
        "revoked": row.get("revoked"),
        "state": state,
    }


def revoke_token(c, user, token_id):
    row = (
        run(c, "SELECT name,tenant,site FROM api_tokens WHERE id=:i", i=token_id)
        .mappings()
        .first()
    )
    if not row:
        raise HTTPException(404, "Token unavailable")
    run(
        c,
        "UPDATE api_tokens SET revoked=:t WHERE id=:i AND revoked IS NULL",
        t=now(),
        i=token_id,
    )
    log(c, user["name"], "API token revoked", row["name"], row["tenant"], row["site"])


def authenticate(raw: str):
    """The read scope for a bearer token, or None. Never raises on bad input."""
    if not raw.startswith(PREFIX) or len(raw) > 100:
        return None
    t = now()
    with db.engine.begin() as c:
        row = (
            run(
                c,
                # A suspended, archived or draft organization reads nothing.
                """SELECT k.id,k.name,k.tenant,k.site,k.expires,k.used FROM api_tokens k
                JOIN organizations o ON o.id=k.tenant AND o.status='active'
                WHERE k.hash=:h AND k.revoked IS NULL
                AND (k.expires IS NULL OR k.expires>:t)""",
                h=digest(raw),
                t=t,
            )
            .mappings()
            .first()
        )
        if row and (not row["used"] or row["used"] < t - USED_EVERY):
            run(c, "UPDATE api_tokens SET used=:t WHERE id=:i", t=t, i=row["id"])
    if not row:
        return None
    return {
        "name": "token:" + row["name"],
        "token": row["id"],
        "token_name": row["name"],
        "expires": row["expires"],
        "role": "viewer",
        "platform_admin": False,
        "tenant": row["tenant"],
        "scope": row["site"] or "",
        "access": "read",
        "privilege": "read",
        "monitor_only": False,
        "sites": None,
    }


# ---------------------------------------------------------------- v1 schema
# Response models document the contract in /api/v1/openapi.json. Add fields
# freely; renaming or removing one needs /api/v2.

Status = Literal["online", "partial", "error", "pending", "ignored"]


class PortCounts(BaseModel):
    total: int
    up: int = Field(description="Link up (up or connected).")
    down: int = Field(description="No link, or a fault such as err-disabled.")
    disabled: int = Field(description="Administratively shut down.")


class AccessPoints(BaseModel):
    joined: int | None
    total: int | None


class DeviceSummary(BaseModel):
    id: str
    name: str
    site: str
    platform: str
    role: Literal["switch", "controller"]
    status: Status = Field(
        description="Result of the last poll. pending: not polled yet. "
        "ignored: marked offline in Stratum, not polled."
    )
    stale: bool = Field(
        description="True when the next poll is more than 60 seconds overdue; "
        "the other fields are then the last reported values."
    )
    reason: str | None = Field(description="Why the last poll failed or was partial.")
    last_poll: int | None = Field(description="Unix time of the last poll attempt.")
    last_ok: int | None = Field(description="Unix time of the last successful poll.")
    next_poll: int | None = Field(description="Unix time the next poll is due.")
    release: str | None
    model: str | None
    serial: str | None
    uptime_seconds: int | None = Field(
        description="Uptime as of last_poll. null when the platform does not report it."
    )
    booted_at: int | None = Field(description="last_poll minus uptime_seconds.")
    ports: PortCounts | None = Field(description="null for controllers.")
    access_points: AccessPoints | None = Field(description="Controllers only.")
    clients: int | None = Field(description="Wireless clients. Controllers only.")


class Totals(BaseModel):
    devices: int
    online: int
    partial: int
    error: int
    pending: int
    stale: int


class Summary(BaseModel):
    generated: int
    organization: str
    site: str | None
    stale_after_seconds: int
    totals: Totals
    devices: list[DeviceSummary]


class Interface(BaseModel):
    port: str
    state: str
    speed: str | None
    description: str | None
    vlan: str | int | None


class DeviceDetail(DeviceSummary):
    interfaces: list[Interface]


class SiteSummary(BaseModel):
    name: str
    location: str | None
    tags: str | None
    totals: Totals


class Sites(BaseModel):
    organization: str
    sites: list[SiteSummary]


class Caller(BaseModel):
    kind: Literal["token", "session"]
    name: str
    organization: str
    site: str | None
    expires: int | None


# ---------------------------------------------------------------- summary


def _latest(value):
    try:
        data = json.loads(value or "{}")
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def _number(value):
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def describe_device(row, t):
    """One device as /api/v1 reports it. Mirrors status() in app.js."""
    latest = _latest(row["latest"])
    stamp = _number(latest.get("stamp"))
    status = latest.get("status")
    if status != offline.STATUS and not (
        stamp and status in ("online", "partial", "error")
    ):
        status = "pending"
    stale = bool(stamp and row["due"] and t > row["due"] + STALE_GRACE)
    last_ok = _number(latest.get("last_ok"))
    if last_ok is None and status in ("online", "partial"):
        last_ok = stamp
    uptime = _number(latest.get("uptime_seconds"))
    ports = latest.get("ports") if isinstance(latest.get("ports"), list) else None
    counts = None
    if ports is not None:
        counts = {"total": len(ports), "up": 0, "down": 0, "disabled": 0}
        for p in ports:
            state = str((p or {}).get("state") or "").lower()
            key = "up" if state in UP else "disabled" if state in DISABLED else "down"
            counts[key] += 1
    controller = platforms.is_controller(row["platform"])
    aps = latest.get("access_points")
    return {
        "id": row["id"],
        "name": row["name"],
        "site": row["site"],
        "platform": row["platform"],
        "role": "controller" if controller else "switch",
        "status": status,
        "stale": stale,
        "reason": (str(latest.get("reason"))[:200] or None)
        if status in ("error", "partial") and latest.get("reason")
        else None,
        "last_poll": stamp,
        "last_ok": last_ok,
        "next_poll": row["due"] or None,
        "release": latest.get("release") or None,
        "model": latest.get("model") or None,
        "serial": latest.get("serial") or None,
        "uptime_seconds": uptime,
        "booted_at": stamp - uptime if stamp and uptime is not None else None,
        "ports": counts,
        "access_points": {
            "joined": _number(latest.get("joined_aps")),
            "total": len(aps) if isinstance(aps, list) else None,
        }
        if controller
        else None,
        "clients": _number(latest.get("clients")) if controller else None,
    }


def devices(c, tenant, scope, site=None):
    rows = (
        run(
            c,
            """SELECT id,name,site,platform,due,latest FROM devices
            WHERE tenant=:tenant AND (:scope='' OR site=:scope) AND (:site='' OR site=:site)
            ORDER BY site,name,id""",
            tenant=tenant,
            scope=scope,
            site=site or "",
        )
        .mappings()
        .all()
    )
    t = now()
    return t, [describe_device(r, t) for r in rows]


def totals(items):
    out = {
        "devices": len(items),
        "online": 0,
        "partial": 0,
        "error": 0,
        "pending": 0,
        "ignored": 0,
        "stale": 0,
    }
    for d in items:
        out[d["status"]] += 1
        out["stale"] += d["stale"]
    return out


def state_of(d):
    """The webhook state of a summary row: stale, error, online or None (pending)."""
    if d["stale"]:
        return "stale"
    if d["status"] == "error":
        return "error"
    if d["status"] in ("online", "partial"):
        return "online"
    return None


# ---------------------------------------------------------------- webhooks


def check_url(value: str) -> str:
    try:
        url = httpx.URL(value.strip())
    except (httpx.InvalidURL, ValueError, TypeError):
        raise HTTPException(422, "Enter a full http:// or https:// address") from None
    if url.scheme not in ("http", "https") or not url.host or url.userinfo:
        raise HTTPException(
            422, "Enter a full http:// or https:// address without a user name"
        )
    if security.internal_target(url.host):
        raise HTTPException(
            422,
            "Webhooks cannot go to loopback, link-local or metadata addresses",
        )
    return str(url)


def create_webhook(c, user, data: NewWebhook):
    tenant, site = _target(c, data.organization, data.site)
    url = check_url(data.url)
    secret = "whsec_" + secrets.token_urlsafe(32)
    row = {
        "id": uuid.uuid4().hex,
        "name": data.name.strip(),
        "url": url,
        "secret": db.vault().encrypt(secret.encode()).decode(),
        "tenant": tenant,
        "site": site,
        "creator": user["name"],
        "created": now(),
    }
    run(
        c,
        """INSERT INTO api_webhooks(id,name,url,secret,tenant,site,creator,created)
        VALUES(:id,:name,:url,:secret,:tenant,:site,:creator,:created)""",
        **row,
    )
    log(c, user["name"], "Status webhook added", row["name"], tenant, site)
    return {"secret": secret, **describe_webhook(row)}


def describe_webhook(row):
    return {
        "id": row["id"],
        "name": row["name"],
        "url": row["url"],
        "organization": row["tenant"],
        "site": row["site"],
        "creator": row["creator"],
        "created": row["created"],
        "delivered": row.get("delivered"),
        "failed": row.get("failed"),
        "problem": row.get("problem"),
    }


def delete_webhook(c, user, hook_id):
    row = (
        run(c, "SELECT name,tenant,site FROM api_webhooks WHERE id=:i", i=hook_id)
        .mappings()
        .first()
    )
    if not row:
        raise HTTPException(404, "Webhook unavailable")
    run(c, "DELETE FROM api_webhook_events WHERE hook=:i", i=hook_id)
    run(c, "DELETE FROM api_webhooks WHERE id=:i", i=hook_id)
    log(
        c,
        user["name"],
        "Status webhook removed",
        row["name"],
        row["tenant"],
        row["site"],
    )


def _queue(c, hook, body, t):
    run(
        c,
        """INSERT INTO api_webhook_events(id,hook,stamp,body,outcome,attempts,due)
        VALUES(:i,:h,:t,:b,'queued',0,0)""",
        i=body["id"],
        h=hook,
        t=t,
        b=json.dumps(body, separators=(",", ":")),
    )


def test_webhook(c, user, hook_id):
    row = (
        run(c, "SELECT id,name,tenant,site FROM api_webhooks WHERE id=:i", i=hook_id)
        .mappings()
        .first()
    )
    if not row:
        raise HTTPException(404, "Webhook unavailable")
    t = now()
    _queue(
        c,
        row["id"],
        {
            "id": uuid.uuid4().hex,
            "event": "webhook.test",
            "stamp": t,
            "organization": row["tenant"],
            "site": row["site"],
        },
        t,
    )
    log(c, user["name"], "Status webhook test", row["name"], row["tenant"], row["site"])


def listing(c):
    t = now()
    tokens = (
        run(c, "SELECT * FROM api_tokens ORDER BY revoked IS NOT NULL,created DESC")
        .mappings()
        .all()
    )
    hooks = run(c, "SELECT * FROM api_webhooks ORDER BY created").mappings().all()
    organizations = run(c, "SELECT id,name FROM organizations ORDER BY name").all()
    sites: dict[str, list] = {}
    for tenant, name in run(c, "SELECT tenant,name FROM sites ORDER BY name"):
        sites.setdefault(tenant, []).append(name)
    return {
        "tokens": [describe_token(r, t) for r in tokens],
        "webhooks": [describe_webhook(r) for r in hooks],
        "organizations": [
            {"id": o.id, "name": o.name, "sites": sites.get(o.id, [])}
            for o in organizations
        ],
        "expiry_days": list(EXPIRY_DAYS),
    }


def evaluate():
    """Queue one event per device whose state changed since the last look."""
    with db.engine.begin() as c:
        t = now()
        hooks = (
            run(
                c,
                """UPDATE api_webhooks SET due=:n WHERE due<=:t
                RETURNING id,tenant,site,snapshot""",
                t=t,
                n=t + 15,
            )
            .mappings()
            .all()
        )
        for hook in hooks:
            _, items = devices(c, hook["tenant"], hook["site"] or "")
            before = json.loads(hook["snapshot"]) if hook["snapshot"] else None
            after = {}
            for d in items:
                state = state_of(d)
                old = (before or {}).get(d["id"])
                after[d["id"]] = state or old
                # The first look and newly added devices only set the baseline.
                if state is None or old is None or old == state:
                    continue
                _queue(
                    c,
                    hook["id"],
                    {
                        "id": uuid.uuid4().hex,
                        "event": "device.status_changed",
                        "stamp": t,
                        "organization": hook["tenant"],
                        "from": old,
                        "to": state,
                        "device": d,
                    },
                    t,
                )
            run(
                c,
                "UPDATE api_webhooks SET snapshot=:s WHERE id=:i",
                s=json.dumps({k: v for k, v in after.items() if v}),
                i=hook["id"],
            )


def sign(secret: str, stamp: int, body: bytes) -> str:
    mac = hmac.new(secret.encode(), str(stamp).encode() + b"." + body, "sha256")
    return "sha256=" + mac.hexdigest()


async def dispatch(transport=None):
    t = now()
    with db.engine.begin() as c:
        row = (
            run(
                c,
                """UPDATE api_webhook_events SET attempts=attempts+1,due=:lease WHERE id=(
                SELECT id FROM api_webhook_events WHERE outcome='queued' AND due<=:t
                ORDER BY stamp,id LIMIT 1) AND outcome='queued' AND due<=:t
                RETURNING id,hook,body,attempts""",
                t=t,
                lease=t + 90,
            )
            .mappings()
            .first()
        )
        hook = (
            run(c, "SELECT url,secret FROM api_webhooks WHERE id=:i", i=row["hook"])
            .mappings()
            .first()
            if row
            else None
        )
    if not row:
        return False
    outcome, problem = "sent", None
    try:
        if not hook:
            raise LookupError()
        secret = db.vault().decrypt(hook["secret"].encode()).decode()
        body = row["body"].encode()
        stamp = now()
        headers = {
            "content-type": "application/json",
            "user-agent": "Stratum-Webhook/1",
            "x-stratum-event": json.loads(body)["event"],
            "x-stratum-delivery": row["id"],
            "x-stratum-timestamp": str(stamp),
            "x-stratum-signature": sign(secret, stamp, body),
        }
        # Never log the URL: it can carry a token in its path or query.
        if transport is None and await asyncio.to_thread(
            security.internal_target, httpx.URL(hook["url"]).host
        ):
            problem = "Address refused"
            raise ValueError(problem)
        async with transport or httpx.AsyncHTTPTransport(trust_env=False) as sender:
            request = httpx.Request("POST", hook["url"], content=body, headers=headers)
            async with asyncio.timeout(10):
                response = await sender.handle_async_request(request)
                await response.aclose()
        if not 200 <= response.status_code < 300:
            problem = f"HTTP {response.status_code}"
            raise ValueError(problem)
    except Exception as exc:  # noqa: BLE001 - never log URLs or secrets
        outcome = "failed" if row["attempts"] >= ATTEMPTS or not hook else "queued"
        problem = problem or {
            "ConnectError": "Could not connect",
            "ConnectTimeout": "Timed out connecting",
            "TimeoutError": "No answer within 10 seconds",
            "ReadTimeout": "No answer within 10 seconds",
        }.get(type(exc).__name__, type(exc).__name__)
        events.emit(
            "alert.webhook.failed",
            "Status webhook delivery failed"
            + (", giving up" if outcome == "failed" else ", will retry"),
            webhook=row["hook"],
            attempt=row["attempts"],
            error=problem,
        )
    else:
        events.emit("alert.webhook.delivered", webhook=row["hook"])
    with db.engine.begin() as c:
        run(
            c,
            """UPDATE api_webhook_events SET outcome=:o,due=:n
            WHERE id=:i AND attempts=:a AND outcome='queued'""",
            o=outcome,
            n=now() + 30 * 2 ** min(row["attempts"], 6),
            i=row["id"],
            a=row["attempts"],
        )
        if outcome == "sent":
            run(
                c,
                "UPDATE api_webhooks SET delivered=:t,problem=NULL WHERE id=:i",
                t=now(),
                i=row["hook"],
            )
        elif hook:
            run(
                c,
                "UPDATE api_webhooks SET failed=:t,problem=:p WHERE id=:i",
                t=now(),
                p=problem,
                i=row["hook"],
            )
        # Keep a week of delivered and abandoned events.
        run(
            c,
            "DELETE FROM api_webhook_events WHERE outcome<>'queued' AND stamp<:cut",
            cut=now() - 7 * 86400,
        )
    return True


async def worker():
    while True:
        try:
            await asyncio.to_thread(evaluate)
            if await dispatch():
                continue
        except Exception as exc:  # noqa: BLE001
            events.emit("alert.webhook.unavailable", error=type(exc).__name__)
        await asyncio.sleep(5)
