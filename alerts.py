"""Tenant and site scoped transition alerts with an at-least-once outbox."""

import asyncio
import json
import os
import smtplib
import ssl
import time
import uuid
from email.message import EmailMessage
from typing import Literal

import httpx
from fastapi import HTTPException
from pydantic import BaseModel, Field

import db
import events
import ipam
import mail as organization_mail
from connectors import OFFLINE_SECONDS, certificate_state
from db import now, run
from tenancy import audit, changes, require_admin, scope


class Rule(BaseModel):
    site: str
    kind: Literal[
        "device",
        "port",
        "connector",
        "config",
        "backup",
        "compliance",
        "scope",
        "address",
    ]
    channels: set[Literal["email", "webhook", "teams"]] = Field(max_length=3)


def save(user, data):
    require_admin(user)
    with db.engine.begin() as c:
        if not run(
            c,
            "SELECT 1 FROM sites WHERE tenant=:tenant AND name=:s AND (:scope='' OR name=:scope)",
            s=data.site,
            **scope(user),
        ).first():
            raise HTTPException(404, "Site unavailable")
        key = {"t": user["tenant"], "s": data.site, "k": data.kind}
        old = run(
            c,
            "SELECT channels FROM alert_rules WHERE tenant=:t AND site=:s AND kind=:k",
            **key,
        ).scalar()
        run(
            c,
            """INSERT INTO alert_rules VALUES(:t,:s,:k,:channels,'{}',0)
        ON CONFLICT(tenant,site,kind) DO UPDATE SET channels=:channels,due=0""",
            channels=json.dumps(sorted(data.channels)),
            **key,
        )
        for channel in {"email", "webhook", "teams"} - data.channels:
            run(
                c,
                "UPDATE alert_events SET outcome='cancelled' WHERE tenant=:t AND site=:s AND kind=:k AND channel=:ch AND outcome='queued'",
                ch=channel,
                **key,
            )
        audit(
            c,
            user,
            "Alert rule",
            data.kind,
            data.site,
            detail=changes(
                {"channels": json.loads(old) if old else []},
                {"channels": sorted(data.channels)},
            ),
        )
    return {"saved": True}


def dashboard(user):
    require_admin(user)
    with db.engine.connect() as c:
        rules = run(
            c,
            "SELECT site,kind,channels FROM alert_rules WHERE tenant=:tenant AND (:scope='' OR site=:scope)",
            **scope(user),
        )
        events = run(
            c,
            "SELECT site,kind,stamp,message,channel,outcome,attempts FROM alert_events WHERE tenant=:tenant AND (:scope='' OR site=:scope) ORDER BY stamp DESC LIMIT 100",
            **scope(user),
        )
        return {
            "rules": [dict(r._mapping, channels=json.loads(r.channels)) for r in rules],
            "events": [dict(e._mapping) for e in events],
        }


def emit(c, t, s, k, channels, message):
    for channel in channels:
        run(
            c,
            "INSERT INTO alert_events VALUES(:i,:t,:s,:k,:n,:m,:ch,'queued',0,0)",
            i=uuid.uuid4().hex,
            t=t,
            s=s,
            k=k,
            n=now(),
            m=message,
            ch=channel,
        )


def _device_event(c, device, kind, words):
    """One message for a rule fed by the backups instead of evaluate()."""
    row = run(
        c,
        """SELECT r.tenant,r.site,r.channels,d.name FROM devices d JOIN alert_rules r
    ON d.tenant=r.tenant AND d.site=r.site WHERE d.id=:i AND r.kind=:k""",
        i=device,
        k=kind,
    ).first()
    if row:
        emit(
            c,
            row.tenant,
            row.site,
            kind,
            json.loads(row.channels),
            f"{row.name} · {words}",
        )


def config_changed(c, device, added=None, removed=None):
    lines = ""
    if added or removed:
        lines = f" ({added or 0} lines added, {removed or 0} removed)"
    _device_event(c, device, "config", "configuration changed" + lines)


def backup(c, device, words):
    """Backups of a device keep failing, or work again (backups.py)."""
    _device_event(c, device, "backup", words)


def drift(c, device, words):
    """A configuration change broke a baseline, or fixed it (compliance.py)."""
    _device_event(c, device, "compliance", words)


def evaluate():
    with db.engine.begin() as c:
        stamp = now()
        due = run(
            c,
            """UPDATE alert_rules SET due=:n WHERE due<=:t AND kind NOT IN ('config','backup','compliance') AND channels<>'[]'
        RETURNING tenant,site,kind,channels,snapshot""",
            t=stamp,
            n=stamp + 15,
        ).all()
        for t, s, k, channels, snapshot in due:
            old = json.loads(snapshot)
            state: dict[str, bool] = {}

            def visit(
                key,
                label,
                down,
                *,
                kind=k,
                tenant=t,
                site=s,
                previous=old,
                current=state,
                destinations=channels,
                words=(" · down", " · recovered"),
            ):
                current[key] = down
                if previous.get(key, False) != down and (
                    key in previous or kind != "port"
                ):
                    emit(
                        c,
                        tenant,
                        site,
                        kind,
                        json.loads(destinations),
                        label + (words[0] if down else words[1]),
                    )

            if k == "connector":
                for r in run(
                    c,
                    "SELECT id,name,last_seen,session_id,certificate_expires FROM site_connectors WHERE tenant=:t AND site=:s AND revoked IS NULL AND last_seen IS NOT NULL",
                    t=t,
                    s=s,
                ):
                    visit(
                        r.id,
                        r.name,
                        not r.session_id or r.last_seen <= stamp - OFFLINE_SECONDS,
                    )
                    cert = certificate_state(r.certificate_expires, stamp)
                    if cert:
                        # A renewed certificate pairs as a new connector, so
                        # "recovered" here only follows a clock or data fix.
                        visit(
                            r.id + "/certificate",
                            r.name + " · client certificate",
                            cert != "valid",
                            words=(
                                " · expires "
                                + time.strftime(
                                    "%Y-%m-%d", time.gmtime(r.certificate_expires)
                                )
                                if cert != "valid"
                                else "",
                                " · valid",
                            ),
                        )
                        visit(
                            r.id + "/certificate-expired",
                            r.name + " · client certificate",
                            cert == "expired",
                            words=(
                                " · expired, the connector cannot reconnect",
                                " · valid",
                            ),
                        )
            elif k in ("scope", "address"):
                found = (
                    ipam.scope_alerts(c, t, s, old)
                    if k == "scope"
                    else ipam.conflict_alerts(c, t, s)
                )
                for key, label, down, words in found:
                    visit(key, label, down, words=words)
            else:
                for r in run(
                    c,
                    "SELECT id,name,due,latest FROM devices WHERE tenant=:t AND site=:s",
                    t=t,
                    s=s,
                ):
                    d = json.loads(r.latest or "{}")
                    if not d:
                        continue
                    down = d.get("status") == "error" or bool(
                        r.due and stamp > r.due + 60
                    )
                    if k == "device":
                        visit(r.id, r.name, down)
                    elif down or not d.get("ports"):
                        state.update(
                            {
                                key: v
                                for key, v in old.items()
                                if key.startswith(r.id + "/")
                            }
                        )
                    else:
                        for p in d["ports"]:
                            if p.get("state") in (
                                "up",
                                "connected",
                                "notconnect",
                                "notconnected",
                                "down",
                                "err-disabled",
                                "error",
                            ):
                                visit(
                                    r.id + "/" + p["port"],
                                    r.name + " · " + p["port"],
                                    p["state"] not in ("up", "connected"),
                                )
            run(
                c,
                "UPDATE alert_rules SET snapshot=:v WHERE tenant=:t AND site=:s AND kind=:k",
                v=json.dumps(state),
                t=t,
                s=s,
                k=k,
            )


def _route(row):
    """The worker's legacy destination for a channel (STRATUM_ALERT_ROUTES)."""
    try:
        return json.loads(os.getenv("STRATUM_ALERT_ROUTES", "{}"))[row.tenant][
            row.site
        ][row.channel]
    except (KeyError, TypeError, ValueError):
        if row.channel == "email":
            raise organization_mail.MailError(
                "No mailbox is set up (Alerts › Email delivery)"
            ) from None
        raise


def mail(settings, message):
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = (
        settings["from"],
        settings["to"],
        "Stratum network alert",
    )
    msg.set_content(message)
    with smtplib.SMTP(
        settings["host"], int(settings.get("port", 587)), timeout=8
    ) as smtp:
        smtp.starttls(context=ssl.create_default_context())
        if settings.get("user"):
            smtp.login(settings["user"], settings["password"])
        smtp.send_message(msg)


async def dispatch(transport=None):
    with db.engine.begin() as c:
        row = run(
            c,
            """UPDATE alert_events SET attempts=attempts+1,due=:lease WHERE id=(
        SELECT id FROM alert_events WHERE outcome='queued' AND due<=:n ORDER BY stamp LIMIT 1)
        AND outcome='queued' AND due<=:n RETURNING *""",
            n=now(),
            lease=now() + 90,
        ).first()
    if not row:
        return False
    outcome = "sent"
    try:
        message = f"Stratum · {row.site} · {row.kind} · {row.message}"
        # Email goes through the organization's mailbox (mail.py, Google Workspace
        # or Microsoft 365 over OAuth); the worker's SMTP route is the fallback.
        if row.channel == "email" and await asyncio.to_thread(
            organization_mail.deliver,
            row.tenant,
            row.site,
            f"Stratum alert · {row.site} · {row.message}"[:200],
            message,
        ):
            pass
        elif row.channel == "email":
            await asyncio.to_thread(mail, _route(row), message)
        else:
            destination = _route(row)
            url = httpx.URL(destination)
            if url.scheme != "https" or not url.host or url.userinfo:
                raise ValueError()
            payload = {"id": row.id, "text": message, "stamp": row.stamp}
            if row.channel == "teams":
                payload = {
                    "type": "message",
                    "attachments": [
                        {
                            "contentType": "application/vnd.microsoft.card.adaptive",
                            "content": {
                                "type": "AdaptiveCard",
                                "version": "1.2",
                                "body": [
                                    {"type": "TextBlock", "text": message, "wrap": True}
                                ],
                            },
                        }
                    ],
                }
            # Avoid the client's INFO request log, which contains the webhook URL.
            async with transport or httpx.AsyncHTTPTransport(trust_env=False) as sender:
                request = httpx.Request("POST", url, json=payload)
                async with asyncio.timeout(10):
                    response = await sender.handle_async_request(request)
                    await response.aclose()
                    if not response.is_success:
                        raise ValueError()
    except Exception as exc:  # noqa: BLE001 - never log URLs, tokens or SMTP diagnostics
        outcome = "failed" if row.attempts >= 5 else "queued"
        events.emit(
            "alert.failed",
            "Alert delivery failed"
            + (", giving up" if outcome == "failed" else ", will retry"),
            channel=row.channel,
            kind=row.kind,
            site=row.site,
            tenant=row.tenant,
            attempt=row.attempts,
            # MailError text is written for administrators and holds no secrets.
            error=str(exc)[:160]
            if isinstance(exc, organization_mail.MailError)
            else type(exc).__name__,
        )
    else:
        events.emit(
            "alert.delivered",
            channel=row.channel,
            kind=row.kind,
            site=row.site,
            tenant=row.tenant,
        )
    with db.engine.begin() as c:
        run(
            c,
            "UPDATE alert_events SET outcome=:o,due=:n WHERE id=:i AND attempts=:a AND outcome='queued'",
            o=outcome,
            n=now() + 30 * 2 ** min(row.attempts, 6),
            i=row.id,
            a=row.attempts,
        )
    return True


async def worker():
    checked = 0.0
    while True:
        try:
            await asyncio.to_thread(evaluate)
            if time.time() - checked > 3600:
                checked = time.time()
                await asyncio.to_thread(organization_mail.keep_alive)
            if await dispatch():
                continue
        except Exception as exc:  # noqa: BLE001
            events.emit(
                "alert.evaluation.failed",
                "Alert evaluation unavailable",
                error=type(exc).__name__,
            )
        await asyncio.sleep(5)
