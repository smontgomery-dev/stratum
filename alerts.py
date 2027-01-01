"""Tenant and site scoped transition alerts with an at-least-once outbox."""

import asyncio
import json
import os
import smtplib
import ssl
import time
import uuid
from email.message import EmailMessage
from typing import Annotated, Literal

import httpx
from fastapi import HTTPException
from pydantic import BaseModel, Field

import alert_channels
import assets
import auto_quarantine
import behavior
import box_security
import call_quality
import capacity
import connector_health
import db
import decoys
import dns_blocking
import dns_lookups
import events
import incidents
import intrusion
import ipam
import lan_threats
import lookalikes
import mail as organization_mail
import maintenance
import quarantine
import radius_auth
import site_scans
import synthetics
from connectors import OFFLINE_SECONDS, certificate_state
from db import now, run
from tenancy import audit, changes, require_admin, scope

# A device has to be down this long, without a break, before its alert is sent. One poll
# that gets no answer marks a device down until the next one, about two minutes later.
DEVICE_DOWN_SECONDS = 300
# Nobody looked for this long (an upgrade, a restart): what was seen before is too old
# to count, and the devices are polled again first.
LOOK_GAP = 120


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
        "agent",
        "lan",
        "synthetic",
        "lifecycle",
        "authentication",
        "quarantine",
        "threat",
        "intrusion",
        "exposure",
        "newcomer",
        "decoy",
        "capacity",
        "dns",
        "incident",
        "box",
        "calls",
        "behavior",
        "lookalike",
    ]
    # "email", "push" (the phone app, mobile.py), "webhook" and "teams" (set up on the
    # worker), or "ch:<id>" for a channel
    # added on the Alerts page (alert_channels.py).
    channels: set[Annotated[str, Field(max_length=80)]] = Field(max_length=20)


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
        for channel in data.channels:
            if not alert_channels.usable(c, user["tenant"], data.site, channel):
                raise HTTPException(422, "Choose an alert channel this site can use")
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
        for channel in set(json.loads(old or "[]")) - data.channels:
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
                {"channels": alert_channels.names(c, user, json.loads(old or "[]"))},
                {"channels": alert_channels.names(c, user, data.channels)},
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
            "SELECT site,kind,stamp,message,channel,outcome,attempts,problem FROM alert_events WHERE tenant=:tenant AND (:scope='' OR site=:scope) ORDER BY stamp DESC LIMIT 100",
            **scope(user),
        )
        return {
            "rules": [dict(r._mapping, channels=json.loads(r.channels)) for r in rules],
            "events": [dict(e._mapping) for e in events],
            "channels": alert_channels.listing(c, user),
            "maintenance": maintenance.listing(c, user),
            "settle": maintenance.settle(),
        }


def emit(c, t, s, k, channels, message, *, ref=None, state="info", due=0):
    """Queue one message per channel. ``ref`` names what it is about, the same for the
    outage (``state`` down) and its recovery (up), so PagerDuty can resolve it."""
    for channel in channels:
        _record(c, t, s, k, message, channel, "queued", ref, state, due)


def _record(c, t, s, k, message, channel, outcome, ref, state, due=0):
    run(
        c,
        """INSERT INTO alert_events(id,tenant,site,kind,stamp,message,channel,outcome,attempts,due,ref,state)
        VALUES(:i,:t,:s,:k,:n,:m,:ch,:o,0,:due,:ref,:st)""",
        i=uuid.uuid4().hex,
        t=t,
        s=s,
        k=k,
        n=now(),
        m=message,
        ch=channel,
        o=outcome,
        due=due,
        ref=ref,
        st=state,
    )


def _muted(c, t, s, k, message, ref, state):
    """Note in the delivery history what a maintenance window kept quiet."""
    _record(c, t, s, k, message, "", "muted", ref, state)


def _device_rule(c, device, kind):
    """The rule for one device, and when its alerts resume (0: not muted)."""
    row = run(
        c,
        """SELECT r.tenant,r.site,r.channels,d.name FROM devices d JOIN alert_rules r
    ON d.tenant=r.tenant AND d.site=r.site WHERE d.id=:i AND r.kind=:k AND r.channels<>'[]'""",
        i=device,
        k=kind,
    ).first()
    if not row:
        return None, 0
    sites, devices = maintenance.coverage(c, row.tenant)
    return row, max(sites.get(row.site, 0), devices.get(device, 0))


def config_changed(c, device, added=None, removed=None):
    row, quiet = _device_rule(c, device, "config")
    if not row:
        return
    lines = ""
    if added or removed:
        lines = f" ({added or 0} lines added, {removed or 0} removed)"
    message = f"{row.name} · configuration changed{lines}"
    if quiet:
        # Changes are what a window is for; it is recorded and not sent later.
        _muted(c, row.tenant, row.site, "config", message, None, "info")
    else:
        emit(c, row.tenant, row.site, "config", json.loads(row.channels), message)


def backup(c, device, words, *, failing):
    """Backups of a device keep failing, or work again (backups.py). Returns False when
    a maintenance window mutes it, so that a failure is raised again afterwards."""
    row, quiet = _device_rule(c, device, "backup")
    if not row:
        return True
    if quiet and failing:
        return False
    # Someone was told about the failure, so the recovery follows after the window.
    emit(
        c,
        row.tenant,
        row.site,
        "backup",
        json.loads(row.channels),
        f"{row.name} · {words}",
        ref=f"backup/{device}",
        state="down" if failing else "up",
        due=quiet,
    )
    return True


def service_account(c, device, words, *, failing):
    """Stratum cannot change the password of its own account on a device, or can again
    (service_accounts.py). Returns False when a maintenance window mutes it."""
    row, quiet = _device_rule(c, device, "device")
    if not row:
        return True
    if quiet and failing:
        return False
    emit(
        c,
        row.tenant,
        row.site,
        "device",
        json.loads(row.channels),
        f"{row.name} · {words}",
        ref=f"service/{device}",
        state="down" if failing else "up",
        due=quiet,
    )
    return True


def drift(c, device, words, *, failing):
    """A configuration change broke a baseline, or fixed it (compliance.py). In a
    maintenance window the message waits; drift fixed before the end is never sent."""
    row, quiet = _device_rule(c, device, "compliance")
    if not row:
        return
    ref = f"compliance/{device}"
    message = f"{row.name} · {words}"
    if (
        not failing
        and run(
            c,
            """UPDATE alert_events SET outcome='muted' WHERE tenant=:t AND kind='compliance'
            AND ref=:r AND state='down' AND outcome='queued' AND attempts=0 AND due>:n""",
            t=row.tenant,
            r=ref,
            n=now(),
        ).rowcount
    ):
        _muted(c, row.tenant, row.site, "compliance", message, ref, "up")
        return
    emit(
        c,
        row.tenant,
        row.site,
        "compliance",
        json.loads(row.channels),
        message,
        ref=ref,
        state="down" if failing else "up",
        due=quiet,
    )


def _down_long_enough(device, down, old, state, stamp):
    """Whether to treat a device as down for its alert: only after DEVICE_DOWN_SECONDS.

    "~~<device>" in the snapshot is when it was first seen down, until it is alerted on
    or answers again, and "~~" is when the rule was last looked at.
    """
    if not down:
        return False
    if old.get("~" + device, old.get(device)):
        return True  # already told
    since = old.get("~~" + device, stamp)
    if stamp - old.get("~~", stamp) > LOOK_GAP:
        since = stamp
    if stamp - since >= DEVICE_DOWN_SECONDS:
        return True
    state["~~" + device] = since
    return False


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
        covered: dict[str, tuple] = {}
        for t, s, k, channels, snapshot in due:
            old = json.loads(snapshot)
            state: dict[str, bool | int] = {}
            if t not in covered:
                covered[t] = maintenance.coverage(c, t, stamp)
            sites, devices = covered[t]
            if k == "lifecycle":
                # Dates, not outages: nothing recovers, and on-call is not paged. In a
                # maintenance window they wait for the next look after it.
                if s not in sites:
                    messages, state = assets.alerts(c, t, s, old)
                    for message in messages:
                        emit(c, t, s, k, json.loads(channels), message)
                    run(
                        c,
                        """UPDATE alert_rules SET snapshot=:v,due=:n
                        WHERE tenant=:t AND site=:s AND kind=:k""",
                        v=json.dumps(state),
                        n=stamp + assets.EVERY,
                        t=t,
                        s=s,
                        k=k,
                    )
                continue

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
                quiet=s in sites,
            ):
                message = label + (words[0] if down else words[1])
                ref, now_is = f"{kind}/{key}", "down" if down else "up"
                if quiet:
                    # In a maintenance window: keep the state last alerted on, so it is
                    # compared again afterwards. "~" remembers what was already noted.
                    last = previous.get("~" + key, previous.get(key))
                    if key in previous:
                        current[key] = previous[key]
                    current["~" + key] = down
                    if last != down and (last is not None or down and kind != "port"):
                        _muted(c, tenant, site, kind, message, ref, now_is)
                    return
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
                        message,
                        ref=ref,
                        state=now_is,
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
                                " · expired, the Stratum Relay cannot reconnect",
                                " · valid",
                            ),
                        )
                for key, label, down, words in connector_health.alerts(c, t, s, old):
                    visit(key, label, down, words=words)
            elif k in (
                "scope",
                "address",
                "agent",
                "lan",
                "synthetic",
                "authentication",
                "quarantine",
                "threat",
                "intrusion",
                "exposure",
                "newcomer",
                "decoy",
                "capacity",
                "dns",
                "incident",
                "box",
                "calls",
                "behavior",
                "lookalike",
            ):
                if k == "synthetic":
                    found = synthetics.alerts(c, t, s, old)
                elif k == "authentication":
                    found = radius_auth.alerts(c, t, s, old)
                elif k == "scope":
                    found = ipam.scope_alerts(c, t, s, old)
                elif k == "lan":
                    found = lan_threats.alerts(c, t, s)
                elif k == "quarantine":
                    found = quarantine.alerts(c, t, s)
                elif k == "threat":
                    found = auto_quarantine.alerts(c, t, s, old)
                elif k == "intrusion":
                    found = intrusion.alerts(c, t, s, old)
                elif k == "dns":
                    # Two sources for one rule: each closes only its own alerts.
                    mine = {k: v for k, v in (old or {}).items() if dns_blocking.ours(k)}  # fmt: skip
                    rest = {k: v for k, v in (old or {}).items() if k not in mine}
                    found = [
                        *dns_lookups.alerts(c, t, s, rest),
                        *dns_blocking.alerts(c, t, s, mine),
                    ]
                elif k == "exposure":
                    found = site_scans.alerts(c, t, s, old)
                elif k == "newcomer":
                    found = site_scans.device_alerts(c, t, s, old)
                elif k == "box":
                    found = box_security.alerts(c, t, s, old)
                elif k == "calls":
                    found = call_quality.alerts(c, t, s, old)
                elif k == "behavior":
                    found = behavior.alerts(c, t, s, old)
                elif k == "lookalike":
                    found = lookalikes.alerts(c, t, s, old)
                elif k == "decoy":
                    found = decoys.alerts(c, t, s, old)
                elif k == "capacity":
                    found = capacity.alerts(c, t, s, old)
                elif k == "incident":
                    found = incidents.alerts(c, t, s, old)
                elif k == "agent":
                    import client_identity

                    found = client_identity.agent_alerts(c, t, s)
                else:
                    found = ipam.conflict_alerts(c, t, s)
                for key, label, down, words in found:
                    visit(key, label, down, words=words)
            else:
                if k == "device":
                    state["~~"] = stamp
                for r in run(
                    c,
                    "SELECT id,name,due,latest,offline_at FROM devices WHERE tenant=:t AND site=:s",
                    t=t,
                    s=s,
                ):
                    if r.offline_at is not None:
                        # Ignored (offline.py). Who was told that it is down hears once
                        # that nobody watches it any more, which ends their incident.
                        if k == "device" and old.get(r.id):
                            visit(
                                r.id,
                                r.name,
                                False,
                                words=("", " · marked offline in Stratum, not watched"),
                            )
                        continue
                    d = json.loads(r.latest or "{}")
                    if not d:
                        continue
                    down = d.get("status") == "error" or bool(
                        r.due and stamp > r.due + 60
                    )
                    quiet = s in sites or r.id in devices
                    if k == "device":
                        visit(
                            r.id,
                            r.name,
                            _down_long_enough(r.id, down, old, state, stamp),
                            quiet=quiet,
                        )
                    elif down or not d.get("ports"):
                        state.update(
                            {
                                key: v
                                for key, v in old.items()
                                if key.lstrip("~").startswith(r.id + "/")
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
                                    quiet=quiet,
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
    outcome, problem = "sent", None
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
        elif row.channel == "push":
            import mobile  # it saves rules through this module

            await asyncio.to_thread(mobile.deliver, row)
        elif row.channel.startswith(alert_channels.PREFIX):
            await asyncio.to_thread(alert_channels.deliver, row, transport)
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
        final = getattr(exc, "final", False)
        outcome = "failed" if final or row.attempts >= 5 else "queued"
        # These two are written for administrators and hold no secrets.
        shown = isinstance(
            exc, (organization_mail.MailError, alert_channels.ChannelError)
        )
        problem = str(exc)[:160] if shown else None
        events.emit(
            "alert.failed",
            "Alert delivery failed"
            + (", giving up" if outcome == "failed" else ", will retry"),
            channel=row.channel,
            kind=row.kind,
            site=row.site,
            tenant=row.tenant,
            attempt=row.attempts,
            error=problem or type(exc).__name__,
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
            "UPDATE alert_events SET outcome=:o,due=:n,problem=:p WHERE id=:i AND attempts=:a AND outcome='queued'",
            o=outcome,
            p=problem,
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
