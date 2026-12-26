"""Where alerts go besides email: Microsoft Teams, Slack, PagerDuty and signed webhooks.

An organization administrator adds a channel for every site; a site administrator adds
one for their site. Alert rules (alerts.py) then name it as ``ch:<id>``. Webhook
addresses, routing keys and signing secrets are encrypted with the installation key,
never returned to the browser and never written to a log. The browser only sees the
host name, or the last four characters of a PagerDuty key.

* Teams: an Adaptive Card to a Workflows (Power Automate) webhook.
* Slack: Block Kit to an incoming webhook.
* PagerDuty: Events API v2. A recovery resolves the incident its outage opened. A
  configuration change is sent as a change event, which does not page anyone.
* Webhook: JSON signed with HMAC-SHA256, like the status webhooks in read_api.py.
"""

import json
import re
import uuid
from datetime import UTC, datetime
from typing import Literal

import httpx
from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field

import db
import events
import security
from db import now, run
from tenancy import audit, require_admin, scope

PREFIX = "ch:"
# Destinations configured on the worker (STRATUM_ALERT_ROUTES), organization email and
# the phone app (mobile.py).
BUILT_IN = frozenset({"email", "push", "webhook", "teams"})
LABELS = {
    "teams": "Microsoft Teams",
    "slack": "Slack",
    "pagerduty": "PagerDuty",
    "webhook": "Webhook",
}
SLACK_HOSTS = ("hooks.slack.com", "hooks.slack-gov.com")
PAGERDUTY = {
    "us": "https://events.pagerduty.com",
    "eu": "https://events.eu.pagerduty.com",
}
KEY = re.compile(r"^[A-Za-z0-9]{32}$")
SEVERITY = {
    "device": "critical",
    "connector": "critical",
    "port": "warning",
    "synthetic": "error",
    "authentication": "warning",
    "backup": "warning",
    "compliance": "warning",
    "scope": "warning",
    "address": "warning",
    "capacity": "warning",
    "agent": "error",
    "calls": "warning",
    "lan": "critical",
    "config": "info",
    "test": "info",
}
SLACK_PROBLEMS = {
    "no_service": "Slack no longer knows this webhook. Create a new one",
    "no_active_hooks": "The Slack webhook is turned off",
    "invalid_token": "Slack refused the webhook address",
    "channel_is_archived": "The Slack channel is archived",
    "channel_not_found": "The Slack channel no longer exists",
    "action_prohibited": "A Slack administrator has restricted this webhook",
}

# Tests replace this with httpx.MockTransport.
transport = None


# Rules whose ref holds an id that only one site can have. The others name an address,
# a rule or a check, and two sites can have the same one.
UNIQUE = frozenset(
    [
        "device",
        "port",
        "connector",
        "backup",
        "compliance",
        "scope",
        "agent",
        "lan",
        "quarantine",
        "threat",
        "incident",
    ]
)


def spot(site, ref):
    """What an alert is about, for whoever keeps one record of it across sites: an
    acknowledgement, a phone's notification, an incident at an on-call service."""
    return ref if ref.partition("/")[0] in UNIQUE else f"{site}/{ref}"


class ChannelError(Exception):
    """A delivery problem that is safe to show. ``final`` problems are not retried."""

    def __init__(self, text, final=False):
        super().__init__(text)
        self.final = final


class Channel(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")
    # Set to change an existing channel; an empty address or key keeps the saved one.
    id: str = Field(default="", max_length=64)
    name: str = Field(min_length=1, max_length=80)
    kind: Literal["teams", "slack", "pagerduty", "webhook"]
    site: str = Field(default="", max_length=120)
    url: str = Field(default="", max_length=2000)
    key: str = Field(default="", max_length=100)
    region: Literal["us", "eu"] = "us"


def _seal(secret):
    return db.vault().encrypt(json.dumps(secret).encode()).decode()


def _check_url(c, kind, value):
    import automations
    import read_api

    url = httpx.URL(read_api.check_url(value))
    if url.scheme != "https":
        raise HTTPException(422, "Use an https:// address")
    if kind == "slack" and url.host not in SLACK_HOSTS:
        raise HTTPException(
            422,
            "Use the address of a Slack incoming webhook (https://hooks.slack.com/…)",
        )
    # Also applies the platform's approved destination list, if there is one.
    automations._allowed_host(c, url.host, kind)
    return url


def usable(c, tenant, site, channel):
    """Whether a rule at a site may name this channel."""
    if channel in BUILT_IN:
        return True
    return bool(
        channel.startswith(PREFIX)
        and run(
            c,
            """SELECT 1 FROM alert_channels WHERE id=:i AND tenant=:t
            AND (site IS NULL OR site=:s)""",
            i=channel[len(PREFIX) :],
            t=tenant,
            s=site,
        ).first()
    )


def names(c, user, channels):
    """Channel names for the audit log instead of their ids."""
    known = {
        PREFIX + i: n
        for i, n in run(
            c,
            "SELECT id,name FROM alert_channels WHERE tenant=:t",
            t=user["tenant"],
        )
    }
    return sorted(known.get(x, x) for x in channels)


def listing(c, user):
    rows = run(
        c,
        """SELECT id,name,kind,site,hint,creator,created,delivered,failed,problem
        FROM alert_channels WHERE tenant=:tenant
        AND (:scope='' OR site IS NULL OR site=:scope) ORDER BY name""",
        **scope(user),
    ).mappings()
    return [
        dict(r, editable=not user["scope"] or r["site"] == user["scope"]) for r in rows
    ]


def _owned(c, user, uid):
    """The channel, if this administrator manages it. Site administrators use the
    organization's channels but do not change them."""
    row = (
        run(
            c,
            """SELECT * FROM alert_channels WHERE id=:i AND tenant=:tenant
            AND (:scope='' OR site=:scope)""",
            i=uid,
            **scope(user),
        )
        .mappings()
        .first()
    )
    if not row:
        raise HTTPException(404, "Alert channel unavailable")
    return row


def save(user, data: Channel):
    require_admin(user)
    tenant = user["tenant"]
    with db.engine.begin() as c:
        row = _owned(c, user, data.id) if data.id else None
        if row and row["kind"] != data.kind:
            raise HTTPException(422, "Add a new channel to use another service")
        site = row["site"] if row else (data.site or None)
        if not row and (
            (user["scope"] and site != user["scope"])
            or (
                site
                and not run(
                    c,
                    "SELECT 1 FROM sites WHERE tenant=:t AND name=:s",
                    t=tenant,
                    s=site,
                ).first()
            )
        ):
            raise HTTPException(404, "Site unavailable")
        if run(
            c,
            "SELECT 1 FROM alert_channels WHERE tenant=:t AND name=:n AND id<>:i",
            t=tenant,
            n=data.name,
            i=data.id,
        ).first():
            raise HTTPException(409, "A channel with this name exists")
        secret = (
            json.loads(db.vault().decrypt(row["secret"].encode()).decode())
            if row
            else {}
        )
        hint, signing = row["hint"] if row else "", None
        if data.kind == "pagerduty":
            if data.key:
                if not KEY.match(data.key):
                    raise HTTPException(
                        422, "A PagerDuty integration key has 32 letters and digits"
                    )
                secret["key"] = data.key
            if not secret.get("key"):
                raise HTTPException(422, "Enter the PagerDuty integration key")
            if data.key or not row:
                secret["region"] = data.region
            hint = f"Key ending {secret['key'][-4:]} · {secret['region'].upper()}"
        else:
            if data.url:
                url = _check_url(c, data.kind, data.url)
                secret["url"], hint = str(url), url.host
            if not secret.get("url"):
                raise HTTPException(422, "Enter the webhook address")
            if data.kind == "webhook" and not secret.get("signing"):
                signing = "whsec_" + uuid.uuid4().hex + uuid.uuid4().hex
                secret["signing"] = signing
        uid = data.id or uuid.uuid4().hex
        if row:
            run(
                c,
                "UPDATE alert_channels SET name=:n,secret=:s,hint=:h,problem=NULL WHERE id=:i",
                n=data.name,
                s=_seal(secret),
                h=hint,
                i=uid,
            )
        else:
            run(
                c,
                """INSERT INTO alert_channels(id,tenant,site,name,kind,secret,hint,creator,created)
                VALUES(:i,:t,:site,:n,:k,:s,:h,:u,:now)""",
                i=uid,
                t=tenant,
                site=site,
                n=data.name,
                k=data.kind,
                s=_seal(secret),
                h=hint,
                u=user["name"],
                now=now(),
            )
        audit(
            c,
            user,
            "Alert channel " + ("changed" if row else "added"),
            f"{data.name} ({LABELS[data.kind]})",
            site,
        )
    return {"id": uid, **({"signing_secret": signing} if signing else {})}


def remove(user, uid):
    """Delete a channel, take it out of every rule and drop what it had queued."""
    require_admin(user)
    with db.engine.begin() as c:
        row = _owned(c, user, uid)
        token = PREFIX + uid
        for r in run(
            c,
            "SELECT site,kind,channels FROM alert_rules WHERE tenant=:t",
            t=user["tenant"],
        ).all():
            channels = json.loads(r.channels)
            if token in channels:
                run(
                    c,
                    "UPDATE alert_rules SET channels=:v WHERE tenant=:t AND site=:s AND kind=:k",
                    v=json.dumps([x for x in channels if x != token]),
                    t=user["tenant"],
                    s=r.site,
                    k=r.kind,
                )
        run(
            c,
            "UPDATE alert_events SET outcome='cancelled' WHERE channel=:ch AND outcome='queued'",
            ch=token,
        )
        run(c, "DELETE FROM alert_channels WHERE id=:i", i=uid)
        audit(c, user, "Alert channel removed", row["name"], row["site"])
    return {"removed": True}


# ================================================================ messages


def _facts(event):
    facts = [
        ("Organization", event["organization_name"]),
        ("Site", event["site"]),
        ("Time", _time(event["stamp"])),
    ]
    return [(k, v) for k, v in facts if v]


def _time(stamp):
    return datetime.fromtimestamp(stamp, UTC).strftime("%Y-%m-%d %H:%M UTC")


def _teams(event):
    body = [
        {
            "type": "TextBlock",
            "text": _plain(event["message"]),
            "weight": "Bolder",
            "size": "Medium",
            "wrap": True,
            "color": {"down": "Attention", "up": "Good"}.get(event["state"], "Default"),
        },
        {
            "type": "FactSet",
            "facts": [{"title": k, "value": _plain(v)} for k, v in _facts(event)],
        },
    ]
    return {
        "type": "message",
        "attachments": [
            {
                "contentType": "application/vnd.microsoft.card.adaptive",
                "content": {
                    "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                    "type": "AdaptiveCard",
                    "version": "1.4",
                    "body": body,
                },
            }
        ],
    }


def _plain(text):
    """Card text is Markdown; keep names with brackets or asterisks as they are."""
    return re.sub(r"([\\*_\[\]`~])", r"\\\1", text)


def _slack(event):
    mark = {"down": "🔴", "up": "🟢"}.get(event["state"], "🔵")
    text = f"{mark} {event['message']}"
    escaped = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return {
        "text": escaped,
        "blocks": [
            # plain_text: a device name can never become a mention or a link.
            {"type": "section", "text": {"type": "plain_text", "text": text[:2900]}},
            {
                "type": "context",
                "elements": [
                    {"type": "plain_text", "text": f"{k}: {v}"[:1900]}
                    for k, v in _facts(event)
                ],
            },
        ],
    }


def _pagerduty(event, secret):
    base = PAGERDUTY[secret.get("region", "us")]
    source = event["message"].split(" · ")[0]
    details = {
        "organization": event["organization_name"],
        "site": event["site"],
        "rule": event["kind"],
    }
    stamp = datetime.fromtimestamp(event["stamp"], UTC).isoformat()
    summary = f"{event['site']} · {event['message']}"[:1024]
    if event["kind"] in ("config", "lifecycle"):
        return base + "/v2/change/enqueue", {
            "routing_key": secret["key"],
            "payload": {
                "summary": summary,
                "timestamp": stamp,
                "source": source,
                "custom_details": details,
            },
        }
    return base + "/v2/enqueue", {
        "routing_key": secret["key"],
        "event_action": "resolve" if event["state"] == "up" else "trigger",
        "dedup_key": event["about"][:255],
        "client": "Stratum",
        "payload": {
            "summary": summary,
            "timestamp": stamp,
            "source": source,
            "severity": event["severity"],
            "group": event["site"],
            "class": event["kind"],
            "custom_details": details,
        },
    }


def _signed(event, secret):
    import read_api

    body = json.dumps(
        {
            "id": event["id"],
            "event": "alert.test" if event["kind"] == "test" else "alert",
            "stamp": event["stamp"],
            "organization": event["organization"],
            "site": event["site"],
            "rule": event["kind"],
            "state": event["state"],
            "severity": event["severity"],
            "ref": event["ref"],
            "text": event["message"],
        },
        separators=(",", ":"),
    ).encode()
    stamp = now()
    return body, {
        "user-agent": "Stratum-Alert/1",
        "x-stratum-delivery": event["id"],
        "x-stratum-timestamp": str(stamp),
        "x-stratum-signature": read_api.sign(secret["signing"], stamp, body),
    }


def _post(kind, secret, event, sender=None):
    headers = {}
    if kind == "pagerduty":
        address, body = _pagerduty(event, secret)
        content = json.dumps(body).encode()
    else:
        address = secret["url"]
        if kind == "webhook":
            content, headers = _signed(event, secret)
        else:
            content = json.dumps(
                (_teams if kind == "teams" else _slack)(event)
            ).encode()
    url = httpx.URL(address)
    sender = sender or transport
    if sender is None and security.internal_target(url.host):
        raise ChannelError("The address points to this server or a local link", True)
    request = httpx.Request(
        "POST",
        url,
        content=content,
        headers={"content-type": "application/json", **headers},
        extensions={"timeout": httpx.Timeout(8).as_dict()},
    )
    # The transport is used directly: an httpx client logs the address at INFO.
    try:
        with sender or httpx.HTTPTransport(trust_env=False) as opened:
            response = opened.handle_request(request)
            try:
                code = response.status_code
                reply = (
                    next(response.iter_bytes(200), b"").decode("ascii", "replace")
                    if kind == "slack" and code >= 400
                    else ""
                )
            finally:
                response.close()
    except httpx.TimeoutException:
        raise ChannelError(f"{LABELS[kind]} did not answer in time") from None
    except httpx.TransportError:
        raise ChannelError(f"Could not connect to {url.host}") from None
    if 200 <= code < 300:
        return
    final = 400 <= code < 500 and code not in (408, 425, 429)
    problem = SLACK_PROBLEMS.get(reply.strip())
    if not problem and kind == "pagerduty" and code == 400:
        problem = "PagerDuty refused the event. Check the integration key and region"
    if not problem and code in (401, 403, 404, 410):
        problem = f"{LABELS[kind]} refused the address (HTTP {code}). Check that it still exists"
    raise ChannelError(problem or f"{LABELS[kind]} answered HTTP {code}", final)


def _outcome(uid, problem):
    with db.engine.begin() as c:
        run(
            c,
            f"UPDATE alert_channels SET {'failed' if problem else 'delivered'}=:t,problem=:p WHERE id=:i",
            t=now(),
            p=problem,
            i=uid,
        )


def deliver(row, sender=None):
    """Send one alert_events row to its channel. Raises ChannelError."""
    uid = row.channel[len(PREFIX) :]
    with db.engine.connect() as c:
        channel = (
            run(
                c,
                """SELECT ch.kind,ch.secret,o.name AS organization FROM alert_channels ch
                JOIN organizations o ON o.id=ch.tenant
                WHERE ch.id=:i AND ch.tenant=:t AND (ch.site IS NULL OR ch.site=:s)""",
                i=uid,
                t=row.tenant,
                s=row.site,
            )
            .mappings()
            .first()
        )
    if not channel:
        raise ChannelError("This channel no longer exists", True)
    event = {
        "id": row.id,
        "stamp": row.stamp,
        "organization": row.tenant,
        "organization_name": channel["organization"],
        "site": row.site,
        "kind": row.kind,
        "state": row.state or "info",
        "severity": "info"
        if row.state == "up"
        else "warning"
        if "/certificate" in (row.ref or "")
        else SEVERITY.get(row.kind, "warning"),
        "ref": row.ref or row.id,
        "about": spot(row.site, row.ref) if row.ref else row.id,
        "message": row.message,
    }
    try:
        try:
            secret = json.loads(db.vault().decrypt(channel["secret"].encode()).decode())
        except Exception:  # noqa: BLE001 - a key change leaves the secret unreadable
            raise ChannelError(
                "The saved address cannot be read. Enter it again", True
            ) from None
        _post(channel["kind"], secret, event, sender)
    except ChannelError as exc:
        _outcome(uid, str(exc))
        raise
    _outcome(uid, None)


def test(user, uid):
    """Send a test right away. PagerDuty gets an incident that is resolved at once."""
    require_admin(user)
    with db.engine.connect() as c:
        row = _owned(c, user, uid)
        organization = run(
            c, "SELECT name FROM organizations WHERE id=:t", t=user["tenant"]
        ).scalar()
    ref = "test/" + uuid.uuid4().hex
    event = {
        "id": uuid.uuid4().hex,
        "stamp": now(),
        "organization": user["tenant"],
        "organization_name": organization,
        "site": row["site"] or "All sites",
        "kind": "test",
        "state": "info",
        "severity": "info",
        "ref": ref,
        "about": ref,
        "message": f"Test alert from Stratum, sent by {user['name']}",
    }
    problem = None
    try:
        secret = json.loads(db.vault().decrypt(row["secret"].encode()).decode())
        _post(row["kind"], secret, event)
        if row["kind"] == "pagerduty":
            _post(row["kind"], secret, {**event, "state": "up"})
    except ChannelError as exc:
        problem = str(exc)
        events.emit(
            "alert.failed",
            "Test alert failed",
            channel=row["kind"],
            kind="test",
            tenant=user["tenant"],
            error=problem,
        )
    _outcome(uid, problem)
    with db.engine.begin() as c:
        audit(
            c,
            user,
            "Alert channel test " + ("failed" if problem else "sent"),
            row["name"],
            row["site"],
        )
    return {"sent": not problem, "problem": problem}
