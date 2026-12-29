"""The phone app: alerts on the lock screen, acknowledging them, and a device at hand.

The app is a web page (mobile.html at /app) that a phone installs from its browser; it
uses the same sign-in, organizations and rights as the console. An alert rule sends to
phones when it names the channel ``push`` (alerts.py). Each person turns notifications
on for each phone, and gets alerts only for sites they may see at that moment.

Acknowledging changes nothing on the network. It tells everyone that somebody is on it,
until the problem recovers or comes back.
"""

import hashlib
import json
import secrets
from concurrent.futures import ThreadPoolExecutor
from typing import Literal

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field

import alert_channels
import alerts
import auto_quarantine
import db
import drivers
import incidents
import maintenance
import port_config
import security
import web_push
from db import now, run
from device_pages import status_of
from tenancy import audit, log, require_admin, scope, site_privileges

CHANNEL = "push"
# What an account without client details (monitor) may be told about.
HEALTH = ("device", "port", "connector")
OUTAGES = ("device", "connector")
# Rules whose snapshot (alerts.evaluate) says what is still down.
WATCHED = (
    "device",
    "port",
    "connector",
    "scope",
    "address",
    "capacity",
    "agent",
    "lan",
    "synthetic",
    "authentication",
    "quarantine",
    "threat",
    "intrusion",
    "dns",
    "exposure",
    "newcomer",
    "incident",
    "box",
    "decoy",
    "calls",
    "behavior",
    "lookalike",
)
TITLES = {
    "device": ("Device down", "Device recovered"),
    "port": ("Port down", "Port recovered"),
    "connector": ("Stratum Relay problem", "Stratum Relay recovered"),
    "config": ("Configuration changed", "Configuration changed"),
    "backup": ("Backup failing", "Backup working again"),
    "compliance": ("Configuration drift", "Configuration back to baseline"),
    "scope": ("DHCP scope almost full", "DHCP scope has room again"),
    "address": ("IP address conflict", "IP address conflict over"),
    "capacity": ("Capacity runs out soon", "Capacity no longer runs out soon"),
    "agent": ("DHCP/DNS agent problem", "DHCP/DNS agent reporting again"),
    "lan": ("Rogue device on the network", "Rogue device over"),
    "synthetic": ("Synthetic check problem", "Synthetic check recovered"),
    "lifecycle": ("Support or cover ending", "Support or cover ending"),
    "authentication": ("Sign-in problem", "Sign-in problem over"),
    "quarantine": ("Quarantine problem", "Quarantine in order"),
    "threat": ("Client is a threat", "Threat dealt with"),
    "intrusion": ("Intrusion detection", "Intrusion detection: over"),
    "dns": ("Malicious DNS lookup", "Malicious DNS lookup: over"),
    "exposure": ("Exposure scan", "Exposure scan: solved"),
    "newcomer": ("New device on the network", "New device confirmed"),
    "incident": ("Incident", "Incident over"),
    "box": ("Possible tampering with a relay", "Relay alert acknowledged"),
    "decoy": ("Somebody touched a decoy", "Decoy: over"),
    "calls": ("Bad calls", "Bad calls: over"),
    "behavior": ("Unusual behavior", "Unusual behavior: over"),
    "lookalike": ("Lookalike domain", "Lookalike domain: over"),
}
PHONES = 10  # per account
TOKEN = 24 * 3600  # how long Acknowledge on a notification works
KEEP = 7 * 86400
SINCE = 90 * 86400
AT_ONCE = 8


class Keys(BaseModel):
    p256dh: str = Field(max_length=200)
    auth: str = Field(max_length=100)


class Subscription(BaseModel):
    endpoint: str = Field(max_length=2000)
    keys: Keys


class Phone(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    subscription: Subscription
    label: str = Field(min_length=1, max_length=80)
    # Every organization this account can open, or only the one open now.
    everywhere: bool = False
    level: Literal["all", "outages"] = "all"


class PhoneId(BaseModel):
    id: str = Field(min_length=1, max_length=64)


class Acknowledge(BaseModel):
    ref: str = Field(min_length=1, max_length=400)
    site: str = Field("", max_length=80)  # two sites can have the same ref


class Token(BaseModel):
    token: str = Field(min_length=20, max_length=100)


class Rules(BaseModel):
    kinds: list[Literal["device", "port", "connector"]] = Field(
        min_length=1, max_length=3
    )


def _digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


def _reach(c, owner, role, tenant, site):
    """The privilege an account has at a site right now, or None. Not for requests:
    those go through tenancy.context."""
    if role == "admin":
        return "full"
    given = run(
        c,
        """SELECT m.access FROM memberships m JOIN organizations o ON o.id=m.tenant
        WHERE m.username=:n AND m.tenant=:t AND o.status='active'""",
        n=owner,
        t=tenant,
    ).scalar()
    if given == "none":
        return site_privileges(c, owner, tenant).get(site)
    return given


# ---------------------------------------------------------------- phones


def _phones(c, account):
    """The phones of an account. A session through one customer's address
    (cf_access.py) sees that customer's only."""
    return [
        dict(r)
        for r in run(
            c,
            """SELECT p.id,p.label,p.level,p.created,p.delivered,p.problem,p.tenant,
            o.name AS organization FROM push_phones p
            LEFT JOIN organizations o ON o.id=p.tenant WHERE p.owner=:n
            AND (:only='' OR p.tenant=:only) ORDER BY p.created,p.id""",
            n=account["name"],
            only=account.get("app_tenant") or "",
        ).mappings()
    ]


def phones(user, account):
    with db.engine.begin() as c:
        return {"key": web_push.key(c)[1], "phones": _phones(c, account)}


def link():
    """Where a phone opens the app, as a QR code when the address is known and secure."""
    url = security.public_url() + "/app" if security.public_https() else ""
    return {"url": url, "qr": security.qr_svg(url) if url else None}


def add_phone(user, account, data: Phone):
    """Save this browser's subscription. The app also calls it to change settings."""
    try:
        found = web_push.check(
            data.subscription.endpoint,
            data.subscription.keys.p256dh,
            data.subscription.keys.auth,
        )
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None
    # A session through one customer's address (cf_access.py) stays with that customer.
    everywhere = data.everywhere and account.get("app_tenant") is None
    values = {
        "o": user["name"],
        "e": _digest(found["endpoint"]),
        "s": db.vault().encrypt(json.dumps(found).encode()).decode(),
        "l": data.label,
        "t": None if everywhere else user["tenant"],
        "v": data.level,
    }
    with db.engine.begin() as c:
        old = run(
            c, "SELECT id,owner FROM push_phones WHERE endpoint=:e", e=values["e"]
        ).first()
        if old and old.owner != user["name"]:
            # Somebody else signed in on this phone: it is theirs now.
            run(c, "DELETE FROM push_phones WHERE id=:i", i=old.id)
            old = None
        if old:
            run(
                c,
                """UPDATE push_phones SET secret=:s,label=:l,tenant=:t,level=:v
                WHERE id=:i AND owner=:o AND endpoint=:e""",
                i=old.id,
                **values,
            )
            uid = old.id
        else:
            count = run(
                c, "SELECT COUNT(*) FROM push_phones WHERE owner=:o", o=user["name"]
            ).scalar_one()
            if count >= PHONES:
                raise HTTPException(
                    409, f"Alerts can go to {PHONES} phones. Remove one first."
                )
            uid = secrets.token_hex(12)
            run(
                c,
                """INSERT INTO push_phones(id,owner,endpoint,secret,label,tenant,level,created)
                VALUES(:i,:o,:e,:s,:l,:t,:v,:now)""",
                i=uid,
                now=now(),
                **values,
            )
            audit(c, user, "Phone alerts on", data.label)
        return {"id": uid, "phones": _phones(c, account)}


def _own(c, account, uid):
    row = (
        run(
            c,
            """SELECT * FROM push_phones WHERE id=:i AND owner=:o
            AND (:only='' OR tenant=:only)""",
            i=uid,
            o=account["name"],
            only=account.get("app_tenant") or "",
        )
        .mappings()
        .first()
    )
    if not row:
        raise HTTPException(404, "This phone no longer gets alerts")
    return row


def remove_phone(user, account, uid):
    with db.engine.begin() as c:
        row = _own(c, account, uid)
        run(c, "DELETE FROM push_phones WHERE id=:i", i=uid)
        audit(c, user, "Phone alerts off", row["label"])
        return {"phones": _phones(c, account)}


def _send(phone, message, keys, **options):
    """None, or the PushError."""
    try:
        try:
            found = json.loads(db.vault().decrypt(phone["secret"].encode()).decode())
        except Exception:  # noqa: BLE001 - a key change leaves it unreadable
            return web_push.PushError(
                "The saved address cannot be read. Turn alerts on again", gone=True
            )
        web_push.send(found, message, keys, **options)
    except web_push.PushError as exc:
        return exc
    except Exception as exc:  # noqa: BLE001 - one phone never stops the others
        return web_push.PushError(f"Could not send ({type(exc).__name__})")
    return None


def _note(c, phone, problem):
    if problem and problem.gone:
        run(c, "DELETE FROM push_phones WHERE id=:i", i=phone["id"])
        return
    column = "failed" if problem else "delivered"
    run(
        c,
        f"UPDATE push_phones SET {column}=:t,problem=:p WHERE id=:i",
        t=now(),
        p=str(problem) if problem else None,
        i=phone["id"],
    )


def test_phone(user, account, uid):
    with db.engine.begin() as c:
        phone, keys = _own(c, account, uid), web_push.key(c)
    problem = _send(
        phone,
        {
            "title": "Test alert",
            "body": "Alerts from Stratum reach this phone.",
            "tag": "test",
            "stamp": now(),
        },
        keys,
        urgent=True,
        ttl=300,
    )
    with db.engine.begin() as c:
        _note(c, phone, problem)
    return {"sent": not problem, "problem": str(problem) if problem else None}


# ---------------------------------------------------------------- sending


def _recipients(c, row):
    """(phones that should get this alert, whether anyone at all may see the site)."""
    wanted, anyone = [], False
    known: dict[str, str | None] = {}
    for p in run(
        c,
        """SELECT p.id,p.owner,p.secret,p.level,u.role FROM push_phones p
        JOIN users u ON u.name=p.owner WHERE u.disabled IS NULL
        AND (p.tenant IS NULL OR p.tenant=:t) ORDER BY p.id""",
        t=row.tenant,
    ).mappings():
        if p["owner"] not in known:
            known[p["owner"]] = _reach(c, p["owner"], p["role"], row.tenant, row.site)
        privilege = known[p["owner"]]
        if not privilege or (privilege == "monitor" and row.kind not in HEALTH):
            continue
        anyone = True
        if p["level"] == "all" or row.kind in OUTAGES:
            wanted.append((p, privilege))
    return wanted, anyone


def message_for(row, organization, token=""):
    """What the service worker (mobile_worker.js) shows. No secrets. The text of some
    alerts names a client or its address, and a phone may show it while it is locked."""
    down = row.state == "down"
    about = alert_channels.spot(row.site, row.ref) if row.ref else row.id
    title = TITLES.get(row.kind, ("Alert", "Alert"))[0 if row.state != "up" else 1]
    return {
        "title": title,
        "body": f"{row.message[:300]}\n{row.site} · {organization}"[:600],
        "tag": _digest(f"{row.tenant}/{about}")[:32],
        "stamp": row.stamp,
        "down": down,
        "org": row.tenant,
        "site": row.site,
        "ref": row.ref or "",
        "token": token,
    }


def deliver(row):
    """Send one alert_events row to every phone that should have it. A retry skips the
    phones that already got it. Raises alert_channels.ChannelError."""
    t = now()
    with db.engine.begin() as c:
        wanted, anyone = _recipients(c, row)
        if not anyone:
            raise alert_channels.ChannelError(
                "Nobody who can see this site gets alerts on a phone yet", True
            )
        run(c, "DELETE FROM push_sent WHERE stamp<:t", t=t - KEEP)
        done = {
            r.phone
            for r in run(
                c,
                "SELECT phone FROM push_sent WHERE event=:e AND delivered IS NOT NULL",
                e=row.id,
            )
        }
        run(c, "DELETE FROM push_sent WHERE event=:e AND delivered IS NULL", e=row.id)
        keys = web_push.key(c)
        organization = run(
            c, "SELECT name FROM organizations WHERE id=:t", t=row.tenant
        ).scalar()
        work = []
        for phone, privilege in wanted:
            if phone["id"] in done:
                continue
            token = ""
            if row.state == "down" and row.ref and privilege != "monitor":
                token = secrets.token_urlsafe(24)
            run(
                c,
                "INSERT INTO push_sent(event,phone,stamp,token) VALUES(:e,:p,:t,:k)",
                e=row.id,
                p=phone["id"],
                t=t,
                k=_digest(token) if token else None,
            )
            work.append((phone, message_for(row, organization, token)))
    if not work:
        return
    with ThreadPoolExecutor(AT_ONCE) as pool:
        problems = list(
            pool.map(
                lambda item: _send(
                    item[0],
                    item[1],
                    keys,
                    urgent=row.state == "down",
                    # A recovery replaces an outage the phone has not received yet.
                    topic=item[1]["tag"],
                ),
                work,
            )
        )
    with db.engine.begin() as c:
        for (phone, _), problem in zip(work, problems, strict=True):
            _note(c, phone, problem)
            if not problem:
                run(
                    c,
                    "UPDATE push_sent SET delivered=:t WHERE event=:e AND phone=:p",
                    t=now(),
                    e=row.id,
                    p=phone["id"],
                )
    failed = [p for p in problems if p and not p.gone]
    if failed or (len(done) == 0 and all(problems)):
        first = str((failed or problems)[0])
        raise alert_channels.ChannelError(
            f"{len([p for p in problems if p])} of {len(work)} phones: {first}",
            all(p.final for p in failed),
        )


# ---------------------------------------------------------------- alerts


def _kinds(user):
    return HEALTH if user.get("monitor_only") else tuple(TITLES)


def _open(c, tenant, site, kinds, ref=None):
    """Problems someone was alerted about that are not over, newest first."""
    t = now()
    rows = (
        run(
            c,
            """SELECT * FROM (SELECT id,site,kind,stamp,message,ref,state,outcome,
            ROW_NUMBER() OVER (PARTITION BY site,ref ORDER BY stamp DESC,
             CASE state WHEN 'up' THEN 0 ELSE 1 END,id) AS n
            FROM alert_events WHERE tenant=:t AND (:s='' OR site=:s) AND stamp>:cut
            AND ref IS NOT NULL AND (:r='' OR ref=:r)) latest
            WHERE n=1 AND state='down' ORDER BY stamp DESC,id LIMIT 500""",
            t=tenant,
            s=site,
            cut=t - SINCE,
            r=ref or "",
        )
        .mappings()
        .all()
    )
    rules = {
        (r.site, r.kind): json.loads(r.snapshot or "{}")
        for r in run(
            c,
            "SELECT site,kind,snapshot FROM alert_rules WHERE tenant=:t AND channels<>'[]'",
            t=tenant,
        )
    }
    # Nobody waits for a device that was marked offline (offline.py).
    known = dict(
        run(c, "SELECT id,offline_at FROM devices WHERE tenant=:t", t=tenant).all()
    )
    devices = {i for i, away in known.items() if away is None}
    acks = {
        r.ref: r
        for r in run(
            c, "SELECT ref,actor,stamp FROM alert_acks WHERE tenant=:t", t=tenant
        )
    }
    found = []
    for r in rows:
        if r["kind"] not in kinds:
            continue
        # A rule that was turned off, or a device that was removed, never recovers.
        rule = rules.get((r["site"], r["kind"]))
        key = r["ref"].partition("/")[2]
        if rule is None:
            continue
        if r["kind"] in WATCHED:
            if not (rule.get(key) or rule.get("~" + key)):
                continue
        elif key not in devices:
            continue
        ack = acks.get(alert_channels.spot(r["site"], r["ref"]))
        uid = key.partition("/")[0]
        if known.get(uid) is not None:
            continue
        found.append(
            {
                "ref": r["ref"],
                "site": r["site"],
                "kind": r["kind"],
                "title": TITLES[r["kind"]][0],
                "message": r["message"],
                "stamp": r["stamp"],
                "muted": r["outcome"] == "muted",
                "device": uid if uid in devices else None,
                # The recommendation this alert is about (auto_quarantine.py).
                "advice": uid if r["kind"] == "threat" else None,
                "port": key.partition("/")[2] if r["kind"] == "port" else None,
                "acknowledged": {"by": ack.actor, "stamp": ack.stamp}
                if ack and ack.stamp >= r["stamp"]
                else None,
            }
        )
    return found


def home(user):
    """The first screen: open problems, what happened lately and who is signed in."""
    kinds = _kinds(user)
    with db.engine.connect() as c:
        problems = _open(c, user["tenant"], user["scope"], kinds)
        recent = [
            dict(r)
            for r in run(
                c,
                """SELECT site,kind,stamp,message,state FROM alert_events
                WHERE tenant=:tenant AND (:scope='' OR site=:scope) AND stamp>:cut
                AND state IS NOT NULL GROUP BY site,kind,stamp,message,state
                ORDER BY stamp DESC,message LIMIT 60""",
                cut=now() - 7 * 86400,
                **scope(user),
            ).mappings()
            if r["kind"] in kinds
        ][:30]
        sites = [
            n
            for (n,) in run(
                c,
                """SELECT name FROM sites WHERE tenant=:tenant
                AND (:scope='' OR name=:scope) ORDER BY name""",
                **scope(user),
            )
        ]
        covered: dict[str, int] = {}
        for r in run(
            c,
            """SELECT kind,channels FROM alert_rules WHERE tenant=:tenant
            AND (:scope='' OR site=:scope)""",
            **scope(user),
        ):
            if CHANNEL in json.loads(r.channels):
                covered[r.kind] = covered.get(r.kind, 0) + 1
    threats = []
    if user["role"] == "admin" and not user.get("monitor_only"):
        threats = [
            x
            for x in auto_quarantine.listing(user)["items"]
            if x["state"] != "dismissed"
        ]
    return {
        "now": now(),
        "user": {
            k: user[k]
            for k in ("name", "role", "tenant", "scope", "sites", "monitor_only")
        }
        | {
            "organizations": [
                {"id": o["id"], "name": o["display_name"] or o["name"]}
                for o in user["organizations"]
            ]
        },
        "sites": sites,
        "problems": problems,
        # Clients to quarantine, for those who may (auto_quarantine.py).
        "threats": threats,
        "recent": recent,
        # Rules that send to phones: {kind: number of sites}.
        "covered": covered,
    }


def _acknowledge(c, tenant, site, kinds, actor, ref):
    found = next(iter(_open(c, tenant, site, kinds, ref)), None)
    if not found:
        raise HTTPException(409, "This problem is already over.")
    if found["acknowledged"]:
        return found
    t = now()
    run(
        c,
        """INSERT INTO alert_acks(tenant,ref,actor,stamp) VALUES(:t,:r,:a,:n)
        ON CONFLICT(tenant,ref) DO UPDATE SET actor=:a,stamp=:n""",
        t=tenant,
        r=alert_channels.spot(found["site"], ref),
        a=actor,
        n=t,
    )
    if ref.startswith("incident/"):
        incidents.acknowledged(c, tenant, ref, actor, t)
    log(c, actor, "Alert acknowledged", found["message"], tenant, found["site"])
    return found | {"acknowledged": {"by": actor, "stamp": t}}


def acknowledge(user, data: Acknowledge):
    if user.get("monitor_only"):
        raise HTTPException(403, "Monitor-only access cannot acknowledge alerts")
    site = user["scope"] or data.site
    if data.site and data.site != site:
        raise HTTPException(409, "This problem is already over.")
    with db.engine.begin() as c:
        return _acknowledge(
            c, user["tenant"], site, _kinds(user), user["name"], data.ref
        )


def acknowledge_token(data: Token):
    """Acknowledge on the notification itself. The one-time code reached that phone
    encrypted, so it works while the app is signed out, for this one alert only."""
    with db.engine.begin() as c:
        row = run(
            c,
            """SELECT p.owner,u.role,e.tenant,e.site,e.ref,e.stamp AS raised
            FROM push_sent s JOIN push_phones p ON p.id=s.phone
            JOIN users u ON u.name=p.owner JOIN alert_events e ON e.id=s.event
            WHERE s.token=:k AND s.stamp>:cut AND u.disabled IS NULL""",
            k=_digest(data.token),
            cut=now() - TOKEN,
        ).first()
        privilege = row and _reach(c, row.owner, row.role, row.tenant, row.site)
        if not row or privilege not in ("full", "read"):
            raise HTTPException(403, "Open Stratum to acknowledge this alert.")
        latest = next(
            iter(_open(c, row.tenant, row.site, tuple(TITLES), row.ref)), None
        )
        if latest and latest["stamp"] > row.raised:
            raise HTTPException(409, "This problem came back since. Open Stratum.")
        found = _acknowledge(c, row.tenant, row.site, tuple(TITLES), row.owner, row.ref)
    return {"by": found["acknowledged"]["by"]}


def turn_on_rules(user, data: Rules):
    """Send these rules to phones at every site in view, besides where they go now."""
    require_admin(user)
    with db.engine.connect() as c:
        sites = [
            n
            for (n,) in run(
                c,
                "SELECT name FROM sites WHERE tenant=:tenant AND (:scope='' OR name=:scope)",
                **scope(user),
            )
        ]
        held = {
            (r.site, r.kind): set(json.loads(r.channels))
            for r in run(
                c,
                "SELECT site,kind,channels FROM alert_rules WHERE tenant=:t",
                t=user["tenant"],
            )
        }
    for site in sites:
        for kind in data.kinds:
            channels = held.get((site, kind), set())
            if CHANNEL not in channels:
                alerts.save(
                    user,
                    alerts.Rule(site=site, kind=kind, channels=channels | {CHANNEL}),
                )
    return home(user)


# ---------------------------------------------------------------- one device


def device(user, uid):
    """A device as a phone shows it: state, open alerts and ports, without clients."""
    with db.engine.connect() as c:
        row = (
            run(
                c,
                """SELECT id,name,site,platform,parent,latest,due FROM devices
                WHERE id=:i AND tenant=:tenant AND (:scope='' OR site=:scope)""",
                i=uid,
                **scope(user),
            )
            .mappings()
            .first()
        )
        if not row:
            raise HTTPException(404, "Device not found")
        problems = [
            p
            for p in _open(c, user["tenant"], row["site"], _kinds(user))
            if p["device"] == uid
        ]
        sites, devices = maintenance.coverage(c, user["tenant"])
        can, why = port_config.support(row["platform"])
        blocked = port_config._blocked(c, user, row) if can else why
        latest = json.loads(row["latest"] or "{}")
    neighbors: dict[str, str] = {}
    for n in latest.get("neighbors") or []:
        if isinstance(n, dict) and n.get("port"):
            neighbors.setdefault(
                n["port"], n.get("remote_name") or n.get("remote_address") or "Neighbor"
            )
    ports = []
    for p in latest.get("ports") or []:
        if not isinstance(p, dict) or not p.get("port"):
            continue
        ports.append(
            {k: p.get(k) for k in ("port", "state", "description", "speed", "vlan")}
            | {
                "neighbor": neighbors.get(p["port"]),
                "bounce": not blocked
                # On UniFi a bounce is the power of the port, off and on.
                and (row["platform"] != "unifi-device" or bool(p.get("poe")))
                and bool(drivers.port_name(row["platform"], p["port"]))
                and not drivers.port_channel(p["port"]),
            }
        )
    return {
        "id": uid,
        "name": row["name"],
        "site": row["site"],
        "platform": row["platform"],
        "status": status_of(latest, row["due"], now()),
        "stamp": latest.get("stamp"),
        "release": latest.get("release"),
        "model": latest.get("model"),
        "uptime": latest.get("uptime_seconds"),
        "problems": problems,
        "muted": max(sites.get(row["site"], 0), devices.get(uid, 0)),
        "blocked": blocked if user["role"] == "admin" else "",
        "ports": ports,
    }
