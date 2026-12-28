"""The security of a managed box, and of any computer a connector runs on.

A box holds logs and decrypted traffic at a client's site, where strangers can reach
it. Its guard (box_guard.py, root on the box) looks after it and its connector passes
the report on (site_box.py). Here the report is checked, kept and shown to
administrators of the whole organization, and what looks like tampering is raised
until one of them acknowledges it.

A report comes from the box itself. Someone who became root there can forge it, so a
quiet box is no proof of an untouched one. docs/connector-box.md says what is.

The recovery key of a box's disk arrives sealed to this server (sealed.py), is kept
encrypted with the installation key, and every look at it is in the audit log.
"""

import base64
import hashlib
import json
import re

from fastapi import HTTPException

import db
import sealed
import tenancy
from db import now, run

# kind: (title, what to do). Every kind is raised until someone acknowledges it.
KINDS = {
    "login": (
        "Someone signed in on the relay",
        "The relay has no accounts to sign in with, so this needed physical access or a changed system.",
    ),
    "accounts": (
        "Accounts or sign-in keys changed on the relay",
        "Nothing in Stratum adds accounts there. Set the relay up again if you did not do this.",
    ),
    "usb": (
        "A USB device was plugged into the relay",
        "Ask who was at the relay. A keyboard is needed only when someone works on it.",
    ),
    "files": (
        "Stratum's files on the relay changed outside an update",
        "Set the relay up again, and check who could reach it.",
    ),
    "boot": (
        "The relay lost power or was reset",
        "Expected after a power cut. Otherwise someone switched it off at the plug.",
    ),
    "secure_boot": (
        "Secure Boot was turned off",
        "Someone changed the firmware settings. Go to the relay, turn it on and set a firmware password.",
    ),
    "disk": (
        "The disk encryption changed",
        "A key was added to or removed from the encrypted disk. Set the relay up again if you did not do this.",
    ),
    "firewall": (
        "The relay's firewall was turned off",
        "Restart the relay. If it stays off, set the relay up again.",
    ),
    "port": (
        "A new program on the relay accepts connections",
        "Stratum did not open this port. Check what was installed on the relay.",
    ),
    "case": (
        "The relay's case was opened",
        "Reported by the switch in the case. Check the relay and who was there.",
    ),
    "moved": (
        "The relay is on another network",
        "Its router changed. Expected when it was moved or the router was replaced.",
    ),
    "network": (
        "The network settings were changed at the relay",
        "Someone used the repair menu on its screen. Ask who was there if you did not expect it.",
    ),
    "clock": (
        "The relay's clock jumped",
        "Log times around this moment can be wrong. It happens when the battery on the board is empty.",
    ),
}
HELD = {
    "switch-account": "A switch account and its password are in guard-grants.json at the site. "
    "Stratum no longer uses that file. Delete it there and change that password.",
    "access-token": "A Cloudflare Access token is stored at the site. Let /stratum/ through with a "
    "bypass policy (docs/cloudflare-access.md), take the token out of .env, then delete it in Cloudflare.",
    "proxy-password": "The proxy address at the site holds a password. Allow this computer "
    "at the proxy by its address, and take the password out of CONNECTOR_PROXY.",
}
FACTS = {
    "encrypted": bool,
    "unlock": ("tpm", "passphrase", "other"),
    "recovery": bool,
    "tpm": bool,
    "secure_boot": bool,
    "firewall": bool,
    "ssh": bool,
    "accounts": int,
    "case": ("closed", "open", "none"),
    "machine": ("physical", "virtual"),
    "system": str,
    "booted": int,
}
EVENT_ID = re.compile(r"[0-9a-f]{16,64}")
KEEP_EVENTS = 300  # per box
KEEP_SECONDS = 365 * 86400
RECOVERY_KEY = re.compile(r"[A-Z2-7-]{20,80}")
QUIET = 1800  # a box whose guard has not written for this long is said to be unwatched


def _facts(value):
    kept = {}
    for name, kind in FACTS.items():
        item = value.get(name) if isinstance(value, dict) else None
        if isinstance(kind, tuple):
            good = item in kind
        elif kind is int:
            good = type(item) is int and 0 <= item < 2**40
        elif kind is str:
            good = isinstance(item, str) and item.isprintable() and len(item) <= 80
        else:
            good = isinstance(item, kind)
        if good:
            kept[name] = item
    return kept


def _events(value, t):
    for item in value if isinstance(value, list) else ():
        if not isinstance(item, dict):
            continue
        uid, kind, at = item.get("id"), item.get("kind"), item.get("at")
        detail = item.get("detail", "")
        if (
            isinstance(uid, str)
            and EVENT_ID.fullmatch(uid)
            and kind in KINDS
            and type(at) is int
            and isinstance(detail, str)
        ):
            words = "".join(ch for ch in detail if ch.isprintable())[:200]
            yield {"i": uid, "k": kind, "s": max(0, min(at, t + 300)), "d": words}


def accept_from_site(c, remote, message):
    """Keep what a connector says about its computer. Returns the reply, or None."""
    if not isinstance(message, dict):
        return None
    t, uid = now(), remote["id"]
    held = message.get("held")
    held = sorted({h for h in held if h in HELD}) if isinstance(held, list) else []
    report = message.get("report")
    if not isinstance(report, dict):
        report = None
    row = run(
        c, "SELECT held,recovery_digest FROM box_status WHERE connector=:i", i=uid
    ).first()
    if not report and not held and not row:
        return None  # an ordinary connector with nothing to say
    if row and set(held) - set(json.loads(row.held)) or not row and held:
        tenancy.log(
            c,
            "connector",
            "credential found at a site",
            remote["name"],
            remote["tenant"],
            remote["site"],
            {"kinds": held},
        )
    run(
        c,
        """INSERT INTO box_status(connector,updated,held) VALUES(:i,:t,:h)
        ON CONFLICT(connector) DO UPDATE SET updated=excluded.updated,held=excluded.held""",
        i=uid,
        t=t,
        h=json.dumps(held),
    )
    if report:
        stamp = report.get("at")
        run(
            c,
            "UPDATE box_status SET facts=:f,reported=:r WHERE connector=:i",
            f=json.dumps(_facts(report.get("facts"))),
            r=min(stamp, t) if type(stamp) is int and stamp > 0 else t,
            i=uid,
        )
        for event in list(_events(report.get("events"), t))[-200:]:
            if run(
                c,
                """INSERT INTO box_events(connector,id,stamp,received,kind,detail)
                VALUES(:box,:i,:s,:t,:k,:d) ON CONFLICT(connector,id) DO NOTHING""",
                box=uid,
                t=t,
                **event,
            ).rowcount:
                tenancy.log(
                    c,
                    "connector",
                    "possible tampering with a box",
                    remote["name"],
                    remote["tenant"],
                    remote["site"],
                    {"kind": event["k"], "detail": event["d"]},
                )
        # Dealt with and old, or more than anyone reads.
        run(
            c,
            """DELETE FROM box_events WHERE connector=:box AND (received<:old AND acknowledged IS NOT NULL
            OR id NOT IN (SELECT id FROM box_events WHERE connector=:box
            ORDER BY received DESC,stamp DESC,id LIMIT :n))""",
            box=uid,
            old=t - KEEP_SECONDS,
            n=KEEP_EVENTS,
        )
    # A box shows its serial number on its own screen (site_box.Box.answered).
    serial = (
        run(c, "SELECT serial FROM site_connectors WHERE id=:i", i=uid).scalar()
        if report
        else None
    )
    reply = {"serial": serial} if serial else {}
    known = row.recovery_digest if row else None
    digest = message.get("recovery")
    if not isinstance(digest, str) or digest == known:
        return reply or None
    if isinstance(message.get("sealed"), str):
        store_recovery(c, uid, message["sealed"], t)
        return reply or None
    return {**reply, "send": "recovery"}


def store_recovery(c, uid, encoded, t):
    """Open and keep the sealed recovery key. One that does not open is remembered by
    its digest only, so the box is not asked for it again and again."""
    if len(encoded) > 8192:
        return
    key = None
    try:
        blob = base64.b64decode(encoded, validate=True)
        key = sealed.open_sealed(blob, uid).decode("ascii")
    except ValueError:
        if not key:
            blob = encoded.encode()
    good = bool(key and RECOVERY_KEY.fullmatch(key))
    run(
        c,
        """UPDATE box_status SET recovery_digest=:d,recovery_at=CASE WHEN :ok=1 THEN :t ELSE recovery_at END,
        recovery=CASE WHEN :ok=1 THEN :k ELSE recovery END WHERE connector=:i""",
        d=hashlib.sha256(blob).hexdigest(),
        ok=int(good),
        t=t,
        k=db.vault().encrypt(key.encode()).decode() if good and key else None,
        i=uid,
    )


def _plain_snmp(c, tenant, site):
    """Devices whose sign-in crosses the site's network readable: SNMP version 2c."""
    names = []
    for r in run(
        c,
        "SELECT name,secret FROM devices WHERE tenant=:t AND site=:s ORDER BY name",
        t=tenant,
        s=site,
    ):
        try:
            username = json.loads(db.vault().decrypt(r.secret.encode()))[0]
        except Exception:  # noqa: BLE001, S112 - a secret of another shape is not SNMP
            continue
        if str(username).split(";")[0] == "v2c":
            names.append(r.name)
    return names


def view(user, site):
    """The box panel of a site's connectors."""
    tenancy.require_admin(user, organization=True)
    t = now()
    with db.engine.connect() as c:
        rows = run(
            c,
            """SELECT k.id,k.name,b.updated,b.reported,b.facts,b.held,b.recovery_at
            FROM site_connectors k JOIN box_status b ON b.connector=k.id
            WHERE k.tenant=:t AND k.site=:s AND k.revoked IS NULL""",
            t=user["tenant"],
            s=site,
        ).all()
        events: dict[str, list] = {r.id: [] for r in rows}
        for e in run(
            c,
            """SELECT e.* FROM box_events e JOIN site_connectors k ON k.id=e.connector
            WHERE k.tenant=:t AND k.site=:s AND k.revoked IS NULL
            ORDER BY e.stamp DESC,e.id LIMIT 200""",
            t=user["tenant"],
            s=site,
        ):
            if e.connector in events:
                title, advice = KINDS.get(e.kind, (e.kind, ""))
                events[e.connector].append(
                    {
                        "id": e.id,
                        "at": e.stamp,
                        "kind": e.kind,
                        "title": title,
                        "advice": advice,
                        "detail": e.detail,
                        "acknowledged": e.acknowledged,
                        "acknowledged_by": e.acknowledged_by,
                    }
                )
        plain = _plain_snmp(c, user["tenant"], site)
    return {
        "boxes": [
            {
                "id": r.id,
                "name": r.name,
                "managed": r.reported is not None,
                "watched": r.reported is not None and t - r.reported < QUIET,
                "reported": r.reported,
                "facts": json.loads(r.facts),
                "held": [HELD[h] for h in json.loads(r.held) if h in HELD],
                "recovery": r.recovery_at,
                "events": events[r.id],
                "open": sum(not e["acknowledged"] for e in events[r.id]),
            }
            for r in rows
        ],
        "plain_snmp": plain,
    }


def _connector(c, user, uid):
    row = run(
        c,
        """SELECT id,name,site FROM site_connectors WHERE id=:i AND tenant=:t
        AND revoked IS NULL""",
        i=uid,
        t=user["tenant"],
    ).first()
    if not row:
        raise HTTPException(404, "Stratum Relay unavailable.")
    return row


def acknowledge(user, uid):
    """An administrator looked at everything the box raised so far."""
    tenancy.require_admin(user, organization=True)
    with db.engine.begin() as c:
        row = _connector(c, user, uid)
        count = run(
            c,
            """UPDATE box_events SET acknowledged=:t,acknowledged_by=:n
            WHERE connector=:i AND acknowledged IS NULL""",
            t=now(),
            n=user["name"],
            i=uid,
        ).rowcount
        if count:
            tenancy.audit(
                c,
                user,
                "acknowledge box alerts",
                row.name,
                row.site,
                {"alerts": count},
            )
    return {"acknowledged": count}


def recovery(user, uid):
    """The key that opens the box's disk when its security chip does not."""
    tenancy.require_admin(user, organization=True)
    with db.engine.begin() as c:
        row = _connector(c, user, uid)
        kept = run(
            c, "SELECT recovery FROM box_status WHERE connector=:i", i=uid
        ).scalar()
        if not kept:
            raise HTTPException(404, "This relay has not sent a recovery key.")
        tenancy.audit(c, user, "show disk recovery key", row.name, row.site)
    return {"key": db.vault().decrypt(kept.encode()).decode()}


def alerts(c, tenant, site, old):
    """(key, label, down, words) for the "box" alert rule: one per thing raised."""
    rows = run(
        c,
        """SELECT e.connector,e.id,e.kind,e.detail,e.acknowledged,k.name FROM box_events e
        JOIN site_connectors k ON k.id=e.connector
        WHERE k.tenant=:t AND k.site=:s AND k.revoked IS NULL
        ORDER BY e.received DESC,e.stamp DESC,e.id LIMIT 200""",
        t=tenant,
        s=site,
    ).all()
    for r in reversed(rows):
        key = f"{r.connector}/{r.id}"
        if r.acknowledged and not old.get(key):
            continue
        title = KINDS.get(r.kind, (r.kind,))[0]
        detail = f" ({r.detail})" if r.detail else ""
        yield (
            key,
            f"{r.name} · {title}{detail}",
            not r.acknowledged,
            ("", " · acknowledged"),
        )
    for r in run(
        c,
        """SELECT b.connector,b.held,k.name FROM box_status b
        JOIN site_connectors k ON k.id=b.connector
        WHERE k.tenant=:t AND k.site=:s AND k.revoked IS NULL""",
        t=tenant,
        s=site,
    ).all():
        key = f"{r.connector}/held"
        found = json.loads(r.held)
        if found or old.get(key):
            yield (
                key,
                f"{r.name} · A credential is stored at the site",
                bool(found),
                ("", " · removed"),
            )
