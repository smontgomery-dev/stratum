"""Boxes before and after their time at a site: in stock, on their way, swapped, blocked.

In stock: a box was set up in the office and its claim code entered once. The code is the
fingerprint of the box's own key, so from then on Stratum knows the box itself. It gets a serial number. Assigning that number to a site is all that is left to
do, and the box joins by itself wherever it is plugged in.

The serial number only picks the box in the console. What the box shows Stratum is
always its key: a box that names a serial number gets nothing for it.

The key is made in the box's security chip where there is one, and cannot leave it. A mini
PC without that chip and a virtual machine keep it in a file, so whoever copies the disk
has it too. The hub cannot tell the two apart, and a claim code works once: whichever
connects first is the box. The other one keeps asking, which copied() writes down.

Swap: another box, or a connector on another computer, takes over from one that failed.
It is a new connector with a new key that inherits the name, the place in the order, the
ports and the traffic copy it reads. The old one is revoked like a forgotten one, and its
serial number is kept as blocked. See docs/connector-box.md.
"""

import secrets
from typing import Literal

from fastapi import HTTPException
from pydantic import BaseModel, Field

import connector_log
import connector_serial
import connectors
import db
import events
import tenancy
from db import now, run

# A blocked box keeps calling. Its last try is written down once a minute at most.
TRIED_EVERY = 60
# A copy keeps asking too. One line an hour in the audit log is enough.
COPIED_EVERY = 3600


class Serial(BaseModel):
    serial: str = Field(min_length=1, max_length=20)


class Box(BaseModel):
    claim: str = Field(min_length=1, max_length=40)
    note: str = Field(default="", max_length=200)
    # A box that was installed again keeps the number on its label.
    serial: str = Field(default="", max_length=20)


class Swap(BaseModel):
    # One of the two, or neither for a computer that takes a setup code.
    serial: str = Field(default="", max_length=20)
    claim: str = Field(default="", max_length=40)
    # When the old one stops: at once, or when the new one has connected.
    old: Literal["now", "later"] = "later"


def _lock(c):
    # The lock that every change of a connector takes (connectors.lock_site).
    run(c, "UPDATE organizations SET name=name WHERE id='default'")


def number(text):
    serial = connector_serial.read(text)
    if not serial:
        raise HTTPException(
            422,
            "That is not a serial number. It looks like ST-7K3F-9Q2M; check each character.",
        )
    return serial


def fresh(c, uid):
    """A serial number that no connector and no box here has or had."""
    for attempt in range(100):
        serial = connector_serial.make(uid, attempt)
        if not run(
            c,
            """SELECT 1 FROM site_connectors WHERE serial=:s
            UNION ALL SELECT 1 FROM connector_units WHERE serial=:s""",
            s=serial,
        ).first():
            return serial
    raise RuntimeError("No free serial number")


def _spent(c, code):
    """Whether a box with this key was at a site already. It forgets that key when it
    joins, so only a copy could still ask with it."""
    return run(
        c,
        "SELECT 1 FROM site_connectors WHERE claim_code=:k AND last_seen IS NOT NULL",
        k=code,
    ).first()


def _mine(user, row):
    # One stock for all clients of a platform administrator. Everybody else sees the
    # boxes of their own organization, and no sign that there are others.
    return row and (row.tenant == user["tenant"] or user["platform_admin"])


# --------------------------------------------------------------------- in stock


def add(user, data):
    tenancy.require_admin(user, organization=True)
    code = connectors.claim_code(data.claim)
    with db.engine.begin() as c:
        _lock(c)
        t = now()
        if (
            _spent(c, code)
            or run(
                c,
                """SELECT 1 FROM site_connectors WHERE claim_code=:k AND revoked IS NULL
                AND (certificate IS NOT NULL OR expires>:t) UNION ALL
                SELECT 1 FROM connector_units WHERE claim_code=:k""",
                k=code,
                t=t,
            ).first()
        ):
            raise HTTPException(409, "That claim code was entered already.")
        serial = _again(c, user, data.serial) if data.serial else None
        if not serial:
            serial = _before(c, user, code) or fresh(c, secrets.token_hex(16))
        run(c, "DELETE FROM connector_units WHERE serial=:s", s=serial)
        run(
            c,
            """INSERT INTO connector_units(serial,tenant,claim_code,note,added,actor)
            VALUES(:s,:t,:k,:n,:now,:a)""",
            s=serial,
            t=user["tenant"],
            k=code,
            n=data.note.strip(),
            now=t,
            a=user["name"],
        )
        tenancy.audit(c, user, "take connector box into stock", serial)
    return {"serial": serial}


def _before(c, user, code):
    """The number this very box was given when its code was entered and cancelled."""
    return run(
        c,
        """SELECT serial FROM site_connectors WHERE claim_code=:k AND tenant=:t
        AND serial IS NOT NULL ORDER BY expires DESC LIMIT 1""",
        k=code,
        t=user["tenant"],
    ).scalar()


def _again(c, user, text):
    """The number of a box that was installed again. Its old key stays refused."""
    serial = number(text)
    rows = run(
        c,
        """SELECT tenant,revoked AS gone FROM site_connectors WHERE serial=:s
        UNION ALL SELECT tenant,blocked AS gone FROM connector_units WHERE serial=:s
        AND (blocked IS NOT NULL OR connector IS NULL)""",
        s=serial,
    ).all()
    if not rows or not all(_mine(user, r) for r in rows):
        raise HTTPException(404, "No relay with this serial number was here before.")
    if any(not r.gone for r in rows):
        raise HTTPException(
            409,
            "This serial number is in use. Remove that relay from its site or from the "
            "stock first.",
        )
    return serial


def remove(user, data):
    """Take a box out of the stock. It can be entered again."""
    tenancy.require_admin(user, organization=True)
    serial = number(data.serial)
    with db.engine.begin() as c:
        _lock(c)
        _stocked(c, user, serial)
        run(c, "DELETE FROM connector_units WHERE serial=:s", s=serial)
        tenancy.audit(c, user, "remove connector box from stock", serial)
    return True


def _stocked(c, user, serial):
    row = run(
        c,
        """SELECT serial,tenant,claim_code,connector,blocked FROM connector_units
        WHERE serial=:s""",
        s=serial,
    ).first()
    if not _mine(user, row):
        raise HTTPException(404, "No relay in stock has this serial number.")
    if row.blocked:
        raise HTTPException(
            409,
            "This serial number is blocked, because the relay was swapped. Install the relay "
            "again and take it into stock with its new claim code.",
        )
    if row.connector:
        raise HTTPException(409, "This relay is assigned to a site already.")
    return row


def view(user):
    tenancy.require_admin(user, organization=True)
    params = {"t": user["tenant"], "all": int(user["platform_admin"])}
    with db.engine.connect() as c:
        rows = run(
            c,
            """SELECT u.*,o.name AS organization,k.name AS name,k.site AS site,k.expires,
            k.last_seen,k.revoked FROM connector_units u
            JOIN organizations o ON o.id=u.tenant
            LEFT JOIN site_connectors k ON k.id=u.connector
            WHERE u.tenant=:t OR (:all=1 AND u.connector IS NULL AND u.blocked IS NULL)
            ORDER BY u.added DESC,u.serial""",
            **params,
        ).all()
    out: dict[str, list] = {"stock": [], "assigned": [], "blocked": []}
    t = now()
    for r in rows:
        item = {"serial": r.serial, "note": r.note, "added": r.added}
        if r.blocked:
            out["blocked"].append(
                {
                    "serial": r.serial,
                    "name": r.name,
                    "site": r.site,
                    "blocked": r.blocked,
                    "by": r.blocked_by,
                    "replaced_by": r.replaced_by,
                    "tried": r.tried,
                }
            )
        elif not r.connector:
            other = r.tenant != user["tenant"]
            out["stock"].append(
                {
                    **item,
                    "claim": r.claim_code,
                    "organization": r.organization if other else None,
                }
            )
        elif r.site and not r.last_seen and not r.revoked:
            out["assigned"].append(
                {
                    **item,
                    "site": r.site,
                    "name": r.name,
                    "expires": r.expires,
                    "expired": r.expires <= t,
                }
            )
    return out


# ------------------------------------------------------------ to and from a site


def wanted(c, user, data):
    """The box that a new registration is for: from stock by its serial number, or by
    the claim code on its screen. None for a computer that takes a setup code."""
    if data.serial and data.claim:
        raise HTTPException(422, "Give a serial number or a claim code, not both.")
    if data.serial:
        row = _stocked(c, user, number(data.serial))
        return {"serial": row.serial, "claim_code": row.claim_code}
    if not data.claim:
        return None
    code = connectors.claim_code(data.claim)
    unit = run(
        c,
        "SELECT serial,tenant,connector FROM connector_units WHERE claim_code=:k",
        k=code,
    ).first()
    if _spent(c, code) or (unit and not _mine(user, unit)):
        raise HTTPException(409, "That claim code was entered already.")
    serial = unit.serial if unit else _before(c, user, code)
    return {"serial": serial, "claim_code": code}


def assigned(c, tenant, serial, uid):
    """The box is on its way to a site as this connector, which gets its number."""
    # From the entry it had before: one that was cancelled, expired or removed.
    run(c, "UPDATE site_connectors SET serial=NULL WHERE serial=:s", s=serial)
    run(c, "UPDATE site_connectors SET serial=:s WHERE id=:i", s=serial, i=uid)
    run(
        c,
        "UPDATE connector_units SET connector=:i,tenant=:t WHERE serial=:s",
        i=uid,
        t=tenant,
        s=serial,
    )


def returned(c, uid):
    """An assignment was cancelled before the box connected: it is in stock again."""
    run(
        c,
        """UPDATE connector_units SET connector=NULL WHERE connector=:i AND blocked IS NULL
        AND NOT EXISTS(SELECT 1 FROM site_connectors WHERE id=:i
        AND (last_seen IS NOT NULL OR certificate IS NOT NULL))""",
        i=uid,
    )


def waiting(code):
    """What a box hears that has proved its key and has no site yet."""
    with db.engine.connect() as c:
        serial = run(
            c,
            "SELECT serial FROM connector_units WHERE claim_code=:k AND blocked IS NULL",
            k=code,
        ).scalar()
        spent = _spent(c, code)
    if spent:
        copied(code)
    return {"waiting": True, **({"serial": serial} if serial else {})}


def copied(code):
    """Write down that a key asks for a site although its box has one already.

    A box deletes this key when it joins, so two computers had it: a copied disk, a
    cloned virtual machine, or one put back from an old backup. Which of the two is the
    real one is not known here, so nothing is revoked."""
    t = now()
    with db.engine.begin() as c:
        row = run(
            c,
            """UPDATE site_connectors SET copied=:t WHERE claim_code=:k AND revoked IS NULL
            AND last_seen IS NOT NULL AND COALESCE(copied,0)<=:before
            RETURNING id,name,tenant,site""",
            t=t,
            k=code,
            before=t - COPIED_EVERY,
        ).first()
        if row:
            tenancy.log(
                c,
                "connector",
                "refuse copied connector key",
                row.name,
                row.tenant,
                row.site,
            )
    if row:
        events.emit("connector.rejected", connector=row.id)


# ------------------------------------------------------------------------- swap


def swap(user, uid, data):
    tenancy.require_admin(user, organization=True)
    with db.engine.begin() as c:
        _lock(c)
        old = run(
            c,
            """SELECT id,name,site,serial,last_seen,lan_address,uninstall_requested
            FROM site_connectors WHERE id=:i AND tenant=:t AND revoked IS NULL""",
            i=uid,
            t=user["tenant"],
        ).first()
        if not old:
            raise HTTPException(404, "Stratum Relay unavailable.")
        if not old.last_seen:
            raise HTTPException(
                409,
                "This Stratum Relay never connected. Cancel it and add another one.",
            )
        if old.uninstall_requested:
            raise HTTPException(409, "This Stratum Relay is being uninstalled.")
        if run(
            c,
            "SELECT 1 FROM site_connectors WHERE replaces=:i AND revoked IS NULL",
            i=uid,
        ).first():
            raise HTTPException(
                409,
                "A replacement is waiting to connect already. Cancel that one first.",
            )
        made = connectors.register(
            c,
            user,
            connectors.Pair(
                site=old.site,
                name=_spare_name(c, user["tenant"], old.site, old.name),
                serial=data.serial,
                claim=data.claim,
            ),
            replaces=uid,
        )
        tenancy.audit(
            c,
            user,
            "swap connector",
            old.name,
            old.site,
            {"serial": old.serial, "replaced_by": made["serial"]},
        )
        if data.old == "now":
            take_over(c, made["id"], user["name"])
        # What the new box cannot take over by itself: devices and DHCP/DNS agents
        # know the old one's address, and agents its certificate.
        agents = run(
            c,
            """SELECT COUNT(*) FROM dhcp_servers WHERE tenant=:t AND site=:s
            AND paired IS NOT NULL""",
            t=user["tenant"],
            s=old.site,
        ).scalar()
    return {**made, "address": old.lan_address, "agents": int(agents or 0)}


def _spare_name(c, tenant, site, name):
    """Its name until it takes over: two connectors of a site never share one."""
    for i in range(1, 100):
        spare = f"{name[:58]}-new" + (str(i) if i > 1 else "")
        if not connectors.named(c, tenant, site, spare):
            return spare
    raise HTTPException(409, "Remove the waiting Stratum Relays of this site first.")


def take_over(c, uid, actor="connector"):
    """The replacement gets what was set for the old connector, and the old one is
    revoked and blocked. All in the caller's transaction, so there is no moment with
    both or with neither."""
    import connector_removal

    new = run(
        c,
        "SELECT id,tenant,site,serial,replaces FROM site_connectors WHERE id=:i",
        i=uid,
    ).one()
    old = run(
        c,
        """SELECT id,name,priority,syslog_port,trap_port,ports_changed,serial,revoked
        FROM site_connectors WHERE id=:i AND tenant=:t AND site=:s""",
        i=new.replaces,
        t=new.tenant,
        s=new.site,
    ).first()
    run(c, "UPDATE site_connectors SET replaces=NULL WHERE id=:i", i=uid)
    if not old:
        return
    t = now()
    run(
        c,
        """UPDATE site_connectors SET revoked=COALESCE(revoked,:t),session_id=NULL,
        code_hash=NULL WHERE id=:i""",
        t=t,
        i=old.id,
    )
    run(
        c,
        "UPDATE site_connectors SET removed_by=COALESCE(removed_by,:a) WHERE id=:i",
        a=actor,
        i=old.id,
    )
    connector_log.note(
        c, uid, "swap", f"Took over from {old.serial or old.name}", tone="good"
    )
    if not connectors.named(c, new.tenant, new.site, old.name):
        run(
            c,
            "UPDATE site_connectors SET name=:n WHERE id=:i",
            n=old.name,
            i=uid,
        )
    run(
        c,
        """UPDATE site_connectors SET priority=:p,syslog_port=:syslog,trap_port=:traps,
        ports_changed=:changed WHERE id=:i""",
        p=old.priority,
        syslog=old.syslog_port,
        traps=old.trap_port,
        changed=old.ports_changed,
        i=uid,
    )
    # The copy of the firewall's traffic that was read there (decrypted.py).
    run(
        c,
        "UPDATE decrypted_sites SET connector=:new WHERE tenant=:t AND site=:s AND connector=:old",
        new=uid,
        old=old.id,
        t=new.tenant,
        s=new.site,
    )
    block(c, new, old, actor, t)
    if gone := run(c, "SELECT * FROM site_connectors WHERE id=:i", i=old.id).first():
        connector_removal.clear(c, gone)
    tenancy.log(
        c,
        actor,
        "connector replaced and blocked",
        old.name,
        new.tenant,
        new.site,
        {"serial": old.serial, "replaced_by": new.serial},
    )


def block(c, new, old, actor, t):
    if not old.serial:
        return
    run(
        c,
        """INSERT INTO connector_units(serial,tenant,added,actor,connector,blocked,
        blocked_by,replaced_by) VALUES(:s,:t,:now,:a,:i,:now,:a,:r)
        ON CONFLICT(serial) DO UPDATE SET connector=excluded.connector,
        blocked=excluded.blocked,blocked_by=excluded.blocked_by,
        replaced_by=excluded.replaced_by,claim_code=NULL""",
        s=old.serial,
        t=new.tenant,
        now=t,
        a=actor,
        i=old.id,
        r=new.serial,
    )


def refused(certificate):
    """Write down that a blocked box tried to connect. It was refused already."""
    t = now()
    with db.engine.begin() as c:
        row = run(
            c,
            """UPDATE connector_units SET tried=:t WHERE blocked IS NOT NULL
            AND COALESCE(tried,0)<=:before AND connector IN (SELECT id FROM site_connectors
            WHERE certificate=:f OR next_certificate=:f OR previous_certificate=:f)
            RETURNING serial,connector""",
            t=t,
            before=t - TRIED_EVERY,
            f=certificate,
        ).first()
    if row:
        events.emit("connector.certificate.retired_used", connector=row.connector)
