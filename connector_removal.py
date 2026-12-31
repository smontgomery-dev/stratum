"""Taking a site connector out of Stratum, so that nothing of it stays behind.

One way for all of them. A connector that is connected is told to stop and to delete its
key; once it confirms, or after ten minutes without an answer, it is gone. One that is
offline, or never came, is gone at once. In both cases its certificate ends, what other
pages kept about it goes, an alert that is open about it is closed, and what was set up to
use it lets go. What happened at the site (history, audit log, logs of devices) stays.

preview() says beforehand what the site loses. overdue() finishes what nobody finished.
"""

import json
from types import SimpleNamespace

from fastapi import HTTPException
from pydantic import BaseModel
from sqlalchemy.exc import SQLAlchemyError

import connector_stock
import connectors
import db
import tenancy
from db import now, run

FINISH = 600  # seconds a connector has to confirm that it stopped
UNUSED = 7 * 86400  # a setup code nobody used goes this long after it ran out
OLD = 30 * 86400  # offline this long: worth asking whether it still exists
SHOWN = 90 * 86400  # how long a removed connector is still listed as removed
# What only says how the connector is right now.
STATES = (
    "connector_health",
    "connector_health_history",
    "connector_listeners",
    "connector_self",
    "connector_web",
    "connector_web_grants",
    "connector_lines",
    "decoy_status",
    "feed_status",
    "dns_status",
    "lan_watch",
    "flow_receivers",
    "radius_receivers",
)


class Removal(BaseModel):
    # Do not wait for the connector, for example because its computer is gone.
    now: bool = False
    # A box that is lost or stolen: its serial number may never join again.
    block: bool = False
    # Afterwards this server reads the devices of the site itself.
    local: bool = False


def _row(c, user, uid):
    row = run(
        c,
        "SELECT * FROM site_connectors WHERE id=:i AND tenant=:t AND revoked IS NULL",
        i=uid,
        t=user["tenant"],
    ).first()
    if not row:
        raise HTTPException(404, "Stratum Relay unavailable.")
    return row


def _others(c, row):
    return run(
        c,
        """SELECT COUNT(*) FROM site_connectors WHERE tenant=:t AND site=:s AND id<>:i
        AND revoked IS NULL AND uninstall_requested IS NULL AND certificate IS NOT NULL""",
        t=row.tenant,
        s=row.site,
        i=row.id,
    ).scalar()


def preview(user, uid):
    """What removing this one means for its site, before anybody decides."""
    import listeners

    tenancy.require_admin(user, organization=True)
    with db.engine.connect() as c:
        row = _row(c, user, uid)
        scope = {"t": row.tenant, "s": row.site}
        others = _others(c, row)
        devices = run(
            c,
            """SELECT COUNT(*) FROM devices WHERE tenant=:t AND site=:s AND parent IS NULL""",
            **scope,
        ).scalar()
        agents = run(
            c,
            """SELECT COUNT(*) FROM dhcp_servers WHERE tenant=:t AND site=:s
            AND paired IS NOT NULL""",
            **scope,
        ).scalar()
        heir = run(
            c,
            "SELECT name FROM site_connectors WHERE replaces=:i AND revoked IS NULL",
            i=uid,
        ).scalar()
    state = connectors.connection_state(row, now())
    heard = listeners.view(user, row.site, uid)["connectors"] if row.certificate else []
    senders = {
        s["address"]
        for item in (heard[0]["listeners"] if heard else [])
        for s in item["senders"]
        if (s["last"] or 0) > now() - 7 * 86400
    }
    return {
        "id": row.id,
        "name": row.name,
        "site": row.site,
        "serial": row.serial,
        "state": state,
        "last_seen": row.last_seen,
        "address": row.lan_address,
        "runtime": row.runtime_kind,
        "asked": row.uninstall_requested,
        "last": bool(row.certificate) and not others,
        "devices": int(devices),
        "agents": int(agents),
        "senders": len(senders),
        "replacement": heir,
    }


def remove(user, uid, data):
    tenancy.require_admin(user, organization=True)
    with db.engine.begin() as c:
        connector_stock._lock(c)
        row = _row(c, user, uid)
        t = now()
        if data.local and _others(c, row):
            raise HTTPException(
                409,
                "Another Stratum Relay reads the devices of this site. Remove that one first.",
            )
        if data.local:
            tenancy.needs_relay(c, row.tenant, row.site)
        run(
            c,
            """UPDATE site_connectors SET removed_by=:a,then_local=:l,then_block=:b
            WHERE id=:i""",
            a=user["name"],
            l=int(data.local),
            b=int(data.block),
            i=uid,
        )
        up = connectors.connection_state(row, t) == "connected"
        if row.certificate and up and not data.now:
            run(
                c,
                """UPDATE site_connectors SET uninstall_requested=COALESCE(uninstall_requested,:t)
                WHERE id=:i""",
                t=t,
                i=uid,
            )
            tenancy.audit(c, user, "uninstall connector", row.name, row.site)
            return {"removed": False}
        end(c, uid)
        tenancy.audit(c, user, "forget connector", row.name, row.site)
    return {"removed": True}


def end(c, uid):
    """Its certificate ends now, and what was kept about it goes."""
    row = run(
        c,
        """UPDATE site_connectors SET revoked=:t,session_id=NULL,code_hash=NULL
        WHERE id=:i AND revoked IS NULL RETURNING *""",
        t=now(),
        i=uid,
    ).first()
    if row:
        connector_stock.returned(c, uid)
        clear(c, row)
    return row


def clear(c, row):
    """What is left of a connector whose certificate has ended. Never undoes that: a
    part that cannot be cleared is left and the rest goes on."""

    def part(work, *args):
        try:
            with c.begin_nested():
                work(c, row, *args)
        except (SQLAlchemyError, HTTPException, ValueError, LookupError):
            return

    run(c, "DELETE FROM connection_checks WHERE remote_owner=:i", i=row.id)
    part(_states)
    part(_alerts)
    if row.then_block:
        part(_block)
    if row.then_local:
        part(_local)


def _states(c, row):
    for table in STATES:
        run(c, f"DELETE FROM {table} WHERE connector=:i", i=row.id)
    run(c, "DELETE FROM syslog_receivers WHERE name=:i", i=row.id)
    # The network card that a copy of the site's traffic was read from is gone with it,
    # unless a replacement is on its way that takes the setting over.
    run(
        c,
        """DELETE FROM decrypted_sites WHERE tenant=:t AND site=:s AND connector=:i
        AND NOT EXISTS(SELECT 1 FROM site_connectors k WHERE k.replaces=:i
        AND k.revoked IS NULL)""",
        t=row.tenant,
        s=row.site,
        i=row.id,
    )
    run(
        c,
        """UPDATE box_events SET acknowledged=:t,acknowledged_by=:a
        WHERE connector=:i AND acknowledged IS NULL""",
        t=now(),
        a=row.removed_by or "connector",
        i=row.id,
    )


def _alerts(c, row):
    """Tell the channels that got an alarm about it that there is nothing to wait for."""
    import alerts

    for rule in run(
        c,
        "SELECT kind,channels,snapshot FROM alert_rules WHERE tenant=:t AND site=:s",
        t=row.tenant,
        s=row.site,
    ).all():
        held = json.loads(rule.snapshot)
        if not isinstance(held, dict):
            continue
        mine = [k for k in held if k.lstrip("~").split("/")[0] == row.id]
        if not mine:
            continue
        for key in mine:
            if held.pop(key) is True and not key.startswith("~"):
                alerts.emit(
                    c,
                    row.tenant,
                    row.site,
                    rule.kind,
                    json.loads(rule.channels),
                    f"{row.name} · removed from Stratum",
                    ref=f"{rule.kind}/{key}",
                    state="up",
                )
        run(
            c,
            """UPDATE alert_rules SET snapshot=:v WHERE tenant=:t AND site=:s AND kind=:k""",
            v=json.dumps(held),
            t=row.tenant,
            s=row.site,
            k=rule.kind,
        )


def _block(c, row):
    nobody = SimpleNamespace(tenant=row.tenant, serial=None)
    connector_stock.block(c, nobody, row, row.removed_by or "connector", now())


def _local(c, row):
    connectors.back_to_worker(c, row.tenant, row.site)
    tenancy.log(
        c,
        row.removed_by or "connector",
        "restore polling worker",
        row.site,
        row.tenant,
        row.site,
    )


def overdue(c):
    """Finish removals that nobody confirmed, and drop setup codes that nobody used."""
    t = now()
    for uid, name, tenant, site, by in run(
        c,
        """SELECT id,name,tenant,site,removed_by FROM site_connectors WHERE revoked IS NULL
        AND ((uninstall_requested IS NOT NULL AND uninstall_requested<:cut)
        OR (certificate IS NULL AND last_seen IS NULL AND expires<:unused)) LIMIT 50""",
        cut=t - FINISH,
        unused=t - UNUSED,
    ).all():
        if end(c, uid):
            tenancy.log(c, by or "connector", "forget connector", name, tenant, site)


def recent(c, tenant):
    """Connectors that were removed lately, and whether they stopped by themselves."""
    return [
        {
            "id": r.id,
            "name": r.name,
            "site": r.site,
            "serial": r.serial,
            "runtime": r.runtime_kind,
            "at": r.revoked,
            "by": r.removed_by,
            "stopped": bool(r.uninstalled),
            # A mini PC or virtual machine of ours, where nobody can sign in.
            "box": json.loads(r.facts or "{}").get("machine"),
            "blocked": bool(r.blocked),
        }
        for r in run(
            c,
            """SELECT k.id,k.name,k.site,k.serial,k.runtime_kind,k.revoked,k.removed_by,
            k.uninstalled,u.blocked,b.facts FROM site_connectors k
            LEFT JOIN box_status b ON b.connector=k.id
            LEFT JOIN connector_units u ON u.connector=k.id
            WHERE k.tenant=:t AND k.revoked>:cut AND k.last_seen IS NOT NULL
            ORDER BY k.revoked DESC LIMIT 50""",
            t=tenant,
            cut=now() - SHOWN,
        )
    ]


def empty_sites(c, tenant):
    """Sites that wait for a connector and have none: nothing reads their devices."""
    return [
        {"site": r.site, "devices": int(r.devices)}
        for r in run(
            c,
            """SELECT r.site,(SELECT COUNT(*) FROM devices d WHERE d.tenant=r.tenant
            AND d.site=r.site AND d.parent IS NULL) AS devices FROM remote_sites r
            WHERE r.tenant=:t AND NOT EXISTS(SELECT 1 FROM site_connectors k
            WHERE k.tenant=r.tenant AND k.site=r.site AND k.revoked IS NULL)
            ORDER BY r.site""",
            t=tenant,
        )
    ]
