"""Site assignments and certificate-bound connector sessions in the full install.

Administrators of the whole organization manage the connectors of its sites. Every
statement is limited to the caller's organization. A connector gets the sign-in
details of the devices at its site, so site administrators cannot pair one.
"""

import hashlib
import json
import re
import secrets

from fastapi import HTTPException
from pydantic import BaseModel, Field

import connector_pki
import db
import events
import tenancy
from db import now, run

# Long enough for a one-line site install to set up Docker and build first.
PAIR_SECONDS = 3600
OFFLINE_SECONDS = 15
# Warn this long before a connector's client certificate stops it connecting.
CERTIFICATE_WARN_SECONDS = 30 * 86400


def certificate_state(expires, t):
    """Classify a connector client certificate by its notAfter time."""
    if not expires:
        return None
    if expires <= t:
        return "expired"
    return "expiring" if expires - t <= CERTIFICATE_WARN_SECONDS else "valid"


# A preferred connector that reconnects waits this long before taking work back,
# so a flapping WAN link cannot bounce polling between two site hosts.
HOLD_SECONDS = 30


class Pair(BaseModel):
    site: str = Field(min_length=1, max_length=80)
    name: str = Field(pattern=r"^[\w.-]{1,64}$")
    # The code on the screen of a box that is waiting to be taken in (docs/connector-box.md).
    claim: str = Field(default="", max_length=40)
    # Or the serial number of a box in stock (connector_stock.py).
    serial: str = Field(default="", max_length=20)


# A box may be entered here long before it is unpacked at the site.
CLAIM_SECONDS = 90 * 86400
CLAIM_CODE = re.compile(r"[A-Z2-7]{16}")


def claim_code(text):
    """A typed claim code as the box writes it. Base32 has no 0, 1 or 8, so a digit
    that was read for a letter is put right."""
    plain = re.sub(r"[\s-]", "", text).upper().translate(str.maketrans("018", "OIB"))
    if not CLAIM_CODE.fullmatch(plain):
        raise HTTPException(
            422,
            "That is not a claim code. It has 16 letters and digits, like "
            "ABCD-EFGH-2345-MNOP.",
        )
    return "-".join(plain[i : i + 4] for i in range(0, 16, 4))


class Failover(BaseModel):
    site: str = Field(min_length=1, max_length=80)
    mode: str = Field(pattern=r"^(shared|standby)$")


def digest(code):
    return hashlib.sha256(code.encode()).hexdigest()


def live(c, tenant, site, t):
    """Connected registrations for a site, most preferred first."""
    return run(
        c,
        """SELECT id,connected_at,relay_seen FROM site_connectors WHERE tenant=:tenant AND site=:site
        AND revoked IS NULL AND session_id IS NOT NULL AND last_seen>:cut
        AND uninstall_requested IS NULL
        ORDER BY priority,expires,id""",
        tenant=tenant,
        site=site,
        cut=t - OFFLINE_SECONDS,
    ).all()


def active(c, tenant, site, t):
    """The single connector allowed to claim new work in standby mode."""
    rows = live(c, tenant, site, t)
    settled = [
        r for r in rows if r.connected_at is None or r.connected_at <= t - HOLD_SECONDS
    ]
    # One that carries the server's traffic to the devices goes first: without the
    # relay (an outdated connector) nothing at the site is read.
    carrying = [r for r in settled if (r.relay_seen or 0) > t - OFFLINE_SECONDS]
    pick = carrying or settled or rows
    return pick[0].id if pick else None


def status(user, site):
    tenancy.require_admin(user, organization=True)
    with db.engine.connect() as c:
        params = {"tenant": user["tenant"], "site": site}
        found = run(
            c,
            """SELECT r.failover,r.updates FROM sites s LEFT JOIN remote_sites r
            ON r.tenant=s.tenant AND r.site=s.name WHERE s.tenant=:tenant AND s.name=:site""",
            **params,
        ).first()
        if found is None:
            raise HTTPException(404, "Site unavailable.")
        mode = found.failover or "shared"
        release = connector_updates.central()
        t = now()
        leader = active(c, user["tenant"], site, t) if mode == "standby" else None
        entries = []
        stages = connector_rollout.notes(c, user["tenant"], t)
        named = connector_updates.labels(
            c,
            [
                r.code_version
                for r in run(
                    c,
                    """SELECT code_version FROM site_connectors WHERE tenant=:tenant
                    AND site=:site AND revoked IS NULL""",
                    **params,
                )
            ],
        )
        for item in run(
            c,
            """SELECT id,name,expires,last_seen,certificate,session_id,connected_at,
            last_result,results,code_version,code_mode,runtime_kind,runtime_api,can_update,
            update_problem,rejected,offered,offered_at,update_requested,certificate_expires,
            uninstall_requested,lan_address,certificate_issued,next_issued,rotate_requested,
            can_rotate,rotation_problem,key_store,key_best,retired_used,outer_version,
            outer_updater,outer_state,outer_problem,outer_rejected,outer_offered,
            outer_offered_at,outer_requested,relay_seen,claim_code,serial,replaces,copied FROM site_connectors
            WHERE tenant=:tenant AND site=:site AND revoked IS NULL
            ORDER BY priority,expires,id""",
            **params,
        ):
            state = connection_state(item, t)
            role = None
            if state == "connected":
                role = (
                    "sharing"
                    if mode == "shared"
                    else "active"
                    if item.id == leader
                    else "standby"
                )
            entries.append(
                {
                    "id": item.id,
                    "name": item.name,
                    "serial": item.serial,
                    # The connector it takes over from when it first connects.
                    "replaces": item.replaces,
                    # A second computer had this box's first key (connector_stock.copied).
                    "copied": item.copied
                    if item.copied and t - item.copied < RETIRED_SHOWN
                    else None,
                    "state": state,
                    "role": role,
                    "preferred": False,
                    "last_seen": item.last_seen,
                    "connected_since": item.connected_at
                    if state == "connected"
                    else None,
                    "last_result": item.last_result,
                    "results": item.results,
                    "expires": None if item.certificate else item.expires,
                    # The box this entry waits for, until it has come online once.
                    "claim": item.claim_code if not item.last_seen else None,
                    "fingerprint": item.certificate,
                    # Recorded at each handshake. None until a connector reconnects after 027.
                    "certificate_expires": item.certificate_expires
                    if item.certificate
                    else None,
                    "certificate": certificate_state(item.certificate_expires, t)
                    if item.certificate
                    else None,
                    **versions(
                        item, release, found.updates or "auto", t, named, stages
                    ),
                    "rotation": rotation_state(item, t),
                    "key": key_state(item, t),
                    "address": item.lan_address,
                    # Whether the server reaches the devices through it (site_relay.py).
                    "relay": (item.relay_seen or 0) > t - OFFLINE_SECONDS
                    if state == "connected"
                    else None,
                    "uninstall": uninstall_state(item, state, t),
                }
            )
        # Uninstalled in the last day: the console shows how to remove them from the host.
        removed = [
            {"id": r.id, "name": r.name, "runtime": r.runtime_kind, "at": r.uninstalled}
            for r in run(
                c,
                """SELECT id,name,runtime_kind,uninstalled FROM site_connectors
                WHERE tenant=:tenant AND site=:site AND uninstalled>:cut ORDER BY uninstalled DESC""",
                cut=t - 86400,
                **params,
            )
        ]
        paired = [e for e in entries if e["fingerprint"]]
        if paired:
            paired[0]["preferred"] = True
        up = sum(e["state"] == "connected" for e in paired)
        if not paired:
            redundancy = "none"
        elif not up:
            redundancy = "down"
        elif len(paired) == 1:
            redundancy = "single"
        else:
            redundancy = "redundant" if up >= 2 else "degraded"
        hub = run(
            c, "SELECT certificate_expires FROM hub_status WHERE name='hub'"
        ).first()
        # The hub serves every organization: its certificate concerns whoever runs it.
        shown = hub and user["platform_admin"]
        hub_expires = hub.certificate_expires if shown else None
        return {
            "remote": found.failover is not None,
            # The hub's own server certificate, as read when the hub last started.
            "hub": {
                "certificate_expires": hub_expires,
                "certificate": certificate_state(hub_expires, t),
            },
            "failover": mode,
            "redundancy": redundancy,
            "updates": found.updates or "auto",
            "release": release,
            "connectors": entries,
            "uninstalled": removed,
        }


def listing(user):
    """Every connector of the organization, by site. Its dialog has the details."""
    tenancy.require_admin(user, organization=True)
    t = now()
    with db.engine.connect() as c:
        release = connector_updates.central()
        rows = run(
            c,
            """SELECT k.*,r.updates FROM site_connectors k LEFT JOIN remote_sites r
            ON r.tenant=k.tenant AND r.site=k.site
            WHERE k.tenant=:t AND k.revoked IS NULL AND k.uninstalled IS NULL
            ORDER BY k.site,k.priority,k.expires,k.id""",
            t=user["tenant"],
        ).all()
        named = connector_updates.labels(c, [r.code_version for r in rows])
        health = connector_health.brief(c, user)
        stages = connector_rollout.notes(c, user["tenant"], t)
        machines = {
            b.connector: json.loads(b.facts).get("machine")
            for b in run(
                c,
                """SELECT b.connector,b.facts FROM box_status b JOIN site_connectors k
                ON k.id=b.connector WHERE k.tenant=:t AND k.revoked IS NULL""",
                t=user["tenant"],
            )
        }
        busy = connector_log.busy(c, user["tenant"])
    return [
        {
            "id": r.id,
            "site": r.site,
            "name": r.name,
            "serial": r.serial,
            "state": connection_state(r, t),
            "last_seen": r.last_seen,
            "expires": None if r.certificate else r.expires,
            "address": r.lan_address,
            # physical (Stratum Connector), virtual (Stratum VConnector) or not a box.
            "machine": machines.get(r.id),
            "policy": r.updates or "auto",
            **{
                k: v
                for k, v in versions(
                    r, release, r.updates or "auto", t, named, stages
                ).items()
                if k in ("version", "update", "update_note", "runtime")
            },
            "health": health.get(r.id),
            "hour": busy.get(r.id),
        }
        for r in rows
    ]


def connection_state(item, t):
    if not item.certificate:
        return "pending" if item.expires > t else "expired"
    if item.session_id and item.last_seen > t - OFFLINE_SECONDS:
        return "connected"
    return "offline"


def uninstall_state(item, state, t):
    """None, or waiting (not seen since the request) or unsupported (still running old code)."""
    asked = item.uninstall_requested
    if not asked:
        return None
    if state == "connected" and t - asked > UNINSTALL_WAIT:
        return "unsupported"
    return "waiting"


def versions(item, release, policy, t, named=None, stages=None):
    if not item.certificate:
        return {"version": None, "update": None, "update_note": None, "runtime": None}
    target = (
        release.get("version2", release["version"])
        if (item.runtime_api or 0) >= 2
        else release["version"]
    )
    state, note = connector_updates.describe(item, target, policy, t)
    part = "code"
    if state in ("current", "incompatible") and item.runtime_kind:
        # The code matches: say what the install around it still needs. Code that
        # needs a newer install gets one the same way.
        around = outer_release.describe(item, item.runtime_kind, policy, t)
        if around:
            part = item.runtime_kind
            state, note = around
    # Its updater said why, which says more.
    told = part != "code" and item.outer_problem
    if state == "queued" and policy == "auto" and not told and (stages or {}).get(part):
        note = stages[part] + " Choose Update to install it here now."
    code = item.code_version
    # Code that matches carries this server's version, also when an earlier Stratum
    # already shipped the same code. Other code is named by the release it came with.
    label = (code and code == target and release.get("label")) or (named or {}).get(
        code
    )
    return {
        "version": label or (code[:12] if code else None),
        "code": code[:12] if code else None,
        "update": state,
        "update_note": note,
        "runtime": item.runtime_kind,
        "launcher": item.runtime_api,
        "outer": item.outer_version,
    }


def rotation_state(item, t):
    """How this connector's certificate is kept fresh, for the console."""
    if not item.certificate:
        return None
    every = connector_pki.rotate_days() * 86400
    issued = item.certificate_issued
    if not item.can_rotate:
        state = "manual"  # older connector code, or operator certificates
    elif item.rotation_problem:
        state = "problem"
    elif item.rotate_requested or (item.next_issued and t - item.next_issued < 600):
        state = "rotating"
    else:
        state = "automatic"
    return {
        "state": state,
        "issued": issued,
        "next": (issued + every) if issued and state != "manual" else None,
        "every_days": connector_pki.rotate_days(),
        "problem": item.rotation_problem,
    }


# Where a connector keeps its private key, as it reports it (connector_keys.py).
KEY_STORES = ("tpm", "cng-tpm", "cng", "file")
KEY_PROTECTED = ("tpm", "cng-tpm", "cng")
# A retired certificate that was presented is shown in the console this long.
RETIRED_SHOWN = 7 * 86400


def key_state(item, t):
    """Key protection for the console: the store in use, whether the key can be
    copied from the host, and when an old certificate was last presented."""
    if not item.certificate:
        return None
    store = item.key_store if item.key_store in KEY_STORES else None
    used = item.retired_used
    return {
        "store": store,
        "hardware": store in ("tpm", "cng-tpm"),
        "protected": store in KEY_PROTECTED,
        # A better store exists on that host: the next rotation moves the key.
        "moving": bool(store == "file" and item.key_best in KEY_PROTECTED),
        "retired_used": used if used and t - used < RETIRED_SHOWN else None,
    }


def lock_site(c, tenant, site):
    # Serialize changes with site edits, enrollment, and leases on existing devices.
    run(c, "UPDATE organizations SET name=name WHERE id='default'")
    networks = run(
        c,
        """UPDATE sites SET location=location WHERE tenant=:t AND name=:s RETURNING networks""",
        t=tenant,
        s=site,
    ).scalar()
    if networks is None:
        raise HTTPException(404, "Site unavailable.")
    run(c, "UPDATE devices SET site=site WHERE tenant=:t AND site=:s", t=tenant, s=site)
    return networks


def issue(user, data):
    tenancy.require_admin(user, organization=True)
    with db.engine.begin() as c:
        return register(c, user, data)


def register(c, user, data, replaces=None):
    """A new connector of a site that waits for its computer: a setup code to type
    there, or a box that is known by its key and joins by itself. replaces: the
    connector it takes over from (connector_stock.swap)."""
    tenant, site = user["tenant"], data.site
    if not lock_site(c, tenant, site):
        raise HTTPException(422, "Assign management networks to this site first.")
    uid, t = secrets.token_hex(16), now()
    unit = connector_stock.wanted(c, user, data)
    claimed = unit["claim_code"] if unit else None
    # A box brings its own key, so there is no code to hand out.
    code = None if claimed else secrets.token_urlsafe(32)
    lasts = CLAIM_SECONDS if claimed else PAIR_SECONDS
    params = {"t": tenant, "s": site}
    if not run(
        c, "SELECT 1 FROM remote_sites WHERE tenant=:t AND site=:s", **params
    ).first():
        if run(
            c,
            """SELECT 1 FROM devices WHERE tenant=:t AND site=:s AND (
                until_at>:now OR id IN (SELECT device FROM reserved_devices)
                OR id IN (SELECT device FROM console_sessions WHERE expires>:now))
                UNION ALL SELECT 1 FROM connection_checks WHERE tenant=:t AND site=:s AND expires>:now""",
            now=t,
            **params,
        ).first():
            raise HTTPException(
                409,
                "Wait for active polls, tests, console sessions or vPC changes to finish.",
            )
        run(c, "INSERT INTO remote_sites(tenant,site) VALUES(:t,:s)", **params)
        run(c, "UPDATE devices SET due=0 WHERE tenant=:t AND site=:s", **params)
    if named(c, tenant, site, data.name):
        raise HTTPException(
            409, "Revoke the existing Stratum Sensor or choose another name."
        )
    if (
        claimed
        and run(
            c,
            """SELECT 1 FROM site_connectors WHERE claim_code=:k AND revoked IS NULL
            AND (certificate IS NOT NULL OR expires>:now)""",
            k=claimed,
            now=t,
        ).first()
    ):
        raise HTTPException(409, "That claim code was entered already.")
    # A box that had a number keeps it: assigned() moves it from the entry before.
    before = unit and unit["serial"]
    serial = None if before else connector_stock.fresh(c, uid)
    run(
        c,
        """INSERT INTO site_connectors(id,tenant,site,name,expires,code_hash,claim_code,
        serial,replaces,priority)
        VALUES(:i,:t,:s,:n,:e,:h,:k,:serial,:old,(SELECT 100+COUNT(*) FROM site_connectors
            WHERE tenant=:t AND site=:s))""",
        i=uid,
        n=data.name,
        e=t + lasts,
        h=digest(code) if code else None,
        k=claimed,
        serial=serial,
        old=replaces,
        **params,
    )
    if before:
        serial = before
        connector_stock.assigned(c, tenant, serial, uid)
    tenancy.audit(
        c,
        user,
        "enter connector claim code" if claimed else "issue connector code",
        data.name,
        site,
        {"serial": serial},
    )
    made = {"id": uid, "serial": serial, "expires": t + lasts}
    return {**made, "claim": claimed} if claimed else {**made, "code": code}


def named(c, tenant, site, name):
    return run(
        c,
        """SELECT id FROM site_connectors WHERE tenant=:t AND site=:s
        AND name=:n AND revoked IS NULL""",
        t=tenant,
        s=site,
        n=name,
    ).scalar()


def revoke(user, uid):
    tenancy.require_admin(user, organization=True)
    with db.engine.begin() as c:
        row = run(
            c,
            """UPDATE site_connectors SET revoked=:t,session_id=NULL,code_hash=NULL
            WHERE id=:i AND tenant=:tenant AND revoked IS NULL RETURNING name,site""",
            t=now(),
            i=uid,
            tenant=user["tenant"],
        ).first()
        if not row:
            raise HTTPException(404, "Stratum Sensor unavailable.")
        connector_stock.returned(c, uid)
        # Keep a running device lease until timeout to avoid simultaneous reads.
        run(c, "DELETE FROM connection_checks WHERE remote_owner=:i", i=uid)
        tenancy.audit(c, user, "revoke connector", row.name, row.site)
    return True


# A connector that keeps checking in this long after an uninstall request runs code
# from before remote uninstall. The console then offers Forget.
UNINSTALL_WAIT = 90


def uninstall(user, uid):
    """Ask a connector to stop and remove its pairing at its next check-in.

    The hub revokes it once it confirms (connector_hub.exchange). It claims no new
    work from now on. An offline connector stays listed until it confirms or an
    administrator chooses Forget.
    """
    tenancy.require_admin(user, organization=True)
    with db.engine.begin() as c:
        row = run(
            c,
            """UPDATE site_connectors SET uninstall_requested=:t
            WHERE id=:i AND tenant=:tenant AND revoked IS NULL AND certificate IS NOT NULL
            RETURNING name,site""",
            t=now(),
            i=uid,
            tenant=user["tenant"],
        ).first()
        if not row:
            raise HTTPException(
                404,
                "Stratum Sensor unavailable. A Stratum Sensor that never paired can be forgotten.",
            )
        tenancy.audit(c, user, "uninstall connector", row.name, row.site)
    return True


def forget(user, uid):
    """Remove a connector that is gone or offline: revoke its certificate and drop it from the site."""
    tenancy.require_admin(user, organization=True)
    with db.engine.begin() as c:
        row = run(
            c,
            """UPDATE site_connectors SET revoked=:t,session_id=NULL,code_hash=NULL
            WHERE id=:i AND tenant=:tenant AND revoked IS NULL RETURNING name,site""",
            t=now(),
            i=uid,
            tenant=user["tenant"],
        ).first()
        if not row:
            raise HTTPException(404, "Stratum Sensor unavailable.")
        connector_stock.returned(c, uid)
        run(c, "DELETE FROM connection_checks WHERE remote_owner=:i", i=uid)
        tenancy.audit(c, user, "forget connector", row.name, row.site)
    return True


def uninstalled(c, remote):
    """The connector confirmed it stopped and removed its pairing. Revoke it now."""
    row = run(
        c,
        """UPDATE site_connectors SET revoked=:t,uninstalled=:t,session_id=NULL,code_hash=NULL
        WHERE id=:i AND uninstall_requested IS NOT NULL AND revoked IS NULL RETURNING name,site,tenant""",
        t=now(),
        i=remote["id"],
    ).first()
    if row:
        run(c, "DELETE FROM connection_checks WHERE remote_owner=:i", i=remote["id"])
        tenancy.log(
            c, "connector", "connector uninstalled", row.name, row.tenant, row.site
        )
    return bool(row)


def restore(user, site):
    tenancy.require_admin(user, organization=True)
    with db.engine.begin() as c:
        lock_site(c, user["tenant"], site)
        params = {"t": user["tenant"], "s": site}
        if run(
            c,
            """SELECT 1 FROM site_connectors WHERE tenant=:t AND site=:s AND revoked IS NULL""",
            **params,
        ).first():
            raise HTTPException(
                409, "Revoke all Stratum Sensors before restoring the polling worker."
            )
        if run(
            c,
            """SELECT 1 FROM guard_locks l JOIN devices d ON d.id=l.device
                WHERE tenant=:t AND site=:s""",
            **params,
        ).first():
            raise HTTPException(
                409,
                "Verify outstanding ChangeGuard runs before restoring local polling.",
            )
        if not run(
            c, "DELETE FROM remote_sites WHERE tenant=:t AND site=:s", **params
        ).rowcount:
            raise HTTPException(404, "Remote site unavailable.")
        run(c, "DELETE FROM connection_checks WHERE tenant=:t AND site=:s", **params)
        tenancy.audit(c, user, "restore polling worker", site, site)
    return True


def authenticate(certificate, code, expires=None):
    """Bind a session to a client certificate. expires is its notAfter in epoch seconds."""
    session = secrets.token_hex(24)
    with db.engine.begin() as c:
        before = run(
            c,
            """SELECT last_seen FROM site_connectors WHERE revoked IS NULL AND
            (certificate=:cert OR (previous_certificate=:cert AND previous_until>:t))""",
            cert=certificate,
            t=now(),
        ).scalar()
        # A session on the certificate from before the last rotation (the overlap
        # window) is asked to rotate at once: it lost the key it rotated to.
        row = run(
            c,
            """UPDATE site_connectors SET guard_targets=NULL,last_seen=:t,session_id=:k,connected_at=:t,
            certificate_expires=CASE WHEN certificate=:cert THEN :x ELSE certificate_expires END,
            rotate_requested=CASE WHEN certificate=:cert THEN rotate_requested ELSE :t END,
            next_issued=CASE WHEN certificate=:cert THEN next_issued ELSE NULL END
            WHERE (certificate=:cert OR (previous_certificate=:cert AND previous_until>:t))
            AND revoked IS NULL RETURNING id,replaces""",
            t=now(),
            k=session,
            cert=certificate,
            x=expires,
        ).first()
        if not row and code:
            row = run(
                c,
                """UPDATE site_connectors SET guard_targets=NULL,last_seen=:t,session_id=:k,connected_at=:t,
                code_hash=NULL,certificate=:cert,certificate_expires=:x,certificate_issued=:t
                WHERE code_hash=:h AND expires>:t AND revoked IS NULL
                RETURNING id,name,tenant,site,replaces""",
                h=digest(code),
                cert=certificate,
                x=expires,
                k=session,
                t=now(),
            ).first()
            if row:
                tenancy.log(
                    c, "connector", "pair connector", row.name, row.tenant, row.site
                )
        if row:
            if row.replaces:
                connector_stock.take_over(c, row.id)
            connector_log.connected(c, row.id, before)
            return {"uid": row.id, "session": session}
    if not retired_presented(certificate):
        connector_stock.refused(certificate)
    raise PermissionError()


def retired_presented(certificate):
    """Record that a certificate this connector rotated away from was presented.

    That is refused. It happens when a host is restored from an old backup, and
    it is also what a copy of an old key looks like, so the console says so."""
    t = now()
    with db.engine.begin() as c:
        row = run(
            c,
            """SELECT s.id,s.name,s.tenant,s.site FROM site_connectors s WHERE s.revoked IS NULL
            AND (s.previous_certificate=:f OR s.id IN (SELECT k.connector FROM
            connector_certificates k WHERE k.fingerprint=:f AND k.retired IS NOT NULL))""",
            f=certificate,
        ).first()
        if not row:
            return False
        run(
            c,
            "UPDATE site_connectors SET retired_used=:t WHERE id=:i",
            t=t,
            i=row.id,
        )
        tenancy.log(
            c,
            "connector",
            "refuse retired connector certificate",
            row.name,
            row.tenant,
            row.site,
        )
    events.emit("connector.certificate.retired_used", connector=row.id)
    return True


def waiting(code):
    """Whether a pairing code is valid and not yet used. Used to gate site downloads."""
    if not isinstance(code, str) or not 20 <= len(code) <= 128:
        return False
    with db.engine.connect() as c:
        return bool(
            run(
                c,
                """SELECT 1 FROM site_connectors WHERE code_hash=:h AND expires>:t
                AND revoked IS NULL AND certificate IS NULL""",
                h=digest(code),
                t=now(),
            ).first()
        )


def known(certificate):
    """Whether a client certificate belongs to a paired, unrevoked connector.

    Gates only the install-file downloads, never the connector channel. A
    certificate the connector rotated away from still counts until it expires,
    so an older install script that still holds the pairing certificate can
    rebuild the site. The files carry no secrets and are checked by SHA-256."""
    with db.engine.connect() as c:
        return bool(
            run(
                c,
                """SELECT 1 FROM site_connectors WHERE (certificate=:f OR next_certificate=:f
                OR previous_certificate=:f) AND revoked IS NULL UNION ALL
                SELECT 1 FROM connector_certificates k JOIN site_connectors s ON s.id=k.connector
                WHERE k.fingerprint=:f AND k.expires>:t AND s.revoked IS NULL""",
                f=certificate,
                t=now(),
            ).first()
        )


# ------------------------------------------------------------------ rotation
# A connected site swaps its key and certificate every CONNECTOR_ROTATE_DAYS
# (connector_pki.rotate_days). Two steps, so a site can never lock itself out:
#   1. renew(): the hub signs a request for a key the site just made and keeps
#      the new fingerprint as next_certificate. The old certificate still works.
#   2. promote(): the first connection that presents the new certificate makes
#      it the current one and ends the old sessions. The old certificate still
#      opens a session for connector_pki.overlap_seconds() (24 hours), so a host
#      that lost its new key comes back and rotates again; after that it is
#      refused and its use is recorded (retired_presented).
# A key kept in a file rotates as soon as the host reports a TPM or Windows key
# storage it could use, so existing sites move without pairing again.
# Only hubs with the built-in CA rotate (tunnel mode always has it).

ROTATE_AGAIN = 600  # a renewal the site did not use is offered again after this
KEY_MOVE_AGAIN = 86400  # a move out of a file that did not happen is tried again
FILE_OVERLAP = 3600  # overlap for a file key that was just replaced by a protected one


def rotation_due(remote, t):
    if remote.get("rotate_requested"):
        return True
    if remote.get("next_issued") and t - remote["next_issued"] < ROTATE_AGAIN:
        return False
    if remote.get("key_store") == "file" and remote.get("key_best") in KEY_PROTECTED:
        # Move the key out of the file now, not in a week. Once a day at most: a
        # host whose TPM answers the test but then fails must not rotate forever.
        asked = remote.get("key_move_asked")
        if not asked or t - asked >= KEY_MOVE_AGAIN:
            return True
    issued = remote.get("certificate_issued")
    if not issued:
        return True  # paired before rotation existed
    if t - issued >= connector_pki.rotate_days() * 86400:
        return True
    expires = remote.get("certificate_expires")
    return bool(expires) and expires - t < connector_pki.client_days() * 86400 // 3


def report_rotation(c, remote, info):
    """Store whether the site can rotate, and its last problem, when it changes."""
    problem = info.get("problem") if isinstance(info, dict) else None
    problem = str(problem)[:120] if problem else None
    # Connectors from before key protection report no store: their key is a file.
    store = info.get("store") if info.get("store") in KEY_STORES else "file"
    best = info.get("best") if info.get("best") in KEY_STORES else "file"
    if (
        remote.get("can_rotate"),
        remote.get("rotation_problem"),
        remote.get("key_store"),
        remote.get("key_best"),
    ) == (1, problem, store, best):
        return
    run(
        c,
        """UPDATE site_connectors SET can_rotate=1,rotation_problem=:p,key_store=:s,key_best=:b
        WHERE id=:i""",
        p=problem,
        s=store,
        b=best,
        i=remote["id"],
    )
    if store in KEY_PROTECTED and remote.get("key_store") == "file":
        events.emit("connector.key.protected", connector=remote["id"], store=store)
    remote.update(key_store=store, key_best=best)


def renew(c, remote, csr):
    """Sign a rotation request. The certificate is used from the site's next connection."""
    t = now()
    try:
        pem, fingerprint, expires = connector_pki.sign(csr, remote["name"])
    except (ValueError, TypeError):
        run(
            c,
            "UPDATE site_connectors SET rotation_problem=:p WHERE id=:i",
            p="The certificate request was refused.",
            i=remote["id"],
        )
        return {"error": "The certificate request was refused."}
    # A renewal the site never used is dropped, so it cannot even fetch files.
    run(
        c,
        """DELETE FROM connector_certificates WHERE fingerprint IN
        (SELECT next_certificate FROM site_connectors WHERE id=:i)""",
        i=remote["id"],
    )
    run(
        c,
        """UPDATE site_connectors SET next_certificate=:f,next_expires=:x,next_issued=:t,
        rotation_problem=NULL,key_move_asked=CASE WHEN :move=1 THEN :t ELSE key_move_asked END
        WHERE id=:i""",
        f=fingerprint,
        x=expires,
        t=t,
        i=remote["id"],
        move=int(
            remote.get("key_store") == "file"
            and remote.get("key_best") in KEY_PROTECTED
        ),
    )
    run(
        c,
        """INSERT INTO connector_certificates(fingerprint,connector,issued,expires)
        VALUES(:f,:i,:t,:x)""",
        f=fingerprint,
        i=remote["id"],
        t=t,
        x=expires,
    )
    return {"cert": pem, "ca": connector_pki.ca_pem()}


def promote(certificate):
    """Make a rotated certificate the connector's only one, on its first use."""
    with db.engine.begin() as c:
        row = run(
            c,
            """SELECT id,name,tenant,site,certificate,certificate_expires,certificate_issued,
            next_expires,next_issued,key_store,key_best FROM site_connectors
            WHERE next_certificate=:f AND revoked IS NULL""",
            f=certificate,
        ).first()
        if not row:
            return False
        t = now()
        overlap = connector_pki.overlap_seconds()
        if row.key_store == "file" and row.key_best in KEY_PROTECTED:
            # This rotation moves the key out of a file. The file's key is the
            # one that can be copied, so it gets an hour, not a day.
            overlap = min(overlap, FILE_OVERLAP)
        if not run(
            c,
            """UPDATE site_connectors SET certificate=:f,certificate_expires=:x,
            certificate_issued=:i,next_certificate=NULL,next_expires=NULL,next_issued=NULL,
            rotate_requested=NULL,rotation_problem=NULL,session_id=NULL,
            previous_certificate=:old,previous_until=:until
            WHERE id=:id AND next_certificate=:f""",
            f=certificate,
            x=row.next_expires,
            i=row.next_issued or t,
            id=row.id,
            old=row.certificate,
            until=min(t + overlap, row.certificate_expires or t),
        ).rowcount:
            return False
        # A retired certificate may still fetch install files for a while (known()),
        # never longer than a current certificate would last.
        cap = t + connector_pki.client_days() * 86400
        if (
            row.certificate
            and not run(
                c,
                """UPDATE connector_certificates SET retired=:t,
                expires=CASE WHEN expires>:cap THEN :cap ELSE expires END WHERE fingerprint=:f""",
                t=t,
                cap=cap,
                f=row.certificate,
            ).rowcount
        ):
            run(
                c,
                """INSERT INTO connector_certificates(fingerprint,connector,issued,expires,retired)
                    VALUES(:f,:i,:s,:x,:t)""",
                f=row.certificate,
                i=row.id,
                s=row.certificate_issued or 0,
                x=min(row.certificate_expires or cap, cap),
                t=t,
            )
        # Retired certificates are kept until they expire, then forgotten.
        run(c, "DELETE FROM connector_certificates WHERE expires<:t", t=t)
        tenancy.log(
            c,
            "connector",
            "rotate connector certificate",
            row.name,
            row.tenant,
            row.site,
        )
    return True


def request_rotation(user, uid):
    """An administrator asks a connector to rotate at its next check-in."""
    tenancy.require_admin(user, organization=True)
    with db.engine.begin() as c:
        row = run(
            c,
            """UPDATE site_connectors SET rotate_requested=:t,next_issued=NULL
            WHERE id=:i AND tenant=:tenant
            AND revoked IS NULL AND certificate IS NOT NULL RETURNING name,site""",
            t=now(),
            i=uid,
            tenant=user["tenant"],
        ).first()
        if not row:
            raise HTTPException(404, "Stratum Sensor unavailable.")
        tenancy.audit(c, user, "rotate connector certificate", row.name, row.site)
    return True


def enroll(code, sign):
    """Use a pairing code once to bind a certificate issued by the hub's own CA.

    sign(name) returns (pem, sha256, expires) for the site's own key. The code is
    consumed in the same transaction, so a code can never yield two certificates.
    """
    with db.engine.begin() as c:
        row = run(
            c,
            """SELECT id,name,tenant,site FROM site_connectors WHERE code_hash=:h
            AND expires>:t AND revoked IS NULL AND certificate IS NULL""",
            h=digest(code),
            t=now(),
        ).first()
        if not row:
            raise PermissionError()
        return _grant(c, row, sign)


def claim(code, sign):
    """Take in a box whose claim code an administrator entered, or None while nobody has.

    code was worked out from the key in the box's own signed request, so whoever
    knows the code but not the key gets nothing. Until the box has connected once it
    may ask again with the same key: the answer to its first request can get lost."""
    with db.engine.begin() as c:
        row = run(
            c,
            """SELECT id,name,tenant,site,certificate FROM site_connectors
            WHERE claim_code=:k AND revoked IS NULL AND last_seen IS NULL
            AND (certificate IS NOT NULL OR expires>:t)""",
            k=code,
            t=now(),
        ).first()
        if not row:
            return None
        if row.certificate:
            run(
                c,
                "DELETE FROM connector_certificates WHERE fingerprint=:f",
                f=row.certificate,
            )
        return _grant(c, row, sign, row.certificate)


def _grant(c, row, sign, replaces=None):
    pem, fingerprint, expires = sign(row.name)
    # last_seen: a second request at the same moment must not replace a certificate
    # that is already in use.
    if not run(
        c,
        """UPDATE site_connectors SET code_hash=NULL,certificate=:cert,certificate_expires=:x,
        certificate_issued=:t WHERE id=:i AND revoked IS NULL AND last_seen IS NULL
        AND COALESCE(certificate,'')=:old""",
        cert=fingerprint,
        x=expires,
        t=now(),
        i=row.id,
        old=replaces or "",
    ).rowcount:
        raise PermissionError()
    run(
        c,
        """INSERT INTO connector_certificates(fingerprint,connector,issued,expires)
        VALUES(:f,:i,:t,:x)""",
        f=fingerprint,
        i=row.id,
        t=now(),
        x=expires,
    )
    networks = run(
        c,
        "SELECT networks FROM sites WHERE tenant=:t AND name=:s",
        t=row.tenant,
        s=row.site,
    ).scalar()
    if not replaces:
        tenancy.log(c, "connector", "pair connector", row.name, row.tenant, row.site)
    serial = run(c, "SELECT serial FROM site_connectors WHERE id=:i", i=row.id).scalar()
    return {
        "cert": pem,
        "networks": networks or "",
        "name": row.name,
        "serial": serial or "",
    }


def heartbeat(c, identity):
    row = run(
        c,
        """UPDATE site_connectors SET last_seen=:now
        WHERE id=:uid AND session_id=:session AND revoked IS NULL
        RETURNING id,name,tenant,site,uninstall_requested,lan_address,guard_targets,
        code_version,code_mode,runtime_kind,runtime_api,can_update,update_problem,rejected,
        certificate_expires,certificate_issued,next_issued,rotate_requested,can_rotate,
        rotation_problem,syslog_port,trap_port,key_store,key_best,key_move_asked""",
        now=now(),
        **identity,
    ).first()
    return _standing(c, row)


def relay_heartbeat(c, uid):
    """The connector whose devices this server signs in to over its relay link. Holds
    the connector's row for the transaction, like heartbeat."""
    row = run(
        c,
        """UPDATE site_connectors SET relay_seen=:now WHERE id=:uid AND revoked IS NULL
        AND certificate IS NOT NULL RETURNING id,name,tenant,site,
        uninstall_requested,lan_address""",
        now=now(),
        uid=uid,
    ).first()
    return _standing(c, row)


def _standing(c, row):
    """The connector's row with its site's networks and its role there."""
    if not row:
        raise PermissionError()
    site = run(
        c,
        """SELECT s.networks,o.collector,o.networks AS parent,r.failover FROM remote_sites r
        JOIN sites s ON s.tenant=r.tenant AND s.name=r.site JOIN organizations o ON o.id=r.tenant
        WHERE r.tenant=:t AND r.site=:s""",
        t=row.tenant,
        s=row.site,
    ).first()
    if not site or not site.networks:
        raise PermissionError()
    role = "shared"
    if site.failover == "standby":
        role = (
            "active" if active(c, row.tenant, row.site, now()) == row.id else "standby"
        )
    return {**row._mapping, **site._mapping, "role": role}


def delivered(c, uid):
    run(
        c,
        "UPDATE site_connectors SET last_result=:t,results=results+1 WHERE id=:i",
        t=now(),
        i=uid,
    )


def failover(user, data):
    tenancy.require_admin(user, organization=True)
    with db.engine.begin() as c:
        lock_site(c, user["tenant"], data.site)
        if not run(
            c,
            "UPDATE remote_sites SET failover=:m WHERE tenant=:t AND site=:s",
            m=data.mode,
            t=user["tenant"],
            s=data.site,
        ).rowcount:
            raise HTTPException(404, "Remote site unavailable.")
        tenancy.audit(c, user, "connector failover " + data.mode, data.site, data.site)
    return True


def prefer(user, uid):
    """Make one paired connector the first choice. The others keep their pairing order."""
    tenancy.require_admin(user, organization=True)
    with db.engine.begin() as c:
        row = run(
            c,
            """SELECT name,site FROM site_connectors WHERE id=:i AND tenant=:t
            AND revoked IS NULL AND certificate IS NOT NULL""",
            i=uid,
            t=user["tenant"],
        ).first()
        if not row:
            raise HTTPException(404, "Stratum Sensor unavailable.")
        lock_site(c, user["tenant"], row.site)
        first = run(
            c,
            "SELECT MIN(priority) FROM site_connectors WHERE tenant=:t AND site=:s",
            t=user["tenant"],
            s=row.site,
        ).scalar()
        run(
            c,
            "UPDATE site_connectors SET priority=:p WHERE id=:i",
            p=first - 1,
            i=uid,
        )
        tenancy.audit(c, user, "prefer connector", row.name, row.site)
    return True


def disconnect(identity):
    with db.engine.begin() as c:
        run(
            c,
            "UPDATE site_connectors SET session_id=NULL WHERE id=:uid AND session_id=:session",
            **identity,
        )


import connector_health  # these import connectors themselves, so they come last
import connector_log
import connector_rollout
import connector_stock
import connector_updates
import outer_release
