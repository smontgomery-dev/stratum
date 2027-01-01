"""Accounts of Stratum's own on the devices it signs in to, and new passwords for them.

A device that is polled with a login gets one from a person once. With it Stratum makes an
administrator account for itself, proves it, and uses that one from then on. Every 15 days
(the organization can choose) the password is new. Devices Stratum reads with an API key or
an SNMP user only have no login, so there is nothing to do there.

One mechanism, and two ways to carry it out:

- Switches and Catalyst 9800 (drivers.ACCOUNT_PLATFORMS) go through credential_rotation.py
  as a rotation with service=1. A change never touches the account in use: Stratum adds a
  new one (stratum- and four characters), signs in with it, saves the configuration, and
  removes its earlier one. The administrator's own account is never changed or removed. So
  a try that fails leaves everything as it was, and one switch does not stop the others.
- A WatchGuard Firebox cannot delete accounts, so the one account there gets a new password
  (watchguard_setup.scheduled).

Nothing is done on a device that was in Stratum before until an administrator asks for it.
One that is added with a login gets its account after its first good poll. Passwords are
made and kept, encrypted, on the server; a Stratum Relay never gets one.

A failed change is tried again after an hour, then daily. After the second failure the
site's "device" alert goes out, and the recommendations and the page say why.
"""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Literal

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field

import alerts
import config_save
import credential_rotation as rotation
import db
import drivers
import platforms
from db import now, run
from tenancy import audit, log, require_admin, scope

LOG = logging.getLogger(__name__)
SETTING = "service_accounts"
DAY = 86400
EVERY = 15  # days, when the organization chose nothing else
CHOICES = (7, 15, 30, 60, 90)
TICK = 20
# An upgrade that fails its health checks goes back to the backup made just before it. A
# password changed in between would be lost, so the schedule waits this long after a start.
QUIET = 30 * 60
STARTED = 0  # when this process started
NEVER = 32503680000  # the year 3000: until somebody asks
RETRY = (3600, 6 * 3600, DAY)
WARN = 2  # failures in a row before people are told
GIVE_UP = 3  # tries to make the first account, then a person has to look
# The device was not asked or not reached: not a failure of the account.
ABSENT = {"unreachable", "expired", "off", "gone", "ssh_key"}
FIREBOX = "watchguard"
# Why there is none on the other platforms that sign in with a name and a password.
CANNOT = {
    "sonic": "Accounts on SONiC are Linux users, which Stratum does not create.",
    "aoss": "ArubaOS-Switch has one manager account and no safe way to add a second.",
    "aos8": "Stratum only reads ArubaOS 8 controllers.",
    "esxi": "Stratum only reads ESXi hosts, with a read-only user.",
    "hyperv": "This is a Windows account. Its password belongs to Windows or your domain.",
}
KEYED = {
    "unifi": "Signs in with an API key that only the console can replace.",
    "meraki": "Signs in with a Dashboard API key. Access on its page shows what Stratum has there.",
    "proxmox": "Signs in with an API token that only Proxmox can replace.",
}
NO_LOGIN = "Stratum keeps no login for it, only an SNMP user or an API key."
BY_HAND = (
    "Added without its admin sign-in, so Stratum has no account there. Remove it and add "
    "it again with that sign-in."
)


class Ask(BaseModel):
    model_config = ConfigDict(extra="forbid")
    devices: list[str] = Field(min_length=1, max_length=rotation.MOST)
    what: Literal["create", "rotate"]


class Rule(BaseModel):
    model_config = ConfigDict(extra="forbid")
    every: int = Field(ge=0, le=365)


ROWS = """SELECT d.id,d.name,d.site,d.tenant,d.platform,d.parent,d.secret,d.until_at,
 d.latest,d.offline_at,s.device AS kept,s.name AS account,s.actor,s.changed,s.next_at,
 s.tries,s.problem,s.warned,s.asked,f.device AS firebox,f.pending AS open
 FROM devices d LEFT JOIN service_accounts s ON s.device=d.id
 LEFT JOIN firewall_accounts f ON f.device=d.id"""


def every(c, tenant):
    """Days between two passwords. 0: never."""
    found = run(
        c, "SELECT every FROM service_account_rules WHERE tenant=:t", t=tenant
    ).scalar()
    return EVERY if found is None else found


def _next(c, tenant, changed):
    days = every(c, tenant)
    return changed + days * DAY if days else NEVER


def _login(row):
    held = rotation._login(row)
    return drivers.account(held[0])[0] if held else ""


def made(row):
    """Whether Stratum signs in with an account of its own here."""
    if row["platform"] == FIREBOX:
        return bool(row["firebox"])
    return bool(row["account"]) and row["account"] == _login(row)


def why_not(row):
    """Why Stratum cannot have an account of its own here, or ''."""
    platform = row["platform"]
    if platform == FIREBOX:
        return "" if row["firebox"] else BY_HAND
    if platform in drivers.ACCOUNT_PLATFORMS:
        name = _login(row)
        if not name:
            return "The stored login cannot be read. Enter it again with Edit."
        if not drivers.LOGIN_NAME.fullmatch(name):
            return "The stored user name has characters Stratum does not send."
        return ""
    return CANNOT.get(platform) or KEYED.get(platform) or NO_LOGIN


def earlier(c, uid, name):
    """The account Stratum made before, to remove once the new one works, or ''."""
    row = run(
        c, "SELECT name,former FROM service_accounts WHERE device=:d", d=uid
    ).first()
    return (name if row.name == name else row.former) or "" if row else ""


def stopped(c, uid):
    """Its turn was called off: not approved, or stopped by a person."""
    run(
        c,
        "UPDATE service_accounts SET problem=:p WHERE device=:d",
        p="The change was not approved, or was stopped before its turn.",
        d=uid,
    )


def possible(platform):
    return platform in drivers.ACCOUNT_PLATFORMS


def want(c, user, uid):
    """Make an account on a device that is being added, once its first poll worked."""
    t = now()
    run(
        c,
        """INSERT INTO service_accounts(device,actor,created,next_at,asked)
        SELECT :d,:a,:t,:t,:t WHERE NOT EXISTS
        (SELECT 1 FROM service_accounts WHERE device=:d)""",
        d=uid,
        a=user["name"],
        t=t,
    )


def plan(c, uid):
    """When the next password is due, and why the last try did not work."""
    row = run(
        c, "SELECT next_at,problem FROM service_accounts WHERE device=:d", d=uid
    ).first()
    due = row.next_at if row and row.next_at < NEVER else None
    return {"next": due, "problem": (row.problem if row else "") or ""}


def firebox(c, uid, actor):
    """Stratum made its account on a Firebox, or gave it a new password."""
    t = now()
    want(c, {"name": actor}, uid)
    tenant = run(c, "SELECT tenant FROM devices WHERE id=:d", d=uid).scalar()
    _good(c, uid, tenant, "", t)


# ---------------------------------------------------------------- results


def _good(c, uid, tenant, name, t, problem=None):
    was = run(c, "SELECT warned FROM service_accounts WHERE device=:d", d=uid).scalar()
    run(
        c,
        """UPDATE service_accounts SET name=:n,changed=:t,next_at=:x,tries=0,
        problem=:p,warned=NULL,former=NULL,asked=NULL WHERE device=:d""",
        n=name,
        t=t,
        x=_next(c, tenant, t),
        p=problem,
        d=uid,
    )
    if was:
        alerts.service_account(c, uid, "Stratum changed its password again", failing=False)  # fmt: skip


def _bad(c, row, text, *, absent=False, later=None, tell=False):
    t = now()
    first = not made(row)
    tries = (row["tries"] or 0) + (not absent)
    wait = RETRY[min(max(tries, 1), len(RETRY)) - 1]
    due = t + (later or wait)
    if first and tries >= GIVE_UP:
        due = NEVER
    warned = row["warned"]
    # One that is not tried again for weeks is told at once.
    if (tries >= WARN or later or tell) and not warned:
        what = "could not make its own account" if first else "could not change its password"  # fmt: skip
        if alerts.service_account(c, row["id"], f"Stratum {what}. {text}", failing=True):  # fmt: skip
            warned = t
    run(
        c,
        """UPDATE service_accounts SET tries=:n,problem=:p,next_at=:x,warned=:w
        WHERE device=:d""",
        n=tries,
        p=text[:500],
        x=due,
        w=warned,
        d=row["id"],
    )


def _row(c, uid):
    return run(c, ROWS + " WHERE d.id=:i", i=uid).mappings().first()


def outcome(c, uid, state, code, text, name):
    """How a switch came out of a rotation (credential_rotation.outcome). Called before
    the stored login is replaced."""
    row = _row(c, uid)
    if not row or not row["kept"]:
        return
    if state == "done":
        _good(c, uid, row["tenant"], name, now())
    else:
        _bad(c, row, text, absent=code in ABSENT, tell=code == "locked")


# ---------------------------------------------------------------- what is due


def _up(row):
    """Whether the device answered its last poll."""
    try:
        return json.loads(row["latest"] or "{}").get("status") in ("online", "partial")
    except ValueError:
        return False


def _actor(tenant, name="Stratum"):
    return {
        "name": name,
        "tenant": tenant,
        "scope": "",
        "role": "admin",
        "platform_admin": False,
    }


def started():
    """Both the server and the worker hand out jobs, so each of them waits."""
    global STARTED
    STARTED = now()


def quiet(asked):
    """Whether something asked for at this time still has to wait after a start."""
    return now() < STARTED + QUIET and (asked or 0) < STARTED


def _claim(c, uid, t, until):
    """Take a device that is due. Of two that try at once, one gets it."""
    return bool(
        run(
            c,
            "UPDATE service_accounts SET next_at=:x WHERE device=:d AND next_at<=:t",
            x=until,
            d=uid,
            t=t,
        ).rowcount
    )


def begin(c, only=None):
    """Hand out what is due: the switches as rotations. Returns the Fireboxes. only: the
    devices a person asked for just now; the Fireboxes of these follow with the worker."""
    if not config_save.enabled(c, SETTING):
        return []
    t = now()
    rows = [
        r
        for r in run(
            c, ROWS + " WHERE s.next_at<=:t AND d.offline_at IS NULL", t=t
        ).mappings()
        if only is None or r["id"] in only
    ]
    if not rows:
        return []
    busy = rotation._taken(c, [r["id"] for r in rows])
    groups: dict = {}
    boxes = []
    for r in rows:
        if r["id"] in busy or (only is None and not _up(r)):
            continue
        # Finding out how an open change ended is always allowed.
        if only is None and not r["open"] and quiet(r["asked"]):
            continue
        if r["platform"] == FIREBOX:
            # Longer than one takes. Its result sets the real time.
            if only is None and _claim(c, r["id"], t, t + 600):
                boxes.append(r["id"])
        elif why := why_not(r) or (_changed_by_hand(r) and "hand"):
            if why == "hand":
                # Somebody gave Stratum another login on purpose.
                _let_go(c, r["id"], "Another login was typed with Edit, so Stratum uses that one and leaves it alone.")  # fmt: skip
                log(c, "Stratum", "Service account given up", r["id"], r["tenant"], r["site"])  # fmt: skip
            else:
                _bad(c, r, why)
        else:
            # A new account is asked for by whoever wanted it, in case it needs approval.
            groups.setdefault(
                (r["tenant"], "Stratum" if made(r) else r["actor"]), []
            ).append(r)
    for (tenant, actor), found in groups.items():
        for at in range(0, len(found), rotation.MOST):
            part = found[at : at + rotation.MOST]
            fresh = not made(part[0])
            # Until the outcome is known, or the approval is given.
            until = NEVER if fresh else t + DAY
            part = [r for r in part if _claim(c, r["id"], t, until)]
            if not part:
                continue
            rotation._create(
                c,
                _actor(tenant, actor),
                "login",
                part,
                reason="",
                generated=True,
                service=True,
                waits=None if fresh else False,
            )
    return boxes


def _changed_by_hand(row):
    return bool(row["account"]) and not made(row)


def _let_go(c, uid, why=None):
    run(
        c,
        """UPDATE service_accounts SET former=name,name='',next_at=:x,problem=:p,
        warned=NULL WHERE device=:d""",
        x=NEVER,
        p=why,
        d=uid,
    )


def work():
    import dbfailover

    if dbfailover.mode() != "primary":
        return []
    with db.engine.begin() as c:
        return begin(c)


async def firewall(uid):
    import watchguard_setup

    try:
        good, text, partly = await watchguard_setup.scheduled(uid)
    except HTTPException as problem:
        good, text, partly = False, str(problem.detail), False
    except Exception:
        LOG.exception("The new password of a Firebox failed.")
        good, text, partly = False, "Stratum could not carry out the change.", False

    def keep():
        with db.engine.begin() as c:
            row = _row(c, uid)
            if not row or not row["kept"]:
                return
            if good is None and not text:
                # It is being polled or changed right now.
                run(
                    c,
                    "UPDATE service_accounts SET next_at=:x WHERE device=:d",
                    x=now() + 60,
                    d=uid,
                )
            elif good:
                _good(c, uid, row["tenant"], "", now(), text or None)
            elif good is None:
                _bad(c, row, text, absent=True)
            else:
                days = every(c, row["tenant"])
                _bad(c, row, text, later=days * DAY if partly and days else None)

    await asyncio.to_thread(keep)


async def turn():
    for uid in await asyncio.to_thread(work):
        try:
            await firewall(uid)
        except Exception:
            # The others still get their turn.
            LOG.exception("Following a service account failed.")


async def worker():
    started()
    while True:
        try:
            await turn()
        except Exception:
            LOG.exception("Following service accounts failed.")
        await asyncio.sleep(TICK)


# ---------------------------------------------------------------- the page


def _devices(c, user):
    return (
        run(
            c,
            ROWS
            + """ WHERE d.tenant=:tenant AND (:scope='' OR d.site=:scope)
            ORDER BY d.site,d.name""",
            **scope(user),
        )
        .mappings()
        .all()
    )


def findings(c, params):
    """For the recommendations: "typed" where Stratum could have an account of its own and
    has none, or why its last changes did not work."""
    if not config_save.enabled(c, SETTING):
        return {}
    out = {}
    for r in run(
        c,
        ROWS
        + """ WHERE d.tenant=:tenant AND (:scope='' OR d.site=:scope)
        AND (:site='' OR d.site=:site) AND d.offline_at IS NULL AND d.parent IS NULL""",
        **{k: params[k] for k in ("tenant", "scope", "site")},
    ).mappings():
        if r["kept"] and r["warned"]:
            out[r["id"]] = r["problem"]
        elif possible(r["platform"]) and not made(r) and not r["kept"]:
            out[r["id"]] = "typed"
    return out


def listing(user):
    """Every device of its own with its account, or why there is none. No password."""
    require_admin(user)
    with db.engine.connect() as c:
        rows = [r for r in _devices(c, user) if not r["parent"]]
        busy = rotation._taken(c, [r["id"] for r in rows])
        out = []
        for r in rows:
            own = made(r)
            out.append(
                {
                    "id": r["id"],
                    "name": r["name"],
                    "site": r["site"],
                    "platform": platforms.NAMES.get(r["platform"], r["platform"]),
                    "account": ""
                    if r["platform"] == FIREBOX
                    else _login(r)
                    if possible(r["platform"])
                    else "",
                    "managed": own,
                    "changed": r["changed"] if own else None,
                    "next": r["next_at"]
                    if own and r["kept"] and r["next_at"] < NEVER
                    else None,
                    # Wanted, and not there yet.
                    "wanted": bool(r["kept"]) and not own and not _changed_by_hand(r),
                    "problem": r["problem"] or "" if r["kept"] else "",
                    "busy": r["id"] in busy,
                    "why": "" if own else why_not(r),
                }
            )
        return {
            "now": now(),
            "enabled": config_save.enabled(c, SETTING),
            "can_enable": bool(user.get("platform_admin")),
            "every": every(c, user["tenant"]),
            "choices": CHOICES,
            "can_choose": not user["scope"],
            "approval": rotation.approvals.required(c, user["tenant"]),
            "devices": out,
        }


def ask(user, data):
    """Make accounts, or give them new passwords now."""
    require_admin(user)
    with db.engine.begin() as c:
        if not config_save.enabled(c, SETTING):
            raise HTTPException(
                409,
                "Stratum's own accounts are turned off. A platform administrator can "
                "turn them on in Settings › Device writes.",
            )
        rows = {r["id"]: r for r in _devices(c, user) if not r["parent"]}
        chosen = list(dict.fromkeys(data.devices))
        if any(u not in rows for u in chosen):
            raise HTTPException(404, "Device not found")
        if rotation._taken(c, chosen):
            raise HTTPException(409, "The password of one of these devices is being changed already.")  # fmt: skip
        t = now()
        for uid in chosen:
            row = rows[uid]
            if why := why_not(row):
                raise HTTPException(422, f"{row['name']}: {why}")
            if data.what == "rotate" and not made(row):
                raise HTTPException(409, f"{row['name']}: Stratum has no account of its own there.")  # fmt: skip
            if _changed_by_hand(row):
                _let_go(c, uid)
            want(c, user, uid)
            run(
                c,
                """UPDATE service_accounts SET next_at=:t,asked=:t,tries=0,problem=NULL,actor=:a
                WHERE device=:d""",
                t=t,
                a=user["name"],
                d=uid,
            )
        words = {
            "create": "Service accounts requested",
            "rotate": "New service account passwords requested",
        }
        sites = {rows[u]["site"] for u in chosen}
        audit(
            c,
            user,
            words[data.what],
            ", ".join(rows[u]["name"] for u in chosen)[:500],
            next(iter(sites)) if len(sites) == 1 else None,
        )
        # The Fireboxes follow with the worker's next round.
        begin(c, set(chosen))
    return listing(user)


def rule(user, data):
    require_admin(user)
    if user["scope"]:
        raise HTTPException(403, "Only an administrator of every site can change this")
    if data.every and data.every not in CHOICES:
        raise HTTPException(422, "Choose one of the offered intervals")
    with db.engine.begin() as c:
        before = every(c, user["tenant"])
        values = {"t": user["tenant"], "e": data.every, "a": user["name"], "n": now()}
        if not run(
            c,
            "UPDATE service_account_rules SET every=:e,actor=:a,updated=:n WHERE tenant=:t",
            **values,
        ).rowcount:
            run(
                c,
                """INSERT INTO service_account_rules(tenant,every,actor,updated)
                VALUES(:t,:e,:a,:n)""",
                **values,
            )
        for r in _devices(c, {**user, "scope": ""}):
            # One that is being tried again keeps its time, unless rotation is off.
            if made(r) and r["kept"] and (not r["tries"] or not data.every):
                run(
                    c,
                    "UPDATE service_accounts SET next_at=:x WHERE device=:d",
                    x=_next(c, r["tenant"], r["changed"] or now()),
                    d=r["id"],
                )
        audit(
            c,
            user,
            "Service account interval changed",
            f"{before or 'off'} to {data.every or 'off'}"
            + (" days" if data.every else ""),
        )
    return listing(user)
