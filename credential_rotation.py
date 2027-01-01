"""Rotate switch credentials: the login Stratum uses, or a site's SNMPv3 user, on many
switches at once.

The one thing that must not happen is a switch nobody can sign in to. So:

- The way back is proven before anything changes, and the new password is proven before
  the old one is given up. How, for each platform, is in drivers.py ("changing a login").
- The stored login changes only once the switch accepted the new password. Until then
  both passwords are kept, encrypted, and when nobody saw how a change ended, Stratum
  signs in to find out which one works (state "unsure") before it touches another switch.
- One switch goes first, alone. The others follow, a few at a time. The first switch that
  did not take the change stops the rotation until a person looks at it.
- The switch saves its configuration, or the old password would be back after a restart.
  When it did not, the old password can still be shown.
- No poll runs on a switch while its password changes: a poll with the old password would
  count as a failed sign-in and can lock the account.

An SNMPv3 user is one user for a whole site, shared by its switches and the connector.
While its switches change, the connector accepts traps with either pair of secrets
(snmp_credentials.pending). The old pair goes when every switch is done, or when an
administrator finishes the rotation without the rest.

Jobs ride on the port job queue (port_config.LOGINS): the central worker or the site
connector runs drivers.login_job. A job names its item, and the secrets are added when it
is handed out, so they are never in port_jobs. Off until a platform administrator turns it
on in Settings › Device writes. With change approvals on, a second administrator approves
the rotation as a whole.

A rotation with service=1 belongs to service_accounts.py: a switch gets a new account of
Stratum's own instead of a new password, and the login in use stays until that one works.
So no switch has to wait for another, and a failure needs no decision.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import secrets
from typing import Literal

from cryptography.fernet import InvalidToken
from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field, SecretStr

import approvals
import config_save
import db
import drivers
import platforms
import port_config
from db import now, run, vault
from tenancy import audit, log, require_admin, scope

LOG = logging.getLogger(__name__)
SETTING = "logins"
EVERY = 3
MOST = 500  # switches in one rotation
TOGETHER = 5  # switches at once, after the first one worked
HOLD = 150  # no poll while a job runs, connector.LIMITS["port"] and a little more
KEEP = 365 * 86400
KEEP_SECRETS = 90 * 86400
# When an unanswered change is looked at again. EOS first has to end its commit timer.
CHECKS = (20, 30, 60, 120, 300, 600, 900, 1800, 3600, 3600, 3600, 3600)
CHECK_EOS = 150
OPEN = ("queued", "sending", "unsure")
# Nothing changed on the switch and the reason is its own: the others go on.
SKIP = {
    "refused",
    "unreachable",
    "outside",
    "unreadable",
    "unsupported",
    "not_local",
    "unproven",
    "old_password",
    "snmp_silent",
    "snmp_missing",
    "expired",
    "off",
    "gone",
    "same",
}
MESSAGES = {
    "applied": "The new password works, and the old one is replaced.",
    "reverted": "The switch did not accept a sign-in with the new password, so the old one is back and works.",
    "rejected": "The switch did not accept the new password, probably because of its own password rules. The old one still works.",
    "refused": "The switch refused. The stored login needs full administrator rights ({hint}). Nothing changed.",
    "unreachable": "The switch could not be reached. Nothing changed.",
    "outside": "The switch is outside the permitted management networks. Nothing changed.",
    "unreadable": "Stratum could not read the accounts on this switch. Nothing changed.",
    "unsupported": "Stratum cannot change the password here. If the site has a Stratum Relay, it may still be updating itself to this server's version. Nothing changed.",
    "not_local": "This account is not on the switch itself. It probably signs in through RADIUS or TACACS+, so change the password there, then with Edit on the device page. Nothing changed.",
    "unproven": "Stratum adds a temporary account first, as the way back, and could not sign in with it. The switch probably sends sign-ins to RADIUS or TACACS+. The password was not changed.",
    "old_password": "The current password has a character Stratum could not type again to put it back. Change this one by hand. Nothing changed.",
    "unconfirmed": "Stratum lost contact during the change and is finding out which password works.",
    "locked": "Neither the new nor the old password works. Show the passwords below and try them on the switch's console port.",
    "expired": "No poller picked this up in 15 minutes. Nothing changed.",
    "off": "Password changes were turned off before this was sent. Nothing changed.",
    "gone": "The switch is no longer in Stratum.",
    "same": "The switch already uses this password.",
}
SERVICE_MESSAGES = {
    "applied": "Stratum signs in with its own account, with a new password.",
    "reverted": "The new account did not stay, so Stratum goes on with the login it had.",
    "rejected": "The switch did not accept the new account, maybe because of its own password rules. Stratum goes on with the login it had.",
    "refused": "The switch refused. The stored login needs full administrator rights ({hint}) to make an account. Nothing changed.",
    "unproven": "The new account could not sign in, so Stratum removed it. The switch probably sends sign-ins to RADIUS or TACACS+.",
    "unsaved": "The switch did not save its configuration, so a restart would have removed the new account. Stratum goes on with the login it had.",
    "ssh_key": "Stratum has no confirmed SSH key for this switch. Confirm it in the Terminal setup on its page. Nothing changed.",
    "unsupported": "Stratum cannot make an account on this switch. Nothing changed.",
    "unconfirmed": "Stratum lost contact during the change and is finding out which account works.",
    "locked": "Neither the new account nor the login before it works. Somebody may have changed them on the switch. Stratum keeps trying the new one. Show password has both; or enter a working login with Edit.",
    "off": "Stratum's own accounts were turned off before this was sent. Nothing changed.",
}
SNMP_MESSAGES = {
    "applied": "The switch answers with the new secrets.",
    "reverted": "The switch did not answer with the new secrets, so the old ones are back and work.",
    "rejected": "The switch did not accept the new secrets. The old ones still work.",
    "unsupported": "Stratum cannot change the SNMP user here. If the site has a Stratum Relay, it may still be updating itself to this server's version. Nothing changed.",
    "snmp_silent": "The switch did not answer SNMP with the current user, so Stratum could not have checked the new one. Allow SNMP queries from the Stratum Relay, or set the user up again. Nothing changed.",
    "snmp_missing": "The switch does not list this SNMP user, or its group. Nothing changed.",
    "unreadable": "Stratum could not read the SNMP settings of this switch. Nothing changed.",
    "old_password": "The current SNMP secrets have a character Stratum could not type again. Nothing changed.",
    "unconfirmed": "Stratum lost contact during the change and is finding out which secrets work.",
    "partial": "The switch answers with neither the new nor the old secrets. Set its SNMP user again. The login still works.",
    "locked": "Stratum could not find out which secrets the switch has. Set its SNMP user again.",
}
NOT_SAVED = (
    "The switch did not confirm that it saved this. After a restart it may have the old "
    "password again. Use Save to startup on its page."
)
LEFT_OWN = "The account {name}, which Stratum no longer uses, may still be on the switch. Remove it there."
LEFT = "The temporary account {name} is still on the switch. Remove it there."
CLASSES = (r"[a-z]", r"[A-Z]", r"[0-9]", r"[._+=@:/!-]")
RULE = (
    "Use 12 to 64 letters, digits and . _ - + = @ : / ! with at least three of: small "
    "letters, capitals, digits, signs. Start with a letter or digit."
)


class Logins(BaseModel):
    model_config = ConfigDict(extra="forbid")
    devices: list[str] = Field(min_length=1, max_length=MOST)
    # One password for all of them, or without it a random one for each switch.
    password: SecretStr | None = Field(None, max_length=200)
    reason: str = Field("", max_length=300)


class Snmp(BaseModel):
    model_config = ConfigDict(extra="forbid")
    site: str = Field(min_length=1, max_length=80)
    devices: list[str] = Field(min_length=1, max_length=MOST)
    reason: str = Field("", max_length=300)


class Step(BaseModel):
    model_config = ConfigDict(extra="forbid")
    what: Literal["continue", "cancel", "retry", "finish"]


class Reveal(BaseModel):
    model_config = ConfigDict(extra="forbid")
    item: str = Field(min_length=1, max_length=64)


# ---------------------------------------------------------------- secrets


def _seal(value):
    return vault().encrypt(json.dumps(value).encode()).decode()


def _open(text):
    try:
        return json.loads(vault().decrypt(text.encode())) if text else None
    except (ValueError, TypeError, InvalidToken):
        return None


def generate(length=20):
    """A random password every supported switch takes: all four kinds of characters, no
    character three times in a row, and nothing a command line reads as more than text."""
    letters = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ"
    every = letters + "23456789" + "._-+="
    while True:
        text = secrets.choice(letters) + "".join(
            secrets.choice(every) for _ in range(length - 1)
        )
        if all(re.search(c, text) for c in CLASSES) and not re.search(r"(.)\1\1", text):
            return text


def problem(password, names=()):
    """Why a typed password cannot be used, or ''."""
    if (
        not 12 <= len(password) <= 64
        or not drivers.LOGIN_PASSWORD.fullmatch(password)
        or sum(bool(re.search(c, password)) for c in CLASSES) < 3
    ):
        return RULE
    low = password.lower()
    if any(n and (n.lower() in low or n.lower()[::-1] in low) for n in names):
        return "The password must not contain the user name."
    return ""


def _spare():
    return {"name": "stratum-tmp-" + secrets.token_hex(3), "password": generate()}


# ---------------------------------------------------------------- the switches


DEVICES = """SELECT d.id,d.name,d.site,d.tenant,d.platform,d.parent,d.secret,d.until_at
 FROM devices d"""


def _login(row):
    """(stored user name with its options, password), or None."""
    held = _open(row["secret"])
    return held if isinstance(held, list) and len(held) == 2 else None


def _why_not(row):
    """Why the login of this switch cannot be changed, or ''."""
    if row["parent"]:
        return "It is managed through its console."
    if row["platform"] == "cbs":
        return "Cisco Business switches ask for the current password in a dialog. Change it by hand."
    if row["platform"] not in drivers.LOGIN_PLATFORMS:
        name = port_config.ELSEWHERE.get(row["platform"]) or platforms.NAMES.get(
            row["platform"], "this platform"
        )
        return f"Stratum does not change passwords on {name} yet."
    held = _login(row)
    if not held:
        return "The stored login cannot be read. Enter it again with Edit."
    if not drivers.LOGIN_NAME.fullmatch(drivers.account(held[0])[0]):
        return "The stored user name has characters Stratum does not send."
    return ""


def _why_not_snmp(row, user):
    why = _why_not(row)
    if why:
        return why.replace("passwords", "SNMP users")
    known = drivers.LOGIN_SNMP.get(row["platform"])
    if not known:
        return "Stratum does not change SNMP users on this platform yet."
    if user["auth"] not in known:
        return f"This platform does not take {user['auth'].upper()} here."
    if row["platform"] == "nxos":
        login = drivers.account(_login(row)[0])[0]
        if login == user["username"]:
            # NX-OS keeps one password for a CLI user and the SNMP user of that name.
            return "On a Nexus this SNMP user is also the login Stratum uses. Change the login instead."
    return ""


def _is_switch(platform):
    known = platforms.get(platform)
    return bool(known and known.role == "switch")


def open_item(c, uid):
    """True while the password of a switch may be changing. Its stored login must not be
    edited then."""
    return bool(
        run(
            c,
            """SELECT 1 FROM credential_items WHERE device=:d
            AND state IN ('sending','unsure')""",
            d=uid,
        ).first()
    )


def _taken(c, uids):
    """The switches of these that another open rotation already covers."""
    held = {
        r[0]
        for r in run(
            c,
            """SELECT i.device FROM credential_items i JOIN credential_rotations r
            ON r.id=i.rotation WHERE r.state IN ('waiting','running')
            AND i.state IN ('queued','sending','unsure')""",
        )
    }
    return held & set(uids)


def _snmp_user(c, tenant, site):
    return (
        run(
            c,
            """SELECT username,auth,secret,pending,updated FROM snmp_credentials
            WHERE tenant=:t AND site=:s""",
            t=tenant,
            s=site,
        )
        .mappings()
        .first()
    )


def _same_by_hand(c, user, site, row):
    """Devices polled with the site's SNMP user that Stratum has no login to change."""
    held = _open(row["secret"])
    out = []
    for d in run(
        c, DEVICES + " WHERE d.tenant=:t AND d.site=:s", t=user["tenant"], s=site
    ).mappings():
        login = _login(d)
        if d["platform"] in drivers.LOGIN_PLATFORMS or not login or not held:
            continue
        if str(login[0]).split(";")[0] == row["username"] and (
            str(login[1]).split("\n")[0] == held[0]
        ):
            out.append(d["name"])
    return sorted(out)


# ---------------------------------------------------------------- starting


def _allowed(c, user):
    require_admin(user)
    if not config_save.enabled(c, SETTING):
        raise HTTPException(
            409,
            "Password changes are turned off. A platform administrator can turn them on "
            "in Settings › Device writes.",
        )


def _chosen(c, user, uids):
    rows = {
        r["id"]: r
        for r in run(
            c,
            DEVICES + " WHERE d.tenant=:tenant AND (:scope='' OR d.site=:scope)",
            **scope(user),
        ).mappings()
    }
    uids = list(dict.fromkeys(uids))
    if any(u not in rows for u in uids):
        raise HTTPException(404, "Device not found")
    if _taken(c, uids):
        raise HTTPException(
            409, "Another rotation already covers one of these switches."
        )
    return [rows[u] for u in uids]


def _setting(rotation):
    """The device write that allows this rotation."""
    return service_accounts.SETTING if rotation["service"] else SETTING


def _create(
    c,
    user,
    kind,
    rows,
    *,
    reason,
    secret=None,
    generated=False,
    service=False,
    waits=None,
):
    """waits=False: no approval, for what was approved with the account itself."""
    t = now()
    run(c, "DELETE FROM credential_rotations WHERE created<:t", t=t - KEEP)
    sites = {r["site"] for r in rows}
    rid = secrets.token_hex(12)
    if waits is None:
        waits = approvals.required(c, user["tenant"])
    run(
        c,
        """INSERT INTO credential_rotations(id,tenant,site,kind,state,actor,reason,
        generated,created,secret,service)
        VALUES(:id,:t,:s,:k,:st,:a,:r,:g,:now,:x,:service)""",
        service=int(service),
        id=rid,
        t=user["tenant"],
        s=next(iter(sites)) if len(sites) == 1 else None,
        k=kind,
        st="waiting" if waits else "running",
        a=user["name"],
        r=reason.strip(),
        g=int(generated),
        now=t,
        x=_seal(secret) if secret else None,
    )
    for position, row in enumerate(rows):
        run(
            c,
            """INSERT INTO credential_items(id,rotation,device,name,position,state)
            VALUES(:id,:r,:d,:n,:p,'queued')""",
            id=secrets.token_hex(12),
            r=rid,
            d=row["id"],
            n=row["name"],
            p=position,
        )
    what = "New login password" if kind == "login" else "New SNMP secrets"
    if service:
        days = service_accounts.every(c, user["tenant"])
        what = "Account of Stratum's own" + (
            f", with a new password every {days} days," if days else ""
        )
    count = f"{len(rows)} switch{'es' * (len(rows) > 1)}"
    if waits:
        asked = approvals.ask(
            c,
            user,
            "rotation",
            target=rid,
            device={"id": None, "site": next(iter(sites)) if len(sites) == 1 else None},
            reason=reason,
            payload={
                "title": f"{what} on {count}",
                "rotation": rid,
                "changes": [
                    {
                        "label": "Switches",
                        "before": "",
                        "after": ", ".join(r["name"] for r in rows[:40])
                        + (f" and {len(rows) - 40} more" if len(rows) > 40 else ""),
                    }
                ],
                "warnings": ["The passwords themselves are not shown here."],
            },
        )
        run(
            c,
            "UPDATE credential_rotations SET request=:request WHERE id=:i",
            request=asked["id"],
            i=rid,
        )
    audit(
        c,
        user,
        (
            "Service account"
            if service
            else "Switch password"
            if kind == "login"
            else "Switch SNMP user"
        )
        + " rotation "
        + ("requested" if waits else "started"),
        f"{rid} {count}",
        next(iter(sites)) if len(sites) == 1 else None,
    )
    if not waits:
        _dispatch(c, rid)
    return rid


def rotate_logins(user, data):
    with db.engine.begin() as c:
        _allowed(c, user)
        rows = _chosen(c, user, data.devices)
        for row in rows:
            why = _why_not(row) if _is_switch(row["platform"]) else "It is no switch."
            if why:
                raise HTTPException(422, f"{row['name']}: {why}")
        password = data.password.get_secret_value() if data.password else ""
        if password:
            why = problem(password, {drivers.account(_login(r)[0])[0] for r in rows})
            if why:
                raise HTTPException(422, why)
        _create(
            c,
            user,
            "login",
            rows,
            reason=data.reason,
            secret={"password": password} if password else None,
            generated=not password,
        )
    return listing(user)


def rotate_snmp(user, data):
    with db.engine.begin() as c:
        _allowed(c, user)
        rows = _chosen(c, user, data.devices)
        if {r["site"] for r in rows} != {data.site}:
            raise HTTPException(422, "Choose switches of one site")
        held = _snmp_user(c, user["tenant"], data.site)
        if not held or not _open(held["secret"]):
            raise HTTPException(409, "This site has no SNMPv3 user yet.")
        if run(
            c,
            """SELECT 1 FROM credential_rotations WHERE tenant=:t AND site=:s
            AND kind='snmp' AND state IN ('waiting','running')""",
            t=user["tenant"],
            s=data.site,
        ).first():
            raise HTTPException(
                409, "A rotation of this site's SNMP user is not finished yet."
            )
        for row in rows:
            why = (
                _why_not_snmp(row, held)
                if _is_switch(row["platform"])
                else "It is no switch."
            )
            if why:
                raise HTTPException(422, f"{row['name']}: {why}")
        _create(c, user, "snmp", rows, reason=data.reason)
    return listing(user)


# ---------------------------------------------------------------- sending


def _rotation(c, rid):
    return (
        run(c, "SELECT * FROM credential_rotations WHERE id=:i", i=rid)
        .mappings()
        .first()
    )


def _items(c, rid):
    return (
        run(
            c,
            "SELECT * FROM credential_items WHERE rotation=:r ORDER BY position",
            r=rid,
        )
        .mappings()
        .all()
    )


def _halted(rotation, items):
    """The switches that keep a rotation from going on."""
    if rotation["service"]:
        return []
    return [
        i
        for i in items
        if i["state"] == "unsure"
        or (i["state"] in ("failed", "locked") and not i["seen"])
    ]


def _set(c, item, was, state, **values):
    values = {"state": state, **values}
    return bool(
        run(
            c,
            f"UPDATE credential_items SET {','.join(f'{k}=:{k}' for k in values)} "
            "WHERE id=:id AND state=:was",
            id=item["id"],
            was=was,
            **values,
        ).rowcount
    )


def _free(c, uid):
    """Nothing else is changing this switch, and nobody has its console open."""
    return not (
        port_config.busy(c, uid)
        or run(
            c,
            """SELECT 1 FROM reserved_devices WHERE device=:d UNION ALL
            SELECT 1 FROM console_sessions WHERE device=:d AND expires>:t""",
            d=uid,
            t=now(),
        ).first()
    )


def _send(c, rotation, item, *, check=False):
    jid = secrets.token_hex(12)
    if not _set(c, item, item["state"], "sending", job=jid):
        return False
    run(
        c,
        """INSERT INTO port_jobs(id,device,port,kind,state,actor,requested,job,seq)
        VALUES(:id,:d,:p,'apply','queued',:a,:t,:j,
         (SELECT COALESCE(MAX(seq),0)+1 FROM port_jobs WHERE device=:d))""",
        id=jid,
        d=item["device"],
        p=port_config.LOGINS,
        a=rotation["actor"],
        t=now(),
        j=json.dumps({"item": item["id"], "check": check}),
    )
    return True


def _dispatch(c, rid):
    """Send what may go now: open questions first, then the next switches."""
    rotation = _rotation(c, rid)
    if not rotation or rotation["state"] != "running":
        return
    t = now()
    items = _items(c, rid)
    for item in items:
        if item["state"] in ("queued", "unsure") and not item["device"]:
            _set(
                c, item, item["state"], "skipped", code="gone", finished=t, secret=None
            )
        elif (
            item["state"] == "unsure"
            and item["retry"] <= t
            and _free(c, item["device"])
        ):
            _send(c, rotation, item, check=True)
    items = _items(c, rid)
    if rotation["service"] and service_accounts.quiet(rotation["created"]):
        return  # Left over from before an upgrade that may still be taken back.
    if not config_save.enabled(c, _setting(rotation)):
        for item in items:
            _set(c, item, "queued", "skipped", code="off", finished=t)
    elif rotation["kind"] == "snmp" and not _pending(c, rotation, create=True):
        for item in items:
            _set(c, item, "queued", "skipped", code="snmp_missing", finished=t)
    elif not _halted(rotation, items):
        room = TOGETHER if any(i["state"] == "done" for i in items) else 1
        room -= sum(i["state"] == "sending" for i in items)
        for item in items:
            if room <= 0:
                break
            if item["state"] == "queued" and _free(c, item["device"]):
                room -= _send(c, rotation, item)
    _finish(c, rid)


def _pending(c, rotation, create=False):
    """(site user, old secrets, new secrets) of an SNMP rotation, or None."""
    row = _snmp_user(c, rotation["tenant"], rotation["site"])
    old = _open(row["secret"]) if row else None
    if not old:
        return None
    new = _open(row["pending"])
    if not new and create:
        if any(i["state"] == "done" for i in _items(c, rotation["id"])):
            return None  # Somebody set the site's user again in the meantime.
        new = [generate(24), generate(24)]
        run(
            c,
            "UPDATE snmp_credentials SET pending=:p WHERE tenant=:t AND site=:s",
            p=_seal(new),
            t=rotation["tenant"],
            s=rotation["site"],
        )
    pair = lambda two: {"auth_password": two[0], "priv_password": two[1]}
    return (row, pair(old), pair(new)) if new else None


def hold(c, uid):
    """Keep polls away from a switch while its job runs. False while one is under way."""
    t = now()
    return bool(
        run(
            c,
            """UPDATE devices SET until_at=:u,lease=NULL,remote_owner=NULL
            WHERE id=:i AND until_at<=:t""",
            u=t + HOLD,
            t=t,
            i=uid,
        ).rowcount
    )


def postponed(c, row):
    """Put off a queued change of a service account from before this start: an upgrade that
    is taken back would restore a database that never saw the new password."""
    job = json.loads(row["job"])
    created = run(
        c,
        """SELECT r.created FROM credential_items i JOIN credential_rotations r
        ON r.id=i.rotation WHERE i.id=:i AND r.service=1""",
        i=job["item"],
    ).scalar()
    if job["check"] or created is None or not service_accounts.quiet(created):
        return False
    run(
        c,
        "UPDATE port_jobs SET requested=:t WHERE id=:i AND state='queued'",
        t=service_accounts.STARTED + service_accounts.QUIET,
        i=row["id"],
    )
    return True


def order(c, uid, job):
    """The job as the poller needs it, with its secrets, or None when it is no longer
    wanted."""
    item = (
        run(c, "SELECT * FROM credential_items WHERE id=:i", i=job["item"])
        .mappings()
        .first()
    )
    rotation = item and _rotation(c, item["rotation"])
    if not item or item["state"] != "sending" or item["device"] != uid:
        return None
    if not job["check"] and not config_save.enabled(c, _setting(rotation)):
        return None
    if rotation["kind"] == "snmp":
        held = _pending(c, rotation)
        if not held:
            return None
        row, old, new = held
        out = {
            "kind": "snmp",
            "username": row["username"],
            "auth": row["auth"],
            "old": old,
            "new": new,
        }
    else:
        kept = _open(item["secret"])
        if not kept:
            device = run(c, DEVICES + " WHERE d.id=:i", i=uid).mappings().first()
            login = _login(device)
            if not login:
                return None
            shared = _open(rotation["secret"])
            if not shared and not rotation["generated"]:
                return None
            kept = {
                "user": login[0],
                "old": login[1],
                "new": shared["password"] if shared else generate(),
                "spare": _spare(),
            }
            if rotation["service"] and (held := _locked(c, uid, login)):
                # Try the account of the last change again before making another.
                kept = held | {"resumed": True}
            elif rotation["service"]:
                name = drivers.account(login[0])[0]
                kept["spare"] = None
                kept["name"] = "stratum-" + secrets.token_hex(2)
                kept["made"] = kept["name"] + login[0][len(name) :]
                # Only an account Stratum made itself is removed afterwards.
                kept["drop"] = service_accounts.earlier(c, uid, name)
            # Stored before it is sent: whatever happens next, it is known.
            run(
                c,
                "UPDATE credential_items SET secret=:x WHERE id=:i",
                x=_seal(kept),
                i=item["id"],
            )
        out = {"kind": "login", "password": kept["new"], "spare": kept["spare"]}
        if rotation["service"]:
            import routing

            out = {
                "kind": "account",
                "name": kept["name"],
                "password": kept["new"],
                "drop": kept["drop"],
                "host_key": routing.host_key(c, uid),
            }
    resumed = rotation["service"] and bool(kept.get("resumed"))
    return out | {"check": job["check"] or resumed}


def _locked(c, uid, login):
    """What the last change of a switch left when neither login worked, as long as the
    stored login is still the one from then."""
    text = run(
        c,
        """SELECT i.secret FROM credential_items i JOIN credential_rotations r
        ON r.id=i.rotation WHERE i.device=:d AND i.state='locked' AND r.service=1
        AND i.secret IS NOT NULL ORDER BY i.finished DESC LIMIT 1""",
        d=uid,
    ).scalar()
    kept = _open(text)
    return kept if kept and [kept["user"], kept["old"]] == list(login) else None


# ---------------------------------------------------------------- results


def outcome(c, job, answer):
    """Take what the poller reported about a port job, inside its transaction. answer is
    untrusted at connector sites: only a known code counts. Returns the code."""
    item = (
        run(c, "SELECT * FROM credential_items WHERE job=:j", j=job["id"])
        .mappings()
        .first()
    )
    code, saved, left = "unconfirmed", None, False
    if isinstance(answer, dict):
        if answer.get("code") in (*drivers.LOGIN_CODES, "expired", "off", "lost"):
            code = answer["code"]
        if answer.get("saved") in drivers.SAVE_CODES:
            saved = answer["saved"]
        left = answer.get("leftover") is True
    if not item or item["state"] != "sending":
        return code
    rotation = _rotation(c, item["rotation"])
    device = (
        run(c, DEVICES + " WHERE d.id=:i", i=item["device"]).mappings().first()
        if item["device"]
        else None
    )
    t = now()
    check = json.loads(job["job"])["check"]
    kept = _open(item["secret"]) or {}
    known = {"applied", "reverted", "locked", "partial"}
    if rotation["service"]:
        known |= {"unsaved"}
    if not device:
        _set(c, item, "sending", "skipped", code="gone", finished=t, secret=None)
        return code
    resumed = bool(kept.get("resumed"))
    service = rotation["service"]
    if (
        code in ("unconfirmed", "lost")
        or (check and code not in known)
        # A switch can refuse a good login for a moment, and the one before it may be gone.
        or (service and code == "locked")
    ):
        tries = item["tries"] + 1
        if resumed:
            # That was tried for hours already. What is known stays with the item before.
            code = "locked" if code == "locked" else "unreachable"
        elif tries > len(CHECKS):
            code = "locked"
        else:
            wait = CHECKS[tries - 1]
            if device["platform"] == "eos" and not check:
                wait = max(wait, CHECK_EOS)
            _set(
                c, item, "sending", "unsure",
                code="unconfirmed", tries=tries, retry=t + wait,
            )  # fmt: skip
            # The next look decides which password the polls use.
            _release(c, device["id"], t + wait + HOLD)
            return code
    values = {"code": code, "saved": saved, "finished": t}
    if left and kept:
        values["leftover"] = (
            (kept["drop"] if code == "applied" else kept["name"])
            if rotation["service"]
            else kept["spare"]["name"]
        )
    if code == "applied":
        state = "done"
        if rotation["service"]:
            _store_account(c, device, kept)
        elif rotation["kind"] == "login":
            _store(c, device, kept)
        # Kept while a restart could bring the old password back.
        if saved in ("saved", "not_needed") or rotation["service"]:
            values["secret"] = None
    elif code in SKIP or code == "ssh_key":
        state, values["secret"] = "skipped", None
    elif code == "locked":
        state = "locked"
    else:
        state, values["secret"] = "failed", None
    if left and "secret" in values and state != "done" and not rotation["service"]:
        values["secret"] = item["secret"]
    _set(c, item, "sending", state, **values)
    if service:
        if code in ("applied", "reverted", "unsaved"):
            # It is known now which login works.
            run(
                c,
                """UPDATE credential_items SET secret=NULL WHERE device=:d
                AND state='locked' AND rotation IN
                (SELECT id FROM credential_rotations WHERE service=1)""",
                d=device["id"],
            )
        text = _words(rotation, code, device["platform"])
        service_accounts.outcome(c, device["id"], state, code, text, kept.get("name"))
    _release(c, device["id"], 0)
    what = "Switch password" if rotation["kind"] == "login" else "Switch SNMP user"
    if rotation["service"]:
        what = "Service account"
    log(
        c,
        rotation["actor"],
        f"{what} {'changed' if state == 'done' else 'change failed' if state != 'skipped' else 'not changed'}",
        f"{device['id']} {code}",
        device["tenant"],
        device["site"],
    )
    return code


def _release(c, uid, due):
    run(
        c,
        "UPDATE devices SET until_at=0,due=:d WHERE id=:i AND lease IS NULL",
        d=due,
        i=uid,
    )


def _store(c, device, kept):
    """The new password is proven: Stratum uses it from now on, also for a console that
    signs in with the same account."""
    run(
        c,
        "UPDATE devices SET secret=:x WHERE id=:i",
        x=_seal([kept["user"], kept["new"]]),
        i=device["id"],
    )
    held = _open(
        run(
            c, "SELECT secret FROM console_access WHERE device=:i", i=device["id"]
        ).scalar()
    )
    name = drivers.account(kept["user"])[0]
    if held and drivers.account(held[0])[0] == name and held[1] == kept["old"]:
        run(
            c,
            "UPDATE console_access SET secret=:x WHERE device=:i",
            x=_seal([held[0], kept["new"]]),
            i=device["id"],
        )


def _store_account(c, device, kept):
    """Stratum signs in with its new account from now on. A console that used the one
    before it follows; one with a person's login stays as it is."""
    run(
        c,
        "UPDATE devices SET secret=:x WHERE id=:i",
        x=_seal([kept["made"], kept["new"]]),
        i=device["id"],
    )
    held = _open(
        run(
            c, "SELECT secret FROM console_access WHERE device=:i", i=device["id"]
        ).scalar()
    )
    if held and kept["drop"] and drivers.account(held[0])[0] == kept["drop"]:
        run(
            c,
            "UPDATE console_access SET secret=:x WHERE device=:i",
            x=_seal([kept["name"] + held[0][len(kept["drop"]) :], kept["new"]]),
            i=device["id"],
        )


def _words(rotation, code, platform):
    """What a result means, as a sentence."""
    words = MESSAGES
    if rotation["service"]:
        words = MESSAGES | SERVICE_MESSAGES
    elif rotation["kind"] == "snmp":
        words = MESSAGES | SNMP_MESSAGES
    hint = port_config.HINTS.get(platform, "") or "write access"
    return words.get(code, "").format(hint=hint)


def _finish(c, rid):
    """Close a rotation that has nothing left to do."""
    rotation, items = _rotation(c, rid), _items(c, rid)
    if rotation["state"] != "running" or any(i["state"] in OPEN for i in items):
        return
    done = sum(i["state"] == "done" for i in items)
    if rotation["kind"] == "snmp":
        # "partial" may leave either pair on the switch.
        used = done or any(i["code"] in ("partial", "locked") for i in items)
        if used and done < len(items):
            return  # Both pairs are in use: a person decides about the rest.
        _settle_snmp(c, rotation, keep=bool(done))
    _end(c, rotation, "done")


def _settle_snmp(c, rotation, keep):
    """The site's user has the new secrets from now on, or none are waiting."""
    held = _pending(c, rotation)
    if keep and held:
        run(
            c,
            """UPDATE snmp_credentials SET secret=pending,pending=NULL,updated=:t
            WHERE tenant=:tenant AND site=:s""",
            t=now(),
            tenant=rotation["tenant"],
            s=rotation["site"],
        )
    else:
        run(
            c,
            "UPDATE snmp_credentials SET pending=NULL WHERE tenant=:t AND site=:s",
            t=rotation["tenant"],
            s=rotation["site"],
        )


def _end(c, rotation, state):
    run(
        c,
        "UPDATE credential_rotations SET state=:s,finished=:t,secret=NULL WHERE id=:i",
        s=state,
        t=now(),
        i=rotation["id"],
    )


# ---------------------------------------------------------------- the worker


def work():
    """One round: answers that never came, questions that are due, the next switches."""
    import dbfailover

    if dbfailover.mode() != "primary":
        return
    t = now()
    with db.engine.begin() as c:
        run(
            c,
            """UPDATE credential_items SET secret=NULL WHERE secret IS NOT NULL
            AND finished<:t""",
            t=t - KEEP_SECRETS,
        )
        waiting = (
            run(
                c,
                """SELECT r.id,q.state FROM credential_rotations r
                LEFT JOIN change_requests q ON q.id=r.request WHERE r.state='waiting'""",
            )
            .mappings()
            .all()
        )
        for row in waiting:
            if row["state"] not in ("pending", "approved"):
                _cancel(c, _rotation(c, row["id"]))
        open_ = [
            r[0]
            for r in run(c, "SELECT id FROM credential_rotations WHERE state='running'")
        ]
    for rid in open_:
        with db.engine.begin() as c:
            for item in _items(c, rid):
                if item["state"] == "sending":
                    _follow(c, item)
            _dispatch(c, rid)


def _follow(c, item):
    """A job that ended without a report: the poller stopped, or nobody took it."""
    if item["device"]:
        port_config.busy(c, item["device"])  # times out what waited too long
    job = (
        run(c, "SELECT id,state,code,job FROM port_jobs WHERE id=:j", j=item["job"])
        .mappings()
        .first()
    )
    if job and job["state"] in ("queued", "sending"):
        return
    if not job:
        job = {"id": item["job"], "code": "lost", "job": '{"check":false}'}
    outcome(c, job, {"code": job["code"]})


async def worker():
    while True:
        try:
            await asyncio.to_thread(work)
        except Exception:
            LOG.exception("Following password rotations failed.")
        await asyncio.sleep(EVERY)


# ---------------------------------------------------------------- approvals


def approved(c, row, payload):
    """A second administrator said yes: start as the requester. Returns why not, or ''."""
    rotation = _rotation(c, payload["rotation"])
    if not rotation or rotation["state"] != "waiting":
        return "This rotation is no longer waiting."
    if not config_save.enabled(c, _setting(rotation)):
        _cancel(c, rotation)
        return "Password changes are turned off in Settings › Device writes."
    run(
        c,
        "UPDATE credential_rotations SET state='running' WHERE id=:i",
        i=rotation["id"],
    )
    _dispatch(c, rotation["id"])
    return ""


def _cancel(c, rotation):
    """Switches that were not started stay as they are. One under way is finished."""
    if rotation["service"]:
        for item in _items(c, rotation["id"]):
            if item["state"] == "queued" and item["device"]:
                service_accounts.stopped(c, item["device"])
    run(
        c,
        """UPDATE credential_items SET state='cancelled',finished=:t
        WHERE rotation=:r AND state='queued'""",
        t=now(),
        r=rotation["id"],
    )
    if rotation["state"] == "waiting":
        _end(c, rotation, "cancelled")
    else:
        _finish(c, rotation["id"])


# ---------------------------------------------------------------- the page


def _lookup(c, user, rid):
    row = (
        run(
            c,
            """SELECT * FROM credential_rotations WHERE id=:i AND tenant=:tenant
            AND (:scope='' OR site=:scope)""",
            i=rid,
            **scope(user),
        )
        .mappings()
        .first()
    )
    if not row:
        raise HTTPException(404, "Rotation not found")
    return row


def step(user, rid, data):
    require_admin(user)
    with db.engine.begin() as c:
        rotation = _lookup(c, user, rid)
        items = _items(c, rid)
        if rotation["state"] == "waiting" and data.what == "cancel":
            raise HTTPException(409, "Withdraw the request in Approvals instead.")
        if rotation["state"] != "running":
            raise HTTPException(409, "This rotation has ended.")
        if data.what == "cancel":
            _cancel(c, rotation)
        elif data.what == "continue":
            _allowed(c, user)
            run(
                c,
                """UPDATE credential_items SET seen=1 WHERE rotation=:r
                AND state IN ('failed','locked')""",
                r=rid,
            )
            _dispatch(c, rid)
        else:
            if rotation["kind"] != "snmp" or any(i["state"] in OPEN for i in items):
                raise HTTPException(409, "This rotation is still running.")
            if data.what == "retry":
                _allowed(c, user)
                run(
                    c,
                    """UPDATE credential_items SET state='queued',seen=0,tries=0,
                    code=NULL,finished=NULL WHERE rotation=:r AND device IS NOT NULL
                    AND state IN ('skipped','failed','locked','cancelled')""",
                    r=rid,
                )
                _dispatch(c, rid)
            else:
                _settle_snmp(c, rotation, keep=True)
                _end(c, rotation, "done")
        words = {"retry": "tried again", "finish": "finished without the rest"}
        audit(
            c,
            user,
            "Switch password rotation "
            + words.get(
                data.what, "continued" if data.what == "continue" else "stopped"
            ),
            rid,
            rotation["site"],
        )
    return listing(user)


def _shows(rotation, item, secret):
    """What an administrator may look up about a switch: passwords a person may need."""
    kept = _open(item["secret"])
    out: list = []
    if rotation["kind"] != "login":
        return out
    if rotation["service"]:
        if kept and item["state"] == "locked":
            out.append([f"New account {kept['name']}", kept["new"]])
            before = drivers.account(kept["user"])[0]
            out.append([f"The one before, {before}", kept["old"]])
        return out
    if kept:
        if item["state"] == "done":
            out.append(["Password now", kept["new"]])
            out.append(["Before, in case a restart brings it back", kept["old"]])
        elif item["state"] == "locked":
            out.append(["New password", kept["new"]])
            out.append(["Old password", kept["old"]])
        if item["leftover"] or item["state"] == "locked":
            out.append(
                [
                    f"Temporary account {kept['spare']['name']}",
                    kept["spare"]["password"],
                ]
            )
    elif item["state"] == "done" and rotation["generated"] and secret:
        held = _open(secret)
        if held:
            out.append(["Password now", held[1]])
    return out


def reveal(user, rid, data):
    """Show the passwords of one switch. Every look is in the audit log."""
    require_admin(user)
    with db.engine.begin() as c:
        rotation = _lookup(c, user, rid)
        item = next((i for i in _items(c, rid) if i["id"] == data.item), None)
        if not item:
            raise HTTPException(404, "Switch not found")
        device = (
            run(c, DEVICES + " WHERE d.id=:i", i=item["device"]).mappings().first()
            if item["device"]
            else None
        )
        shown = _shows(rotation, item, device and device["secret"])
        if not shown or item["state"] in OPEN:
            raise HTTPException(409, "There is nothing to show for this switch.")
        login = _open(item["secret"]) or {}
        name = login.get("user") or _login(device)[0]
        audit(
            c,
            user,
            "Switch password viewed",
            f"{item['device'] or item['name']}",
            device["site"] if device else rotation["site"],
        )
        return {
            "name": item["name"],
            "account": drivers.account(name)[0],
            "passwords": [{"label": a, "password": b} for a, b in shown],
        }


def _view(c, rotation, held):
    snmp = rotation["kind"] == "snmp"
    items = _items(c, rotation["id"])
    out = []
    for i in items:
        device = held.get(i["device"])
        message = _words(rotation, i["code"], device["platform"] if device else "")
        if i["code"] == "locked" and not (snmp or rotation["service"] or i["secret"]):
            message = "Neither password worked. Check this switch on its console port."
        if i["state"] == "done" and i["saved"] not in ("saved", "not_needed", None):
            message += " " + NOT_SAVED
        if i["leftover"]:
            left = LEFT_OWN if rotation["service"] else LEFT
            message += " " + left.format(name=i["leftover"])
        out.append(
            {
                "id": i["id"],
                "device": i["device"],
                "name": device["name"] if device else i["name"],
                "site": device["site"] if device else None,
                "state": i["state"],
                "message": message,
                "warn": bool(i["leftover"])
                or (
                    i["state"] == "done"
                    and i["saved"] not in ("saved", "not_needed", None)
                ),
                "finished": i["finished"],
                "retry": i["retry"] if i["state"] == "unsure" else None,
                "can_show": i["state"] not in OPEN
                and bool(_shows(rotation, i, device and device["secret"])),
            }
        )
    running = rotation["state"] == "running"
    halted = running and bool(_halted(rotation, items))
    idle = running and not any(i["state"] in OPEN for i in items)
    return {
        **{
            k: rotation[k]
            for k in (
                "id",
                "kind",
                "site",
                "state",
                "actor",
                "reason",
                "created",
                "finished",
            )
        },
        "generated": bool(rotation["generated"]),
        "service": bool(rotation["service"]),
        "items": out,
        "halted": halted,
        "can_continue": halted
        and any(i["state"] == "queued" for i in items)
        and not any(i["state"] in ("sending", "unsure") for i in items),
        "can_cancel": running and any(i["state"] == "queued" for i in items),
        # SNMP only: some switches have the new secrets and some the old ones.
        "can_finish": idle and snmp,
    }


def listing(user):
    require_admin(user)
    with db.engine.connect() as c:
        rows = (
            run(
                c,
                DEVICES
                + " WHERE d.tenant=:tenant AND (:scope='' OR d.site=:scope) ORDER BY d.site,d.name",
                **scope(user),
            )
            .mappings()
            .all()
        )
        held = {r["id"]: r for r in rows}
        changed: dict = {"login": {}, "snmp": {}}
        for r in run(
            c,
            """SELECT r.kind,i.device,MAX(i.finished) AS at FROM credential_items i
            JOIN credential_rotations r ON r.id=i.rotation WHERE r.tenant=:t
            AND i.state='done' AND i.device IS NOT NULL GROUP BY r.kind,i.device""",
            t=user["tenant"],
        ).mappings():
            changed[r["kind"]][r["device"]] = r["at"]
        taken = _taken(c, held)
        users = {
            r["site"]: r
            for r in run(
                c,
                """SELECT site,username,auth,secret,updated FROM snmp_credentials
                WHERE tenant=:tenant AND (:scope='' OR site=:scope)""",
                **scope(user),
            ).mappings()
        }
        switches = []
        for r in rows:
            known = platforms.get(r["platform"])
            if not known or known.role != "switch" or r["parent"]:
                continue
            login = _login(r)
            snmp = users.get(r["site"])
            busy = "Another rotation covers this switch." if r["id"] in taken else ""
            switches.append(
                {
                    "id": r["id"],
                    "name": r["name"],
                    "site": r["site"],
                    "platform": known.name,
                    "account": drivers.account(login[0])[0] if login else "",
                    "blocked": busy or _why_not(r),
                    "changed": changed["login"].get(r["id"]),
                    "snmp_blocked": busy
                    or (
                        _why_not_snmp(r, snmp)
                        if snmp
                        else "This site has no SNMPv3 user yet."
                    ),
                    "snmp_changed": changed["snmp"].get(r["id"]),
                }
            )
        rotations = (
            run(
                c,
                """SELECT * FROM credential_rotations WHERE tenant=:tenant
                AND (:scope='' OR site=:scope) ORDER BY
                CASE WHEN state IN ('waiting','running') THEN 0 ELSE 1 END,
                created DESC,id LIMIT 30""",
                **scope(user),
            )
            .mappings()
            .all()
        )
        return {
            "now": now(),
            "enabled": config_save.enabled(c, SETTING),
            "can_enable": bool(user.get("platform_admin")),
            "approval": approvals.required(c, user["tenant"]),
            "rule": RULE,
            "switches": switches,
            "snmp": [
                {
                    "site": site,
                    "username": r["username"],
                    "updated": r["updated"],
                    "by_hand": _same_by_hand(c, user, site, r),
                }
                for site, r in sorted(users.items())
            ],
            "rotations": [_view(c, r, held) for r in rotations],
        }


import service_accounts
