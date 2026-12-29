"""The logins Stratum has at Meraki, made and changed by Stratum itself.

An administrator gives Stratum one Dashboard API key. From then on Stratum can look after
its own access:
  key    a new API key, made with the present one. It belongs to the same Meraki
         administrator, because Meraki has no accounts for programs: a new administrator
         needs a mailbox to confirm.
  snmp   a new password for the SNMPv3 user "stratum" that Stratum added

What must not happen is that Stratum locks itself out. So for a key:
- the new one is stored, encrypted, as soon as Meraki has made it, beside the old one.
  Meraki shows it once and says it can take five minutes until every organization accepts
  it. Until then the old one stays in use, and ``run_due`` looks again every minute.
- only when every organization that the old key opens accepts the new one, all networks
  that shared the old one change over, and Stratum Flare's copy of it too.
- then the old key is revoked, if Stratum made it. One that a person pasted may be used by
  something else, so it is revoked only when they ask for it, and never while anything else
  in Stratum has it.
An SNMP password needs no old one to be changed, so when a change ends halfway, changing it
again puts it right.

Each change is started by an administrator. It needs Device writes, and is off while the
organization wants a second administrator for changes. Keys and passwords are in no answer,
no log and no error text.

Endpoints, from Meraki's OpenAPI document v1.77.0:
  GET /administered/identities/me/api/keys
  POST /administered/identities/me/api/keys/generate
  POST /administered/identities/me/api/keys/{last four characters}/revoke
  GET, PUT /networks/{id}/snmp
Not yet tried on a real Meraki organization.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import secrets
from typing import Literal

import httpx
from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict

import approvals
import db
import meraki
import meraki_networks
import port_config
from db import now, run
from meraki import MerakiProblem, explain
from tenancy import audit, log, require_admin

LOG = logging.getLogger(__name__)
KEYS = "/administered/identities/me/api/keys"
MOST_KEYS = 2  # Meraki's limit for one administrator.
AGAIN = 50  # seconds between two looks at a new key
LONG = 1800  # after this, the page says that it takes longer than Meraki says
GIVE_UP = 86400


class Renew(BaseModel):
    model_config = ConfigDict(extra="forbid")
    what: Literal["key", "snmp"]
    # Also revoke a key that a person pasted. One that Stratum made always goes.
    revoke: bool = False


def _seal(value):
    return db.vault().encrypt(json.dumps(value).encode()).decode()


def _open(secret):
    try:
        return json.loads(db.vault().decrypt(secret.encode()))
    except Exception:  # noqa: BLE001 - an unreadable login is like none
        return None


def _network(c, user, uid):
    import meraki_reporting

    require_admin(user)
    return meraki_reporting._network(c, user, uid)


def _users(c, tenant, host, key):
    """Everything of this organization that reads Meraki with this key, by id."""
    found = {}
    for r in run(
        c,
        """SELECT id,name,site,address,secret FROM devices WHERE tenant=:t
        AND platform='meraki' AND address LIKE :h""",
        t=tenant,
        h=host + "/%",
    ).all():
        held = _open(r.secret)
        if held and held[1] == key:
            found[r.id] = r
    return found


def _elsewhere(c, tenant, key):
    """Whether anything else in Stratum still has this key."""
    return any(
        (_open(r.secret) or [None, None])[1] == key
        for r in run(c, "SELECT secret FROM devices WHERE platform='meraki'").all()
    ) or any(
        _plain(r.secret) == key
        for r in run(c, "SELECT secret FROM flare_meraki WHERE secret IS NOT NULL")
    )


def _plain(secret):
    try:
        return db.vault().decrypt(secret.encode()).decode()
    except Exception:  # noqa: BLE001
        return None


def _row(c, device, kind):
    return run(
        c,
        "SELECT * FROM managed_logins WHERE device=:d AND kind=:k",
        d=device,
        k=kind,
    ).first()


def remember(c, user, device, kind, name):
    """Stratum made this login."""
    run(c, "DELETE FROM managed_logins WHERE device=:d AND kind=:k", d=device, k=kind)
    run(
        c,
        """INSERT INTO managed_logins(device,kind,tenant,name,made,actor)
        VALUES(:d,:k,:t,:n,:m,:a)""",
        d=device,
        k=kind,
        t=user["tenant"],
        n=name,
        m=now(),
        a=user["name"],
    )


def _reader(c, tenant, uid):
    """The device that reads this network's MX over SNMP with Stratum's own user."""
    import meraki_reporting

    for r in run(
        c,
        """SELECT d.id,d.name,d.site,d.secret FROM devices d JOIN firewalls f
        ON f.address=d.address JOIN devices m ON m.id=f.device
        WHERE m.parent=:i AND d.tenant=:t AND d.site=m.site AND d.platform='firewall'""",
        i=uid,
        t=tenant,
    ).all():
        held = _open(r.secret)
        if held and str(held[0]).partition(";")[0] == meraki_reporting.USER:
            return r, held
    return None, None


def _blocked(c, tenant):
    if not port_config.enabled(c):
        return "Changes to devices are turned off in Settings › Device writes."
    if approvals.required(c, tenant):
        return (
            "This organization needs a second administrator for changes, so change it in "
            "the Meraki dashboard and enter it here."
        )
    return ""


def state(c, user, uid):
    """Both logins of a network as the page shows them, without any secret."""
    row = _network(c, user, uid)
    place = meraki_networks.stored_key(c, user["tenant"], uid)
    out = {
        "network": row["name"],
        "why": "An organization administrator can change this."
        if user["scope"]
        else _blocked(c, user["tenant"]),
        "key": None,
        "snmp": None,
    }
    if place:
        rows = _users(c, user["tenant"], *place)
        kept = [k for k in (_row(c, i, "key") for i in rows) if k]
        mine = next((k for k in kept if not k.pending and k.made), None)
        moving = next((k for k in kept if k.pending), None)
        out["key"] = {
            "ends": place[1][-4:],
            "stratum": bool(mine),
            "since": mine.made if mine else None,
            "by": mine.actor if mine else None,
            "networks": len(rows),
            "moving": moving.tried if moving else None,
            "late": bool(moving and now() - (moving.changed or 0) > LONG),
            "note": next((k.error for k in kept if k.error), None),
        }
    reader, _ = _reader(c, user["tenant"], uid)
    if reader:
        kept = _row(c, reader.id, "snmp")
        out["snmp"] = {
            "user": "stratum",
            "since": kept.made if kept else None,
            "by": kept.actor if kept else None,
        }
    return out


class Keeper(meraki.Dashboard):
    def args(self, seconds=20):
        loop = asyncio.get_running_loop()
        return {"host": self.host, "deadline": loop.time() + seconds}

    def __init__(self, host, transport=None):
        super().__init__(transport)
        self.host = host
        self.bucket = (host, "me")

    async def post(self, client, path):
        """Not sent again when it fails: it may have worked."""
        await asyncio.sleep(meraki.PACE.wait(self.bucket))
        response = await client.post(path)
        response.raise_for_status()
        return response

    async def keys(self, client):
        rows = await self.get(client, KEYS, **self.args())
        if not isinstance(rows, list):
            raise MerakiProblem("The list of API keys was not in the documented form.")
        return [str(r.get("suffix")) for r in rows if isinstance(r, dict)]

    async def make(self, key):
        async with self.client(self.host, key) as client:
            if len(await self.keys(client)) >= MOST_KEYS:
                raise MerakiProblem(
                    "This Meraki administrator already has two API keys, the most Meraki "
                    "allows. Revoke the one nobody uses in the Meraki dashboard, under "
                    "your name, My profile, then try again."
                )
            made = (await self.post(client, KEYS + "/generate")).json()
            new = made.get("key") if isinstance(made, dict) else None
            if not re.fullmatch(r"[\x21-\x7e]{8,512}", str(new or "")):
                raise MerakiProblem("Meraki did not give a new key. The old one stays.")
            return new

    async def opens(self, key, organizations):
        """Those of the organizations that this key can read."""
        found = set()
        async with self.client(self.host, key) as client:
            for o in organizations:
                self.bucket = (self.host, o)
                try:
                    await self.get(client, f"/organizations/{o}", **self.args())
                    found.add(o)
                except httpx.HTTPStatusError as exc:
                    if exc.response.status_code not in (401, 403, 404):
                        raise
        return found

    async def everywhere(self, new, old, organizations):
        missing = organizations - await self.opens(new, organizations)
        # One that the old key does not open either is no reason to wait.
        return not (missing and await self.opens(old, missing))

    async def revoke(self, new, old):
        """Why the old key is still there, or an empty text."""
        self.bucket = (self.host, "me")
        async with self.client(self.host, new) as client:
            held = await self.keys(client)
            if new[-4:] == old[-4:] or old[-4:] not in held:
                return "" if old[-4:] not in held else "alike"
            await self.post(client, f"{KEYS}/{old[-4:]}/revoke")
        return ""

    async def snmp(self, network, key, passphrase, old_passphrase):
        """Give Stratum's own SNMP user a new password. Other users stay as they are."""
        import meraki_reporting as reporting

        path = f"/networks/{network}/snmp"
        self.bucket = (self.host, network)
        async with self.client(self.host, key) as client:

            async def send(body):
                await asyncio.sleep(meraki.PACE.wait(self.bucket))
                response = await client.put(path, json=body)
                if response.status_code in (401, 403, 404):
                    raise MerakiProblem(FULL)
                response.raise_for_status()

            held = await self.get(client, path, **self.args())
            users = held.get("users") if isinstance(held, dict) else None
            names = [u.get("username") for u in users or []]
            if held.get("access") != "users" or reporting.USER not in names:
                raise MerakiProblem(
                    "Meraki no longer has the SNMP user stratum. Set up SNMP again."
                )
            if any(
                u.get("username") != reporting.USER and not u.get("passphrase")
                for u in users
            ):
                raise MerakiProblem(
                    "This network has other SNMP users, and Meraki does not show their "
                    "passwords. All of them are saved at once, so Stratum changes nothing."
                )

            def body(own):
                return {
                    k: held[k]
                    for k in ("access", "authentication", "privacy")
                    if held.get(k) is not None
                } | {
                    "users": [
                        {
                            "username": u["username"],
                            "passphrase": own
                            if u["username"] == reporting.USER
                            else u["passphrase"],
                        }
                        for u in users
                    ]
                }

            await send(body(passphrase))
            try:
                after = await self.get(client, path, **self.args())
            except (httpx.HTTPError, TimeoutError, MerakiProblem):
                return  # Meraki took it. Changing it again would put anything right.
            got = {u.get("username"): u.get("passphrase") for u in after.get("users") or []}  # fmt: skip
            right = after.get("access") == "users" and set(got) == set(names)
            if not right or got[reporting.USER] not in (None, "", passphrase):
                await send(body(old_passphrase))
                raise MerakiProblem(
                    "Meraki saved something else than was asked for, so the old SNMP "
                    "password was put back."
                )


FULL = (
    "The API key in Stratum may only read. Choose Enter another key and give it the key "
    "of a full administrator first."
)


async def renew(user, uid, data: Renew):
    def ready():
        with db.engine.begin() as c:
            row = _network(c, user, uid)
            if user["scope"]:
                raise HTTPException(403, "An organization administrator can do this")
            if why := _blocked(c, user["tenant"]):
                raise HTTPException(409, why)
            held = meraki_networks.stored_key(c, user["tenant"], uid)
            if not held:
                raise HTTPException(409, "Enter the API key again first")
            audit(c, user, f"meraki {data.what} renewal", uid, row["site"])
            rows = _users(c, user["tenant"], *held)
            kept = [k for k in (_row(c, i, "key") for i in rows) if k]
            return row, held, kept, _reader(c, user["tenant"], uid)

    row, (host, key), kept, (reader, login) = await asyncio.to_thread(ready)
    keeper = Keeper(host, meraki_networks.TRANSPORT)

    def problem(text):
        return {"status": "error", "reason": text}

    try:
        async with asyncio.timeout(60):
            if data.what == "snmp":
                if not reader:
                    raise HTTPException(
                        409, "Stratum has no SNMP login of its own here"
                    )
                fresh = secrets.token_hex(16)
                await keeper.snmp(meraki_networks.split(row["address"])[2], key, fresh, login[1])  # fmt: skip
            elif any(k.pending for k in kept):
                return {"status": "moving"}
            else:
                fresh = await keeper.make(key)
    except MerakiProblem as exc:
        return problem(exc.reason)
    except httpx.HTTPStatusError as exc:
        code = exc.response.status_code
        if code in (403, 404):
            return problem("Meraki does not let this administrator do that.")
        return problem(explain(code))
    except (httpx.HTTPError, TimeoutError):
        return problem(
            "The Meraki dashboard did not answer in time. Try again in a minute."
        )

    def save():
        with db.engine.begin() as c:
            if data.what == "snmp":
                # Whatever reads this network with the old password gets the new one.
                for r in run(
                    c,
                    """SELECT id,secret FROM devices WHERE tenant=:t AND site=:s
                    AND platform='firewall'""",
                    t=user["tenant"],
                    s=reader.site,
                ).all():
                    if _open(r.secret) == login:
                        run(
                            c,
                            "UPDATE devices SET secret=:k WHERE id=:i",
                            k=_seal([login[0], fresh]),
                            i=r.id,
                        )
                        remember(c, user, r.id, "snmp", "stratum")
                return
            mine = next((k for k in kept if k.made), None)
            run(c, "DELETE FROM managed_logins WHERE device=:d AND kind='key'", d=uid)
            run(
                c,
                """INSERT INTO managed_logins(device,kind,tenant,name,made,changed,actor,
                pending,revoke) VALUES(:d,'key',:t,:n,:m,:at,:a,:p,:r)""",
                d=uid,
                t=user["tenant"],
                n=key[-4:],
                m=mine.made if mine else 0,
                at=now(),
                a=user["name"],
                p=_seal([key, fresh]),
                r=int(data.revoke or bool(mine)),
            )

    await asyncio.to_thread(save)
    if data.what == "snmp":
        return {"status": "done"}
    # Often every organization accepts it at once.
    done = await asyncio.to_thread(run_due, now() + AGAIN, uid)
    return {"status": "done" if done else "moving"}


# ------------------------------------------------------------------ changing over


async def _check(host, new, old, organizations):
    async with asyncio.timeout(45):
        return await Keeper(host, meraki_networks.TRANSPORT).everywhere(
            new, old, organizations
        )


async def _revoke(host, new, old):
    async with asyncio.timeout(45):
        return await Keeper(host, meraki_networks.TRANSPORT).revoke(new, old)


def _switch(c, r, host, old, new):
    """Put the new key wherever the old one is. Returns the devices."""
    rows = _users(c, r.tenant, host, old)
    who = {"tenant": r.tenant, "name": r.actor}
    for d in rows.values():
        run(
            c,
            "UPDATE devices SET secret=:k,due=0 WHERE id=:i",
            k=_seal([_open(d.secret)[0], new]),
            i=d.id,
        )
        remember(c, who, d.id, "key", new[-4:])
        log(c, r.actor, "edit device", d.id, r.tenant, d.site, "API key")
    for f in run(
        c,
        "SELECT device,secret FROM flare_meraki WHERE tenant=:t AND secret IS NOT NULL",
        t=r.tenant,
    ).all():
        if _plain(f.secret) == old:
            run(
                c,
                "UPDATE flare_meraki SET secret=:k WHERE device=:d",
                k=db.vault().encrypt(new.encode()).decode(),
                d=f.device,
            )
    return rows


def _note(c, devices, text):
    for i in devices:
        run(
            c,
            "UPDATE managed_logins SET error=:e WHERE device=:d AND kind='key'",
            e=text,
            d=i,
        )


def run_due(at=None, only=""):
    """Change over to new keys that every organization accepts by now. Called by the
    worker every minute. Returns how many changed over."""
    at = at or now()
    with db.engine.connect() as c:
        due = run(
            c,
            """SELECT * FROM managed_logins WHERE kind='key' AND pending IS NOT NULL
            AND tried<=:t AND (:o='' OR device=:o)""",
            t=at - AGAIN,
            o=only,
        ).all()
    count = 0
    for r in due:
        with db.engine.begin() as c:
            if not run(
                c,
                """UPDATE managed_logins SET tried=:n WHERE device=:d AND kind='key'
                AND tried=:o AND pending IS NOT NULL""",
                n=max(now(), r.tried + 1),
                d=r.device,
                o=r.tried,
            ).rowcount:
                continue  # another server does it
            address = run(
                c, "SELECT address FROM devices WHERE id=:i", i=r.device
            ).scalar()
            pair = _open(r.pending)
            held = meraki_networks.stored_key(c, r.tenant, r.device)
            if not pair or not held or held[1] != pair[0]:
                # Somebody entered another key meanwhile: theirs counts.
                run(c, "DELETE FROM managed_logins WHERE device=:d AND kind='key'", d=r.device)  # fmt: skip
                continue
            old, new = pair
            host = address.partition("/")[0]
            places = {
                str(d.address).split("/")[1]
                for d in _users(c, r.tenant, host, old).values()
                if meraki_networks.split(d.address)
            }
        try:
            good = asyncio.run(_check(host, new, old, places))
        except (httpx.HTTPError, TimeoutError, MerakiProblem):
            good = False
        except Exception:
            LOG.exception("A new Meraki API key could not be checked.")
            good = False
        if not good:
            if now() - (r.changed or 0) > GIVE_UP:
                with db.engine.begin() as c:
                    run(c, "UPDATE managed_logins SET pending=NULL,error=:e WHERE device=:d AND kind='key'", d=r.device, e=f"Meraki did not accept the new key ending in {new[-4:]} within a day, so Stratum stayed with the old one. Revoke the new one in the Meraki dashboard.")  # fmt: skip
            continue
        with db.engine.begin() as c:
            rows = _switch(c, r, host, old, new)
            keep = _elsewhere(c, r.tenant, old)
        meraki_networks.forget()
        count += 1
        text = None
        if not r.revoke:
            text = f"The key you pasted, ending in {old[-4:]}, still works at Meraki. Revoke it there if nothing else uses it."  # fmt: skip
        elif keep:
            text = f"The old key, ending in {old[-4:]}, is still used elsewhere in Stratum, so it was not revoked."  # fmt: skip
        else:
            try:
                left = asyncio.run(_revoke(host, new, old))
            except Exception:  # noqa: BLE001 - said on the page, never the exception
                left = "failed"
            if left:
                text = f"The old key, ending in {old[-4:]}, could not be revoked. Do it in the Meraki dashboard."  # fmt: skip
        with db.engine.begin() as c:
            _note(c, rows, text)
    return count
