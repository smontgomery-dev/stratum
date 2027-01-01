"""Add a firewall with one sign-in: Stratum sets it up over that and adds it.

The administrator chooses the make, types the address and either the sign-in of an
administrator or an API key. Stratum reads the firewall, shows every change it would make,
and after one click makes them, waits for an SNMP answer and adds the firewall. What it does
at each make is in firewall_makes.py. A FortiGate with an API key (fortigate_setup.py) and a
WatchGuard (watchguard_setup.py) have their own routes; the page (add_firewall.js) is one.

The sign-in is sent only after the certificate or the SSH key was confirmed. It is not
stored. What is stored: the SNMPv3 passwords made here, for a FortiGate the key of the API
administrator Stratum made, and for a Palo Alto the API key when one was given.

A commit on a Palo Alto or an SRX, and the installation of OPNsense's SNMP plugin, take
longer than one request may. start() then answers "pending" with a ticket: what has to be
kept until the end, encrypted, and good only for the same user, firewall and half an hour.
The page comes back with it to finish(). Nothing is kept on the server in between.
"""

import asyncio
import json
import re
from ipaddress import IPv4Address
from types import SimpleNamespace
from typing import Literal

from cryptography.fernet import InvalidToken
from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field, SecretStr

import connection_checks
import db
import firewall_makes as makes
import fortigate_setup as setup
import tenancy

PORTS = {"sophos": 4444, "asa": 22, "srx": 22, "mikrotik": 22, "checkpoint": 22}
TICKET = 1800
COMMIT = 240  # Junos takes its commit back after 300


class Ask(BaseModel):
    model_config = ConfigDict(extra="forbid")
    site: str = Field(min_length=1, max_length=80)
    make: Literal[*makes.MAKES]  # type: ignore[valid-type]
    address: IPv4Address
    # An administrator, or the key and the secret of an OPNsense API key.
    username: str = Field(default="", pattern=r"^[^\s\x00-\x1f\x7f;]{0,200}$")
    password: SecretStr = Field(default=SecretStr(""), max_length=256)
    token: SecretStr = Field(default=SecretStr(""), max_length=2000)  # Palo Alto
    enable: SecretStr = Field(default=SecretStr(""), max_length=128)  # Cisco ASA
    port: int | None = Field(default=None, ge=1, le=65535)
    pin: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    login: bool = False  # OPNsense: an administrator, not the two halves of an API key
    # Without a Stratum Relay: the address the firewall sees Stratum come from.
    source: IPv4Address | None = None


class Start(Ask):
    name: str = Field(pattern=r"^[\w.-]{1,64}$")
    approve: str = Field(pattern=r"^[0-9a-f]{64}$")
    quarantine: bool = False
    traffic: bool = True  # turn on the logs of the rules
    # Add the firewall although SNMP does not answer yet.
    partial: bool = False


class Finish(Ask):
    ticket: str = Field(min_length=1, max_length=20000)


def _secrets(data):
    """The secrets as text, after a check that they fit the make."""
    password, token, enable = (
        getattr(data, k).get_secret_value() for k in ("password", "token", "enable")
    )
    # A line break would be a second command on a command line.
    if re.search(r"[\x00-\x1f\x7f]", password + enable):
        raise HTTPException(422, "The password has a character Stratum cannot send")
    if token:
        if data.make != "panos":
            raise HTTPException(422, "This make takes no API key here")
        if not re.fullmatch(r"[A-Za-z0-9+/=_-]{16,2000}", token):
            raise HTTPException(422, "Paste the API key of the firewall")
    elif not data.username or not password:
        raise HTTPException(422, "Enter the sign-in of the firewall")
    return password, token, enable


def _task(user, data, op):
    """The job for a site, after everything that can be checked without the firewall."""
    tenancy.require_admin(user)
    site = data.site.strip()
    if user["scope"] and site != user["scope"]:
        raise HTTPException(403, "Site outside your scope")
    _, token, enable = _secrets(data)
    with db.engine.connect() as c:
        if why := setup.refusal(c, user):
            raise HTTPException(409, why + " Set it up by hand instead.")
        relay, found = setup.receiver(c, user["tenant"], site)
        if found and not relay:
            raise HTTPException(
                409,
                "The Stratum Relay of this site cannot receive logs yet: "
                + found[0]["syslog"]["text"],
            )
        if op == "apply":
            if data.quarantine and (user["scope"] or data.make != "fortigate"):
                raise HTTPException(403, "Only administrators of the whole organization can turn on quarantine, and only at a FortiGate.")  # fmt: skip
            if db.run(
                c,
                "SELECT 1 FROM devices WHERE tenant=:t AND (name=:n OR address=:a)",
                t=user["tenant"],
                n=data.name,
                a=str(data.address),
            ).first():
                raise HTTPException(409, "Name or address already registered")
    relays = [r["address"] for r in found if r["address"]]
    if not relays and makes.MAKES[data.make].needs_source:
        if not data.source:
            raise HTTPException(422, "Enter the address the firewall sees Stratum come from")  # fmt: skip
        relays = [str(data.source)]
    task = {
        "op": f"firewall-{op}",
        "make": data.make,
        "port": data.port or PORTS.get(data.make, 443),
        "pin": data.pin,
        "relays": relays,
        "syslog": None,
        "token": token,
        "secret": enable,
        "login": data.login,
    }
    if relay:
        task["syslog"] = {"address": relay["address"], "port": relay["syslog"]["port"]}
    return task


async def _ask(user, session, data, request, task):
    found = await connection_checks.run_check(
        user,
        session,
        SimpleNamespace(
            address=str(data.address),
            site=data.site.strip(),
            platform=data.make,
            username=data.username,
            password=data.password,
        ),
        request,
        task=task,
    )
    if "steps" in found or "setup" not in found and found.get("status") != "error":
        # An older Stratum Relay does not know the task and only tests the sign-in.
        return {
            "status": "error",
            "reason": "The Stratum Relay of this site is too old for this. Update it, "
            "or set the firewall up by hand.",
        }
    return found


async def check(user, session, data: Ask, request):
    """What Stratum would change on this firewall. Writes nothing."""
    task = await asyncio.to_thread(_task, user, data, "read")
    found = await _ask(user, session, data, request, task)
    if found.get("setup") is not None:
        found["approve"] = setup.digest(found["setup"])
    return found


def _seal(value):
    return db.vault().encrypt(json.dumps(value).encode()).decode()


def _whose(user, data, task):
    """What a ticket is bound to."""
    return [
        user["name"],
        user["tenant"],
        data.site.strip(),
        data.make,
        str(data.address),
        task["port"],
        task["pin"],
    ]


def _open(user, data, task):
    try:
        ticket = json.loads(db.vault().decrypt(data.ticket.encode(), ttl=TICKET))
        good = ticket["whose"] == _whose(user, data, task)
        good = good and (data.make != "srx" or db.now() < ticket["since"] + COMMIT)
    except (ValueError, TypeError, KeyError, InvalidToken):
        good = False
    if not good:
        raise HTTPException(409, "This setup took too long. Go back and check the firewall again.")  # fmt: skip
    return ticket


def account(task, new, kept):
    """The sign-in as Stratum stores it (drivers.snmp_login and api_login)."""
    username = makes.NAME
    if kept["auth"] != "sha256":
        username += f";auth={kept['auth']}"
    token = kept.get("token") or task["token"]
    if not token:
        return username, "\n".join(new)
    if task["port"] != 443:
        username += f";https={task['port']}"
    if task["pin"]:
        username += f";pin={task['pin']}"
    return username, "\n".join([*new, token])


async def start(user, session, data: Start, request, add):
    """Set the firewall up and add it. add(name, username, password) puts it in the
    inventory. A long setup ends with "pending" and a ticket for finish()."""
    task = await asyncio.to_thread(_task, user, data, "apply")
    new = [setup._made(), setup._made()]
    task |= {
        "approve": data.approve,
        "partial": data.partial,
        "new": new,
        "traffic": data.traffic,
    }
    found = await _ask(user, session, data, request, task)
    sealed = found.pop("kept", None)
    if found.get("setup") is None:
        return found
    ticket = {
        "whose": _whose(user, data, task),
        "since": db.now(),
        "name": data.name,
        "new": new,
        "kept": sealed,
        "job": found.pop("job", None),
        "lines": found["setup"],
        "partial": data.partial,
        "traffic": data.traffic,
        "quarantine": data.quarantine,
    }
    if ticket["job"]:
        return {**found, "pending": True, "ticket": _seal(ticket)}
    return await asyncio.to_thread(_add, user, data, task, ticket, found, add)


async def finish(user, session, data: Finish, request, add):
    """Go on with a setup that start() left pending."""
    task = await asyncio.to_thread(_task, user, data, "finish")
    ticket = await asyncio.to_thread(_open, user, data, task)
    task |= {k: ticket[k] for k in ("new", "job", "lines", "partial", "traffic")}
    task["kept"] = _kept(ticket["kept"])
    found = await _ask(user, session, data, request, task)
    sealed = found.pop("kept", None)
    if found.get("setup") is None:
        return found
    if found.pop("job", None):
        return {**found, "pending": True, "ticket": data.ticket}
    ticket["kept"] = sealed
    return await asyncio.to_thread(_add, user, data, task, ticket, found, add)


def _kept(text):
    return json.loads(db.vault().decrypt(text.encode()))


def _add(user, data, task, ticket, found, add):
    """Put the firewall in the inventory, and note what was changed on it."""
    lines, title = found["setup"], makes.MAKES[data.make].title
    changed = [x["detail"] for x in lines if x["state"] == "done"]
    try:
        uid = add(ticket["name"], *account(task, ticket["new"], _kept(ticket["kept"])))
    except HTTPException as problem:
        raise HTTPException(
            problem.status_code,
            f"The {title} is set up, but Stratum could not add it: {problem.detail}. "
            "Go back and check it again.",
        ) from None
    with db.engine.begin() as c:
        tenancy.log(
            c,
            user["name"],
            f"{title} set up by Stratum",
            uid,
            user["tenant"],
            data.site.strip(),
            {"changes": {"before": "", "after": " ".join(changed)[:2000]}},
        )
    if ticket["quarantine"]:
        import firewall_access

        try:
            firewall_access.change(user, uid, firewall_access.Access(quarantine=True))
        except HTTPException as problem:
            lines = [
                setup.line("quarantine", "fail", str(problem.detail))
                if x["part"] == "quarantine"
                else x
                for x in lines
            ]
    return {**found, "id": uid, "setup": lines}
