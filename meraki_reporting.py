"""Syslog and SNMP of a Meraki network: checked, set and used by Stratum, step by step.

What Stratum shows of Meraki comes from the Dashboard API and needs neither. With a
Stratum Relay at the site they add what the API leaves out:
  syslog   connections, sign-ins and VPN clients of the MX, events of the switches
  SNMP     traffic of every MX interface, read by the Stratum Relay on the LAN

An MX reports whether it allowed or blocked a connection only where Syslog is on for the
outbound rule that decided it, so this can be turned on for all of them. Nothing else of a rule changes.

One review covers everything. It reads what the network has now and says what is missing.
Stratum can set it (Network-wide, General, Reporting in the dashboard), or the
administrator does it there and Stratum checks it. Then the MX is polled over SNMP.

Setting it works like every other change (AGENTS.md): read first, shown for review, sent
only when what was reviewed is still what would be sent, read back, and the old settings
put back when the result differs. Syslog servers that are there stay. SNMP that is on
already is used as it is and never changed; only SNMP that is off is turned on.

With the key of a full administrator in Stratum, nothing more is needed. When the saved one
may only read, another can be given for this change. It is used once and not stored.

Endpoints, from Meraki's OpenAPI document v1.77.0:
  GET /organizations/{id}/devices/syslog/servers/byNetwork
  GET /organizations/{id}/devices/syslog/servers/roles/byNetwork
  PUT /networks/{id}/devices/syslog/servers
  GET, PUT /networks/{id}/snmp
  GET, PUT /networks/{id}/appliance/firewall/l3FirewallRules (through flare_meraki.py)
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
import secrets

import httpx
from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field, SecretStr
from sqlalchemy.exc import IntegrityError

import approvals
import db
import flare_meraki
import meraki
import meraki_access
import meraki_networks
import port_config
import receiver_ports
from db import now, run
from meraki import MerakiProblem, explain
from tenancy import audit, enrollment_target, require_admin

USER = "stratum"  # The SNMPv3 user Stratum adds.
AUTH = {"SHA-1": "sha", "SHA-256": "sha256", "SHA-384": "sha384", "SHA-512": "sha512"}
MOST = 10  # Syslog servers Meraki suggests at most for a network.
READ_ONLY = (
    "The API key in Stratum may only read. Enter the key of a full administrator of this "
    "Meraki organization."
)


class Change(BaseModel):
    model_config = ConfigDict(extra="forbid")
    # A key for this change only. Empty: the saved one.
    password: SecretStr = Field(default=SecretStr(""), max_length=512)
    approve: str | None = Field(default=None, max_length=64)
    # Of an SNMP user or community that Meraki does not show.
    passphrase: SecretStr = Field(default=SecretStr(""), max_length=128)
    # Turn on Syslog for the outbound rules too, when the review found some without.
    rules: bool = True


def _network(c, user, uid):
    row = (
        run(
            c,
            """SELECT id,name,site,address,latest FROM devices WHERE id=:i AND tenant=:t
            AND platform='meraki' AND (:scope='' OR site=:scope)""",
            i=uid,
            t=user["tenant"],
            scope=user["scope"] or "",
        )
        .mappings()
        .first()
    )
    if not row or not meraki_networks.split(row["address"]):
        raise HTTPException(404, "Unknown Meraki network")
    return row


def _receiver(c, user, site):
    """The Stratum Relay the MX would send to, or None."""
    listed = [
        r for r in receiver_ports.receivers(c, user["tenant"], site) if r["address"]
    ]
    return next(
        (r for r in listed if r["syslog"]["ready"]), listed[0] if listed else None
    )


def _polled(c, user, site, address):
    """The device that reads the MX over SNMP, or None."""
    return run(
        c,
        """SELECT id FROM devices WHERE tenant=:t AND site=:s AND address=:a
        AND platform='firewall'""",
        t=user["tenant"],
        s=site,
        a=address,
    ).scalar()


def state(c, user, uid):
    """What the page shows before anything is read from Meraki.

    why: it cannot be done yet. by_hand: Stratum may not write it, so it gives the
    steps and checks the result."""
    require_admin(user)
    row = _network(c, user, uid)
    relay = _receiver(c, user, row["site"])
    latest = json.loads(row["latest"] or "{}").get("meraki") or {}
    roles = {d.get("role") for d in latest.get("devices") or []}
    walls = run(
        c,
        """SELECT d.name,f.address,f.cloud,f.last_seen FROM firewalls f
        JOIN devices d ON d.id=f.device WHERE d.parent=:i ORDER BY f.cloud,f.name""",
        i=uid,
    ).all()
    mx = walls[0] if walls else None
    out = {
        "network": row["name"],
        "site": row["site"],
        "relay": relay["name"] if relay else None,
        "address": relay["address"] if relay else None,
        "port": relay["syslog"]["port"] if relay else None,
        "last": max((w.last_seen or 0 for w in walls), default=0) or None,
        "mx": mx.name if mx else None,
        "mx_address": mx.address if mx and not mx.cloud else None,
        "switches": "switch" in roles,
        "appliance": "appliance" in roles,
        "polled": None,
        "why": "",
        "by_hand": "",
        "needs": "",
    }
    if mx and out["mx_address"]:
        out["polled"] = _polled(c, user, row["site"], mx.address)
    if user["scope"]:
        out["why"] = "An organization administrator can set this up."
    elif not latest:
        out["why"] = "This network has not been read yet. Try again in a few minutes."
    elif not roles & {"appliance", "switch"}:
        out["why"] = "This Meraki network has no MX and no switch."
    elif not relay:
        out["needs"] = "relay"
        out["why"] = (
            f"Syslog and SNMP stay inside the site's network, so {row['site']} needs a "
            "Stratum Relay to receive them. Everything you see now comes from the Meraki "
            "dashboard and keeps working without one."
        )
    elif not relay["syslog"]["ready"]:
        out["why"] = relay["syslog"]["text"]
    elif "appliance" in roles and not walls:
        out["why"] = "The MX has not been read yet. Try again after the next poll."
    elif mx and mx.cloud:
        out["needs"] = "network"
        out["why"] = (
            f"The LAN address of the MX, {mx.address}, is not in the management "
            f"networks of {row['site']}. Add its LAN there first, under Sites."
        )
    elif not port_config.enabled(c):
        out["by_hand"] = (
            "Changes to devices are turned off in Settings › Device writes, so you set "
            "this in the Meraki dashboard and Stratum checks it."
        )
    elif approvals.required(c, user["tenant"]):
        out["by_hand"] = (
            "This organization needs a second administrator for changes, so you set "
            "this in the Meraki dashboard and Stratum checks it."
        )
    out["ready"] = not out["why"]
    return out


def wanted_roles(available, switches=True):
    """Event log, connections and security events of the MX, and the switches' event log.
    Access points send from their own addresses and Stratum reads them another way."""
    found = []
    for role in available:
        value = str(role.get("value") or "")
        words = f"{role.get('name')} {value}".lower()
        if not value or re.search(r"wireless|marshal|camera|sensor|cellular", words):
            continue
        if "switch" in words and not switches:
            continue
        if re.search(r"event|flow|ip ?filter|\bids\b|security", words):
            found.append(value)
    return found


def _tidy(server):
    """One configured server, as it can be sent back."""
    return {k: v for k, v in server.items() if v is not None}


def _same(one, other):
    def key(servers):
        return sorted(
            (str(s.get("host")), int(s.get("port") or 0), sorted(s.get("roles") or []))
            for s in servers
        )

    return key(one) == key(other)


def snmp_plan(now_, passphrase=""):
    """How Stratum can sign in over SNMP: (way, user, credentials, words).

    way: "add" turns SNMP on, "use" takes what is set, "ask" needs its password first,
    "no" cannot be used, with the reason in words."""
    access = now_.get("access")
    if access == "community":
        text = now_.get("communityString") or passphrase
        return "use" if text else "ask", "v2c", ["v2c", text], ""
    if access == "users":
        if (now_.get("privacy") or {}).get("protocol") == "DES":
            return "no", None, None, (
                "SNMPv3 of this network uses DES, which is not safe. Change the privacy "
                "mode to AES-128 in the Meraki dashboard, then check again."
            )  # fmt: skip
        users = [u for u in now_.get("users") or [] if u.get("username")]
        users.sort(key=lambda u: (u["username"] != USER, not u.get("passphrase")))
        name = users[0]["username"] if users else ""
        if not re.fullmatch(r"[\w.@-]{1,32}", name):
            return "no", None, None, (
                "SNMPv3 is on without a user Stratum can use. Add a user named "
                f"{USER} in the Meraki dashboard, then check again."
            )  # fmt: skip
        auth = AUTH.get(str((now_.get("authentication") or {}).get("protocol")), "sha")
        text = users[0].get("passphrase") or passphrase
        return "use" if text else "ask", name, [f"{name};auth={auth}", text], ""
    return "add", USER, None, ""


class Writer(meraki.Dashboard):
    """Reads and writes these settings. Other writes: flare_meraki.py, meraki_access.py."""

    async def servers(self, client, organization, network, **args):
        rows = await self.pages(
            client,
            f"/organizations/{organization}/devices/syslog/servers/byNetwork",
            {"networkIds[]": [network], "perPage": 3},
            key="items",
            **args,
        )
        mine = [r for r in rows or [] if (r.get("network") or {}).get("id") == network]
        if rows is None or (mine and not isinstance(mine[0].get("servers"), list)):
            raise MerakiProblem("The syslog servers were not in the documented form.")
        return [_tidy(s) for s in mine[0]["servers"]] if mine else []

    async def roles(self, client, organization, network, switches, **args):
        rows = await self.pages(
            client,
            f"/organizations/{organization}/devices/syslog/servers/roles/byNetwork",
            {"networkIds[]": [network], "perPage": 3},
            key="items",
            **args,
        )
        mine = [r for r in rows or [] if (r.get("network") or {}).get("id") == network]
        found = wanted_roles(mine[0].get("available") or [], switches) if mine else []
        if not found:
            raise MerakiProblem(
                "Meraki offers no syslog of a firewall or switch for this network."
            )
        return found

    async def snmp(self, client, network, **args):
        """The SNMP settings, or None when the key may not read them."""
        found = await self.optional(
            self.get(client, f"/networks/{network}/snmp", **args)
        )
        return found if isinstance(found, dict) else None

    async def put(self, client, path, body):
        response = await client.put(path, json=body)
        if response.status_code in (401, 403, 404):
            raise MerakiProblem(READ_ONLY)
        if response.status_code == 400:
            raise MerakiProblem(
                "Meraki refused this setting. Set it in the Meraki dashboard under "
                "Network-wide, General, Reporting."
            )
        response.raise_for_status()

    async def change(self, client, path, body, old, read, right, what):
        """Send one setting, read it back, and put the old one back if it differs."""
        await self.put(client, path, body)
        try:
            held = await read()
        except (httpx.HTTPError, MerakiProblem) as exc:
            raise MerakiProblem(
                f"Meraki took the {what} setting, but it could not be read back. Check "
                "Network-wide, General, Reporting in the Meraki dashboard."
            ) from exc
        if held is None or not right(held):
            await self.put(client, path, old)
            raise MerakiProblem(
                f"Meraki saved something else than was asked for, so the old {what} "
                "settings were put back."
            )

    async def outbound(self, client, writer, network):
        """(plan, rules, default) of the outbound rules: which of them log nothing."""
        try:
            rows, default = await writer.look(client)
        except MerakiProblem as exc:
            return {"way": "no", "why": exc.reason}, None, None
        except (httpx.HTTPError, TimeoutError):
            return {"way": "no", "why": "The outbound rules could not be read."}, None, None  # fmt: skip
        quiet = [r for r in rows if not r.get("syslogEnabled")]
        plan = {
            "way": "add" if quiet or default is False else "done",
            "count": len(quiet) + (default is False),
            "total": len(rows) + (default is not None),
        }
        return plan, rows, default

    async def log_rules(self, client, writer, rows, default):
        """Turn on Syslog for every outbound rule. Why it did not work, or ""."""
        after = [r | {"syslogEnabled": True} for r in rows]
        logs = None if default is None else True
        try:
            await writer.write(client, after, logs)
            held, held_default = await writer.rules(client)
            if flare_meraki.same(held, after) and held_default == logs:
                return ""
            await writer.write(client, rows, default)
            return "Meraki saved something else than was asked for, so the old rules were put back."  # fmt: skip
        except flare_meraki.ReadOnly as exc:
            raise MerakiProblem(READ_ONLY) from exc
        except flare_meraki.Stopped:
            return "Meraki refused this, so the rules are as they were."
        except (httpx.HTTPError, TimeoutError, MerakiProblem):
            return "Meraki did not confirm this. Check Security & SD-WAN, Firewall in the Meraki dashboard."  # fmt: skip

    async def run(self, place, key, now_, data):
        host, organization, network = place
        self.bucket = (host, organization)
        loop = asyncio.get_running_loop()

        def args():
            return {"host": host, "deadline": loop.time() + 20}

        async with self.client(host, key) as client:

            def servers():
                return self.servers(client, organization, network, **args())

            before = await servers()
            roles = await self.roles(
                client, organization, network, now_["switches"], **args()
            )
            after, mine = [], None
            for held in before:
                s = dict(held)
                if (s.get("host"), s.get("port")) == (now_["address"], now_["port"]):
                    had = s.get("roles") or []
                    s["roles"] = [*had, *(r for r in roles if r not in had)]
                    mine = s
                after.append(s)
            if mine is None:
                after.append(
                    {
                        "host": now_["address"],
                        "port": now_["port"],
                        "roles": roles,
                        "transportProtocol": "UDP",
                    }
                )
            if len(after) > MOST:
                raise MerakiProblem(
                    "This network already has ten syslog servers. Remove one in the "
                    "Meraki dashboard first."
                )
            syslog = {
                "server": f"{now_['address']}:{now_['port']}",
                "roles": roles,
                "keeps": [
                    f"{s.get('host')}:{s.get('port')}"
                    for s in before
                    if (s.get("host"), s.get("port")) != (now_["address"], now_["port"])
                ],
                "done": _same(before, after),
            }
            snmp, login = None, None
            if now_["polled"]:
                snmp = {"way": "done", "address": now_["mx_address"]}
            elif now_.get("blocked"):
                snmp = {
                    "way": "no",
                    "why": now_["blocked"],
                    "address": now_["mx_address"],
                }
            elif now_["mx_address"]:
                old = await self.snmp(client, network, **args())
                if old is None:
                    way, name, words = "no", None, "This API key may not read the SNMP settings."  # fmt: skip
                else:
                    way, name, login, words = snmp_plan(
                        old, data.passphrase.get_secret_value().strip()
                    )
                snmp = {
                    "way": way,
                    "user": name,
                    "why": words,
                    "address": now_["mx_address"],
                    "mx": now_["mx"],
                }
            rules, rows, default = None, None, None
            writer = flare_meraki.Writer(place, key, self.transport)
            if now_["appliance"]:
                rules, rows, default = await self.outbound(client, writer, network)
            logs = bool(rules and rules["way"] == "add")
            writes = not syslog["done"] or logs or bool(snmp and snmp["way"] == "add")
            seen = [network, before, after]
            if snmp:
                # A password entered for what is set does not make it something else.
                way = "use" if snmp["way"] == "ask" else snmp["way"]
                seen += [way, snmp["address"], snmp.get("user")]
            if logs:
                # Whether they are wanted is the administrator's choice in the same review.
                seen += [rows, default]
            plan = {
                "syslog": syslog,
                "rules": rules,
                "snmp": snmp,
                "writes": writes,
                # Without a password or community in it: this goes to the browser.
                "digest": hashlib.sha256(json.dumps(seen).encode()).hexdigest(),
            }
            out = {"status": "review", "plan": plan}
            settled = not snmp or snmp["way"] in ("done", "no")
            if syslog["done"] and settled and not logs:
                return out | {"status": "done"}, None
            if writes and now_["by_hand"]:
                return out | {"status": "by_hand", "reason": now_["by_hand"]}, None
            if data.approve is None:
                return out, None
            if not secrets.compare_digest(data.approve, plan["digest"]):
                raise MerakiProblem(
                    "The settings changed since you reviewed them. Review again."
                )
            if not syslog["done"]:
                await self.change(
                    client,
                    f"/networks/{network}/devices/syslog/servers",
                    {"servers": after},
                    {"servers": before},
                    servers,
                    lambda held: _same(held, after),
                    "syslog",
                )
            if logs and data.rules:
                # Not worth stopping for: the connections arrive without it too.
                why = await self.log_rules(client, writer, rows, default)
                rules |= {"way": "failed", "why": why} if why else {"way": "done"}
            if snmp and snmp["way"] == "add":
                # SHA-1 and AES-128 are what every Meraki firmware with SNMPv3 has. The
                # passphrase is made here and shown to nobody.
                passphrase = secrets.token_hex(16)
                body = {
                    "access": "users",
                    "users": [{"username": USER, "passphrase": passphrase}],
                    "authentication": {"protocol": "SHA-1"},
                    "privacy": {"protocol": "AES-128"},
                }
                await self.change(
                    client,
                    f"/networks/{network}/snmp",
                    body,
                    {"access": "none"},
                    lambda: self.snmp(client, network, **args()),
                    lambda held: (
                        held.get("access") == "users"
                        and [u.get("username") for u in held.get("users") or []]
                        == [USER]
                    ),
                    "SNMP",
                )
                login = [f"{USER};auth=sha", passphrase]
            elif snmp and snmp["way"] == "ask":
                raise MerakiProblem("Enter the SNMP password of this Meraki network.")
            return out | {"status": "done"}, login


def _blocked(c, user, row, address):
    """Why the MX cannot be polled at this address, asked before anything is set."""
    try:
        pool = enrollment_target(c, user, row["site"], address, create_site=False)
    except HTTPException as exc:
        return f"Stratum may not read {address} over SNMP: {exc.detail}."
    other = run(
        c,
        """SELECT name FROM devices WHERE collector=:p AND address=:a
        AND NOT (platform='meraki-mx' AND parent=:i)""",
        p=pool,
        a=address,
        i=row["id"],
    ).scalar()
    return other and f"{address} is already in Stratum as {other}."


def _poll(c, user, row, now_, login):
    """Read the MX over SNMP from the site's Stratum Relay, as any other firewall."""
    address = now_["mx_address"]
    pool = enrollment_target(c, user, row["site"], address, create_site=False)
    # When the MX itself reports this address, it is told apart by its serial, as two
    # devices with one private address are (meraki.py).
    run(
        c,
        """UPDATE devices SET address=address || '/' || member WHERE address=:a
        AND tenant=:t AND platform='meraki-mx' AND parent=:p""",
        a=address,
        t=user["tenant"],
        p=row["id"],
    )
    uid = secrets.token_hex(12)
    base = re.sub(r"[^\w.-]+", "-", now_["mx"])[:58] or "mx"
    run(
        c,
        """INSERT INTO devices(id,name,address,site,secret,tenant,platform,collector)
        VALUES(:i,:n,:a,:s,:k,:t,'firewall',:pool)""",
        i=uid,
        n=f"{base}-snmp",
        a=address,
        s=row["site"],
        k=db.vault().encrypt(json.dumps(login).encode()).decode(),
        t=user["tenant"],
        pool=pool,
    )
    audit(c, user, "enroll", uid, row["site"])
    return uid


async def change(user, uid, data: Change):
    def ready():
        with db.engine.begin() as c:
            now_ = state(c, user, uid)
            if not now_["ready"]:
                raise HTTPException(409, now_["why"])
            row = _network(c, user, uid)
            recent = run(
                c,
                """SELECT COUNT(*) FROM audit WHERE action='meraki reporting check'
                AND actor=:a AND stamp>:cut""",
                a=user["name"],
                cut=now() - 60,
            ).scalar_one()
            if recent >= 240:  # Setting up many sites at once is fine.
                raise HTTPException(429, "Too many tries. Wait a minute and try again.")
            audit(c, user, "meraki reporting check", uid, row["site"])
            if now_["mx_address"] and not now_["polled"]:
                now_["blocked"] = _blocked(c, user, row, now_["mx_address"])
            held = meraki_networks.stored_key(c, user["tenant"], uid)
        return row, now_, held

    row, now_, held = await asyncio.to_thread(ready)
    key = data.password.get_secret_value().strip() or (held and held[1])
    if not key or not re.fullmatch(r"[\x21-\x7e]{1,512}", key):
        return {"status": "error", "reason": "Paste the Dashboard API key."}
    place = meraki_networks.split(row["address"])

    def problem(text, **more):
        return {"status": "error", "reason": text} | more

    try:
        out, login = await Writer(meraki_networks.TRANSPORT).run(place, key, now_, data)
    except MerakiProblem as exc:
        return problem(exc.reason, needs_key=exc.reason == READ_ONLY)
    except httpx.HTTPStatusError as exc:
        return problem(explain(exc.response.status_code))
    except (httpx.HTTPError, TimeoutError):
        return problem("The Meraki dashboard could not be reached. Check again.")
    if out["status"] != "done" or data.approve is None:
        return out

    def save():
        with db.engine.begin() as c:
            audit(c, user, "meraki reporting set", uid, row["site"], {"syslog": out["plan"]["syslog"]["server"], "snmp": bool(login), "rules": (out["plan"]["rules"] or {}).get("way") == "done"})  # fmt: skip
            device = _poll(c, user, row, now_, login) if login else None
            if device and out["plan"]["snmp"]["way"] == "add":
                meraki_access.remember(c, user, device, "snmp", USER)
            return device

    try:
        out["device"] = await asyncio.to_thread(save)
    except IntegrityError:
        return problem(
            f"{now_['mx_address']} is already in Stratum as another device. The Meraki "
            "settings are in place, but that device keeps the address."
        )
    except HTTPException as exc:
        return problem(f"The Meraki settings are in place. {exc.detail}")
    return out
