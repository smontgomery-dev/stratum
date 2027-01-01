"""A FortiGate that is set up by Stratum when it is added (Add device, Fortinet).

The administrator makes one thing on the FortiGate: a REST API token (commands()). With it
Stratum does the rest over the FortiOS API, after a review that names every change:

- an SNMPv3 user with passwords made here, and the SNMP agent on,
- SNMP allowed on the interface Stratum reaches, with everything else there kept,
- syslog to the site's Stratum Relay, in the first of the four syslog servers that is free,
- quarantine at this firewall switched on in Stratum (firewall_access.py), when ticked.

The firewall is read before the review and again before the first write. Every write is read
back. When one fails, or SNMP does not answer afterwards, all of them are taken back and the
firewall is not added. Nothing is overwritten: a syslog server in use stays as it is. The one
exception is an SNMP user called "stratum", whose passwords are replaced; the review says so.

FortiOS paths and fields (Fortinet's Ansible collection for FortiOS, checked 2026-12-29):
cmdb/system.snmp/sysinfo {status}; system.snmp/user {name, status, queries, security-level,
auth-proto, auth-pwd, priv-proto, priv-pwd, trap-status}; system/interface {allowaccess};
log.syslogd/setting, and syslogd2 to 4, {status, server, port, mode, format, source-ip}.
Not yet tried on a real FortiGate.

read() and apply() run on the server, for a site with a Stratum Relay over its relay.
"""

import asyncio
import hashlib
import json
import re
import secrets
import string
from ipaddress import IPv4Address
from types import SimpleNamespace
from urllib.parse import quote

import httpx
from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field, SecretStr

import approvals
import config_save
import connection_checks
import db
import drivers
import port_config
import receiver_ports
import tenancy

USER = "stratum"  # the SNMPv3 user, the REST API administrator and its profile
SECONDS = 60  # of a whole setup, with its way back
FORWARD, BACK = 38, 14
TRYING = 22  # of the tries of SNMP together
WAITS = (1, 3, 4)  # before each try of SNMP: the agent needs a moment to start
SLOTS = ("log.syslogd", "log.syslogd2", "log.syslogd3", "log.syslogd4")
SNMP_USER = {
    "status": "enable",
    "queries": "enable",
    "trap-status": "disable",
    "security-level": "auth-priv",
    "auth-proto": "sha256",
    "priv-proto": "aes",
}
# The permission of the token's profile that each part needs, as the GUI names it.
NEEDS = {
    "user": "System",
    "agent": "System",
    "access": "Network",
    "syslog": "Log & Report",
    "quarantine": "User & Authentication",
    # Stratum Flare (flare_fortigate.py)
    "list": "System and Security Fabric",
    "policy": "Firewall",
    "local": "Firewall",
    # Site-to-site VPN (site_vpn_fortigate.py)
    "tunnel": "VPN",
    "routes": "Network",
    # The quarantine network (quarantine_network_fortigate.py)
    "vlan": "Network",
    "dhcp": "Network",
}


def seconds(task):
    """How long run() may take for a job."""
    if task["op"].startswith("watchguard-"):
        import watchguard_setup

        return watchguard_setup.SECONDS
    if task["op"].startswith(("firewall-", "vpn-", "qnet-")):
        import firewall_makes

        return firewall_makes.SECONDS
    return SECONDS


class Problem(Exception):
    """Why the setup stops, in words that are safe to show."""


class Refused(Problem):
    """The firewall said no to a write, so there is nothing to take back."""


# ---------------------------------------------------------------- at the firewall


async def table(api, path, part, **params):
    """Every row of a table, or a single object as one row."""
    api.denied = False
    replies = await api.replies(path, **params)
    if replies is None:
        raise Problem(
            f"The token may not read {NEEDS[part]}. Give its administrator profile "
            f"Read/Write on {NEEDS[part]}."
            if api.denied
            else f"The FortiGate did not answer about {NEEDS[part]}. Its release may not "
            "be supported. Set it up by hand instead."
        )
    out = []
    for reply in replies:
        found = reply.get("results")
        for row in found if isinstance(found, list) else [found]:
            if isinstance(row, dict):
                out.append(dict(row, _vdom=row.get("vdom") or reply.get("vdom")))
    return out


def words(value):
    return str(value or "").split()


def line(part, state, detail):
    return {"part": part, "state": state, "detail": detail[:500]}


class Gate:
    def __init__(self, api, address, task):
        self.api, self.address, self.task = api, address, task
        self.lines: list = []
        self.todo: dict = {}
        self.undo: list = []
        self.replaced = False  # the passwords of an SNMP user that was there

    def interface(self, rows):
        """The interface that has the address Stratum uses."""
        for row in rows:
            own = [row.get("ip")]
            more = row.get("secondaryip")
            own += [x.get("ip") for x in more if isinstance(x, dict)] if isinstance(more, list) else []  # fmt: skip
            if any(words(ip)[:1] == [self.address] for ip in own):
                return row
        return None

    async def plan(self):
        """What is there and what has to change. Writes nothing."""
        self.lines, self.todo = [], {}
        users = await table(self.api, "cmdb/system.snmp/user", "user")
        agent = (await table(self.api, "cmdb/system.snmp/sysinfo", "agent") or [{}])[0]
        links = await table(
            self.api,
            "cmdb/system/interface",
            "access",
            format="name|ip|allowaccess|role|vdom|secondaryip",
        )
        there = any(u.get("name") == USER for u in users)
        self.todo["user"] = there
        self.lines.append(
            line(
                "user",
                "change",
                f"Replace the passwords of the SNMP user {USER}, which is already there. "
                "Anything else that signs in with it stops working."
                if there
                else f"Create the read-only SNMPv3 user {USER}, with SHA-256, AES and "
                "passwords made by Stratum.",
            )
        )
        if agent.get("status") == "enable":
            self.lines.append(line("agent", "ready", "The SNMP agent is on."))
        else:
            self.todo["agent"] = True
            self.lines.append(line("agent", "change", "Turn on the SNMP agent."))
        self.access(self.interface(links))
        await self.syslog()
        try:
            await table(self.api, "monitor/user/banned", "quarantine")
            self.lines.append(line("quarantine", "ready", "The token can read the list of blocked clients."))  # fmt: skip
        except Problem as problem:
            self.lines.append(line("quarantine", "fail", str(problem)))

    def access(self, link):
        name = str((link or {}).get("name") or "")
        if not name:
            text = (
                f"No interface of this FortiGate has the address {self.address}, so "
                "Stratum cannot tell where to allow SNMP. If it does not answer, tick "
                "SNMP under Administrative Access of the interface yourself."
            )
            return self.lines.append(line("access", "skip", text))
        shown = name[:40]
        allowed = words(link.get("allowaccess"))
        if "snmp" in allowed:
            return self.lines.append(line("access", "ready", f"{shown} allows SNMP."))
        self.todo["access"] = {
            "name": name,
            "vdom": link.get("_vdom"),
            "before": allowed,
        }
        wide = (
            " This interface has the role WAN, so SNMP can then be reached from the "
            "internet. Use an inside address of the FortiGate if you can."
            if link.get("role") == "wan"
            else ""
        )
        return self.lines.append(line("access", "change", f"Allow SNMP on the interface {shown}. What it allows now stays.{wide}"))  # fmt: skip

    async def syslog(self):
        aim = self.task.get("syslog")
        if not aim:
            text = "This site has no Stratum Relay that can receive logs."
            return self.lines.append(line("syslog", "skip", text))
        where = f"{aim['address']}, UDP {aim['port']}"
        free = None
        for slot in SLOTS:
            rows = await table(self.api, f"cmdb/{slot}/setting", "syslog")
            now = rows[0] if rows else {}
            on = now.get("status") == "enable"
            if on and now.get("server") == aim["address"] and str(now.get("port") or 514) == str(aim["port"]) and now.get("mode", "udp") == "udp" and now.get("format", "default") == "default":  # fmt: skip
                return self.lines.append(line("syslog", "ready", f"Logs already go to the Stratum Relay at {where}."))  # fmt: skip
            if not on and free is None:
                free = (slot, now)
        if free is None:
            raise Problem(
                "All four syslog servers of this FortiGate are in use, and Stratum does "
                "not replace one. Free one on the FortiGate, then check again."
            )
        self.todo["syslog"] = free
        number = SLOTS.index(free[0]) + 1
        text = f"Send logs to the Stratum Relay at {where}, as syslog server {number}."
        if number > 1:
            text += " The syslog servers in use stay as they are."
        return self.lines.append(line("syslog", "change", text))

    # ---- writing

    async def send(self, part, method, path, body=None, vdom=None):
        r = await self.api.send(method, path, vdom, body)
        if r.status_code in (401, 403):
            raise Refused(
                "The FortiGate refused the change. The token's administrator profile "
                f"needs Read/Write on {NEEDS[part]}."
            )
        try:
            good = r.status_code == 200 and r.json().get("status") == "success"
        except (ValueError, AttributeError):
            good = False
        if not good:
            raise Refused(f"The FortiGate did not accept the change for {NEEDS[part]}.")

    async def change(self, part, method, path, body, back, vdom=None):
        """One write. Its way back is noted first: a write that got no answer may have
        been carried out."""
        self.undo.append((part, *back, vdom))
        try:
            await self.send(part, method, path, body, vdom)
        except Refused:
            self.undo.pop()
            raise

    async def holds(self, part, path, wanted, name=None, **params):
        """Read back: the FortiGate now has these values."""
        rows = await table(self.api, path, part, **params)
        row = next((r for r in rows if name is None or r.get("name") == name), {})
        if any(
            set(words(row.get(k))) != set(words(v))
            if k == "allowaccess"
            else str(row.get(k)) != str(v)
            for k, v in wanted.items()
        ):
            raise Problem(f"The FortiGate did not keep the change for {NEEDS[part]}.")

    async def write(self, account):
        passwords = str(account[1]).split("\n")
        users = "cmdb/system.snmp/user"
        body = {**SNMP_USER, "auth-pwd": passwords[0], "priv-pwd": passwords[1]}
        if self.todo["user"]:
            self.replaced = True
            await self.send("user", "PUT", f"{users}/{USER}", body)
        else:
            back = ("DELETE", f"{users}/{USER}", None)
            await self.change("user", "POST", users, {"name": USER, **body}, back)
        await self.holds("user", users, SNMP_USER, USER)
        if self.todo.get("agent"):
            path = "cmdb/system.snmp/sysinfo"
            back = ("PUT", path, {"status": "disable"})
            await self.change("agent", "PUT", path, {"status": "enable"}, back)
            await self.holds("agent", path, {"status": "enable"})
        if at := self.todo.get("access"):
            path = "cmdb/system/interface/" + quote(at["name"], safe="")
            old, new = (
                {"allowaccess": " ".join(names)}
                for names in (at["before"], [*at["before"], "snmp"])
            )
            await self.change("access", "PUT", path, new, ("PUT", path, old), at["vdom"])  # fmt: skip
            await self.holds("access", "cmdb/system/interface", new, at["name"], format="name|allowaccess")  # fmt: skip
        if "syslog" in self.todo:
            slot, now = self.todo["syslog"]
            path, aim = f"cmdb/{slot}/setting", self.task["syslog"]
            new = {
                "status": "enable",
                "server": aim["address"],
                "port": aim["port"],
                "mode": "udp",
                "format": "default",
            }
            if any(x["part"] == "access" and x["state"] != "skip" for x in self.lines):
                # Stratum knows a firewall's logs by the address they come from.
                new["source-ip"] = self.address
            old = {k: now[k] for k in new if k in now} | {"status": "disable"}
            await self.change("syslog", "PUT", path, new, ("PUT", path, old))
            await self.holds("syslog", path, new)

    async def back(self):
        """Take every write back, last one first. True when all of it worked."""
        good = True
        for part, method, path, body, vdom in reversed(self.undo):
            try:
                await self.send(part, method, path, body, vdom)
            except Exception:  # noqa: BLE001 - the others are still taken back
                good = False
        return good


def digest(lines):
    """What the review showed. A setup is refused when the firewall shows something else."""
    return hashlib.sha256(json.dumps(lines, sort_keys=True).encode()).hexdigest()


async def answers(address, account, opener):
    """(whether SNMP signs in, why not)."""
    why = "The FortiGate gives no SNMP answer."
    try:
        async with asyncio.timeout(TRYING):
            for wait in WAITS:
                await asyncio.sleep(wait)
                steps, _ = await drivers.SnmpSteps("fortigate", opener=opener).snmp(
                    address, *account
                )
                if steps[-1]["state"] in ("ok", "warn"):
                    return True, ""
                why = next(s["detail"] for s in steps if s["state"] == "fail")
    except TimeoutError:
        pass
    return False, why


async def _apply(gate, address, account, task, opener):
    """Returns the lines of what was done, or raises Problem with nothing left behind."""
    problem = None
    try:
        async with asyncio.timeout(FORWARD):
            await gate.plan()
            if digest(gate.lines) != task["approve"]:
                raise Problem("The FortiGate was changed since you checked it. Check it again.")  # fmt: skip
            await gate.write(account)
            good, why = await answers(address, account, opener)
            if not good and not task.get("partial"):
                raise Problem("SNMP does not work yet. " + why)
            done = [
                {**x, "state": "done"} if x["state"] == "change" else x
                for x in gate.lines
            ]
            done.append(
                line("snmp", "done", "SNMP answers with the new user.")
                if good
                else line("snmp", "fail", why)
            )
            return done
    except Problem as exc:
        problem = str(exc)
    except (TimeoutError, httpx.HTTPError):
        problem = "The FortiGate stopped answering during the setup."
    except drivers.Denied:
        problem = "The FortiGate stopped accepting the API key during the setup."
    except Exception:  # noqa: BLE001 - what was written is taken back whatever happened
        problem = "The FortiGate gave an answer Stratum cannot read."
    kept = f" The SNMP user {USER} may have new passwords now." if gate.replaced else ""
    if not gate.undo:
        raise Problem(problem + kept)
    try:
        async with asyncio.timeout(BACK):
            clean = await gate.back()
    except TimeoutError:
        clean = False
    said = (
        "Stratum took its changes back."
        if clean
        else "Stratum could not take all of its changes back. Look at SNMP, the "
        "interface and the syslog servers on the FortiGate."
    )
    raise Problem(f"{problem} {said}{kept}")


async def run(address, account, task, transport=None, opener=None):
    """Read a FortiGate, or set it up. The shape of a connection test, and never raises.

    task: {"op": "read"|"apply", "syslog": {"address", "port"} or None, "approve",
    "partial"}. account is the sign-in Stratum stores for the firewall afterwards."""
    if task["op"].startswith("watchguard-"):
        import watchguard_setup

        return await watchguard_setup.run(address, account, task, opener)
    if task["op"].startswith("firewall-"):
        import firewall_makes

        return await firewall_makes.run(address, account, task, transport, opener)
    if task["op"].startswith("paloalto-"):  # the same kind of job for another make
        import flare_paloalto

        return await flare_paloalto.run(address, account, task, transport)
    if task["op"].startswith("unifilogs-"):
        import unifi_logs

        return await unifi_logs.run(address, account, task, transport)
    if task["op"].startswith("unifi-"):
        import flare_unifi

        return await flare_unifi.run(address, account, task, transport)
    if task["op"].startswith("qnet-"):  # the quarantine network of a site
        import quarantine_network_fortigate
        import quarantine_network_watchguard

        ends = {
            "fortigate": quarantine_network_fortigate,
            "watchguard": quarantine_network_watchguard,
        }
        return await ends[task["make"]].run(address, account, task, transport)
    if task["op"].startswith("vpn-"):  # one end of a site-to-site tunnel
        import site_vpn_fortigate
        import site_vpn_opnsense
        import site_vpn_paloalto
        import site_vpn_shells as shells
        import site_vpn_sophos
        import site_vpn_watchguard

        ends = {
            "fortigate": site_vpn_fortigate,
            "panos": site_vpn_paloalto,
            "asa": shells.Asa,
            "srx": shells.Srx,
            "mikrotik": shells.MikroTik,
            "watchguard": site_vpn_watchguard,
            "opnsense": site_vpn_opnsense.End,
            "sophos": site_vpn_sophos.End,
        }
        return await ends[task["make"]].run(address, account, task, transport)
    empty = dict.fromkeys(("model", "serial", "release", "hostname"))

    def failed(reason, **more):
        return {**empty, "status": "error", "reason": reason[:500], **more}

    token, port, pin = drivers.api_login(*account)
    if not token or not drivers.permitted(address):
        return failed("This address is outside the permitted management networks.")
    try:
        async with drivers.FortiApi(address, token, port, pin, transport, 8) as api:
            about = (await api.replies("monitor/system/status") or [{}])[0]
            gate = Gate(api, address, task)
            if task["op"].startswith("flare-"):
                import flare_fortigate

                lines = await flare_fortigate.work(api, address, task)
            elif task["op"] == "apply":
                lines = await _apply(gate, address, account, task, opener)
            else:
                async with asyncio.timeout(20):
                    await gate.plan()
                lines = gate.lines
    except Problem as exc:
        return failed(str(exc))
    except drivers.Denied:
        return failed(
            "The FortiGate refuses the API key. It is wrong or expired, or the trusted "
            "hosts of its REST API administrator do not include the address Stratum "
            "connects from."
        )
    except (httpx.RequestError, drivers.PinMismatch) as exc:
        problem = await drivers.api_problem(exc, address, port)
        if problem["fingerprint"]:
            return failed(
                "The certificate changed. Compare it again."
                if problem["state"] == "changed"
                else "Compare the certificate of the FortiGate. The API key was not sent.",
                fingerprint=problem["fingerprint"],
            )
        return failed(
            f"Nothing answers with HTTPS at {address}, port {port}. The FortiGate's "
            "interface must allow HTTPS from the address Stratum connects from."
        )
    except Exception:  # noqa: BLE001 - a fixed sentence, no device replies
        return failed("The FortiGate gave an answer Stratum cannot read.")
    result = about.get("results")
    result = result if isinstance(result, dict) else {}

    def text(value):
        return drivers.FortiFabric.text(value, 80) or None

    model = " ".join(str(result.get(k) or "") for k in ("model_name", "model_number"))
    return {
        "status": "online",
        "hostname": text(result.get("hostname")),
        "model": text(model.strip()),
        "serial": text(about.get("serial")),
        "release": text(about.get("version")),
        "setup": lines,
    }


# ---------------------------------------------------------------- what the page asks


class Ask(BaseModel):
    model_config = ConfigDict(extra="forbid")
    site: str = Field(min_length=1, max_length=80)
    address: IPv4Address
    token: SecretStr = Field(min_length=16, max_length=200)
    port: int = Field(default=443, ge=1, le=65535)
    pin: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")


class Start(Ask):
    name: str = Field(pattern=r"^[\w.-]{1,64}$")
    approve: str = Field(pattern=r"^[0-9a-f]{64}$")
    quarantine: bool = False
    # Add the firewall although SNMP does not answer yet.
    partial: bool = False


def commands(addresses, vdoms=False):
    """What to paste in the FortiGate's CLI: a profile, a REST API administrator that only
    these addresses may use, and its key. The profile cannot manage administrators."""
    profile = [
        "config system accprofile",
        f'    edit "{USER}"',
        *(["        set scope global"] if vdoms else []),
        "        set sysgrp custom",
        "        config sysgrp-permission",
        "            set admin none",
        "            set upd none",
        "            set cfg read-write",
        "            set mnt none",
        "        end",
        "        set netgrp custom",
        "        config netgrp-permission",
        "            set cfg read-write",
        "            set packet-capture none",
        "            set route-cfg read",
        "        end",
        "        set loggrp custom",
        "        config loggrp-permission",
        "            set config read-write",
        "            set data-access none",
        "            set report-access none",
        "            set threat-weight none",
        "        end",
        "        set authgrp read-write",
        "        set fwgrp read",
        "        set vpngrp read",
        "        set wifi read",
        "    next",
        "end",
    ]
    hosts = [
        text
        for n, ip in enumerate(addresses, 1)
        for text in (
            f"            edit {n}",
            f"                set ipv4-trusthost {ip} 255.255.255.255",
            "            next",
        )
    ]
    admin = [
        "config system api-user",
        f'    edit "{USER}"',
        f'        set accprofile "{USER}"',
        *([] if vdoms else ['        set vdom "root"']),
        *(["        config trusthost", *hosts, "        end"] if hosts else []),
        "    next",
        "end",
        f"execute api-user generate-key {USER}",
    ]
    whole = ["config global", *profile, *admin, "end"] if vdoms else [*profile, *admin]
    return "\n".join(whole) + "\n"


def receiver(c, tenant, site):
    """(the Stratum Relay that takes the site's logs or None, the addresses of all)."""
    found = [r for r in receiver_ports.receivers(c, tenant, site) if site]
    ready = [r for r in found if r["address"] and r["online"] and r["syslog"]["ready"]]
    return (ready[0] if ready else None), found


def refusal(c, user):
    """Why Stratum may not change a firewall by itself here, or ""."""
    if not port_config.enabled(c):
        return "Device changes are turned off in Settings › Device writes."
    if approvals.required(c, user["tenant"]):
        return (
            "Your organization wants a second administrator to approve changes to "
            "devices, and a firewall that is not added yet cannot be approved."
        )
    return ""


def about(user, site):
    """What the first step shows for a site."""
    tenancy.require_admin(user)
    if user["scope"] and site != user["scope"]:
        raise HTTPException(404, "Site unavailable")
    with db.engine.connect() as c:
        relay, found = receiver(c, user["tenant"], site)
        addresses = [r["address"] for r in found if r["address"]]
        return {
            "blocked": refusal(c, user),
            "relays": len(found),
            "relay": relay
            and {
                "name": relay["name"],
                "address": relay["address"],
                "port": relay["syslog"]["port"],
            },
            # Why the Stratum Relay cannot take logs now.
            "waiting": found[0]["syslog"]["text"] if found and not relay else "",
            "addresses": addresses,
            "commands": commands(addresses),
            "commands_vdoms": commands(addresses, True),
            "quarantine": {
                "allowed": not user["scope"],
                "on": config_save.enabled(c, "quarantine"),
                "can_turn_on": bool(user["platform_admin"]),
            },
        }


def _task(user, data, op):
    """The job for a site, after everything that can be checked without the firewall."""
    tenancy.require_admin(user)
    if user["scope"] and data.site.strip() != user["scope"]:
        raise HTTPException(403, "Site outside your scope")
    if not re.fullmatch(r"[A-Za-z0-9]{16,200}", data.token.get_secret_value()):
        raise HTTPException(422, "Paste the API key the FortiGate showed, letters and digits only")  # fmt: skip
    with db.engine.connect() as c:
        if why := refusal(c, user):
            raise HTTPException(409, why + " Set it up by hand instead.")
        relay, found = receiver(c, user["tenant"], data.site.strip())
        if found and not relay:
            raise HTTPException(
                409,
                "The Stratum Relay of this site cannot receive logs yet: "
                + found[0]["syslog"]["text"],
            )
        if op == "apply":
            if data.quarantine and user["scope"]:
                raise HTTPException(403, "Only administrators of the whole organization can turn on quarantine.")  # fmt: skip
            if db.run(
                c,
                "SELECT 1 FROM devices WHERE tenant=:t AND (name=:n OR address=:a)",
                t=user["tenant"],
                n=data.name,
                a=str(data.address),
            ).first():
                raise HTTPException(409, "Name or address already registered")
    task = {"op": op, "syslog": None}
    if relay:
        task["syslog"] = {"address": relay["address"], "port": relay["syslog"]["port"]}
    return task


def account(data, passwords=("", "")):
    """The sign-in as Stratum stores it (drivers.snmp_login and api_login)."""
    username = USER
    if data.port != 443:
        username += f";https={data.port}"
    if data.pin:
        username += f";pin={data.pin}"
    return username, "\n".join([*passwords, data.token.get_secret_value()])


def _made():
    letters = string.ascii_letters + string.digits
    return "".join(secrets.choice(letters) for _ in range(24))


async def _ask(user, session, data, request, task, sign_in):
    found = await connection_checks.run_check(
        user,
        session,
        SimpleNamespace(
            address=str(data.address),
            site=data.site.strip(),
            platform="fortigate",
            username=sign_in[0],
            password=SecretStr(sign_in[1]),
        ),
        request,
        task=task,
    )
    if "setup" not in found and found.get("status") != "error" or "steps" in found:
        # An older Stratum Relay does not know the task and only tests the sign-in.
        return {
            "status": "error",
            "reason": "The Stratum Relay of this site is too old for this. Update it, "
            "or set the FortiGate up by hand.",
        }
    return found


async def check(user, session, data: Ask, request):
    """What Stratum would change on this FortiGate. Writes nothing."""
    task = await asyncio.to_thread(_task, user, data, "read")
    found = await _ask(user, session, data, request, task, account(data))
    if found.get("setup") is not None:
        found["approve"] = digest(found["setup"])
    return found


async def start(user, session, data: Start, request, add):
    """Set the FortiGate up and add it. add(username, password) puts it in the inventory."""
    task = await asyncio.to_thread(_task, user, data, "apply")
    task |= {"approve": data.approve, "partial": data.partial}
    sign_in = account(data, (_made(), _made()))
    found = await _ask(user, session, data, request, task, sign_in)
    lines = found.get("setup")
    if lines is None:
        return found
    changed = [x["detail"] for x in lines if x["state"] == "done"]

    def finish():
        nonlocal lines
        try:
            uid = add(*sign_in)
        except HTTPException as problem:
            raise HTTPException(
                problem.status_code,
                "The FortiGate is set up, but Stratum could not add it: "
                f"{problem.detail}. Go back and check it again.",
            ) from None
        with db.engine.begin() as c:
            tenancy.log(
                c,
                user["name"],
                "FortiGate set up by Stratum",
                uid,
                user["tenant"],
                data.site.strip(),
                {"changes": {"before": "", "after": " ".join(changed)[:2000]}},
            )
        if data.quarantine:
            import firewall_access

            try:
                firewall_access.change(
                    user, uid, firewall_access.Access(quarantine=True)
                )
            except HTTPException as problem:
                lines = [
                    line("quarantine", "fail", str(problem.detail))
                    if x["part"] == "quarantine"
                    else x
                    for x in lines
                ]
        return uid

    uid = await asyncio.to_thread(finish)
    return {**found, "id": uid, "setup": lines}
