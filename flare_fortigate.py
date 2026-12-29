"""Stratum Flare on a FortiGate, set up over its API (Security › Flare, Set up the firewall).

Makes the list and three deny rules, after a review that names every change, or takes them
away again:

- the external threat feed "stratum-flare", read every five minutes,
- the policy "stratum-flare-in": any interface, from the list, VIPs included,
- the policy "stratum-flare-out": any interface, to the list,
- a local-in policy from the list, for the FortiGate's own VPN and sign-in pages
  (FortiOS 7.2.4 and later take a feed there).

All rules go above the others. Nothing of the administrator's is changed: a rule with one
of these names that looks different stays as it is, and the review says so. Writes are read
back, and all are taken back when one fails.

Refused before anything is written: a FortiGate with VDOMs, one in policy-based mode, and
one that a FortiManager runs, which would undo the change.

It rides on fortigate_setup.run, with "op": "flare-read" or "flare-apply". An older Stratum
Relay does not know these and answers with the plan of another setup, without writing.

FortiOS paths and fields (Fortinet's Ansible collection for FortiOS, checked 2026-12-29):
cmdb/system/external-resource {name, type, resource, refresh-rate, status, comments};
firewall/policy {policyid, name, srcintf, dstintf, srcaddr, dstaddr, action, service,
schedule, logtraffic, match-vip, status, comments}, moved with ?action=move&before=;
firewall/local-in-policy {policyid, intf, srcaddr, dstaddr, action, service, schedule,
status, comments}. Not yet tried on a real FortiGate.
"""

import asyncio
import hashlib
import re
import secrets
from types import SimpleNamespace

import httpx
from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field

import approvals
import connection_checks
import db
import drivers
import flare
import flare_link
import fortigate_setup as setup
import plugins
import port_config
import tenancy
from fortigate_setup import Problem, Refused, line

NAME = "stratum-flare"
FEED = "cmdb/system/external-resource"
POLICY = "cmdb/firewall/policy"
LOCAL = "cmdb/firewall/local-in-policy"
EVERY = 5  # minutes
NOTE = "Made by Stratum. Internet addresses that scan or attack."
LOCAL_FROM = (7, 2, 4)
PARTS = {"list", "inbound", "outbound", "local"}


def names(value):
    """[{"name": "any"}] or "any" as {"any"}."""
    if isinstance(value, list):
        return {str(x.get("name")) for x in value if isinstance(x, dict)}
    return set(setup.words(value))


def named(*values):
    return [{"name": v} for v in values]


def rule(way):
    """One of the two policies."""
    inbound = way == "inbound"
    return {
        "name": f"{NAME}-{'in' if inbound else 'out'}",
        "srcintf": named("any"),
        "dstintf": named("any"),
        "srcaddr": named(NAME if inbound else "all"),
        "dstaddr": named("all" if inbound else NAME),
        "action": "deny",
        "schedule": "always",
        "service": named("ALL"),
        "logtraffic": "all",
        "status": "enable",
        "comments": NOTE,
        **({"match-vip": "enable"} if inbound else {}),
    }


def like(row, body):
    """Whether a rule on the FortiGate does what this body says."""
    lists = ("srcintf", "dstintf", "srcaddr", "dstaddr", "service", "intf")
    skip = ("comments", "policyid", "logtraffic")
    return all(
        names(row.get(k)) == names(v) if k in lists else str(row.get(k)) == str(v)
        for k, v in body.items()
        if k not in skip
    )


LOCAL_RULE = {
    "intf": "any",
    "srcaddr": named(NAME),
    "dstaddr": named("all"),
    "action": "deny",
    "service": named("ALL"),
    "schedule": "always",
    "status": "enable",
    "comments": NOTE,
}


def release(text):
    found = re.match(r"v?(\d+)\.(\d+)\.(\d+)", str(text or ""))
    return tuple(map(int, found.groups())) if found else (0, 0, 0)


class Flare(setup.Gate):
    """The list and its rules on one FortiGate. Writes and their way back are Gate's."""

    async def plan(self):
        self.lines, self.todo = [], {}
        about = (await self.api.replies("monitor/system/status") or [{}])[0]
        whole = (await setup.table(self.api, "cmdb/system/global", "list") or [{}])[0]
        if whole.get("vdom-mode") not in (None, "", "no-vdom", "disable"):
            raise Problem(
                "This FortiGate uses VDOMs, which Stratum does not set up here yet. "
                "Use the steps by hand."
            )
        boss = await self.api.replies("cmdb/system/central-management") or [{}]
        result = boss[0].get("results")
        if isinstance(result, dict) and result.get("type") == "fortimanager":
            raise Problem(
                "A FortiManager runs this FortiGate and would undo the change. Make the "
                "list and the rules there."
            )
        own = (await setup.table(self.api, "cmdb/system/settings", "policy") or [{}])[0]
        if own.get("ngfw-mode") == "policy-based":
            raise Problem(
                "This FortiGate works in policy-based mode, which Stratum does not set "
                "up. Use the steps by hand."
            )
        feeds = await setup.table(self.api, FEED, "list")
        rules = await setup.table(self.api, POLICY, "policy")
        local = await setup.table(self.api, LOCAL, "local")
        feed = next((f for f in feeds if f.get("name") == NAME), None)
        mine = [r for r in local if names(r.get("srcaddr")) == {NAME}]
        if self.task.get("remove"):
            return self.leaving(feed, rules, mine)
        self.feed(feed)
        for way in ("inbound", "outbound"):
            self.policy(way, rules)
        self.local(mine, local, release(about.get("version")))

    # ---- what to make

    def right(self, feed):
        """Whether the feed there reads the list this site should read."""
        at = str(feed.get("resource") or "")
        if feed.get("type") != "address" or feed.get("status", "enable") != "enable":
            return False
        if checksum := self.task.get("checksum"):  # at a secret address, known by this
            secret = at.removesuffix("/flare.txt").rsplit("/", 1)[-1]
            return hashlib.sha256(secret.encode()).hexdigest() == checksum
        return at == self.task.get("resource") and not self.task.get("direct")

    def feed(self, feed):
        where = self.task["shown"]
        if feed and self.right(feed):
            return self.lines.append(line("list", "ready", f"{NAME} is there and reads the list from {where}."))  # fmt: skip
        if feed and feed.get("type") != "address":
            raise Problem(
                f"This FortiGate has an external Stratum Relay {NAME} of another type. "
                "Rename or delete it, then check again."
            )
        self.todo["list"] = feed or {}
        return self.lines.append(
            line(
                "list",
                "change",
                (
                    f"Let the threat feed {NAME} read the list from {where}, "
                    if feed
                    else f"Add the threat feed {NAME}, which reads the list from {where}, "
                )
                + f"every {EVERY} minutes."
                + (" It reads from another address now." if feed else ""),
            )
        )

    def policy(self, way, rules):
        body = rule(way)
        there = next((r for r in rules if r.get("name") == body["name"]), None)
        if there and like(there, body):
            text = f"The policy {body['name']} is there."
            if any(
                r.get("action") != "deny"
                for r in rules[: rules.index(there)]
                if r.get("status") != "disable"
            ):
                text += " Policies above it allow traffic before it counts. Move it up."
            return self.lines.append(line(way, "ready", text))
        if there:
            text = f"There is a policy {body['name']} with other settings. Stratum leaves it as it is."
            return self.lines.append(line(way, "skip", text))
        self.todo[way] = rules
        said = (
            "Deny everything from these addresses to published servers and any other network"
            if way == "inbound"
            else "Deny everything from inside to these addresses"
        )
        return self.lines.append(line(way, "change", f"{said}: the policy {body['name']}, above all others, with logging. IPv4 only."))  # fmt: skip

    def local(self, mine, local, version):
        if any(like(r, {**LOCAL_RULE, "status": "enable"}) for r in mine):
            return self.lines.append(line("local", "ready", "The local-in policy is there."))  # fmt: skip
        if mine:
            text = "There is a local-in policy for this list with other settings. Stratum leaves it as it is."
            return self.lines.append(line("local", "skip", text))
        if version < LOCAL_FROM:
            text = (
                "FortiOS takes such a list for its own VPN and sign-in pages from "
                "release 7.2.4. This one is older, so those stay as they are."
            )
            return self.lines.append(line("local", "skip", text))
        self.todo["local"] = local
        return self.lines.append(
            line(
                "local",
                "change",
                "Deny these addresses at the FortiGate itself, its VPN and sign-in pages: "
                "a local-in policy above the others. FortiOS still answers the first "
                "packets of an IPsec VPN.",
            )
        )

    # ---- what to take away

    def leaving(self, feed, rules, mine):
        for way in ("inbound", "outbound"):
            name = rule(way)["name"]
            for r in rules:
                if r.get("name") == name:
                    self.todo[way] = r
                    self.lines.append(line(way, "change", f"Delete the policy {name}."))
        if mine:
            self.todo["local"] = mine
            self.lines.append(line("local", "change", "Delete the local-in policy for this list."))  # fmt: skip
        if feed:
            self.todo["list"] = feed
            self.lines.append(line("list", "change", f"Delete the threat feed {NAME}."))
        if not self.lines:
            self.lines.append(line("list", "ready", "Nothing of Stratum Flare is on this FortiGate."))  # fmt: skip

    async def remove(self):
        """The rules first, as the list cannot go while a rule uses it."""
        for way in ("inbound", "outbound"):
            if r := self.todo.get(way):
                await self.send("policy", "DELETE", f"{POLICY}/{int(r['policyid'])}")
                self.gone.append("the policy " + rule(way)["name"])
        for r in self.todo.get("local", ()):
            await self.send("local", "DELETE", f"{LOCAL}/{int(r['policyid'])}")
            self.gone.append("the local-in policy")
        if self.todo.get("list"):
            try:
                await self.send("list", "DELETE", f"{FEED}/{NAME}")
            except Refused as problem:
                raise Refused(f"{problem} Another rule may still use the list {NAME}.") from None  # fmt: skip

    # ---- writing

    async def write(self, account=None):
        if "list" in self.todo:
            old = self.todo["list"]
            body = {
                "type": "address",
                "resource": self.task["resource"],
                "refresh-rate": EVERY,
                "status": "enable",
            }
            if old:
                back = ("PUT", f"{FEED}/{NAME}", {k: old[k] for k in body if k in old})
                await self.change("list", "PUT", f"{FEED}/{NAME}", body, back)
            else:
                back = ("DELETE", f"{FEED}/{NAME}", None)
                await self.change("list", "POST", FEED, {"name": NAME, "comments": NOTE, **body}, back)  # fmt: skip
            await self.holds("list", FEED, body, NAME)
        for way in ("inbound", "outbound"):
            if way in self.todo:
                await self.add("policy", POLICY, [rule(way)])
        if "local" in self.todo:
            # Newer releases take several interfaces there, older ones a single name.
            several = {**LOCAL_RULE, "intf": named("any")}
            await self.add("local", LOCAL, [LOCAL_RULE, several])

    async def add(self, part, path, bodies):
        """A rule above all others. Its number is chosen here, so that the way back is
        known before the FortiGate answers."""
        rows = await setup.table(self.api, path, part)
        uid = max((int(r.get("policyid") or 0) for r in rows), default=0) + 1
        for n, body in enumerate(bodies, 1):
            back = ("DELETE", f"{path}/{uid}", None)
            try:
                await self.change(part, "POST", path, {"policyid": uid, **body}, back)
                break
            except Refused:
                if n == len(bodies):
                    raise
        if rows:
            first = int(rows[0]["policyid"])
            await self.send(part, "PUT", f"{path}/{uid}?action=move&before={first}")
        rows = await setup.table(self.api, path, part)
        if not rows or rows[0].get("policyid") != uid or not like(rows[0], bodies[0]):
            raise Problem(f"The FortiGate did not keep the change for {setup.NEEDS[part]}.")  # fmt: skip


async def work(api, address, task):
    """The lines of the review, or of what was done. Raises Problem with nothing left
    behind, or saying what is (fortigate_setup.run)."""
    gate = Flare(api, address, task)
    gate.gone = []
    if task["op"] == "flare-read":
        async with asyncio.timeout(20):
            await gate.plan()
        return gate.lines
    try:
        async with asyncio.timeout(setup.FORWARD):
            await gate.plan()
            if setup.digest(gate.lines) != task["approve"]:
                raise Problem("The FortiGate was changed since you checked it. Check it again.")  # fmt: skip
            await (gate.remove() if task.get("remove") else gate.write())
            return [
                {**x, "state": "done"} if x["state"] == "change" else x
                for x in gate.lines
            ]
    except Problem as exc:
        problem = str(exc)
    except (TimeoutError, httpx.HTTPError):
        problem = "The FortiGate stopped answering during the change."
    except drivers.Denied:
        problem = "The FortiGate stopped accepting the API key during the change."
    except Exception:  # noqa: BLE001 - what was written is taken back whatever happened
        problem = "The FortiGate gave an answer Stratum cannot read."
    if gate.gone:
        problem += f" Already deleted: {', '.join(gate.gone)}."
    if not gate.undo:
        raise Problem(problem)
    try:
        async with asyncio.timeout(setup.BACK):
            clean = await gate.back()
    except TimeoutError:
        clean = False
    raise Problem(
        f"{problem} "
        + (
            "Stratum took its changes back."
            if clean
            else f"Stratum could not take all of its changes back. Look for {NAME} "
            "under Policies, Local-In Policies and External Stratum Relays on the FortiGate."
        )
    )


# ---------------------------------------------------------------- what the page asks


class Ask(BaseModel):
    model_config = ConfigDict(extra="forbid")
    device: str = Field(min_length=1, max_length=80)
    remove: bool = False
    # What the review showed. Without it nothing is written.
    approve: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")


def rights():
    """What to paste on a FortiGate whose key may not do this."""
    return "\n".join(
        [
            "config system accprofile",
            f'    edit "{setup.USER}"',
            "        config sysgrp-permission",
            "            set cfg read-write",
            "        end",
            "        set secfabgrp read-write",
            "        set fwgrp read-write",
            "    next",
            "end",
        ]
    )


def firewalls(c, tenant):
    """{site: its FortiGates}, for the page."""
    out: dict[str, list] = {}
    for r in db.run(
        c,
        """SELECT id,name,site FROM devices WHERE tenant=:t AND platform='fortigate'
        AND parent IS NULL ORDER BY name""",
        t=tenant,
    ):
        out.setdefault(r.site, []).append({"id": r.id, "name": r.name})
    return out


def _task(user, uid, x):
    """(the firewall with its stored sign-in, the job, the secret of a new address)."""
    import firewall_feeds

    data = connection_checks.enrolled(user, uid)
    if data.platform != "fortigate":
        raise HTTPException(409, "Only a FortiGate can be set up this way.")
    if not drivers.api_login(data.username, data.password.get_secret_value())[0]:
        raise HTTPException(
            409,
            "This FortiGate was added without an API key, so Stratum cannot change it. "
            "Add a key to its sign-in, or use the steps by hand.",
        )
    task = {
        "op": "flare-apply" if x.approve else "flare-read",
        "remove": x.remove,
        "approve": x.approve or "",
    }
    with db.engine.connect() as c:
        if not port_config.enabled(c):
            raise HTTPException(
                409,
                "Device changes are turned off in Settings › Device writes. Use the steps by hand.",
            )
        if approvals.required(c, user["tenant"]):
            raise HTTPException(
                409,
                "Your organization wants a second administrator to approve changes to "
                "devices, which this change cannot ask for yet. Use the steps by hand.",
            )
        if x.remove:
            return data, task, ""
        plugins.require(c, user, flare.PLUGIN, data.site)
        place = firewall_feeds.places(c, user["tenant"], data.site)[0]
        old = db.run(
            c,
            "SELECT secret FROM flare_links WHERE tenant=:t AND site=:s",
            t=user["tenant"],
            s=data.site,
        ).scalar()
    if place["connector"]:
        box = next(
            (b for b in place["boxes"] if b["url"] and "flare" in b["held"]), None
        )
        if box is None:
            raise HTTPException(
                409,
                "The Stratum Relay of this site does not offer the list yet. Try again in "
                "a few minutes.",
            )
        shown = f"the Stratum Relay {box['name']}"
        return data, {**task, "resource": box["url"] + "flare.txt", "shown": shown}, ""
    base = flare_link.origin()
    if not base:
        raise HTTPException(
            409,
            "This site has no Stratum Relay, and Stratum has no public https address to "
            "read the list from.",
        )
    secret = secrets.token_urlsafe(32)
    task |= {
        "direct": True,
        "checksum": old,
        "resource": f"{base}/stratum/flare/{secret}/flare.txt",
        "shown": f"{base.removeprefix('https://')} at a secret address of this site",
    }
    return data, task, secret


async def ask(user, session, x: Ask, request):
    """Review, make or remove. Only what was reviewed is written."""
    data, task, secret = await asyncio.to_thread(_task, user, x.device, x)
    found = await connection_checks.run_check(
        user,
        session,
        SimpleNamespace(**vars(data)),
        request,
        device=x.device,
        task=task,
    )
    lines = found.get("setup")
    if lines is None or any(n["part"] not in PARTS for n in lines):
        if found.get("status") == "error" and "steps" not in found:
            return {"error": found["reason"], "rights": rights()}
        return {
            "error": "The Stratum Relay of this site is too old for this. It updates "
            "itself; try again later, or use the steps by hand."
        }
    if not x.approve:
        return {"lines": lines, "approve": setup.digest(lines)}
    await asyncio.to_thread(_written, user, x, data, lines, secret)
    return {"lines": lines}


def _written(user, x, data, lines, secret):
    done = {n["part"]: n["detail"] for n in lines if n["state"] == "done"}
    with db.engine.begin() as c:
        if "list" in done and x.remove:
            flare_link.forget(c, user["tenant"], data.site)
        elif "list" in done and secret:
            flare_link.keep(c, user, data.site, secret)
        if done:
            tenancy.log(
                c,
                user["name"],
                "Stratum Flare removed from a FortiGate"
                if x.remove
                else "Stratum Flare set up on a FortiGate",
                x.device,
                user["tenant"],
                data.site,
                {"changes": {"before": "", "after": " ".join(done.values())[:2000]}},
            )
