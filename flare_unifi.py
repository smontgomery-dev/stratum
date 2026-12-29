"""Stratum Flare on a UniFi gateway: an address list and block policies that Stratum keeps
up to date through the published Network API of its console.

The Network app 11 can read a list from an address (Settings › Networks › Network Lists, source
Dynamic), but every 24 hours at best, and that kind of list is not in its API. So Stratum
writes the addresses itself, into a list of its own:

- one IPv4 address list, ``LIST``, with at most ``flare_meraki.MOST`` addresses. The API
  document names no limit;
- one BLOCK policy for each pair of zones, ``NAME: from to``: from External to every other
  zone (the gateway itself is the zone Gateway) and from every zone but the gateway's to
  External. They are logged, and stand above every other policy of that pair;
- your own policies are never written. Only their order in a pair is sent back, below ours.

An administrator reviews and confirms once for each console, and only on a console where
changes are allowed (unifi_settings.py). Every step is read back. When one fails, what this
run made is deleted again. After that Stratum renews only what is in the list, on a poll of
the console (poll.py, site_jobs.py), when Flare's list changed: every ``SPACE`` seconds at
most, a false positive with the next poll. If somebody deletes the list or its policies in
UniFi, Stratum takes that for a stop and does not make them again.

Needs an API key and the zone-based firewall: a gateway on Network 10.1 or later. A hosted
controller that is read with a user name has no such API.

Endpoints, from Ubiquiti's OpenAPI document of Network 11.0.97 (checked 2026-12-29), under
/proxy/network/integration/v1/sites/{siteId}:
  GET                     /firewall/zones
  GET, POST, DELETE       /firewall/policies[/{id}]
  GET, PUT                /firewall/policies/ordering
  GET, POST, PUT, DELETE  /traffic-matching-lists[/{id}]
Not yet tried on a real console.
"""

import asyncio
import json
import logging
import re
from types import SimpleNamespace

import httpx
from fastapi import HTTPException
from pydantic import SecretStr

import connection_checks
import db
import drivers
import flare
import fortigate_setup as setup
import plugins
import port_config
import tenancy
import unifi_config
import unifi_settings
from db import run as sql
from flare_meraki import AGAIN, MOST, SPACE, _sum, addresses

log = logging.getLogger(__name__)

PLATFORM = "unifi"
NAME = "Stratum Flare"
LIST = NAME + " (kept by Stratum)"
ABOUT = "Made and kept up to date by Stratum. Remove it in Stratum, Security, Flare."
EMPTY = "192.0.2.1"  # a list holds one address at least: this one is nobody's
PLACES = 3  # UniFi sites with a firewall behind one entry
FORWARD, BACK = 40, 14
RENEW = 45
STUCK = 600  # a poll that took a renewal and never told
# Tests put a simulated console here (unifi_lab.py).
TRANSPORT = None

NO_ZONES = (
    "This UniFi site has no zone-based firewall that Stratum can reach. It needs a UniFi "
    "gateway, Network 10.1 or later, and policies in zones: a gateway from before zones "
    "offers the upgrade in UniFi under Settings, in its firewall section."
)


class Problem(ValueError):
    """What to tell the administrator. Never text of the console."""


# ------------------------------------------------------------------ one UniFi site


class Place:
    def __init__(self, reader, client, site):
        self.reader, self.client = reader, client
        self.name = drivers.UniFi.text(site.get("name"), 40) or "Default"
        self.root = f"/v1/sites/{site['id']}"
        self.before: set | None = None  # what was there, while something is being made

    async def rows(self, path):
        found, whole = await self.reader.listing(self.client, self.root + path)
        if found is None or not whole:
            raise Problem("The console gave an answer Stratum cannot read.")
        return found

    async def send(self, method, path, body, what, **params):
        answer = await self.client.request(
            method, self.root + path, json=body, params=params or None, timeout=20
        )
        if answer.status_code in (401, 403):
            raise Problem("UniFi did not let this API key make changes. Create the key as an administrator who may change the network, and enter it under Edit on the controller's page.")  # fmt: skip
        if method == "DELETE" and answer.status_code == 404:
            return {}
        if answer.status_code == 429:
            raise Problem("UniFi takes no more requests for the moment. Try again in a few minutes.")  # fmt: skip
        try:
            found = answer.json() if answer.content else {}
        except ValueError:
            found = {}
        found = found if isinstance(found, dict) else {}
        if answer.status_code >= 400:
            # Only a code in the documented form is repeated.
            code = str(found.get("code") or "")
            code = f", {code}" if re.fullmatch(r"api\.[a-z0-9.-]{3,80}", code) else ""
            raise Problem(f"UniFi refused {what} (HTTP {answer.status_code}{code}).")
        return found

    # What is there

    async def zones(self):
        """(the zone External, all others), or None without a zone-based firewall."""
        try:
            rows = await self.rows("/firewall/zones")
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code in (400, 404, 405, 409, 422):
                return None
            raise
        rows = [z for z in rows if isinstance(z.get("id"), str) and z.get("name")]

        def named(zone, name):
            kind = zone.get("metadata") or {}
            return zone["name"] == name and kind.get("origin", "SYSTEM_DEFINED") == "SYSTEM_DEFINED"  # fmt: skip

        outside = next((z for z in rows if named(z, "External")), None)
        others = [z for z in rows if z is not outside]
        if not outside or not others:
            return None
        self.gateway = next((z["id"] for z in others if named(z, "Gateway")), None)
        return outside, others

    async def own(self):
        """Stratum's own list, or None."""
        rows = await self.rows("/traffic-matching-lists")
        return next(
            (r for r in rows if r.get("name") == LIST and r.get("type") == "IPV4_ADDRESSES"),
            None,
        )  # fmt: skip

    async def held(self, uid):
        found = await self.reader.get(self.client, f"{self.root}/traffic-matching-lists/{uid}")  # fmt: skip
        items = found.get("items") if isinstance(found, dict) else None
        if not isinstance(items, list):
            raise Problem(
                "UniFi has the list, but its addresses could not be read back."
            )
        return [str(i.get("value") or i) if isinstance(i, dict) else str(i) for i in items]  # fmt: skip

    async def policies(self):
        """Stratum's own policies."""
        rows = await self.rows("/firewall/policies")
        return [r for r in rows if str(r.get("name") or "").startswith(NAME + ": ") and r.get("id")]  # fmt: skip


def items(ips):
    return [{"type": "IP_ADDRESS", "value": ip} for ip in ips or [EMPTY]]


def pairs(outside, others, gateway):
    """[(part, from, to)] that Stratum blocks."""
    return [("inbound", outside, z) for z in others] + [
        ("outbound", z, outside) for z in others if z["id"] != gateway
    ]


def policy(part, start, end, uid):
    match = {
        "type": "IP_ADDRESS",
        "ipAddressFilter": {
            "type": "TRAFFIC_MATCHING_LIST",
            "trafficMatchingListId": uid,
            "matchOpposite": False,
        },
    }
    body = {
        "enabled": True,
        "name": f"{NAME}: {start['name'][:30]} to {end['name'][:30]}",
        "description": ABOUT,
        "action": {"type": "BLOCK"},
        "source": {"zoneId": start["id"]},
        "destination": {"zoneId": end["id"]},
        "ipProtocolScope": {"ipVersion": "IPV4"},
        "loggingEnabled": True,
    }
    body["source" if part == "inbound" else "destination"]["trafficFilter"] = match
    return body


def _match(side):
    """What one side of a policy matches: its zone, and a list alone or something else."""
    side = side if isinstance(side, dict) else {}
    found = side.get("trafficFilter")
    if not found:
        return side.get("zoneId"), None
    found = {k: v for k, v in found.items() if v is not None}
    inner = found.get("ipAddressFilter") or {}
    if set(found) != {"type", "ipAddressFilter"} or inner.get("matchOpposite"):
        return side.get("zoneId"), "other"
    return side.get("zoneId"), inner.get("trafficMatchingListId") or "other"


def does(row, wanted):
    """Whether a policy at the console blocks what this one should, and nothing less."""
    return (
        row.get("enabled") is True
        and (row.get("action") or {}).get("type") == "BLOCK"
        and _match(row.get("source")) == _match(wanted["source"])
        and _match(row.get("destination")) == _match(wanted["destination"])
        and (row.get("ipProtocolScope") or {}).get("ipVersion") == "IPV4"
        and not (row.get("ipProtocolScope") or {}).get("protocolFilter")
        and not any(
            row.get(k) for k in ("schedule", "connectionStateFilter", "ipsecFilter")
        )
    )


# ------------------------------------------------------------------ review, make, remove


class Plan:
    """What one UniFi site has of Stratum Flare, and what it lacks."""

    def __init__(self, place, zones):
        self.place, self.zones = place, zones

    async def look(self):
        self.list = await self.place.own()
        self.old = await self.place.policies()
        uid = self.list["id"] if self.list else ""
        self.keep, self.lack = [], []
        for pair in pairs(*self.zones, self.place.gateway):
            wanted = policy(*pair, uid)
            row = next((r for r in self.old if self.list and does(r, wanted)), None)
            (self.keep if row else self.lack).append((pair, row))
        good = {row["id"] for _, row in self.keep}
        self.spare = [r for r in self.old if r["id"] not in good]
        return self

    def lines(self, remove):
        at = f"UniFi site {self.place.name}: "
        if remove:
            n = len(self.old)
            if not n and not self.list:
                return [setup.line("list", "ready", at + "Nothing of Stratum Flare is there.")]  # fmt: skip
            return [
                setup.line("inbound", "change", f"{at}Delete the {n} policies whose names begin with {NAME}: inbound and outbound. Your own policies stay as they are."),
                setup.line("list", "change", f"{at}Delete the address list {LIST}."),
            ]  # fmt: skip
        out = [
            setup.line("list", "ready", f"{at}The address list {LIST} is there. Stratum writes the addresses into it.")
            if self.list
            else setup.line("list", "change", f"{at}Add the address list {LIST}. Stratum writes the addresses into it, {MOST} at most, attackers first, and renews them by itself when Flare's list changes, every {SPACE // 60} minutes at most. UniFi's own way to read a list from an address does that once a day at best.")
        ]  # fmt: skip
        for part, side, text in (
            ("inbound", 2, "from these addresses to the zone{} {}"),
            ("outbound", 1, "from the zone{} {} to these addresses"),
        ):
            lack = [p[side]["name"][:30] for p, _ in self.lack if p[0] == part]
            have = [p[side]["name"][:30] for p, _ in self.keep if p[0] == part]
            if lack:
                more = " Policies of Stratum Flare that were changed there are replaced." if self.spare else ""  # fmt: skip
                what = text.format("s" * (len(lack) > 1), ", ".join(lack))
                detail = f"{at}Block and log everything {what}. One policy for each zone, above your own policies, which stay as they are.{more}"  # fmt: skip
                out.append(setup.line(part, "change", detail))
            else:
                what = text.format("s" * (len(have) > 1), ", ".join(have))
                out.append(setup.line(part, "ready", f"{at}Everything {what} is blocked."))  # fmt: skip
        return out

    async def make(self, ips):
        at = self.place
        at.before = {r["id"] for r in [*self.old, *([self.list] if self.list else [])]}
        body = {"name": LIST, "type": "IPV4_ADDRESSES", "items": items(ips)}
        if self.list:
            uid = self.list["id"]
            await fill(at, uid, ips)
        else:
            made = await at.send("POST", "/traffic-matching-lists", body, "the address list")  # fmt: skip
            uid = made.get("id")
            if not isinstance(uid, str):
                raise Problem("UniFi took the address list but did not name it.")
            if not _same(await at.held(uid), ips):
                raise Problem("UniFi saved other addresses than it was given.")
        for pair, _ in self.lack:
            part, start, end = pair
            what = f"the policy from {start['name'][:30]} to {end['name'][:30]}"
            made = await at.send("POST", "/firewall/policies", policy(part, start, end, uid), what)  # fmt: skip
            pid = made.get("id")
            if not isinstance(pid, str):
                raise Problem(f"UniFi took {what} but did not name it.")
            await self.first(start["id"], end["id"], pid, what)
        after = await Plan(at, self.zones).look()
        if after.lack or not after.list:
            raise Problem("UniFi did not save the policies as they were asked for.")

    async def tidy(self):
        """Policies of an earlier setup that no longer do their work."""
        self.place.before = None
        for row in self.spare:
            await self.place.send("DELETE", f"/firewall/policies/{row['id']}", None, "to delete an old policy")  # fmt: skip

    async def first(self, start, end, uid, what):
        """Above every other policy of these two zones."""
        at, path = self.place, "/firewall/policies/ordering"
        where = {"sourceFirewallZoneId": start, "destinationFirewallZoneId": end}
        found = await at.reader.get(at.client, at.root + path, **where)
        order = found.get("orderedFirewallPolicyIds") if isinstance(found, dict) else None  # fmt: skip
        before, after = ((order or {}).get(k) for k in ("beforeSystemDefined", "afterSystemDefined"))  # fmt: skip
        if not isinstance(before, list) or not isinstance(after, list) or uid not in before + after:  # fmt: skip
            raise Problem(
                f"The order of the policies next to {what} could not be read."
            )
        if before[:1] == [uid]:
            return
        body = {
            "orderedFirewallPolicyIds": {
                "beforeSystemDefined": [uid, *(p for p in before if p != uid)],
                "afterSystemDefined": [p for p in after if p != uid],
            }
        }
        held = await at.send("PUT", path, body, f"to put {what} on top", **where)
        if held.get("orderedFirewallPolicyIds") != body["orderedFirewallPolicyIds"]:
            raise Problem(f"UniFi did not put {what} on top.")

    async def drop(self):
        for row in self.old:
            await self.place.send("DELETE", f"/firewall/policies/{row['id']}", None, "to delete a policy")  # fmt: skip
        if self.list:
            await self.place.send("DELETE", f"/traffic-matching-lists/{self.list['id']}", None, "to delete the list. A policy of yours may still use it")  # fmt: skip


def _same(held, ips):
    return {h.removesuffix("/32") for h in held} == set(ips or [EMPTY])


async def fill(place, uid, ips):
    """Make the list hold these addresses, or what it held before."""
    old = await place.held(uid)
    if _same(old, ips):
        return
    path = f"/traffic-matching-lists/{uid}"
    body = {"name": LIST, "type": "IPV4_ADDRESSES", "items": items(ips)}
    await place.send("PUT", path, body, "the addresses")
    if not _same(await place.held(uid), ips):
        known = [ip.removesuffix("/32") for ip in old]
        await place.send("PUT", path, body | {"items": items(known)}, "the old addresses")  # fmt: skip
        raise Problem("UniFi saved other addresses than it was given, so the old ones were put back.")  # fmt: skip


async def _undo(places):
    """Delete what this run made, also what the console took without an answer."""
    try:
        async with asyncio.timeout(BACK):
            for place in places:
                for row in await place.policies():
                    if row["id"] not in place.before:
                        await place.send("DELETE", f"/firewall/policies/{row['id']}", None, "")  # fmt: skip
                held = await place.own()
                if held and held["id"] not in place.before:
                    await place.send("DELETE", f"/traffic-matching-lists/{held['id']}", None, "")  # fmt: skip
    except (Problem, drivers.UniFiProblem, httpx.HTTPError, TimeoutError):
        return f" Not all of it could be taken back. Check here again, or look in UniFi for policies and a list whose names begin with {NAME}."  # fmt: skip
    return " What was made before that was taken back."


async def _work(places, task):
    plans = []
    for place in places:
        if zones := await place.zones():
            plans.append(await Plan(place, zones).look())
    if not plans:
        raise Problem(NO_ZONES)
    if len(plans) > PLACES:
        raise Problem(f"This entry reads {len(plans)} UniFi sites with a firewall, and Stratum sets up {PLACES} at most in one go. Choose one UniFi site under Edit on the controller's page.")  # fmt: skip
    lines = [x for p in plans for x in p.lines(task["remove"])]
    if task["op"] != "unifi-apply":
        return lines
    if setup.digest(lines) != task["approve"]:
        raise Problem("The firewall was changed since you checked it. Check again.")
    for plan in plans:
        await (plan.drop() if task["remove"] else plan.make(task["items"]))
    for plan in plans if not task["remove"] else ():
        await plan.tidy()
    return [x | {"state": "done"} if x["state"] == "change" else x for x in lines]


def _why(exc):
    """One failure in words, without text of the console."""
    if isinstance(exc, Problem):
        return str(exc)
    if isinstance(exc, drivers.UniFiProblem):
        return exc.reason
    if isinstance(exc, httpx.HTTPStatusError):
        return drivers.UniFi.explain(exc.response.status_code)
    if isinstance(exc, PermissionError):
        return "This address is outside the permitted management networks."
    if isinstance(exc, drivers.PinMismatch):
        return "The console certificate changed. Confirm it in Test connection."
    if isinstance(exc, (httpx.HTTPError, TimeoutError)):
        return "The UniFi console did not answer in time."
    log.error("Stratum Flare could not read a UniFi console: %s", type(exc).__name__)
    return "The console gave an answer Stratum cannot read."


async def run(address, account, task, transport=None):
    """A job of the page: {"op": "unifi-read"|"unifi-apply", "remove", "approve", "items"}.
    The shape of a connection test, and never raises."""
    empty = dict.fromkeys(("model", "serial", "release", "hostname"))
    if unifi_config.by_name(address, account[0]):
        return empty | {"status": "error", "reason": "This controller is read with a user name. UniFi has the firewall in its API only for an API key. Use the steps by hand."}  # fmt: skip
    places: list[Place] = []
    try:
        async with unifi_config._keyed(address, account, transport or TRANSPORT) as (reader, client, sites):  # fmt: skip
            places = [Place(reader, client, s) for s in sites]
            try:
                async with asyncio.timeout(FORWARD):
                    lines = await _work(places, task)
            except Exception as exc:  # noqa: BLE001 - told below, after the way back
                why = _why(exc)
                if half := [p for p in places if p.before is not None]:
                    why += await _undo(half)
                return empty | {"status": "error", "reason": why[:500]}
    except Exception as exc:  # noqa: BLE001 - a fixed sentence, no console text
        return empty | {"status": "error", "reason": _why(exc)}
    return empty | {"status": "online", "setup": lines}


# ------------------------------------------------------------------ keeping it, on a poll


async def renew(address, account, task, transport=None):
    """Write the addresses of {"items": [...]} into the lists that are there. Never raises.
    {"code": "ok"|"gone"|"error", "reason", "sum", "items", "places"}"""
    ips, done, seen = task["items"], 0, False
    out = {"sum": _sum(ips), "items": len(ips), "places": 0, "reason": None}
    try:
        async with asyncio.timeout(RENEW), unifi_config._keyed(address, account, transport or TRANSPORT) as (reader, client, sites):  # fmt: skip
            for place in (Place(reader, client, s) for s in sites):
                if not await place.zones():
                    continue
                seen = True
                held = await place.own()
                if not held:
                    continue
                uid = held["id"]
                if not any(uid in (_match(p.get("source"))[1], _match(p.get("destination"))[1]) for p in await place.policies()):  # fmt: skip
                    continue
                await fill(place, uid, ips)
                done += 1
    except Exception as exc:  # noqa: BLE001 - told in fixed words
        return out | {"code": "error", "reason": _why(exc)}
    if not seen:  # an upgrade of the console perhaps: no reason to stop for good
        return out | {"code": "error", "reason": NO_ZONES}
    return out | {"code": "ok" if done else "gone", "places": done}


def claim(c, device, platform):
    """What the next poll of this console writes, or None. Marks it as under way."""
    if platform != PLATFORM:
        return None
    r = sql(
        c,
        """SELECT m.*,d.site AS at FROM flare_unifi m JOIN devices d ON d.id=m.device
        WHERE m.device=:i AND m.stopped=0""",
        i=device,
    ).first()
    now = db.now()
    if (
        not r
        or now - r.written < SPACE
        or (r.error and now - r.tried < AGAIN)
        or (r.asked and now - r.asked < STUCK)
        or not port_config.enabled(c)
        or not unifi_settings.allowed(c, device)
        or not flare._state(c)[0].get("made")
    ):
        return None
    ips = addresses(c, r.tenant, r.at)
    if not r.error and _sum(ips) == r.sum:
        return None
    sql(c, "UPDATE flare_unifi SET asked=:n,tried=:n WHERE device=:i", n=now, i=device)
    return {"items": ips}


def asked(c, device):
    return bool(
        sql(c, "SELECT asked FROM flare_unifi WHERE device=:i", i=device).scalar()
    )


def record(c, device, outcome, error=False):
    """What became of it. Without an outcome the next poll tries again."""
    r = sql(
        c,
        """SELECT m.*,d.site AS at FROM flare_unifi m JOIN devices d ON d.id=m.device
        WHERE m.device=:i AND m.asked IS NOT NULL""",
        i=device,
    ).first()
    if not r:
        return
    why, stopped = None, 0
    outcome = outcome if isinstance(outcome, dict) and not error else {}
    if outcome.get("code") == "ok":
        if outcome["places"] < r.places:
            why = f"Somebody deleted Stratum's list or policies at {r.places - outcome['places']} of {r.places} UniFi sites. Set it up again, or remove it."  # fmt: skip
        sql(
            c,
            "UPDATE flare_unifi SET sum=:s,items=:n,written=:t WHERE device=:i",
            s=outcome["sum"],
            n=outcome["items"],
            t=db.now(),
            i=device,
        )
    elif outcome.get("code") == "gone":
        why, stopped = "Somebody deleted Stratum's list or policies in UniFi, so Stratum stopped.", 1  # fmt: skip
    elif outcome:
        why = str(outcome.get("reason") or "UniFi did not take the addresses.")[:300]
    else:
        why = r.error
    sql(
        c,
        "UPDATE flare_unifi SET asked=NULL,error=:e,stopped=:s WHERE device=:i",
        e=why,
        s=stopped,
        i=device,
    )
    if why and why != r.error:
        tenancy.log(c, "stratum", "Stratum Flare could not renew a UniFi list", device, r.tenant, r.at)  # fmt: skip


def soon(c):
    """An address was taken off by hand: do not wait for the next turn."""
    sql(c, "UPDATE flare_unifi SET written=0 WHERE stopped=0")
    sql(
        c,
        """UPDATE devices SET due=0 WHERE until_at<=:t AND id IN
        (SELECT device FROM flare_unifi WHERE stopped=0)""",
        t=db.now(),
    )


# ------------------------------------------------------------------ from the page


_CONSOLE = """SELECT id,name,site,address,secret,latest FROM devices
    WHERE platform='unifi' AND parent IS NULL AND tenant=:t"""


def _open(row):
    return json.loads(db.vault().decrypt(row["secret"].encode()))


def firewalls(c, tenant):
    """{site: the consoles there whose gateway can be set up}"""
    out: dict[str, list] = {}
    for r in sql(c, _CONSOLE + " ORDER BY name", t=tenant).mappings():
        known = ((json.loads(r["latest"] or "{}") or {}).get("unifi") or {}).get("devices")  # fmt: skip
        if known and not any(d.get("role") == "gateway" for d in known):
            continue
        if not unifi_config.by_name(r["address"], _open(r)[0]):
            out.setdefault(r["site"], []).append(
                {"id": r["id"], "name": r["name"], "platform": PLATFORM}
            )
    return out


def states(c, tenant):
    """{site: how its UniFi lists are kept}"""
    out: dict[str, list] = {}
    for r in sql(
        c,
        """SELECT m.*,d.name,d.site AS at FROM flare_unifi m JOIN devices d ON d.id=m.device
        WHERE m.tenant=:t ORDER BY d.name""",
        t=tenant,
    ):
        why = r.error
        if not why and not unifi_settings.allowed(c, r.device):
            why = "Changes are no longer allowed on this controller, so Stratum does not renew the list."  # fmt: skip
        out.setdefault(r.at, []).append(
            {
                "name": r.name,
                "items": r.items,
                "written": r.written,
                "error": why,
                "stopped": bool(r.stopped),
            }
        )
    return out


def _asked(user, x):
    import flare_setup

    with db.engine.connect() as c:
        row = (
            sql(
                c,
                _CONSOLE + " AND id=:i AND (:s='' OR site=:s)",
                i=x.device,
                t=user["tenant"],
                s=user["scope"] or "",
            )
            .mappings()
            .first()
        )
        if not row:
            raise HTTPException(404, "Device not found")
        flare_setup.may(c, user)
        if not unifi_settings.allowed(c, row["id"]):
            raise HTTPException(409, "Stratum may only read this controller. To let it make this change, open the controller's page, Networks and Wi-Fi, and choose Allow changes.")  # fmt: skip
        if not x.remove:
            plugins.require(c, user, flare.PLUGIN, row["site"])
        kept = sql(c, "SELECT * FROM flare_unifi WHERE device=:i", i=x.device).first()
        ips = [] if x.remove else addresses(c, user["tenant"], row["site"])
    return row, _open(row), kept, ips


async def ask(user, session, x, request):
    """Review, set up or remove, for flare_setup.ask."""
    row, account, kept, ips = await asyncio.to_thread(_asked, user, x)
    task = {
        "op": "unifi-apply" if x.approve else "unifi-read",
        "remove": x.remove,
        "approve": x.approve or "",
        "items": ips,
    }
    if drivers.UniFiHosted.applies(
        row["address"]
    ):  # this server reads it, never a relay
        found = await run(row["address"], account, task)
    else:
        data = SimpleNamespace(
            address=row["address"],
            site=row["site"],
            platform=PLATFORM,
            username=account[0],
            password=SecretStr(account[1]),
        )
        found = await connection_checks.run_check(
            user, session, data, request, device=x.device, task=task
        )
    lines = found.get("setup")
    if lines is None:
        return {"error": found.get("reason") or "The UniFi console gave no answer."}
    if not x.approve:
        approve = setup.digest(lines)
        if not any(n["state"] == "change" for n in lines):
            if x.remove and kept:
                lines[0] = setup.line("list", "change", "The list is gone from UniFi already. Stratum stops renewing it.")  # fmt: skip
            elif not x.remove and (not kept or kept.stopped or kept.error):
                lines[0] = setup.line("list", "change", f"The address list {LIST} is there. Stratum fills it and keeps it up to date from now on.")  # fmt: skip
        return {"lines": lines, "approve": approve}
    await asyncio.to_thread(_keep, user, x, row, ips, lines)
    if not x.remove:
        for n in lines:
            if n["part"] == "list":
                n["detail"] = f"{len(ips)} addresses are in the address list {LIST}. Stratum renews them when Flare's list changes."  # fmt: skip
                n["state"] = "done"
    return {"lines": lines, "job": None}


def _keep(user, x, row, ips, lines):
    places = sum(n["part"] == "list" for n in lines)
    with db.engine.begin() as c:
        sql(c, "DELETE FROM flare_unifi WHERE device=:i", i=x.device)
        if not x.remove:
            sql(
                c,
                """INSERT INTO flare_unifi(device,tenant,created,actor,sum,items,places,
                written,tried) VALUES(:d,:t,:n,:a,:sum,:i,:p,:n,:n)""",
                d=x.device,
                t=user["tenant"],
                n=db.now(),
                a=user["name"],
                sum=_sum(ips),
                i=len(ips),
                p=places,
            )
        what = "removed from" if x.remove else "set up on"
        tenancy.audit(c, user, f"Stratum Flare {what} a UniFi gateway", x.device, row["site"])  # fmt: skip
