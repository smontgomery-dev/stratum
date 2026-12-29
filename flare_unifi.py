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

One console can hold several UniFi sites, for several Stratum sites. So everything here is
about **one UniFi site**, for one Stratum site (a row of ``flare_unifi``): an administrator
reviews and confirms it there, it gets the addresses of that Stratum site, and nothing is
written to the others. A UniFi site belongs to the Stratum site of its name, as its switches
do (unifi_members.py), and otherwise to the one of the console. Where several belong to one,
the administrator picks.

Only on a console where changes are allowed (unifi_settings.py). Every step is read back.
When one fails, what this run made is deleted again. After that Stratum renews only what is
in the list, on a poll of the console (poll.py, site_jobs.py), one UniFi site with each poll,
when that site's addresses changed: every ``SPACE`` seconds at most, a false positive with
the next poll. Where Flare is turned off, the policies and the list are deleted, and made
again when it is turned on. Stratum stops until somebody confirms again when UniFi refuses a
change, and when somebody deletes the list or its policies in UniFi.

How much a gateway holds (checked 2026-12-29): Ubiquiti names no number for a list written
through the API. Others report 10,000 for a list by hand and, on Network 11, 100,000 for one
read from an address and 500,000 for a gateway. No source has a lower number for a small
gateway, so ``MOST``, a twentieth of the lowest of these, goes for every model.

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
from flare_meraki import AGAIN, MOST, _sum, addresses

log = logging.getLogger(__name__)

PLATFORM = "unifi"
NAME = "Stratum Flare"
LIST = NAME + " (kept by Stratum)"
ABOUT = "Made and kept up to date by Stratum. Remove it in Stratum, Security, Flare."
EMPTY = "192.0.2.1"  # a list holds one address at least: this one is nobody's
OFF = "off"  # flare_unifi.sum: Flare is off at the site, and nothing of it is in UniFi
SPACE = 3600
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
    """What to tell the administrator. Never text of the console. ``refused``: UniFi said no,
    so the same request again would be refused again."""

    def __init__(self, text, refused=False):
        super().__init__(text)
        self.refused = refused


# ------------------------------------------------------------------ one UniFi site


class Place:
    def __init__(self, reader, client, site):
        self.reader, self.client = reader, client
        self.name = drivers.UniFi.text(site.get("name"), 80) or "Default"
        self.id = site["id"]
        self.root = f"/v1/sites/{self.id}"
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
            raise Problem("UniFi did not let this API key make changes. Create the key as an administrator who may change the network, and enter it under Edit on the controller's page.", True)  # fmt: skip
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
            no = answer.status_code < 500 and answer.status_code != 408
            raise Problem(
                f"UniFi refused {what} (HTTP {answer.status_code}{code}).", no
            )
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
            else setup.line("list", "change", f"{at}Add the address list {LIST}. Stratum writes the addresses into it, {MOST} at most, the highest threat first, and renews them by itself when Flare's list changes, once an hour at most. UniFi's own way to read a list from an address does that once a day at best.")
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
        raise Problem("UniFi saved other addresses than it was given, so the old ones were put back.", True)  # fmt: skip


async def _undo(place):
    """Delete what this run made, also what the console took without an answer."""
    try:
        async with asyncio.timeout(BACK):
            for row in await place.policies():
                if row["id"] not in place.before:
                    await place.send("DELETE", f"/firewall/policies/{row['id']}", None, "")  # fmt: skip
            held = await place.own()
            if held and held["id"] not in place.before:
                await place.send("DELETE", f"/traffic-matching-lists/{held['id']}", None, "")  # fmt: skip
    except (Problem, drivers.UniFiProblem, httpx.HTTPError, TimeoutError):
        return f" Not all of it could be taken back. Check here again, or look in UniFi for policies and a list whose names begin with {NAME}."  # fmt: skip
    return " What was made before that was taken back."


def digest(site, place, lines):
    """What an administrator confirms: these changes, at this UniFi site, for this site."""
    return setup.digest([site, place, lines])


async def _candidates(places, task):
    """The UniFi sites this job may be about."""
    if task["place"]:
        found = [p for p in places if p.id == task["place"]]
        if not found:
            raise Problem("Stratum does not read this UniFi site from the controller any more. Check its site under Edit on the controller's page.")  # fmt: skip
    else:
        found = places
    if any(p.id in task["taken"] for p in found) and task["place"]:
        raise Problem("This UniFi site is set up for another Stratum site. Remove Flare from it there first.")  # fmt: skip
    found = [
        p
        for p in found
        if p.id in task["known"]
        or (
            p.id not in task["taken"]
            and (p.name not in task["skip"] if task["own"] else p.name == task["site"])
        )
    ]
    if task["remove"] and not task["place"] and task["known"]:
        found = [p for p in found if p.id in task["known"]]
    if not found:
        raise Problem(f"No other UniFi site of this controller belongs to {task['site']}. A UniFi site belongs to the Stratum site of the same name, and otherwise to the site of the controller.")  # fmt: skip
    ready = [(p, z) for p in found if (z := await p.zones())]
    if not ready:
        raise Problem(NO_ZONES)
    return ready


async def _work(ready, task):
    """The lines of the one UniFi site that this is about."""
    ((place, zones),) = ready
    plan = await Plan(place, zones).look()
    lines = plan.lines(task["remove"])
    if task["op"] != "unifi-apply":
        return lines
    if digest(task["site"], place.id, lines) != task["approve"]:
        raise Problem("The firewall was changed since you checked it. Check again.")
    if task["remove"]:
        await plan.drop()
    else:
        await plan.make(task["items"])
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
    """A job of the page. The shape of a connection test, and never raises.

    {"op": "unifi-read"|"unifi-apply", "remove", "approve", "items", "site": the Stratum site,
    "own": whether the console is there, "skip": UniFi sites of other Stratum sites, "place":
    the id of the UniFi site or "", "known" and "taken": the ids set up for this site and for
    others}. ``places`` in the answer names the UniFi site it is about, or without ``setup``
    those to choose from."""
    empty = dict.fromkeys(("model", "serial", "release", "hostname"))
    if unifi_config.by_name(address, account[0]):
        return empty | {"status": "error", "reason": "This controller is read with a user name. UniFi has the firewall in its API only for an API key. Use the steps by hand."}  # fmt: skip
    try:
        async with unifi_config._keyed(address, account, transport or TRANSPORT) as (reader, client, sites):  # fmt: skip
            ready = []
            try:
                async with asyncio.timeout(FORWARD):
                    ready = await _candidates([Place(reader, client, s) for s in sites], task)  # fmt: skip
                    found = empty | {"status": "online", "places": [{"id": p.id, "name": p.name} for p, _ in ready]}  # fmt: skip
                    if len(ready) > 1:
                        return found
                    return found | {"setup": await _work(ready, task)}
            except Exception as exc:  # noqa: BLE001 - told below, after the way back
                why = _why(exc)
                if ready and ready[0][0].before is not None:
                    why += await _undo(ready[0][0])
                return empty | {"status": "error", "reason": why[:500]}
    except Exception as exc:  # noqa: BLE001 - a fixed sentence, no console text
        return empty | {"status": "error", "reason": _why(exc)}


# ------------------------------------------------------------------ keeping it, on a poll


async def _renew(place, task):
    """What became of it: "ok", "off" or "gone"."""
    if not (zones := await place.zones()):
        raise Problem(NO_ZONES)  # an upgrade of the console perhaps: no reason to stop
    plan = await Plan(place, zones).look()
    if task["do"] == "drop":
        await plan.drop()
        return "off"
    if task["do"] == "make":
        await plan.make(task["items"])
        await plan.tidy()
        return "ok"
    uid = plan.list and plan.list["id"]
    if not uid or not any(uid in (_match(p.get("source"))[1], _match(p.get("destination"))[1]) for p in plan.old):  # fmt: skip
        return "gone"
    await fill(place, uid, task["items"])
    return "ok"


async def renew(address, account, task, transport=None):
    """One UniFi site, {"place": its id, "do", "items": [...]}. ``do``: "fill" the list that
    is there, "drop" everything because Flare is off at the site, or "make" it again after
    that. Never raises. {"place", "code": "ok"|"off"|"gone"|"refused"|"error", "reason",
    "sum", "items"}"""
    ips = task["items"]
    out = {"place": task["place"], "sum": _sum(ips), "items": len(ips), "reason": None}
    place = None
    try:
        async with unifi_config._keyed(address, account, transport or TRANSPORT) as (reader, client, sites):  # fmt: skip
            try:
                async with asyncio.timeout(RENEW):
                    site = next((s for s in sites if s["id"] == task["place"]), None)
                    if not site:
                        raise Problem("Stratum does not read this UniFi site from the controller any more.")  # fmt: skip
                    place = Place(reader, client, site)
                    return out | {"code": await _renew(place, task)}
            except Exception as exc:  # noqa: BLE001 - told in fixed words
                why = _why(exc)
                if place and place.before is not None:
                    why += await _undo(place)
                code = "refused" if getattr(exc, "refused", False) else "error"
                return out | {"code": code, "reason": why}
    except Exception as exc:  # noqa: BLE001 - told in fixed words
        return out | {"code": "error", "reason": _why(exc)}


def claim(c, device, platform):
    """What the next poll of this console writes, or None. Marks it as under way."""
    if platform != PLATFORM:
        return None
    rows = sql(
        c, "SELECT * FROM flare_unifi WHERE device=:i ORDER BY tried,place", i=device
    ).all()
    if not rows or not port_config.enabled(c) or not unifi_settings.allowed(c, device):
        return None
    now, made = db.now(), flare._state(c)[0].get("made")
    if any(r.asked and now - r.asked < STUCK for r in rows):
        return None
    for r in rows:
        if r.error and now - r.tried < AGAIN:
            continue
        ips = []
        if not plugins.on(c, r.tenant, flare.PLUGIN, r.site):
            if r.sum == OFF:
                continue
            do = "drop"  # also where Stratum stopped: nothing may be blocked there
        elif r.stopped or not made:
            continue
        else:
            do = "make" if r.sum == OFF else "fill"
            ips = addresses(c, r.tenant, r.site)
            if do == "fill" and (
                now - r.written < SPACE or (not r.error and _sum(ips) == r.sum)
            ):
                continue
        sql(
            c,
            "UPDATE flare_unifi SET asked=:n,tried=:n WHERE device=:i AND place=:p",
            n=now,
            i=device,
            p=r.place,
        )
        return {"place": r.place, "do": do, "items": ips}
    return None


def asked(c, device):
    return bool(
        sql(
            c,
            "SELECT 1 FROM flare_unifi WHERE device=:i AND asked IS NOT NULL",
            i=device,
        ).first()
    )


def record(c, device, outcome, error=False):
    """What became of it. Without an outcome the next poll tries again."""
    outcome = outcome if isinstance(outcome, dict) and not error else {}
    if outcome.get("code") in ("ok", "off") and not (
        isinstance(outcome.get("sum"), str)
        and type(outcome.get("items")) is int
        and 0 <= outcome["items"] <= MOST
    ):
        outcome = {}  # a relay sent this: nothing of another shape is kept
    for r in sql(
        c,
        "SELECT * FROM flare_unifi WHERE device=:i AND asked IS NOT NULL",
        i=device,
    ).all():
        _record(c, r, outcome if outcome.get("place") == r.place else {})


def _record(c, r, outcome):
    why, stopped, code = r.error, r.stopped, outcome.get("code")
    mine = {"i": r.device, "p": r.place}
    if code in ("ok", "off"):
        why = None
        sql(
            c,
            "UPDATE flare_unifi SET sum=:s,items=:n,written=:t WHERE device=:i AND place=:p",
            s=OFF if code == "off" else outcome["sum"],
            n=0 if code == "off" else outcome["items"],
            t=db.now(),
            **mine,
        )
    elif code == "gone":
        why, stopped = "Somebody deleted Stratum's list or policies in UniFi, so Stratum stopped.", 1  # fmt: skip
    elif code:
        why = str(outcome.get("reason") or "UniFi did not take the addresses.")[:400]
        if code == "refused":
            why, stopped = why + " Stratum stopped. Set it up again to go on.", 1
    sql(
        c,
        "UPDATE flare_unifi SET asked=NULL,error=:e,stopped=:s WHERE device=:i AND place=:p",
        e=why,
        s=stopped,
        **mine,
    )
    if why and why != r.error:
        tenancy.log(c, "stratum", "Stratum Flare could not renew a UniFi list", r.device, r.tenant, r.site)  # fmt: skip


def soon(c, tenant="", site=""):
    """An address was taken off by hand, or a site's settings changed: do not wait for the
    next turn."""
    here = "stopped=0 AND (:x='' OR tenant=:x) AND (:s='' OR site=:s)"
    sql(c, f"UPDATE flare_unifi SET written=0 WHERE {here}", x=tenant, s=site)
    sql(
        c,
        f"""UPDATE devices SET due=0 WHERE until_at<=:t AND id IN
        (SELECT device FROM flare_unifi WHERE {here})""",
        t=db.now(),
        x=tenant,
        s=site,
    )


# ------------------------------------------------------------------ from the page


_CONSOLE = """SELECT id,name,site,address,secret,latest FROM devices
    WHERE platform='unifi' AND parent IS NULL AND tenant=:t"""


def _open(row):
    return json.loads(db.vault().decrypt(row["secret"].encode()))


def _belongs(row, sites):
    """({the Stratum sites this console has a gateway for}, {the other Stratum sites: a UniFi
    site with such a name belongs there}, {the names of its UniFi sites})."""
    own = row["site"]
    known = ((json.loads(row["latest"] or "{}") or {}).get("unifi") or {}).get("devices")  # fmt: skip
    if drivers.UniFiHosted.applies(row["address"]) or drivers.UniFiTarget(
        _open(row)[0]
    ).site.lower() not in ("all", "*"):
        # Somebody chose one UniFi site for this entry, and the entry for this site.
        others = set()
    else:
        others = sites - {own}
    gates = {d.get("site") for d in known or [] if d.get("role") == "gateway"}
    here = gates & others
    if not known or gates - others:
        here.add(own)
    return here, others, {d.get("site") for d in known or []}


def _sites(c, tenant):
    return {r[0] for r in sql(c, "SELECT name FROM sites WHERE tenant=:t", t=tenant)}


def firewalls(c, tenant):
    """{site: the consoles with a gateway of that site}. ``at``: where the console itself is,
    when that is another site."""
    out: dict[str, list] = {}
    sites, kept = _sites(c, tenant), {}
    for r in sql(c, "SELECT device,site FROM flare_unifi WHERE tenant=:t", t=tenant):
        kept.setdefault(r.device, set()).add(r.site)
    for r in sql(c, _CONSOLE + " ORDER BY name", t=tenant).mappings():
        if unifi_config.by_name(r["address"], _open(r)[0]):
            continue
        for site in sorted(_belongs(r, sites)[0] | kept.get(r["id"], set())):
            out.setdefault(site, []).append(
                {"id": r["id"], "name": r["name"], "platform": PLATFORM}
                | ({"at": r["site"]} if site != r["site"] else {})
            )
    return out


def states(c, tenant):
    """{site: how its UniFi lists are kept}"""
    out: dict[str, list] = {}
    for r in sql(
        c,
        """SELECT m.*,d.name,d.site AS at FROM flare_unifi m JOIN devices d ON d.id=m.device
        WHERE m.tenant=:t ORDER BY d.name,m.label,m.place""",
        t=tenant,
    ):
        why = r.error
        if not why and not unifi_settings.allowed(c, r.device):
            why = "Changes are no longer allowed on this controller, so Stratum does not renew the list."  # fmt: skip
        if not why and r.sum == OFF:
            why = "Flare was off here. Stratum puts the list back with the next poll of the controller."  # fmt: skip
        name = r.name if r.label == "Default" else f"{r.name}, UniFi site {r.label}"
        out.setdefault(r.site, []).append(
            {
                "name": name if r.at == r.site else f"UniFi site {r.label}",
                "items": r.items,
                "written": r.written,
                "error": why,
                "stopped": bool(r.stopped),
            }
        )
    return out


def leave(c, tenant, site):
    """A site is being deleted: not while its addresses are in a gateway."""
    sql(
        c,
        "DELETE FROM flare_unifi WHERE tenant=:t AND site=:s AND sum=:o",
        t=tenant,
        s=site,
        o=OFF,
    )
    if sql(
        c, "SELECT 1 FROM flare_unifi WHERE tenant=:t AND site=:s", t=tenant, s=site
    ).first():
        raise HTTPException(409, "Stratum Flare is set up on a UniFi gateway for this site. Remove it first, under Security, Flare.")  # fmt: skip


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
        site = row and (x.site or row["site"])
        if not row or (user["scope"] and site != user["scope"]):
            raise HTTPException(404, "Device not found")
        kept = {
            r.place: r
            for r in sql(c, "SELECT * FROM flare_unifi WHERE device=:i", i=x.device)
        }
        here, others, names = _belongs(row, _sites(c, user["tenant"]))
        known = [p for p, r in kept.items() if r.site == site]
        if site not in here and site != row["site"] and not known:
            raise HTTPException(404, "Device not found")
        flare_setup.may(c, user)
        if not unifi_settings.allowed(c, row["id"]):
            raise HTTPException(409, "Stratum may only read this controller. To let it make this change, open the controller's page, Networks and Wi-Fi, and choose Allow changes.")  # fmt: skip
        if not x.remove:
            plugins.require(c, user, flare.PLUGIN, site)
        if x.approve and not x.place:
            raise HTTPException(422, "Check the firewall first.")
        task = {
            "op": "unifi-apply" if x.approve else "unifi-read",
            "remove": x.remove,
            "approve": x.approve or "",
            "items": [] if x.remove else addresses(c, user["tenant"], site),
            "site": site,
            "own": site == row["site"],
            # Only names this console has itself: a site hears of no other one.
            "skip": sorted(others & names),
            "place": x.place,
            "known": known,
            "taken": [p for p, r in kept.items() if r.site != site],
        }
    return row, _open(row), kept, task, others


async def ask(user, session, x, request):
    """Review, set up or remove, for flare_setup.ask."""
    row, account, kept, task, others = await asyncio.to_thread(_asked, user, x)
    ips = task["items"]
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
    lines, places = found.get("setup"), found.get("places") or []
    if task["own"]:  # also one that has no device yet, which Stratum knew nothing of
        places = [p for p in places if p["id"] in task["known"] or p["name"] not in others]  # fmt: skip
        if found.get("places") and not places:
            return {"error": "The UniFi sites of this controller belong to other Stratum sites, by their names."}  # fmt: skip
    if lines is None and places:
        return {"places": places}
    if lines is None or len(places) != 1:
        return {"error": found.get("reason") or "The UniFi console gave no answer."}
    (place,) = places
    if not x.approve:
        kept = kept.get(place["id"])
        approve = digest(task["site"], place["id"], lines)
        if not any(n["state"] == "change" for n in lines):
            if x.remove and kept:
                lines[0] = setup.line("list", "change", "The list is gone from UniFi already. Stratum stops renewing it.")  # fmt: skip
            elif not x.remove and (not kept or kept.stopped or kept.error):
                lines[0] = setup.line("list", "change", f"The address list {LIST} is there. Stratum fills it and keeps it up to date from now on.")  # fmt: skip
        return {"lines": lines, "approve": approve, "place": place["id"]}
    await asyncio.to_thread(_keep, user, x, task["site"], place, ips)
    if not x.remove:
        for n in lines:
            if n["part"] == "list":
                n["detail"] = f"{len(ips)} addresses are in the address list {LIST}. Stratum renews them when Flare's list changes."  # fmt: skip
                n["state"] = "done"
    return {"lines": lines, "job": None}


def _keep(user, x, site, place, ips):
    with db.engine.begin() as c:
        sql(
            c,
            "DELETE FROM flare_unifi WHERE device=:i AND place=:p",
            i=x.device,
            p=place["id"],
        )
        if not x.remove:
            sql(
                c,
                """INSERT INTO flare_unifi(device,place,label,tenant,site,created,actor,sum,
                items,written,tried) VALUES(:d,:p,:l,:t,:at,:n,:a,:sum,:i,:n,:n)""",
                d=x.device,
                p=place["id"],
                l=place["name"],
                t=user["tenant"],
                at=site,
                n=db.now(),
                a=user["name"],
                sum=_sum(ips),
                i=len(ips),
            )
        what = "removed from" if x.remove else "set up on"
        tenancy.audit(c, user, f"Stratum Flare {what} a UniFi gateway", x.device, site)
