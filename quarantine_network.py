"""The quarantine network of a site, set up by Stratum with one question.

A client in quarantine moves to a VLAN of its own (quarantine.py). That VLAN has to exist
first: on the firewall, with an address, DHCP and policies that cut it off but still let an
administrator in, and on every switch, on the links between them. This module adds all of
that, names every part stratum-quarantine-…, and never changes what was there before.

  the firewall   one job at the firewall, by its make (quarantine_network_fortigate.py,
                 quarantine_network_watchguard.py), after a review that names every part.
                 A failure is taken back by the same job. A job that ended without a word
                 leaves the row "building": the next look takes its parts away by name.
  the switches   one after the other, with the changes an administrator can also make by
                 hand in the console: a new VLAN (switch_config.py) and the VLAN added to
                 the allowed list of a link (port_config.py). A link is only touched when
                 the switch holds the undo itself and the whole list fits in one command.
                 Everything else is shown as steps to do at the switch.

Stratum chooses the VLAN and the network: an unusual VLAN from VLANS that no switch or
firewall of the site has, and a /26 from 172.16.200.0 to 172.16.249.192 that overlaps nothing
it knows of this organization.

A row of quarantine_networks (migration 199) is the network of one site. Its stages:

  building   the job at the firewall runs, or ended without a word
  ready      the firewall has it. "switches" says how far each switch is
  removing   the job that takes it away runs, or ended without a word

An upgrade of Stratum changes nothing on any device: all of this starts with a click.
"""

import asyncio
import hashlib
import ipaddress
import json
import re
import secrets
from ipaddress import IPv4Network
from types import SimpleNamespace
from typing import Annotated

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field, SecretStr

import approvals
import connection_checks
import db
import drivers
import fortigate_setup as setup
import impact
import platforms
import port_config
import quarantine_network_fortigate
import quarantine_network_side as side
import quarantine_network_watchguard
import switch_config
import tenancy
from fortigate_setup import Problem

MAKES = {
    "fortigate": quarantine_network_fortigate,
    "watchguard": quarantine_network_watchguard,
}
PARTS = {"vlan", "dhcp", "remote", "access", "block"}
# Unusual numbers, below the VLANs switches keep for themselves (1002 and up).
VLANS = (873, 867, 859, 853, 839, 829, 827, 823, 821, 811, 797, 787, 773, 769, 761, 757, 751, 743, 739, 733, 727, 719, 709, 701, 691, 683, 677, 673, 661, 659, 653, 647, 643, 641, 631, 619, 617, 613, 607, 601)  # fmt: skip
BLOCKS = [IPv4Network(f"172.16.{x}.{y}/26") for x in range(200, 250) for y in (0, 64, 128, 192)]  # fmt: skip
LEASE = 110  # longer than any job
ACCESS, HOSTS = 8, 4
OLD = "The Stratum Relay of this site is too old for this. It updates itself; try again later."
SIGN_IN = "Sign in as an administrator of this firewall. Stratum has no sign-in that may change it."
WAIT = 900  # a job at a switch that nobody picked up
# Switches whose links take one more VLAN with a single "add" command.
ADDS = ("ios", "iosxe", "nxos", "eos")
HOST = re.compile(r"^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$")


class Model(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Sign(Model):
    username: str = Field(min_length=1, max_length=100)
    password: SecretStr = Field(min_length=1, max_length=256)
    pin: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    port: int | None = Field(default=None, ge=1, le=65535)


class Ask(Model):
    device: str = Field(min_length=1, max_length=80)
    sign: Sign | None = None
    # Left out, Stratum chooses.
    link: str | None = Field(default=None, min_length=1, max_length=64)
    vlan: Annotated[int, Field(ge=2, le=4094)] | None = None
    subnet: IPv4Network | None = None
    access: list[IPv4Network] | None = Field(default=None, min_length=1, max_length=ACCESS)  # fmt: skip
    # Names a client in quarantine may still reach on port 443. Empty: none.
    hosts: list[Annotated[str, Field(max_length=253)]] | None = Field(default=None, max_length=HOSTS)  # fmt: skip
    approve: str = Field(default="", pattern=r"^([0-9a-f]{64})?$")


class Site(Model):
    site: str = Field(min_length=1, max_length=80)
    sign: Sign | None = None


class Switches(Model):
    site: str = Field(min_length=1, max_length=80)
    # Start on these switches. Left out: go on with what was started.
    start: list[Annotated[str, Field(max_length=80)]] | None = Field(default=None, max_length=200)  # fmt: skip


# ------------------------------------------------------------------ who, and which


def _why_not(c, user):
    if not port_config.enabled(c):
        return "Device changes are turned off in Settings › Device writes."
    if approvals.required(c, user["tenant"]):
        return "Your organization wants a second administrator to approve changes to devices, which this setup cannot ask for yet."  # fmt: skip
    return ""


def _may(user):
    tenancy.require_admin(user)
    with db.engine.connect() as c:
        if why := _why_not(c, user):
            raise HTTPException(409, why)


def _row(c, tenant, site):
    return db.run(c, "SELECT * FROM quarantine_networks WHERE tenant=:t AND site=:s", t=tenant, s=site).mappings().first()  # fmt: skip


def _firewall(user, uid):
    """An enrolled firewall of a make Stratum sets the network up on, with its sign-in."""
    data = connection_checks.enrolled(user, uid)
    if data.platform not in MAKES:
        raise HTTPException(409, "Stratum does not set up the quarantine network on this make yet. The steps to do it by hand are on this page.")  # fmt: skip
    data.own = None
    with db.engine.begin() as c:
        data.name = db.run(c, "SELECT name FROM devices WHERE id=:i", i=uid).scalar()
        if data.platform != "watchguard":
            return data
        # The account Stratum made for itself on the Firebox (watchguard_setup.py). The
        # device is held for as long as the job can take, so that a scheduled change of
        # that password does not cross it.
        import watchguard_setup

        try:
            account = watchguard_setup.account(c, uid)
        except HTTPException as problem:
            if "being changed" in str(problem.detail):
                raise
            return data  # none: the administrator signs in
        db.run(c, "UPDATE devices SET until_at=:u WHERE id=:i AND COALESCE(until_at,0)<:u", u=db.now() + LEASE, i=uid)  # fmt: skip
        data.own = {"sign": [account["name"], account["password"]], "pin": account["pin"], "port": account["port"]}  # fmt: skip
    return data


async def _job(user, session, request, data, device, sign, task):
    """The answer of the firewall. An error has "reason", and "left" when something may
    be on it."""
    task = {**task, "make": data.platform}
    if sign:
        task |= {"sign": [sign.username, sign.password.get_secret_value()], "pin": sign.pin, "port": sign.port}  # fmt: skip
    elif data.own:
        task |= data.own
    elif data.platform == "watchguard":
        return {"status": "error", "reason": SIGN_IN, "left": False}
    found = await connection_checks.run_check(
        user, session, SimpleNamespace(address=data.address, site=data.site, platform=data.platform, username=data.username, password=data.password), request, device=device, task=task
    )  # fmt: skip
    if found.get("status") == "error":
        return found
    lines = found.get("setup")
    if lines is None or any(x["part"] not in PARTS for x in lines) or (task["op"] == "qnet-read" and not found.get("qnet")):  # fmt: skip
        # From before Stratum knew these jobs: it read something else, and wrote nothing.
        return {"status": "error", "reason": OLD, "left": False}
    return found


def _refused(found):
    """Whether another sign-in would help."""
    why = found.get("reason") or ""
    return any(x in why for x in ("may not", "needs Read/Write", "refuses the sign-in", "refuses this user name", "Sign in as an administrator", "may only read"))  # fmt: skip


# ------------------------------------------------------------------ the choice


def _known(c, tenant, site):
    """(VLANs in use at the site, networks in use in the organization)."""
    vlans, nets = set(), []
    for r in db.run(c, "SELECT latest FROM devices WHERE tenant=:t AND site=:s", t=tenant, s=site):  # fmt: skip
        try:
            vlans |= set(port_config._vlans(json.loads(r.latest or "{}") or {}))
        except (ValueError, AttributeError):
            continue
    for r in db.run(c, "SELECT networks FROM sites WHERE tenant=:t", t=tenant):
        nets += tenancy.ranges(r.networks or "")
    for r in db.run(c, "SELECT site,vlan,subnet FROM quarantine_networks WHERE tenant=:t", t=tenant):  # fmt: skip
        if r.site != site:
            nets.append(IPv4Network(r.subnet))
    kept = db.run(c, "SELECT vlan FROM quarantine_settings WHERE tenant=:t AND site=:s", t=tenant, s=site).scalar()  # fmt: skip
    if kept:
        vlans.add(int(kept))  # chosen by hand before: it may hold clients
    return vlans, nets


def _elsewhere(c, tenant, site):
    """The VLAN the other sites of the organization got, so that all have the same."""
    return [r.vlan for r in db.run(c, "SELECT vlan FROM quarantine_networks WHERE tenant=:t AND site<>:s ORDER BY created", t=tenant, s=site)]  # fmt: skip


def choose(found, site, vlans, nets, liked=()):
    """(VLAN, network) that nothing known uses. Raises Problem when there is none."""
    taken = {*vlans, *found["vlans"]}
    vlan = next((v for v in (*liked, *VLANS) if v not in taken), None)
    there = [side.net(x["network"]) for x in found["links"] if x["network"]]
    there += [n for r in found["routes"] if (n := side.net(r)) != side.EVERY]
    there += list(nets)
    # Each site starts somewhere else, so two sites seldom get the same network.
    start = int(hashlib.sha256(site.encode()).hexdigest(), 16) % len(BLOCKS)
    subnet = next((b for b in BLOCKS[start:] + BLOCKS[:start] if not any(b.overlaps(n) for n in there)), None)  # fmt: skip
    if vlan is None or subnet is None:
        raise Problem("Stratum found no free VLAN or network for the quarantine. Enter both under Details.")  # fmt: skip
    return vlan, subnet


def suggest(found, addresses):
    """The interface the switches are most likely on, or None: the one their addresses
    are behind, then one that already carries VLANs, then the only one that fits."""
    fits = [x for x in found["links"] if not x["fit"]]
    if found["typed"]:
        return None

    def score(x):
        here = side.net(x["network"]) if x["network"] else None
        return (sum(1 for a in addresses if here and a in here), x["tagged"])

    best = sorted(fits, key=score, reverse=True)
    if not best:
        return None
    if score(best[0]) > (0, False) or len(best) == 1:
        return best[0]["name"]
    return None


def _task(x, found, c, user, site, addresses):
    """What the firewall gets: the choices of the administrator, and Stratum's for the
    rest."""
    vlans, nets = _known(c, user["tenant"], site)
    vlan, subnet = x.vlan, x.subnet
    if vlan is None or subnet is None:
        free_vlan, free_net = choose(found, site, vlans, nets, _elsewhere(c, user["tenant"], site))  # fmt: skip
        vlan, subnet = vlan or free_vlan, subnet or free_net
    if vlan == 1 or 1002 <= vlan <= 1005:
        raise HTTPException(422, f"VLAN {vlan} belongs to the switches.")
    if vlan in vlans:
        raise HTTPException(422, f"VLAN {vlan} is already used at this site.")
    if not 24 <= subnet.prefixlen <= 28 or not subnet.is_private:
        raise HTTPException(422, "The quarantine network is a private network from /24 to /28, such as 172.16.213.0/26.")  # fmt: skip
    if clash := next((n for n in nets if n.overlaps(subnet)), None):
        raise HTTPException(422, f"{subnet} overlaps {clash}, which Stratum knows at one of your sites.")  # fmt: skip
    access = x.access
    if access is None:
        place = db.run(c, "SELECT networks FROM sites WHERE tenant=:t AND name=:s", t=user["tenant"], s=site).scalar()  # fmt: skip
        access = [n for n in tenancy.ranges(place or "") if n.prefixlen >= 8][:ACCESS]
    if not access:
        # Nothing is known of the site: the networks behind this firewall itself.
        inside = []
        for y in found["links"]:
            try:
                n = IPv4Network(y["network"], strict=False)
            except ValueError:
                continue
            if not y["wan"] and n.is_private and not n.is_link_local and n.prefixlen >= 16 and not n.overlaps(subnet):  # fmt: skip
                inside.append(n)
        access = sorted(set(inside))[:ACCESS]
    if not access:
        raise HTTPException(422, "Enter the networks you manage this site from under Details: they may reach a client in quarantine.")  # fmt: skip
    hosts = [side.SCREENCONNECT] if x.hosts is None else [h.strip().lower() for h in x.hosts]  # fmt: skip
    if bad := next((h for h in hosts if not HOST.fullmatch(h)), None):
        raise HTTPException(422, f"{bad[:60]} is not a host name. Enter names such as support.example.com or *.screenconnect.com.")  # fmt: skip
    return {
        "vlan": vlan,
        "subnet": str(subnet),
        "link": x.link or suggest(found, addresses),
        "access": sorted({str(n) for n in access}),
        "hosts": hosts,
    }


def _addresses(c, tenant, site):
    """Where the switches of the site are managed."""
    out = []
    for r in db.run(c, "SELECT address,platform FROM devices WHERE tenant=:t AND site=:s", t=tenant, s=site):  # fmt: skip
        if r.platform in platforms.SWITCHES:
            try:
                out.append(ipaddress.IPv4Address(r.address))
            except ValueError:
                continue
    return out


async def plan(user, session, request, x: Ask):
    """Read the firewall and say what Stratum would add. Writes nothing."""
    await asyncio.to_thread(_may, user)
    data = await asyncio.to_thread(_firewall, user, x.device)
    with db.engine.connect() as c:
        if row := _row(c, user["tenant"], data.site):
            raise HTTPException(409, "This site already has a quarantine network." if row["state"] == "ready" else "The last try at this site was interrupted. Take it back first.")  # fmt: skip
    read = {"op": "qnet-read"} | ({"link": x.link} if x.link else {})
    found = await _job(user, session, request, data, x.device, x.sign, read)
    if found["status"] == "error":
        return {"error": found["reason"], "sign": _refused(found), "fingerprint": found.get("fingerprint")}  # fmt: skip
    facts = found["qnet"]
    with db.engine.connect() as c:
        try:
            task = _task(x, facts, c, user, data.site, _addresses(c, user["tenant"], data.site))  # fmt: skip
        except Problem as problem:
            return {"error": str(problem)}
        switches = _switch_rows(c, user, data.site)
    out = {
        "device": x.device,
        "name": data.name,
        "site": data.site,
        "platform": data.platform,
        "typed": facts["typed"],
        "links": [
            {"name": y["name"], "network": y["network"], "why": y["fit"]}
            for y in facts["links"]
            if not y["wan"]
        ][:64],
        "present": facts["present"],
        "switches": len(switches),
        **task,
    }
    if facts["present"]:
        return {**out, "error": f"This firewall already has {side.VLAN}. Remove it first."}  # fmt: skip
    if task["link"] is None:
        return {**out, "choose": True}  # the one thing Stratum cannot know
    try:
        lines = MAKES[data.platform].lines(facts, task)
    except Problem as problem:
        return {**out, "error": str(problem)}
    return {**out, "lines": lines, "approve": setup.digest(lines)}


# ------------------------------------------------------------------ the firewall


def _view(c, user, row):
    if not row:
        return None
    task = json.loads(row["task"])
    now = db.run(c, "SELECT name FROM devices WHERE id=:i AND tenant=:t", i=row["device"], t=user["tenant"]).scalar()  # fmt: skip
    return {
        "site": row["site"],
        "device": row["device"] if now else None,
        "firewall": now or row["name"],
        "platform": row["platform"],
        "state": row["state"],
        "busy": row["lease"] > db.now(),
        "error": row["error"],
        "vlan": row["vlan"],
        "subnet": row["subnet"],
        "gateway": str(side.gateway(task)),
        "link": row["link"],
        "access": task["access"],
        "hosts": task["hosts"],
        "checked": row["checked"],
        "drift": json.loads(row["drift"] or "[]"),
        "created": row["created"],
        "actor": row["actor"],
    }


def _take(user, site, states):
    """The network of a site, for this request alone."""
    with db.engine.begin() as c:
        row = _row(c, user["tenant"], site)
        if not row or (user["scope"] and user["scope"] != site):
            raise HTTPException(404, "This site has no quarantine network.")
        if row["state"] not in states:
            raise HTTPException(409, "The quarantine network is not in a state for this.")  # fmt: skip
        t = db.now()
        if not db.run(c, "UPDATE quarantine_networks SET lease=:l WHERE id=:i AND lease<=:t", l=t + LEASE, i=row["id"], t=t).rowcount:  # fmt: skip
            raise HTTPException(409, "Stratum is working on this quarantine network for somebody. Try again in a minute.")  # fmt: skip
        return dict(row)


def _set(uid, **values):
    values.setdefault("lease", 0)
    names = ",".join(f"{k}=:{k}" for k in values)
    with db.engine.begin() as c:
        db.run(
            c, f"UPDATE quarantine_networks SET {names} WHERE id=:id", id=uid, **values
        )


def _drop(uid, tenant, site, vlan):
    with db.engine.begin() as c:
        db.run(c, "DELETE FROM quarantine_networks WHERE id=:i", i=uid)
        # Quarantine no longer moves clients to a VLAN that leads nowhere.
        db.run(c, "UPDATE quarantine_settings SET vlan=NULL WHERE tenant=:t AND site=:s AND vlan=:v", t=tenant, s=site, v=vlan)  # fmt: skip


def _begin(user, x, data, task):
    uid = secrets.token_hex(12)
    with db.engine.begin() as c:
        old = _row(c, user["tenant"], data.site)
        if old:
            raise HTTPException(409, "This site already has a quarantine network." if old["state"] != "building" else "The last try was interrupted. Take it back first.")  # fmt: skip
        db.run(
            c,
            """INSERT INTO quarantine_networks(id,tenant,site,device,name,platform,vlan,subnet,
            link,task,state,lease,created,actor) VALUES(:id,:t,:s,:d,:n,:p,:v,:net,:l,:task,
            'building',:lease,:now,:a)""",
            id=uid, t=user["tenant"], s=data.site, d=x.device, n=data.name, p=data.platform,
            v=task["vlan"], net=task["subnet"], l=task["link"], task=json.dumps(task),
            lease=db.now() + LEASE, now=db.now(), a=user["name"],
        )  # fmt: skip
    return uid


def _ready(user, uid, data, task):
    with db.engine.begin() as c:
        db.run(c, "UPDATE quarantine_networks SET state='ready',lease=0,error='',checked=:t WHERE id=:i", i=uid, t=db.now())  # fmt: skip
        db.run(
            c,
            """INSERT INTO quarantine_settings(tenant,site,vlan,actor,updated)
            VALUES(:t,:s,:v,:a,:u) ON CONFLICT(tenant,site)
            DO UPDATE SET vlan=:v,actor=:a,updated=:u""",
            t=user["tenant"], s=data.site, v=task["vlan"], a=user["name"], u=db.now(),
        )  # fmt: skip
        detail = {"changes": {"before": "", "after": f"VLAN {task['vlan']}, {task['subnet']} on {task['link']}"}}  # fmt: skip
        tenancy.log(c, user["name"], "Quarantine network set up", data.name, user["tenant"], data.site, detail)  # fmt: skip


async def create(user, session, request, x: Ask):
    """Add the network that was reviewed to the firewall."""
    await asyncio.to_thread(_may, user)
    if not x.approve or x.link is None or x.vlan is None or x.subnet is None:
        raise HTTPException(422, "Review the quarantine network first.")
    data = await asyncio.to_thread(_firewall, user, x.device)
    with db.engine.connect() as c:
        # The same checks as the review, against what the site has now.
        facts = {"links": [], "routes": [], "vlans": [], "typed": True}
        task = _task(x, facts, c, user, data.site, [])
    uid = await asyncio.to_thread(_begin, user, x, data, task)
    found = {"status": "error", "reason": "The request ended before the firewall answered.", "left": True}  # fmt: skip
    try:
        found = await _job(user, session, request, data, x.device, x.sign, {"op": "qnet-apply", **task, "approve": x.approve})  # fmt: skip
    finally:
        if found["status"] != "error":
            await asyncio.to_thread(_ready, user, uid, data, task)
        elif found.get("left"):
            # Something may be on the firewall: the row stays, so it can be taken back.
            await asyncio.to_thread(_set, uid, error=found["reason"][:500])
        else:
            await asyncio.to_thread(_drop, uid, user["tenant"], data.site, -1)
    if found["status"] == "error":
        return {"error": found["reason"], "left": bool(found.get("left")), "sign": _refused(found)}  # fmt: skip
    return await asyncio.to_thread(status, user, data.site)


def _held(c, tenant, site, vlan):
    """Clients that are in the quarantine VLAN now."""
    return db.run(
        c,
        """SELECT COUNT(*) FROM quarantines WHERE tenant=:t AND site=:s AND method='vlan'
        AND state IN ('waiting','applying','active','releasing')""",
        t=tenant, s=site,
    ).scalar()  # fmt: skip


async def remove(user, session, request, x: Site):
    """Take away what Stratum added to the firewall. The switches keep the VLAN, which
    then leads nowhere: the page says how to remove it there."""
    await asyncio.to_thread(_may, user)
    with db.engine.connect() as c:
        row = _row(c, user["tenant"], x.site)
        if row and row["state"] == "ready" and (held := _held(c, user["tenant"], x.site, row["vlan"])):  # fmt: skip
            raise HTTPException(409, f"{held} client{'s are' if held > 1 else ' is'} in quarantine in this VLAN. Release {'them' if held > 1 else 'it'} first.")  # fmt: skip
    row = await asyncio.to_thread(_take, user, x.site, ("ready", "building", "removing"))  # fmt: skip
    await asyncio.to_thread(_set, row["id"], state="removing", lease=db.now() + LEASE)
    found = {"status": "error", "reason": "The request ended before the firewall answered."}  # fmt: skip
    try:
        try:
            data = await asyncio.to_thread(_firewall, user, row["device"])
        except HTTPException as problem:
            if problem.status_code != 404:
                found["reason"] = str(problem.detail)
                raise
            found = {"status": "online"}  # the firewall itself is no longer in Stratum
        else:
            found = await _job(user, session, request, data, row["device"], x.sign, {"op": "qnet-remove", **json.loads(row["task"])})  # fmt: skip
    finally:
        if found["status"] == "error":
            await asyncio.to_thread(_set, row["id"], error=found["reason"][:500])
        else:
            await asyncio.to_thread(_drop, row["id"], user["tenant"], x.site, row["vlan"])  # fmt: skip
    if found["status"] == "error":
        return {"error": found["reason"], "sign": _refused(found)}
    with db.engine.begin() as c:
        tenancy.log(c, user["name"], "Quarantine network removed", row["name"], user["tenant"], x.site)  # fmt: skip
    return await asyncio.to_thread(status, user, x.site)


async def check(user, session, request, x: Site):
    """Look whether the firewall still has every part. Writes nothing."""
    tenancy.require_admin(user)
    row = await asyncio.to_thread(_take, user, x.site, ("ready",))
    drift = None
    try:
        data = await asyncio.to_thread(_firewall, user, row["device"])
        found = await _job(user, session, request, data, row["device"], x.sign, {"op": "qnet-state", **json.loads(row["task"])})  # fmt: skip
        if found["status"] != "error":
            drift = [y["detail"] for y in found["setup"] if y["state"] == "fail"]
    finally:
        if drift is None:
            await asyncio.to_thread(_set, row["id"], lease=0)
        else:
            await asyncio.to_thread(_set, row["id"], checked=db.now(), drift=json.dumps(drift))  # fmt: skip
    if drift is None:
        return {"error": found["reason"], "sign": _refused(found)}
    return await asyncio.to_thread(status, user, x.site)


# ------------------------------------------------------------------ the switches


def _switch_rows(c, user, site):
    out = []
    for r in db.run(
        c,
        """SELECT id,name,site,tenant,platform,parent,latest,address FROM devices
        WHERE tenant=:t AND site=:s ORDER BY name""",
        t=user["tenant"], s=site,
    ).mappings():  # fmt: skip
        if r["platform"] in platforms.SWITCHES:
            out.append(r)
    return out


def _links(latest):
    """{port: what is behind it} for the ports that lead to another switch, a router or
    the firewall. Access points and phones are not part of the way to the firewall."""
    out = {}
    for p in latest.get("ports") or []:
        if isinstance(p, dict) and p.get("uplink") and p.get("port"):
            out[str(p["port"])] = "the uplink"
    for n in latest.get("neighbors") or []:
        if not isinstance(n, dict) or not n.get("port"):
            continue
        roles = {str(r).lower() for r in n.get("capabilities") or []}
        if roles & {"router", "bridge"} and not roles & {"telephone", "station", "access-point"}:  # fmt: skip
            name = str(n.get("remote_name") or n.get("remote_address") or "a network device")[:60]  # fmt: skip
            same = next((k for k in out if impact.same(k, n["port"])), None)
            out[same or str(n["port"])] = name
    return out


def _by_hand(platform, vlan, ports):
    """The commands, or the sentence, for somebody at the switch."""
    if platform in ADDS:
        lines = [f"vlan {vlan}", f" name {side.VLAN}"]
        for port in ports:
            lines += [f"interface {port}", f" switchport trunk allowed vlan add {vlan}"]
        return "\n".join(lines)
    text = f"Create VLAN {vlan} with the name {side.VLAN}."
    if ports:
        text += f" Add it as a tagged VLAN to {', '.join(ports)}. Keep every VLAN these ports carry now."  # fmt: skip
    return text


def _switches(c, user, row):
    """How far each switch of the site is, for the page."""
    kept = json.loads(row["switches"] or "{}")
    out = []
    for r in _switch_rows(c, user, row["site"]):
        try:
            latest = json.loads(r["latest"] or "{}") or {}
        except ValueError:
            latest = {}
        item = kept.get(r["id"]) or {}
        has = row["vlan"] in port_config._vlans({"vlans": latest.get("vlans")})
        able = switch_config._here(r) and "vlans" in switch_config.TOPICS.get(r["platform"], ())  # fmt: skip
        links = _links(latest)
        stage = item.get("stage") or ("hand" if not able else "none")
        hand = item.get("hand") or (sorted(links) if not able else [])
        out.append(
            {
                "id": r["id"],
                "name": r["name"],
                "platform": platforms.REGISTRY[r["platform"]].label or r["platform"],
                "stage": stage,
                "has": has,
                "links": [
                    {
                        "port": p,
                        "to": to,
                        "state": (item.get("ports") or {}).get(p, {}).get("state", ""),
                    }
                    for p, to in sorted(links.items())
                ],
                "note": item.get("note", "")
                or ("" if able else "Stratum does not create VLANs on this switch."),
                "steps": _by_hand(r["platform"], row["vlan"], hand)
                if stage == "hand"
                else "",
            }
        )
    return out


def _seen(rows, row, firewall):
    """Whether a switch reports the firewall as a neighbor: then Stratum knows the port."""
    for r in rows:
        try:
            latest = json.loads(r["latest"] or "{}") or {}
        except ValueError:
            continue
        for n in latest.get("neighbors") or []:
            if isinstance(n, dict) and firewall and (n.get("remote_address") == firewall.address or str(n.get("remote_name") or "").split(".")[0].lower() == firewall.name.lower()):  # fmt: skip
                return True
    return False


def status(user, site):
    """What the page shows for a site."""
    with db.engine.begin() as c:
        if user["scope"] and user["scope"] != site:
            raise HTTPException(404, "Site not found")
        if not db.run(c, "SELECT 1 FROM sites WHERE tenant=:t AND name=:s", t=user["tenant"], s=site).first():  # fmt: skip
            raise HTTPException(404, "Site not found")
        admin = user["role"] == "admin"
        row = _row(c, user["tenant"], site)
        firewalls = []
        for r in db.run(c, "SELECT id,name,platform,address,parent FROM devices WHERE tenant=:t AND site=:s ORDER BY name", t=user["tenant"], s=site):  # fmt: skip
            if getattr(platforms.REGISTRY.get(r.platform), "role", "") != "firewall":
                continue
            own = bool(r.platform == "watchguard" and db.run(c, "SELECT 1 FROM firewall_accounts WHERE device=:d", d=r.id).first())  # fmt: skip
            firewalls.append({"id": r.id, "name": r.name, "platform": r.platform, "able": r.platform in MAKES and not r.parent, "sign": r.platform == "watchguard" and not own})  # fmt: skip
        out = {
            "site": site,
            "why": _why_not(c, user)
            if admin
            else "Only administrators can set up the quarantine network.",
            "firewalls": firewalls,
            "network": _view(c, user, row),
            "name": side.VLAN,
            "switches": [],
            "cable": "",
        }
        if row and row["state"] == "ready":
            out["switches"] = _switches(c, user, row)
            firewall = db.run(c, "SELECT name,address FROM devices WHERE id=:i", i=row["device"]).first()  # fmt: skip
            if out["switches"] and not _seen(_switch_rows(c, user, site), row, firewall):  # fmt: skip
                out["cable"] = f"Stratum cannot see which switch port the firewall is on. That port has to be a trunk that carries VLAN {row['vlan']}."  # fmt: skip
        return out


def ready(c, tenant, site, device):
    """Why a client on this switch cannot move to the quarantine VLAN yet, or "". A site
    whose VLAN was entered by hand has no row, and is not judged here."""
    row = _row(c, tenant, site)
    if not row:
        return ""
    if row["state"] != "ready":
        return "The quarantine network of this site is not ready on its firewall."
    if json.loads(row["drift"] or "[]"):
        return "The quarantine network on the firewall is no longer as Stratum made it. Check it under Security › Quarantine."  # fmt: skip
    item = json.loads(row["switches"] or "{}").get(device) or {}
    if item.get("stage") == "done":
        return ""
    return f"The quarantine VLAN {row['vlan']} is not on this switch yet. Set it up under Security › Quarantine, or shut the port instead."  # fmt: skip


# One switch at a time. Each call of switches() looks at the job that is on its way and
# queues the next one, so a page that was closed can be gone on with.


def _save_switches(uid, kept):
    with db.engine.begin() as c:
        db.run(c, "UPDATE quarantine_networks SET switches=:s WHERE id=:i", s=json.dumps(kept), i=uid)  # fmt: skip


def _job_of(c, device, port, jid):
    """The job that was queued, when it has ended: its row. None while it runs."""
    port_config._expire(c, device)
    job = db.run(c, "SELECT * FROM port_jobs WHERE id=:i AND device=:d AND port=:p", i=jid, d=device, p=port).mappings().first()  # fmt: skip
    if not job:
        return {"code": "lost", "result": None}
    return job if job["state"] in ("done", "failed") else None


def _fail(item, note, stage="failed"):
    item.update(stage=stage, note=note[:300])
    item.pop("job", None)


def _advance(c, user, row, device, item):
    """One step for one switch. True when it has to be looked at again later."""
    vlan = row["vlan"]
    stage = item["stage"]
    if stage == "todo":
        switch_config._read(c, user, switch_config._switch(c, user, device["id"]))
        item.update(stage="reading", job=port_config._latest(c, device["id"], port_config.SWITCH)["id"])  # fmt: skip
        return True
    if stage in ("reading", "vlan"):
        job = _job_of(c, device["id"], port_config.SWITCH, item["job"])
        if job is None:
            return True
        view = switch_config._view(c, user, device)
        if job["code"] not in ("read", "applied", "unchanged") or not view["state"]:
            _fail(item, (view["job"] or {}).get("message") or "The switch did not answer.")  # fmt: skip
            return False
        if any(v["id"] == vlan for v in view["state"]["vlans"]):
            item.update(stage="ports", ports={p: {"state": "todo"} for p in _links(port_config._latest_of(device))})  # fmt: skip
            item.pop("job", None)
            return True
        if stage == "vlan":
            _fail(item, "The switch did not keep the new VLAN.")
            return False
        change = switch_config.Change(topic="vlans", values={"id": vlan, "name": side.VLAN})  # fmt: skip
        plan = switch_config.change_in(c, user, device["id"], change)["plan"]
        if plan["needs_confirm"]:
            _fail(item, "Creating the VLAN needs a closer look on this switch: " + " ".join(plan["warnings"])[:200], "hand")  # fmt: skip
            return False
        change.approve = plan["digest"]
        switch_config.change_in(c, user, device["id"], change)
        item.update(stage="vlan", job=port_config._latest(c, device["id"], port_config.SWITCH)["id"])  # fmt: skip
        return True
    if stage == "ports":
        return _ports(c, user, row, device, item)
    return False


def _ports(c, user, row, device, item):
    """The links of a switch, one at a time: read, then add the VLAN where it is missing
    and the switch protects the change itself."""
    vlan, hand = row["vlan"], item.setdefault("hand", [])
    for port, p in item["ports"].items():
        if p["state"] in ("done", "hand"):
            continue
        if p["state"] == "todo":
            try:
                port_config._port(device, port, False)
                if not drivers.port_name(device["platform"], port):
                    raise HTTPException(409, "Stratum cannot configure this port.")
                jid = port_config._queue(c, user, device, port, "read", {})
            except HTTPException as problem:
                if problem.status_code == 409 and "on its way" in str(problem.detail):
                    return True
                p.update(state="hand")
                hand.append(port)
                continue
            p.update(state="reading", job=jid)
            return True
        job = _job_of(c, device["id"], port, p["job"])
        if job is None:
            return True
        config = json.loads(job["result"]) if job["result"] else None
        if p["state"] == "adding":
            carried = config and config.get("allowed_vlans") and vlan in drivers.vlan_members(config["allowed_vlans"])  # fmt: skip
            if job["code"] == "applied" and carried and set(p["before"]) <= drivers.vlan_members(config["allowed_vlans"]):  # fmt: skip
                p.update(state="done")
                p.pop("before", None)
                continue
            words = port_config._job(device["platform"], job)["message"]
            _fail(item, f"{port}: {words} Stratum stopped here and changed nothing else.")  # fmt: skip
            return False
        if job["code"] != "read" or not config:
            p.update(state="hand")
            hand.append(port)
            continue
        if config["mode"] != "trunk":
            # An access port towards the firewall or a switch would have to become a
            # trunk, which is a change and not an addition.
            p.update(state="hand", why="not a trunk")
            hand.append(port)
            continue
        if config["allowed_vlans"] in (None, "all") or vlan in drivers.vlan_members(config["allowed_vlans"]):  # fmt: skip
            p.update(state="done")
            continue
        before = drivers.vlan_members(config["allowed_vlans"])
        wanted = drivers.vlan_text(before | {vlan})
        change = port_config.Change(port=port, revision=job["id"], settings=port_config.Settings(allowed_vlans=wanted))  # fmt: skip
        try:
            plan = port_config._change(c, user, device["id"], change)["plan"]
        except HTTPException:
            p.update(state="hand")
            hand.append(port)
            continue
        one = [x for x in plan["lines"] if "allowed" in x]
        # Only where the switch itself puts the old list back if Stratum loses it, and
        # only when the list is the one thing that changes.
        held = port_config.undo_mode(device["platform"], ["allowed_vlans"], True) == "must"  # fmt: skip
        if device["platform"] not in ADDS or config.get("channel") is not None or not held or len(plan["changes"]) != 1 or len(one) != 1:  # fmt: skip
            p.update(state="hand")
            hand.append(port)
            continue
        found, latest = port_config._port(device, port, True)
        after = port_config.plan(device["platform"], port, found, config, change.settings, vlans=port_config._vlans(latest), save=False, revision=job["id"])["after"]  # fmt: skip
        port_config._send(c, user, device, port, {"before": config, "after": after, "save": False, "undo": "must"}, ["allowed_vlans"])  # fmt: skip
        p.update(state="adding", job=port_config._latest(c, device["id"], port)["id"], before=sorted(before))  # fmt: skip
        return True
    item["stage"] = "hand" if hand else "done"
    if hand:
        item["note"] = (
            "Stratum did not change these links. Add the VLAN there yourself:"
        )
    return False


def switches(user, x: Switches):
    """Start on switches, or go on. The page asks again while "working" is true."""
    _may(user)
    row = _take(user, x.site, ("ready",))
    kept = json.loads(row["switches"] or "{}")
    try:
        with db.engine.begin() as c:
            devices = {r["id"]: r for r in _switch_rows(c, user, x.site)}
            for uid in x.start or []:
                r = devices.get(uid)
                if r and (kept.get(uid) or {}).get("stage") not in ("reading", "vlan", "ports"):  # fmt: skip
                    able = switch_config._here(r) and "vlans" in switch_config.TOPICS.get(r["platform"], ())  # fmt: skip
                    kept[uid] = {"stage": "todo"} if able else {"stage": "hand", "note": "Stratum does not create VLANs on this switch."}  # fmt: skip
            if x.start:
                tenancy.log(c, user["name"], "Quarantine VLAN on switches started", x.site, user["tenant"], x.site, {"switches": len(x.start)})  # fmt: skip
        working = False
        for uid, item in kept.items():
            if item["stage"] not in ("todo", "reading", "vlan", "ports"):
                continue
            if uid not in devices:
                _fail(item, "This switch is no longer in Stratum.")
                continue
            try:
                with db.engine.begin() as c:
                    working = _advance(c, user, row, devices[uid], item)
            except HTTPException as problem:
                if problem.status_code == 409 and "on its way" in str(problem.detail):
                    working = True  # another request is at this switch: wait for it
                else:
                    _fail(item, str(problem.detail))
            if working or item["stage"] == "failed":
                break  # one switch at a time, and none after one that failed
    finally:
        with db.engine.begin() as c:
            db.run(c, "UPDATE quarantine_networks SET switches=:s,lease=0 WHERE id=:i", s=json.dumps(kept), i=row["id"])  # fmt: skip
    return {**status(user, x.site), "working": working}
