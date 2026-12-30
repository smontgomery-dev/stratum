"""A site-to-site VPN between two firewalls with one button (Network › VPN tunnels).

The administrator picks two firewalls. Stratum reads both, shows what it would add to each,
and builds an IPsec tunnel with a key of its own making. When one end fails, the end that is
done is taken back, so there is never half a tunnel without a word about it.

site_vpn_fortigate.py and site_vpn_paloalto.py do the work at the firewalls, as jobs of
connection_checks.py. The far end can also be any other make: then Stratum builds its own
end and shows the values for the other.

A tunnel is a row of site_vpns. The page asks for one step after the other (step()): each is
one job at one firewall, and the row says how far it is. So a page that was closed leaves a
row that somebody can go on with or remove. The stages of an end:

  todo      nothing of the tunnel is there
  busy      a job writes, or one ended without a word: something may be there
  commit    a Palo Alto firewall commits the new end ("job")
  done      this end is there
  leaving   a Palo Alto firewall commits the removal ("job")

A key stored for a firewall often may only read. Then the step ends with "need", and the page
asks for an administrator's sign-in, which is used for that job and never stored.
"""

import asyncio
import json
import re
import secrets
import string
from ipaddress import IPv4Address, IPv4Network
from types import SimpleNamespace
from typing import Annotated, Literal

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field, SecretStr, model_validator

import approvals
import connection_checks
import db
import drivers
import fortigate_setup as setup
import meraki
import platforms
import port_config
import site_vpn_fortigate
import site_vpn_meraki
import site_vpn_opnsense
import site_vpn_paloalto
import site_vpn_shells as shells
import site_vpn_side as ends
import site_vpn_sophos
import site_vpn_watchguard
import tenancy
from fortigate_setup import Problem

# Each has lines(), run(), ROUTED (it can send everything into the tunnel by routes) and SIGN
# (Stratum stores nothing that may change it, so an administrator signs in for each job).
MAKES = {
    "fortigate": site_vpn_fortigate,
    "panos": site_vpn_paloalto,
    "asa": shells.Asa,
    "srx": shells.Srx,
    "mikrotik": shells.MikroTik,
    "watchguard": site_vpn_watchguard,
    "opnsense": site_vpn_opnsense.End,
    "sophos": site_vpn_sophos.End,
    meraki.MX: site_vpn_meraki.End,
}
PARTS = {"tunnel", "routes", "nat", "policy", "commit", "limit"}
SIGN_IN = "Sign in as an administrator of this firewall. Stratum has no sign-in that may change it."
BOTH_MERAKI = "Two Meraki MX connect with Meraki's own Auto VPN, in the Meraki dashboard. Stratum builds a tunnel from an MX to a firewall of another make."
LEASE = 100  # longer than any job
NETWORKS, PAIRS, PORTS = 10, 32, 12
OLD = "The Stratum Relay of this site is too old for this. It updates itself; try again later."
RIGHTS = {
    "fortigate": """config system accprofile
    edit "stratum"
        set vpngrp read-write
        set fwgrp read-write
        set netgrp custom
        config netgrp-permission
            set cfg read
            set route-cfg read-write
        end
    next
end""",
    "panos": """1. Device › Admin Roles: open the role of the API key's administrator.
2. On the tab XML API, enable Configuration, Operational Requests and Commit.
3. On the tab Web UI, leave Network, Policies › Security and Commit enabled.
4. Commit.""",
}


class Model(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Sign(Model):
    username: str = Field(min_length=1, max_length=100)
    password: SecretStr = Field(min_length=1, max_length=256)
    # Over SSH: the enable password of an ASA, the key of the firewall as it was compared
    # by the administrator, and the port when it is not 22.
    enable: SecretStr = Field(default=SecretStr(""), max_length=128)
    pin: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    port: int | None = Field(default=None, ge=1, le=65535)


class Read(Model):
    device: str = Field(min_length=1, max_length=80)
    sign: Sign | None = None


class Side(Read):
    link: str = Field(min_length=1, max_length=64)
    # The address the other end reaches it at. Behind NAT not the one on the interface.
    public: IPv4Address
    networks: list[IPv4Network] = Field(min_length=1, max_length=NETWORKS)
    approve: str = Field(default="", pattern=r"^([0-9a-f]{64})?$")


class Other(Model):
    """The far end, set up by hand."""

    name: str = Field(min_length=1, max_length=60)
    public: IPv4Address
    networks: list[IPv4Network] = Field(min_length=1, max_length=NETWORKS)


class Advanced(Model):
    """What the Advanced button of the dialog offers. Left out, Stratum chooses."""

    # Which network of the first site reaches which of the second. Left out: each every.
    pairs: list[tuple[IPv4Network, IPv4Network]] | None = Field(default=None, min_length=1, max_length=PAIRS)  # fmt: skip
    dh: Literal[14, 20] | None = None
    # Hours until the keys are renewed: IKE, then IPsec.
    life: tuple[int, int] | None = None
    # AES key bits and SHA-2 bits of both phases. Left out: 256 and 256.
    cipher: Literal[128, 256] | None = None
    hash: Literal[256, 384, 512] | None = None
    # A key of the administrator's own. Letters and digits only: it goes into commands.
    key: SecretStr | None = None
    # The only ports that pass, either way: "tcp/443", "udp/5060-5061". Left out: all.
    ports: list[Annotated[str, Field(pattern=r"^(tcp|udp)/[1-9]\d{0,4}(-[1-9]\d{0,4})?$")]] | None = Field(default=None, min_length=1, max_length=PORTS)  # fmt: skip

    @model_validator(mode="after")
    def fits(self):
        if self.life and not (1 <= self.life[1] <= self.life[0] <= 24):
            raise ValueError("The keys are renewed after 1 to 24 hours, the IPsec keys not later than the IKE keys.")  # fmt: skip
        for port in self.ports or []:
            low, _, high = port[4:].partition("-")
            if not int(low) <= int(high or low) <= 65535:
                raise ValueError("A port is a number from 1 to 65535, and a range goes from the lower to the higher.")  # fmt: skip
        if self.key and not re.fullmatch(r"[A-Za-z0-9]{20,64}", self.key.get_secret_value()):  # fmt: skip
            raise ValueError("A key of your own has 20 to 64 letters and digits, nothing else.")  # fmt: skip
        return self


class Plan(Model):
    sides: list[Side] = Field(min_length=1, max_length=2)
    other: Other | None = None
    advanced: Advanced | None = None
    name: str = Field(default="", pattern=r"^(st-[a-z0-9-]{1,12})?$")


class Step(Model):
    sign: Sign | None = None


class Test(Model):
    """The sign-ins the page still has, by firewall."""

    signs: dict[str, Sign] = Field(default_factory=dict, max_length=2)


# ------------------------------------------------------------------ who, and which


def _why_not(c, user):
    if not port_config.enabled(c):
        return "Device changes are turned off in Settings › Device writes."
    if approvals.required(c, user["tenant"]):
        return (
            "Your organization wants a second administrator to approve changes to devices, "
            "which this change cannot ask for yet."
        )
    return ""


def _may(user):
    tenancy.require_admin(user)
    with db.engine.connect() as c:
        if why := _why_not(c, user):
            raise HTTPException(409, why)


def _firewall(user, uid):
    """An enrolled firewall that Stratum can build an end on, with its stored sign-in."""
    if mx := site_vpn_meraki.enrolled(user, uid):
        return mx  # behind the Meraki dashboard, with the key of its organization
    data = connection_checks.enrolled(user, uid)
    if data.platform not in MAKES:
        raise HTTPException(409, "Stratum cannot build a tunnel on this make yet.")
    if MAKES[data.platform].SIGN:
        return data
    if not drivers.api_login(data.username, data.password.get_secret_value())[0]:
        raise HTTPException(409, "This firewall was added without an API key, so Stratum cannot change it. Add a key under Edit on its page.")  # fmt: skip
    return data


def _firewalls(c, user):
    out = []
    for r in db.run(
        c,
        """SELECT id,name,site,platform,secret,parent FROM devices WHERE tenant=:tenant
        AND (:scope='' OR site=:scope) ORDER BY site,name""",
        **tenancy.scope(user),
    ):
        role = getattr(platforms.REGISTRY.get(r.platform), "role", "")
        if role != "firewall" and r.platform != "meraki-mx":
            continue
        item = {"id": r.id, "name": r.name, "site": r.site, "platform": r.platform}
        why = ""
        if r.platform == meraki.MX and r.parent:
            item["key"] = True  # an API key is all its sign-in
        elif r.platform not in MAKES or r.parent or r.platform == meraki.MX:
            why = "hand"
        elif MAKES[r.platform].SIGN:
            item |= {"sign": True, "enable": r.platform == "asa"}
        elif not drivers.api_login(*json.loads(db.vault().decrypt(r.secret.encode())))[0]:  # fmt: skip
            why = "key"
        out.append({**item, "why": why})
    return out


def listing(user):
    """The tunnels Stratum built, and the firewalls that can get one."""
    with db.engine.connect() as c:
        admin = user["role"] == "admin"
        why = _why_not(c, user) if admin else "Only administrators can build a tunnel."
        rows = db.run(c, "SELECT * FROM site_vpns WHERE tenant=:t ORDER BY name", t=user["tenant"]).mappings().all()  # fmt: skip
        return {
            "why": why,
            "firewalls": _firewalls(c, user) if admin else [],
            "vpns": [v for r in rows if (v := _view(c, user, r))],
        }


def _settings(task):
    """What was chosen for a tunnel, for the page: the first firewall's network first."""
    every = task["pairs"] == [[str(ends.EVERY)] * 2] or len(task["pairs"]) == len(task["local"]) * len(task["remote"])  # fmt: skip
    return {"dh": task["dh"], "life": list(ends.life(task)), "cipher": ends.suite(task)[0], "hash": ends.suite(task)[1], "pairs": None if every else task["pairs"]}  # fmt: skip


def _held(sides):
    """The ports of a tunnel as they were entered, from the end that holds them."""
    found = next((p for s in sides if (p := s["task"].get("ports"))), None)
    return found and [
        f"{kind}/{port}" for kind in ("tcp", "udp") for port in found[kind]
    ]


def _view(c, user, row):
    """A tunnel as the page shows it, or None when the user may not see all of it."""
    sides = []
    for s in json.loads(row["sides"]):
        now = db.run(c, "SELECT name,site FROM devices WHERE id=:i AND tenant=:t", i=s["device"], t=user["tenant"]).first()  # fmt: skip
        site = now.site if now else s["site"]
        if user["scope"] and site != user["scope"]:
            return None
        names = {row["name"], f"tunnel.{s['unit']}" if s.get("unit") else row["name"]}
        live = [
            t
            for t in db.run(
                c,
                "SELECT name,status,since FROM firewall_tunnels WHERE device=:d",
                d=s["device"],
            )
            if t.name in names
        ]
        sides.append(
            {
                "device": s["device"] if now else None,
                "name": now.name if now else s["name"],
                "site": site,
                "platform": s["platform"],
                "stage": s["stage"],
                "public": s["task"]["public"],
                "networks": s["task"]["local"],
                "tunnels": sorted(names),
                "status": live[0].status if live else None,
                "since": live[0].since if live else None,
            }
        )
    return {
        "id": row["id"],
        "name": row["name"],
        "state": row["state"],
        "error": row["error"],
        "busy": row["lease"] > db.now(),
        "created": row["created"],
        "actor": row["actor"],
        "sides": sides,
        "other": json.loads(row["other"]) if row["other"] else None,
        **_settings(json.loads(row["sides"])[0]["task"]),
        "ports": _held(json.loads(row["sides"])),
    }


# ------------------------------------------------------------------ one job


async def _job(user, session, request, data, device, sign, task):
    """The answer of a firewall. An error has "reason", and "left" when something may be
    on it."""
    task = {**task, "make": data.platform}
    if MAKES[data.platform].SIGN and not sign:
        return {"status": "error", "reason": SIGN_IN, "left": False}
    # An OPNsense has an API key and a secret, which are both long.
    if sign:
        task["sign"] = [sign.username, sign.password.get_secret_value()]
        task |= {"pin": sign.pin, "port": sign.port, "enable": sign.enable.get_secret_value()}  # fmt: skip
    if (
        data.platform == meraki.MX
    ):  # the dashboard is asked from here, not from the site
        return await site_vpn_meraki.run(data.place, data.key, task)
    found = await connection_checks.run_check(
        user, session, SimpleNamespace(**vars(data)), request, device=device, task=task
    )
    if found.get("status") == "error":
        if MAKES[data.platform].SIGN and found.get("fingerprint") and "certificate" in found.get("reason", ""):  # fmt: skip
            # No sign-in was sent. The page shows the certificate to compare.
            found["reason"] = "Compare the certificate of the firewall. The sign-in was not sent."  # fmt: skip
        return found
    lines = found.get("setup")
    if (
        lines is None
        or any(x["part"] not in PARTS for x in lines)
        or (task["op"] == "vpn-read" and not found.get("vpn"))
    ):  # from before Stratum knew these jobs: it read something else, and wrote nothing
        return {"status": "error", "reason": OLD, "left": False}
    return found


def _refused(found):
    """Whether another sign-in would help."""
    why = found.get("reason") or ""
    return any(x in why for x in ("may not", "needs Read/Write", "refuses the sign-in", "refuses this user name", "Sign in as an administrator", "enable password", "Compare the ", "refuses this API key", "may only read", "rejected the API key"))  # fmt: skip


def _asks(found, platform):
    """What the page needs to ask for another sign-in."""
    out = {"rights": RIGHTS[platform]} if platform in RIGHTS else {}
    if found.get("fingerprint") and "Compare the " in (found.get("reason") or ""):
        out["fingerprint"] = found["fingerprint"]
    return out


async def _facts(user, session, request, x):
    data = await asyncio.to_thread(_firewall, user, x.device)
    found = await _job(user, session, request, data, x.device, x.sign, {"op": "vpn-read"})  # fmt: skip
    if found["status"] == "error":
        more = {"sign": True, **_asks(found, data.platform)} if _refused(found) else {}
        return data, {"error": found["reason"], **more}
    return data, found["vpn"]


def _proposal(found):
    """The internet interface and the networks that are most likely meant."""
    links = [x for x in found["links"] if x["wan"]] or found["links"]
    options = {}
    for x in found["links"]:
        if not x["wan"]:
            options[x["network"]] = {"network": x["network"], "at": x["name"], "ticked": True}  # fmt: skip
    inner = {x["name"] for x in found["links"] if not x["wan"]}
    for r in found["routes"]:
        far = r["link"] in inner  # not behind the internet or another tunnel
        options.setdefault(r["to"], {"network": r["to"], "at": r["link"], "ticked": far})  # fmt: skip
    out = []
    for text, x in options.items():
        network = IPv4Network(text)
        if network.is_private and not network.is_loopback and not network.is_link_local and 8 <= network.prefixlen <= 30:  # fmt: skip
            out.append(x)
    out.sort(key=lambda x: (not x["ticked"], IPv4Network(x["network"])))
    ticked = 0
    for x in out:
        ticked += x["ticked"]
        x["ticked"] = x["ticked"] and ticked <= NETWORKS
    return {
        "links": [
            {**{k: x[k] for k in ("name", "address", "moves")}, "open": not x["address"] or IPv4Address(x["address"]).is_global}
            for x in links
        ],
        "networks": out[:60],
    }  # fmt: skip


async def read(user, session, request, x: Read):
    """What a firewall has, for the choice of its addresses."""
    await asyncio.to_thread(_may, user)
    data, found = await _facts(user, session, request, x)
    if "error" in found:
        return found
    # A make whose interfaces Stratum cannot read: the administrator types them.
    return {**_proposal(found), "typed": bool(getattr(MAKES[data.platform], "TYPED", False))}  # fmt: skip


# ------------------------------------------------------------------ the plan


def _slug(text):
    return re.sub(r"[^a-z0-9]", "", str(text).lower())[:3] or "x"


def _overlap(ours, theirs):
    for a in ours:
        for b in theirs:
            if a.overlaps(b):
                raise HTTPException(422, f"{a} and {b} are on different sites and overlap. A tunnel needs different addresses at both sites.")  # fmt: skip


def _ports(adv):
    """{"tcp": [...], "udp": [...]} as a firewall gets them, or None."""
    if not adv.ports:
        return None
    by = lambda kind: sorted({p[4:] for p in adv.ports if p.startswith(kind)}, key=lambda p: int(p.partition("-")[0]))  # fmt: skip
    return {"tcp": by("tcp"), "udp": by("udp")}


def _tasks(x: Plan, name, routed, strong=True, holds=()):
    """What each end gets, from the two choices alone. ``routed``: both ends can send
    everything into the tunnel by routes."""
    if len(x.sides) + bool(x.other) != 2:
        raise HTTPException(422, "Choose two firewalls.")
    both = [*x.sides, *([x.other] if x.other else [])]
    if len(x.sides) == 2 and x.sides[0].device == x.sides[1].device:
        raise HTTPException(422, "Choose two different firewalls.")
    nets = []
    for side in both:
        if any(n.prefixlen < 8 or n.is_loopback or n.is_multicast for n in side.networks):  # fmt: skip
            raise HTTPException(422, "A network of a site must be at least a /8 of its own, such as 192.168.10.0/24.")  # fmt: skip
        own = sorted(set(side.networks))
        nets.append([n for n in own if not any(n != m and n.subnet_of(m) for m in own)])
    if both[0].public == both[1].public:
        raise HTTPException(422, "Both firewalls have the same internet address. A tunnel needs two.")  # fmt: skip
    _overlap(*nets)
    for near, far in ((0, 1), (1, 0)):
        if any(both[far].public in n for n in nets[far]):
            raise HTTPException(422, f"The internet address {both[far].public} lies in a network behind the same firewall, so the tunnel would run through itself. Leave that network out.")  # fmt: skip
        if any(both[far].public in n for n in nets[near]):
            raise HTTPException(422, f"The address {both[far].public} of the other firewall lies in a network of this site. Leave that network out.")  # fmt: skip
    adv = x.advanced or Advanced()
    chosen = _chosen(adv, nets)
    pairs = [[str(ends.EVERY)] * 2]
    if chosen:  # only these, so nothing is sent into the tunnel by routes alone
        pairs = chosen
    elif not routed:  # the other end wants one selector for each pair of networks
        pairs = [[str(a), str(b)] for a in nets[0] for b in nets[1]]
        if len(pairs) > PAIRS:
            raise HTTPException(422, f"These are {len(pairs)} pairs of networks, and {PAIRS} are the most. Join some networks into larger ones.")  # fmt: skip
    return [
        {
            "name": name,
            "link": side.link,
            "public": str(side.public),
            "peer": str(both[1 - n].public),
            "local": [str(a) for a in nets[n]],
            "remote": [str(a) for a in nets[1 - n]],
            # Each end has its own network first.
            "pairs": pairs if n == 0 else [p[::-1] for p in pairs],
            "dh": adv.dh or (14 if x.other or not strong else 20),
            "life": list(adv.life or (8, 1)),
            "cipher": adv.cipher or 256,
            "hash": adv.hash or 256,
            # Only for a make that can hold them. The other end lets everything through.
            "ports": _ports(adv) if n < len(holds) and holds[n] else None,
            "approve": side.approve,
        }
        for n, side in enumerate(x.sides)
    ]


def _chosen(adv, nets):
    """The pairs of networks an administrator chose, or None when it is each with every."""
    if not adv.pairs:
        return None
    pairs = sorted(set(adv.pairs))
    if any(a not in nets[0] or b not in nets[1] for a, b in pairs):
        raise HTTPException(422, "Choose which network reaches which among the networks of the two sites.")  # fmt: skip
    for n in (0, 1):
        if alone := sorted(set(nets[n]) - {p[n] for p in pairs}):
            raise HTTPException(422, f"{alone[0]} reaches no network of the other site. Give it one, or leave it out of the tunnel.")  # fmt: skip
    if len(pairs) == len(nets[0]) * len(nets[1]):
        return None
    return [[str(a), str(b)] for a, b in pairs]


def _advanced(x, tasks, names=()):
    """What was chosen under Advanced, in sentences for the review."""
    adv, out, t = x.advanced or Advanced(), [], tasks[0]
    if adv.ports:
        held = [n for n, task in zip(names, tasks, strict=False) if task["ports"]]
        said = ends.traffic({"ports": _ports(adv)}).removeprefix("only ")
        out.append(f"Only {said} pass, whichever site opens the connection. Nothing else does, not even ping. {' and '.join(held)} {'hold the ports in their rules' if len(held) > 1 else 'holds the ports in its rules'}.")  # fmt: skip
    if t["pairs"] != [[str(ends.EVERY)] * 2] and len(t["pairs"]) < len(t["local"]) * len(t["remote"]):  # fmt: skip
        out.append("Only these networks reach each other: " + "; ".join(f"{a} and {b}" for a, b in t["pairs"]) + ". The tunnel carries nothing else, whatever the rules on the firewalls allow.")  # fmt: skip
    if adv.dh:
        out.append(f"Key exchange with Diffie-Hellman group {adv.dh}.")
    if (adv.cipher or 256, adv.hash or 256) != (256, 256):
        out.append(f"Encryption with AES-{adv.cipher or 256} and SHA-{adv.hash or 256} in both phases, on both firewalls.")  # fmt: skip
    if adv.life and tuple(adv.life) != (8, 1):
        hours = lambda n: "every hour" if n == 1 else f"every {n} hours"
        out.append(f"The IKE keys are renewed {hours(adv.life[0])}, the IPsec keys {hours(adv.life[1])}.")  # fmt: skip
    if adv.key:
        out.append("With the pre-shared key you entered. Stratum keeps it only until the tunnel is built.")  # fmt: skip
    return out


def _warnings(x, found):
    out = []
    for side, (data, facts) in zip(x.sides, found, strict=True):
        link = next((f for f in facts["links"] if f["name"] == side.link), None)
        if not link or not link["address"]:
            continue
        who = data.name
        if str(side.public) != link["address"]:
            out.append(f"{who} is behind another router ({link['address']} inside, {side.public} outside). That router must send UDP 500 and 4500 to {link['address']}.")  # fmt: skip
        elif not side.public.is_global:
            out.append(f"{side.public} of {who} is not an internet address. The other firewall must be able to reach it.")  # fmt: skip
        if link["moves"]:
            out.append(f"{who} gets its internet address from the provider. If it changes, the tunnel stops until you build it again.")  # fmt: skip
    return out


async def plan(user, session, request, x: Plan):
    """Read both firewalls and say what Stratum would add to each. Writes nothing."""
    await asyncio.to_thread(_may, user)
    datas = [await asyncio.to_thread(_named, user, s.device) for s in x.sides]
    places = [d.site for d in datas] + ([x.other.name] if x.other else [])
    name = x.name or f"st-{_slug(places[0])}-{_slug(places[-1])}-{secrets.token_hex(2)}"
    tasks = _tasks(x, name, *_routed(x, datas))
    out, found, good = [], [], True
    for side, task, named in zip(x.sides, tasks, datas, strict=True):
        data, facts = await _facts(user, session, request, side)
        data.name = named.name
        item = {"device": side.device, "name": data.name, "platform": data.platform}
        if "error" in facts:
            good = False
            out.append({**item, **facts})
            continue
        found.append((data, facts))
        try:
            lines = MAKES[data.platform].lines(facts, task)
        except Problem as problem:
            good = False
            out.append({**item, "error": str(problem)})
            continue
        out.append({**item, "lines": lines, "approve": setup.digest(lines)})
    return {"name": name, "sides": out, "warnings": _warnings(x, found) if good else [], "advanced": _advanced(x, tasks, [d.name for d in datas]), "ready": good}  # fmt: skip


def _routed(x, datas):
    """(routes into the tunnel on both ends, Diffie-Hellman group 20 on both ends)."""
    makes = [MAKES[d.platform] for d in datas]
    if len(datas) == 2 and all(d.platform == meraki.MX for d in datas):
        raise HTTPException(422, BOTH_MERAKI)
    adv = x.advanced or Advanced()
    if adv.dh and any(adv.dh not in getattr(m, "DH", (14, 20)) for m in makes):
        raise HTTPException(422, f"One of these firewalls does not offer Diffie-Hellman group {adv.dh} here. Leave the group to Stratum.")  # fmt: skip
    # Sophos and Meraki give all networks of a site to all of the other. One such end is
    # held by the other end's selectors; two cannot keep a pair apart.
    if adv.pairs and len(datas) == 2 and all(getattr(m, "MESH", False) for m in makes):
        raise HTTPException(422, "These two makes connect every network of one site with every network of the other, so Stratum cannot keep single pairs apart between them. Leave networks out of the tunnel instead.")  # fmt: skip
    for data, make in zip(datas, makes, strict=False):
        for chosen, offered, word in ((adv.cipher, getattr(make, "CIPHERS", (128, 256)), "AES"), (adv.hash, getattr(make, "HASHES", (256, 384, 512)), "SHA")):  # fmt: skip
            if chosen and chosen not in offered:
                raise HTTPException(422, f"Stratum builds {getattr(data, 'name', None) or 'one of these firewalls'} with {' or '.join(f'{word}-{n}' for n in offered)}, not with {word}-{chosen}. Choose one that both firewalls have.")  # fmt: skip
    holds = [bool(adv.ports) and bool(getattr(m, "PORTS", False)) for m in makes]
    if adv.ports and not any(holds):
        raise HTTPException(422, "Stratum can hold single ports on FortiGate, Palo Alto, Sophos and Juniper SRX firewalls. Neither of these two is one, so leave the ports open here and narrow them on the firewalls yourself.")  # fmt: skip
    return not x.other and all(m.ROUTED for m in makes), all(20 in getattr(m, "DH", (14, 20)) for m in makes), holds  # fmt: skip


def _named(user, uid):
    data = _firewall(user, uid)
    with db.engine.connect() as c:
        data.name = db.run(c, "SELECT name FROM devices WHERE id=:i", i=uid).scalar()
    return data


# ------------------------------------------------------------------ building


def _psk():
    return "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(40))  # fmt: skip


def create(user, x: Plan):
    """Note the tunnel as reviewed. step() builds it."""
    _may(user)
    if not x.name or not all(s.approve for s in x.sides):
        raise HTTPException(422, "Review the tunnel first.")
    datas = [_named(user, s.device) for s in x.sides]
    tasks, sides, key = _tasks(x, x.name, *_routed(x, datas)), [], _psk()
    if x.advanced and x.advanced.key:
        key = x.advanced.key.get_secret_value()
    for side, task, data in zip(x.sides, tasks, datas, strict=True):
        sides.append({"device": side.device, "name": data.name, "site": data.site, "platform": data.platform, "task": task, "stage": "todo"})  # fmt: skip
    first = sides[0]["site"]
    sides.sort(key=lambda s: s["platform"] == "panos")  # its commit takes minutes
    other = x.other and {
        "name": x.other.name.strip(),
        "public": str(x.other.public),
        "networks": tasks[0]["remote"],
    }
    uid = secrets.token_hex(12)
    with db.engine.begin() as c:
        if db.run(c, "SELECT 1 FROM site_vpns WHERE tenant=:t AND name=:n", t=user["tenant"], n=x.name).first():  # fmt: skip
            raise HTTPException(409, "This tunnel is being built already.")
        db.run(
            c,
            """INSERT INTO site_vpns(id,tenant,site,name,state,sides,other,secret,created,actor)
            VALUES(:id,:t,:s,:n,'building',:sides,:other,:key,:now,:a)""",
            id=uid,
            t=user["tenant"],
            s=first,
            n=x.name,
            sides=json.dumps(sides),
            other=json.dumps(other) if other else None,
            key=db.vault().encrypt(key.encode()).decode(),
            now=db.now(),
            a=user["name"],
        )
        _log(c, user, "Site-to-site VPN started", x.name, sides, other)
        view = _view(c, user, _row(c, user, uid))
    # For the far end that is set up by hand. Shown once: it is not kept.
    return {**view, "key": key if other else None}


def _log(c, user, what, name, sides, other=None):
    text = " and ".join(f"{s['name']} ({', '.join(s['task']['local'])})" for s in sides)
    if other:
        text += f" and {other['name']} ({', '.join(other['networks'])})"
    detail = {"changes": {"before": "", "after": text[:2000]}}
    for site in sorted({s["site"] for s in sides}):
        tenancy.log(c, user["name"], what, name, user["tenant"], site, detail)


def _row(c, user, uid):
    row = db.run(c, "SELECT * FROM site_vpns WHERE id=:i AND tenant=:t", i=uid, t=user["tenant"]).mappings().first()  # fmt: skip
    if not row:
        raise HTTPException(404, "This tunnel is gone.")
    return row


def _take(user, uid):
    """The tunnel, for this request alone."""
    tenancy.require_admin(user)
    with db.engine.begin() as c:
        row = _row(c, user, uid)
        if _view(c, user, row) is None:
            raise HTTPException(404, "This tunnel is gone.")
        t = db.now()
        if not db.run(c, "UPDATE site_vpns SET lease=:l WHERE id=:i AND lease<=:t", l=t + LEASE, i=uid, t=t).rowcount:  # fmt: skip
            raise HTTPException(409, "Stratum is working on this tunnel for somebody. Try again in a minute.")  # fmt: skip
        return dict(row) | {"sides": json.loads(row["sides"])}


def _save(row, free=True, **values):
    row |= values
    with db.engine.begin() as c:
        db.run(
            c,
            """UPDATE site_vpns SET state=:state,sides=:sides,secret=:secret,error=:error,
            lease=CASE WHEN :free=1 THEN 0 ELSE lease END WHERE id=:id""",
            state=row["state"],
            sides=json.dumps(row["sides"]),
            secret=row["secret"],
            error=row["error"][:500],
            free=int(free),
            id=row["id"],
        )


def _shown(user, row, **more):
    with db.engine.connect() as c:
        return {**_view(c, user, _row(c, user, row["id"])), **more}


async def step(user, session, request, uid, x: Step):
    """The next job for a tunnel, at one firewall. The page asks until the state is
    "active" or "removed"."""
    row = await asyncio.to_thread(_take, user, uid)
    building = row["state"] == "building"
    if row["state"] == "active":
        await asyncio.to_thread(_save, row)
        return await asyncio.to_thread(_shown, user, row)
    if building and any(s["stage"] == "busy" for s in row["sides"]):
        why = "The last try was interrupted, so Stratum takes it back."
        await asyncio.to_thread(_save, row, state="undoing", error=why, secret=None)
        return await asyncio.to_thread(_shown, user, row)
    finished = "done" if building else "todo"
    # Taken back in the other order than built.
    todo = [n for n, s in enumerate(row["sides"]) if s["stage"] != finished]
    if not todo:
        return await asyncio.to_thread(_end, user, row)
    n = todo[0] if building else todo[-1]
    side = row["sides"][n]
    try:
        if building:
            await asyncio.to_thread(_may, user)
        data = await asyncio.to_thread(_firewall, user, side["device"])
    except HTTPException as problem:
        if problem.status_code == 404 and not building:  # not in Stratum any more
            side["stage"] = "todo"
            await asyncio.to_thread(_save, row)
            return await asyncio.to_thread(_shown, user, row)
        await asyncio.to_thread(_save, row)
        raise
    before = side["stage"]
    follow = before in ("commit", "leaving") and side.get("job")
    if follow and side.get("signed") and not x.sign:
        await asyncio.to_thread(_save, row)
        why = f"{side['name']} is committing for the administrator who signed in. Sign in again to follow it."  # fmt: skip
        return await asyncio.to_thread(_shown, user, row, need=n, why=why)
    if follow:
        task = {"op": "vpn-watch", "name": row["name"], "job": side["job"]}
    elif building:
        key = db.vault().decrypt(row["secret"].encode()).decode()
        task = {**side["task"], "op": "vpn-apply", "key": key}
    else:
        task = {"op": "vpn-remove", "name": row["name"], "peer": side["task"]["peer"]}
    if not follow:
        side["stage"] = "busy"
        await asyncio.to_thread(_save, row, free=False)
    try:
        found = await _job(user, session, request, data, side["device"], x.sign, task)
    except HTTPException as problem:
        # Before the job was given to anybody nothing has happened.
        if problem.status_code in (403, 409, 422, 429) or (
            problem.status_code == 504 and "expired" not in problem.detail
        ):
            side["stage"] = before
            await asyncio.to_thread(_save, row)
        # Otherwise it may still run: nobody else starts until the lease is over.
        raise
    signed = bool(x.sign)
    if found["status"] == "error":
        return await _went_wrong(user, row, n, found, before, follow)
    if side["platform"] == "panos" and (place := (found.get("vpn") or {}).get("place")):
        side["unit"] = place["unit"]
    job = found.get("job")
    if job:
        side |= {"stage": "commit" if building else "leaving", "job": job}
        side["signed"] = signed or bool(follow and side.get("signed"))
    else:
        side["stage"] = finished
        side.pop("job", None)
    if all(s["stage"] == finished for s in row["sides"]):
        return await asyncio.to_thread(_end, user, row)
    await asyncio.to_thread(_save, row, error=row["error"] if not building else "")
    return await asyncio.to_thread(_shown, user, row)


async def _went_wrong(user, row, n, found, before, follow):
    side, building = row["sides"][n], row["state"] == "building"
    why, left = found.get("reason") or "", bool(found.get("left"))
    if follow and "refused the commit" in why:
        side["stage"] = "busy" if left else "todo" if building else "done"
    elif not follow:
        side["stage"] = before if not left else "busy"
    if _refused(found) and not left:
        await asyncio.to_thread(_save, row)
        asks = _asks(found, side["platform"])
        return await asyncio.to_thread(_shown, user, row, need=n, why=why, **asks)
    text = f"{side['name']}: {why}"
    if building and side["stage"] != "commit":
        await asyncio.to_thread(_save, row, state="undoing", error=text, secret=None)
        if all(s["stage"] == "todo" for s in row["sides"]):
            return await asyncio.to_thread(_end, user, row)
        return await asyncio.to_thread(_shown, user, row)
    await asyncio.to_thread(_save, row, error=text)
    return await asyncio.to_thread(_shown, user, row, stuck=True)


def _end(user, row):
    """All ends are done, or all are gone."""
    if row["state"] == "building":
        _save(row, state="active", secret=None, error="")
        with db.engine.begin() as c:
            _log(c, user, "Site-to-site VPN built", row["name"], row["sides"])
        return _shown(user, row)
    failed = row["state"] == "undoing"
    with db.engine.begin() as c:
        db.run(c, "DELETE FROM site_vpns WHERE id=:i", i=row["id"])
        for s in row["sides"]:
            for name in {row["name"], f"tunnel.{s.get('unit')}"}:
                db.run(c, "DELETE FROM firewall_tunnels WHERE device=:d AND name=:n", d=s["device"], n=name)  # fmt: skip
        what = "Site-to-site VPN not built, taken back" if failed else "Site-to-site VPN removed"  # fmt: skip
        _log(c, user, what, row["name"], row["sides"])
    return {"id": row["id"], "name": row["name"], "state": "removed", "error": row["error"] if failed else ""}  # fmt: skip


def remove(user, uid):
    """Start to take a tunnel away. step() does it."""
    _may(user)
    row = _take(user, uid)
    if row["state"] in ("building", "active"):
        row["state"] = "removing" if row["state"] == "active" else "undoing"
    _save(row, secret=None, error="")
    return _shown(user, row)


async def test(user, session, request, uid, x: Test | None = None):
    """Ask both firewalls whether the tunnel is up. A Palo Alto firewall starts it too."""
    tenancy.require_admin(user)

    def load():
        with db.engine.connect() as c:
            row = _row(c, user, uid)
            if _view(c, user, row) is None:
                raise HTTPException(404, "This tunnel is gone.")
            return row["name"], json.loads(row["sides"])

    name, sides = await asyncio.to_thread(load)
    out = []
    for s in reversed(sides):
        data = await asyncio.to_thread(_firewall, user, s["device"])
        sign = x.signs.get(s["device"]) if x else None
        task = {"op": "vpn-state", "name": name, "peer": s["task"]["peer"]}
        found = await _job(user, session, request, data, s["device"], sign, task)
        good = found["status"] != "error"
        if good and found["setup"][0]["detail"] == "unknown":
            found = {"reason": "This make does not say it over its command line. The list of tunnels shows it once Stratum has polled the firewall.", "setup": found["setup"]}  # fmt: skip
            good = False
        out.append({"device": s["device"], "name": s["name"], "state": found["setup"][0]["detail"] if good else "unknown", "error": "" if good else found["reason"], "sign": not good and _refused(found)})  # fmt: skip
    return {"sides": out[::-1]}
