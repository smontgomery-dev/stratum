"""One end of a site-to-site VPN on a Cisco Meraki MX, through the Dashboard API
(site_vpn.py asks for it). To a firewall of another make only: two MX connect with Meraki's
own Auto VPN, which Stratum leaves to the Meraki dashboard.

A tunnel to another make is a "non-Meraki VPN peer" in Meraki, and those are a list of the
whole organization, written all at once. So Stratum

- reads the list, adds its own peer at the end, and sends every other peer back as it was
  read. It writes nothing when a peer comes without its key, because the write would lose it;
- reads the list again afterwards, and puts the old one back when another peer changed;
- gives the peer to one network only, by a tag with the name of the tunnel that it adds to
  the network. A tag works on every firmware; naming the network in the peer needs MX 19.1;
- checks that the networks of the other site are nowhere else in the VPN of the
  organization. The API does not check it, and Meraki's documentation of the write warns
  that the dashboard can refuse further changes after an overlap;
- turns site-to-site VPN on for the MX when it is off, as a hub, and puts the chosen
  networks into it. Both stay when the tunnel is removed, and the review says so.

An MX offers all the networks it has in the VPN to every peer, so all of them have to be
chosen for the tunnel. It knows no Diffie-Hellman group above 14.

The key is the one Stratum has for the organization. Most keys in Stratum may only read;
then the dialog asks for one of an organization administrator, which is used for the job
and not stored. Requests share the pace of every other reader of the organization.

Endpoints, from Meraki's OpenAPI document v1.77.0 (checked 2026-12-29):
  GET, PUT /networks/{id}                                    (tags)
  GET, PUT /networks/{id}/appliance/vpn/siteToSiteVpn
  GET      /networks/{id}/appliance/vlans, /appliance/singleLan   (when the VPN is off)
  GET, PUT /organizations/{id}/appliance/vpn/thirdPartyVPNPeers
  GET      /organizations/{id}/appliance/uplink/statuses
  GET      /organizations/{id}/appliance/vpn/statuses
Not yet tried on a real MX. The document does not say whether the list of peers comes with
the keys for every kind of API key, nor what a network without VPN answers for its subnets.
"""

import asyncio
import json
from ipaddress import IPv4Address, IPv4Network
from types import SimpleNamespace

import httpx
from fastapi import HTTPException

import db
import flare_meraki
import fortigate_setup as setup
import meraki
import site_vpn_side as side
import tenancy
from fortigate_setup import Problem, line
from meraki import MerakiProblem

TITLE = "Meraki dashboard"
TRANSPORT = None  # set by tests
READ_ONLY = "Stratum's API key for Meraki may only read. Give an API key of an organization administrator with full access. It is used for this only and never stored."
OUTSIDE = "outside the VPN"
# What a write of the peers takes, by the OpenAPI document. Anything else that is read
# (the names of the networks beside their ids) is not sent back.
PEER = ("peerId", "name", "publicIp", "publicHostname", "privateSubnets", "localId", "remoteId", "ipsecPolicies", "ipsecPoliciesPreset", "slaPolicy", "secret", "ikeVersion", "networkTags", "network", "isRouteBased", "ebgpNeighbor", "ecmpUplinkConfigs", "priorityInGroup", "group")  # fmt: skip
POLICIES = {
    "ikeCipherAlgo": ["aes256"],
    "ikeAuthAlgo": ["sha256"],
    "ikePrfAlgo": ["prfsha256"],
    "ikeDiffieHellmanGroup": ["group14"],
    "ikeLifetime": 28800,
    "childCipherAlgo": ["aes256"],
    "childAuthAlgo": ["sha256"],
    "childPfsGroup": ["group14"],
    "childLifetime": 3600,
}


def enrolled(user, uid):
    """An MX of a Meraki organization in Stratum with the stored key, or None when the
    device is something else."""
    tenancy.require_admin(user)
    with db.engine.connect() as c:
        row = (
            db.run(
                c,
                """SELECT d.platform,d.site,d.latest,p.platform AS parent_platform,
                p.address AS parent_address,p.secret AS parent_secret FROM devices d
                LEFT JOIN devices p ON p.id=d.parent WHERE d.id=:i AND d.tenant=:tenant
                AND (:scope='' OR d.site=:scope)""",
                i=uid,
                tenant=user["tenant"],
                scope=user["scope"],
            )
            .mappings()
            .first()
        )
    if not row or row["platform"] != meraki.MX:
        return None
    found = flare_meraki._place(row) if row["parent_platform"] == "meraki" else None
    if not found:
        raise HTTPException(409, "Stratum cannot change this MX: it is the spare of a pair, or its network is not known yet.")  # fmt: skip
    return SimpleNamespace(platform=meraki.MX, site=row["site"], place=found[0], key=found[1])  # fmt: skip


def net(text):
    try:
        return IPv4Network(str(text))
    except ValueError:
        return None


def shape(peer):
    """A peer as it is sent, for comparing what was saved."""
    out = {k: peer[k] for k in PEER if peer.get(k) is not None}
    if isinstance(out.get("network"), dict):
        out["network"] = {"ids": out["network"].get("ids") or []}
    return out


class End(meraki.Dashboard):
    ROUTED = False  # a peer names the networks of the other site
    SIGN = False  # Stratum's own key first
    DH = (14,)
    HASHES = (256,)  # the API takes no SHA-2 above it
    MESH = True  # every network of this site with every network of the other

    def __init__(self, place, key, transport=None):
        super().__init__(transport)
        self.host, self.organization, self.network = place
        self.bucket = (self.host, self.organization)
        self.key = key
        self.undo: list = []
        self.wrote = 0
        self.peers = f"/organizations/{self.organization}/appliance/vpn/thirdPartyVPNPeers"  # fmt: skip
        self.vpn = f"/networks/{self.network}/appliance/vpn/siteToSiteVpn"

    # ------------------------------------------------------------- requests

    async def read(self, path, params=None, pages=False):
        deadline = asyncio.get_running_loop().time() + 20
        call = self.pages if pages else self.get
        return await call(self.http, path, params, host=self.host, deadline=deadline)

    async def write(self, path, body, what):
        await asyncio.sleep(meraki.PACE.wait(self.bucket))
        answer = await self.http.put(path, json=body)
        if answer.status_code in (401, 403, 404):
            raise Problem(READ_ONLY)
        if answer.status_code == 400:
            raise Problem(f"Meraki refused the change for {what}.")
        answer.raise_for_status()
        self.wrote += 1

    # ---------------------------------------------------------------- reads

    async def subnets(self):
        """(the mode of the VPN, [(network, in the VPN)], the settings as read)"""
        about = await self.read(f"/networks/{self.network}")
        if not isinstance(about, dict) or about.get("isBoundToConfigTemplate"):
            raise Problem("The VPN of this network comes from a configuration template in Meraki, so Stratum does not change it here.")  # fmt: skip
        found = await self.read(self.vpn)
        if not isinstance(found, dict) or found.get("mode") not in ("none", "hub", "spoke"):  # fmt: skip
            raise Problem("The VPN settings of the MX were not in the documented form.")
        rows = [r for r in found.get("subnets") or [] if isinstance(r, dict)]
        if any((r.get("nat") or {}).get("enabled") for r in rows):
            raise Problem("This MX translates its addresses in the VPN, so Stratum does not build a tunnel on it.")  # fmt: skip
        out = [(n, bool(r.get("useVpn"))) for r in rows if (n := net(r.get("localSubnet")))]  # fmt: skip
        if (
            not out and found["mode"] == "none"
        ):  # no VPN yet: its LANs, from where they are kept
            lans = await self.optional(self.read(f"/networks/{self.network}/appliance/vlans"))  # fmt: skip
            if not isinstance(lans, list):
                one = await self.optional(self.read(f"/networks/{self.network}/appliance/singleLan"))  # fmt: skip
                lans = [one] if isinstance(one, dict) else []
            out = [(n, False) for r in lans if isinstance(r, dict) and (n := net(r.get("subnet")))]  # fmt: skip
        return found["mode"], out, found, about

    async def listed(self):
        found = await self.read(self.peers)
        rows = found.get("peers") if isinstance(found, dict) else None
        if not isinstance(rows, list) or not all(isinstance(r, dict) for r in rows):
            raise Problem("The VPN peers of the organization were not in the documented form.")  # fmt: skip
        return rows

    async def facts(self):
        mode, nets, _, _ = await self.subnets()
        peers = await self.listed()
        params = {"networkIds[]": self.network}
        ups = await self.read(f"/organizations/{self.organization}/appliance/uplink/statuses", params, pages=True)  # fmt: skip
        links = []
        for row in ups or []:
            for u in row.get("uplinks") or [] if row.get("networkId") == self.network else []:  # fmt: skip
                try:
                    public = IPv4Address(str(u.get("publicIp")))
                except ValueError:
                    continue
                if (
                    u.get("status") == "active" and not links
                ):  # the MX answers on this one
                    links.append({"name": str(u.get("interface"))[:64], "address": str(public), "network": f"{public}/32", "wan": True, "main": True, "moves": u.get("ipAssignedBy") == "dhcp", "group": "internet"})  # fmt: skip
        inside = [n for n, on in nets if on or mode == "none"]
        links += [{"name": str(n), "address": str(n.network_address), "network": str(n), "wan": False, "main": False, "moves": False, "group": "vpn"} for n in inside]  # fmt: skip
        # Everything that is in the VPN of the organization somewhere else.
        used = {
            n for p in peers for s in p.get("privateSubnets") or [] if (n := net(s))
        }
        every = await self.optional(self.read(f"/organizations/{self.organization}/appliance/vpn/statuses", pages=True))  # fmt: skip
        for row in every or []:
            if row.get("networkId") != self.network:
                used |= {n for s in row.get("exportedSubnets") or [] if isinstance(s, dict) and (n := net(s.get("subnet")))}  # fmt: skip
        return {
            "links": links[: side.MANY],
            "routes": [
                {"to": str(n), "link": OUTSIDE} for n, _ in nets if n not in inside
            ][: side.MANY],
            "tunnels": sorted(
                {str(p.get("name"))[:64] for p in peers if p.get("name")}
            )[: side.MANY],
            "place": None,
            "config": [f"mode {mode}", *(f"used {n}" for n in sorted(used)[:250])],
        }

    # ------------------------------------------------------------ the review

    @classmethod
    def lines(cls, found, task):
        side.link(found, task)
        side.clear(found, task)
        mode = next(x[5:] for x in found["config"] if x.startswith("mode "))
        inside = {x["network"] for x in found["links"] if not x["wan"]}
        outside = {r["to"] for r in found["routes"]}
        local = set(task["local"])
        if strange := sorted(local - inside - outside):
            raise Problem(f"The MX has no network {strange[0]}. Choose its networks as Meraki has them: {', '.join(sorted(inside | outside))}.")  # fmt: skip
        if mode != "none" and (rest := sorted(inside - local)):
            raise Problem(f"An MX sends every network it has in the VPN through each tunnel. Tick {', '.join(rest)} too, or take it out of the VPN in the Meraki dashboard.")  # fmt: skip
        for text in found["config"]:
            if text.startswith("used "):
                for remote in map(IPv4Network, task["remote"]):
                    if remote.overlaps(IPv4Network(text[5:])):
                        raise Problem(f"{remote} of the other site overlaps {text[5:]}, which is in the VPN of this Meraki organization already. A tunnel needs different addresses.")  # fmt: skip
        here, there = ", ".join(sorted(local)), ", ".join(task["remote"])
        out = [
            line(
                "tunnel",
                "change",
                f"Add the non-Meraki VPN peer {task['name']} for {task['peer']} and {there} to the organization, for this network only, by the tag {task['name']} that Stratum puts on the network: IKEv2, {side.crypto(task)}, group {task['dh']}, with a key made by Stratum. The other peers of the organization stay as they are.",
            ),
        ]
        if mode == "none":
            out.append(line("routes", "change", f"Turn on site-to-site VPN on this MX, as a hub, with {here}. When other MX of the organization are hubs, Meraki's Auto VPN connects this one with them too. It stays on when the tunnel is removed."))  # fmt: skip
        elif new := sorted(local & outside):
            out.append(line("routes", "change", f"Put {', '.join(new)} into the VPN of this MX. The other sites of Meraki's Auto VPN reach it then too, and it stays there when the tunnel is removed."))  # fmt: skip
        else:
            out.append(line("routes", "ready", f"{here} is in the VPN of this MX already."))  # fmt: skip
        out.append(line("policy", "skip", "An MX lets the traffic of a tunnel through, unless the site-to-site firewall rules of the organization say otherwise. Stratum does not change them."))  # fmt: skip
        return out

    # --------------------------------------------------------------- writes

    async def put_peers(self, name, mine=None):
        """Write the list with or without the peer of this tunnel, read it back, and put
        the old list back when another peer of the organization came out differently."""
        before = await self.listed()
        others = [p for p in before if p.get("name") != name]
        if mine is None and len(others) == len(before):
            return False
        if any(not p.get("secret") for p in others):
            raise Problem("Meraki gave the other VPN peers of the organization without their keys, so writing the list would lose them. Stratum changed nothing there. Change this peer in the Meraki dashboard.")  # fmt: skip
        after = [*others, *([mine] if mine else [])]
        await self.write(self.peers, {"peers": [shape(p) for p in after]}, "the VPN peers")  # fmt: skip
        try:
            held = await self.listed()
        except (httpx.HTTPError, MerakiProblem, Problem) as exc:
            failed = Problem("Meraki took the VPN peers, but they could not be read back. Check Site-to-site VPN in the Meraki dashboard.")  # fmt: skip
            failed.left = True  # type: ignore[attr-defined]
            raise failed from exc
        # Meraki fills in more for a new peer than was sent, so only the others are
        # compared whole. They were read from Meraki and have to come back the same.
        key = lambda p: json.dumps(shape(p), sort_keys=True)
        ours = [p for p in held if p.get("name") == name]
        kept = sorted(key(p) for p in held if p.get("name") != name) == sorted(map(key, others))  # fmt: skip
        right = len(ours) == 1 and ours[0].get("publicIp") == mine["publicIp"] and ours[0].get("privateSubnets") == mine["privateSubnets"] if mine else not ours  # fmt: skip
        if not kept or not right:
            await self.write(self.peers, {"peers": [shape(p) for p in before]}, "the VPN peers")  # fmt: skip
            raise Problem("Meraki saved something else than was asked for, so the old VPN peers were put back.")  # fmt: skip
        return True

    async def tag(self, name, on):
        about = await self.read(f"/networks/{self.network}")
        tags = [t for t in (about or {}).get("tags") or [] if isinstance(t, str)]
        if (name in tags) == on:
            return False
        tags = [*tags, name] if on else [t for t in tags if t != name]
        await self.write(f"/networks/{self.network}", {"tags": tags}, "the tag of the network")  # fmt: skip
        return True

    async def build(self, task):
        t, name = task, task["name"]
        mode, nets, settings, _ = await self.subnets()

        async def no_tag():
            await self.tag(name, False)

        self.undo.append(no_tag)
        await self.tag(
            name, True
        )  # the first write: a key that may only read stops here
        local = {IPv4Network(n) for n in t["local"]}
        if mode == "none" or any(n in local and not on for n, on in nets):
            hubs = [{k: h[k] for k in ("hubId", "useDefaultRoute") if k in h} for h in settings.get("hubs") or []]  # fmt: skip
            old = {"mode": mode, "hubs": hubs, "subnets": [{"localSubnet": str(n), "useVpn": on} for n, on in nets]}  # fmt: skip
            new = {**old, "mode": "hub" if mode == "none" else mode, "subnets": [{"localSubnet": str(n), "useVpn": on or n in local} for n, on in nets]}  # fmt: skip

            async def old_vpn():
                await self.write(self.vpn, old, "the VPN of the MX")

            self.undo.append(old_vpn)
            await self.write(self.vpn, new, "the VPN of the MX")
        mine = {"name": name, "publicIp": t["peer"], "privateSubnets": list(t["remote"]), "secret": t["key"], "ikeVersion": "2", "ipsecPolicies": POLICIES | {k: [f"aes{side.suite(t)[0]}"] for k in ("ikeCipherAlgo", "childCipherAlgo")} | {"ikeLifetime": side.life(t)[0] * 3600, "childLifetime": side.life(t)[1] * 3600}, "networkTags": [name]}  # fmt: skip

        async def no_peer():
            await self.put_peers(name)

        self.undo.append(no_peer)
        await self.put_peers(name, mine)

    async def back(self):
        good = True
        for step in reversed(self.undo):
            try:
                await step()
            except (Problem, MerakiProblem, httpx.HTTPError):
                good = False
        return good

    async def remove(self, name):
        there = await self.put_peers(name)
        return (await self.tag(name, False)) or there

    async def state(self, name):
        if not any(p.get("name") == name for p in await self.listed()):
            return "gone"
        rows = await self.read(f"/organizations/{self.organization}/appliance/vpn/statuses", {"networkIds[]": self.network}, pages=True)  # fmt: skip
        for row in rows or []:
            for p in row.get("thirdPartyVpnPeers") or [] if row.get("networkId") == self.network else []:  # fmt: skip
                if p.get("name") == name:
                    return "up" if p.get("reachability") == "reachable" else "down"
        return "down"

    # ------------------------------------------------------------------ jobs

    async def work(self, task):
        op, name = task["op"], task.get("name", "")
        async with self.client(self.host, self.key) as self.http:
            if op == "vpn-read":
                return {"setup": [], "vpn": await self.facts()}
            if op == "vpn-state":
                return {"setup": [line("tunnel", "ready", await self.state(name))]}
            if op == "vpn-remove":
                gone = await self.remove(name)
                text = f"Deleted the VPN peer {name} and the tag {name} of the network." if gone else "Nothing of this tunnel is in Meraki."  # fmt: skip
                return {"setup": [line("tunnel", "done", text)]}
            if op != "vpn-apply":
                raise Problem("Meraki has no commit to follow.")
            found = await self.facts()
            said = type(self).lines(found, task)
            if setup.digest(said) != task["approve"]:
                raise Problem("The settings in Meraki were changed since you checked them. Check again.")  # fmt: skip
            try:
                await self.build(task)
            except (Problem, MerakiProblem, httpx.HTTPError) as exc:
                problem = str(exc) if isinstance(exc, Problem | MerakiProblem) else "Meraki stopped answering during the change."  # fmt: skip
                if not self.wrote:  # a key that may only read stops at the first write
                    raise
                clean = await self.back() and not getattr(exc, "left", False)
                failed = Problem(problem + (" Stratum took its changes back." if clean else f" Stratum could not take all of its changes back. Look for {name} under Site-to-site VPN in the Meraki dashboard."))  # fmt: skip
                failed.left = not clean  # type: ignore[attr-defined]
                raise failed from exc
            return {"setup": [{**x, "state": "done" if x["state"] == "change" else x["state"]} for x in said], "vpn": found, "job": None}  # fmt: skip


async def run(place, key, task, transport=None):
    """The answer of the Meraki dashboard for one job, in the shape of the other makes. It
    never raises, and never carries what the API said."""
    if task.get("sign"):
        key = task["sign"][1]
    risky = task["op"] in ("vpn-apply", "vpn-remove")
    try:
        async with asyncio.timeout(80):
            found = await End(place, key, transport or TRANSPORT).work(task)
    except Problem as exc:
        return side.failed(str(exc), getattr(exc, "left", False))
    except MerakiProblem as exc:
        return side.failed(str(exc), False)
    except httpx.HTTPStatusError as exc:
        code = exc.response.status_code
        if code in (401, 403, 404) and task.get("sign"):
            return side.failed("Meraki rejected the API key, or it has no access to this organization.")  # fmt: skip
        return side.failed(meraki.explain(code), risky and code >= 500)
    except TimeoutError:
        return side.failed("The Meraki dashboard took too long to answer.", risky)
    except httpx.HTTPError:
        return side.failed("The Meraki dashboard does not answer.", risky)
    return {**side.EMPTY, "status": "online", **found}
