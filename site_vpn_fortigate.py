"""One end of a site-to-site VPN on a FortiGate, over its REST API (site_vpn.py asks for it).

Makes, after a review, and takes away again:

- a route-based IPsec tunnel (phase 1 and phase 2) from the internet interface to the other
  firewall: IKEv2, AES-256, SHA-256, a Diffie-Hellman group both ends have, and a key made
  by Stratum,
- a static route to every network of the other site, and a black hole with distance 254 for
  each, so that nothing for that site leaves to the internet while the tunnel is down,
- address objects and two policies that allow the chosen networks to reach each other.

Every object has the name of the tunnel. Nothing of the administrator's is changed. Writes
are read back, and all are taken back when one fails. The key is only ever sent, never read.

Refused before anything is written: a FortiGate with VDOMs, in policy-based or transparent
mode, or run by a FortiManager, which would undo the change.

FortiOS paths and fields (Fortinet's Ansible collection for FortiOS in Ansible 15.1, checked
2026-12-29): vpn.ipsec/phase1-interface, vpn.ipsec/phase2-interface, router/static,
firewall/address, firewall/policy; monitor/router/ipv4, monitor/system/interface and
monitor/vpn/ipsec. localid-type address, separate phase 2 selectors for other makes and the
black hole at distance 254 are from Fortinet's community articles. Not yet tried on a real
FortiGate.
"""

import asyncio
import re
from ipaddress import IPv4Network
from urllib.parse import quote

import httpx

import drivers
import fortigate_setup as setup
import site_vpn_side as side
from fortigate_setup import Problem, Refused, line, table
from site_vpn_side import EVERY, MANY

ONE = "cmdb/vpn.ipsec/phase1-interface"
TWO = "cmdb/vpn.ipsec/phase2-interface"
ROUTE = "cmdb/router/static"
ADDRESS = "cmdb/firewall/address"
POLICY = "cmdb/firewall/policy"
SERVICE = "cmdb/firewall.service/custom"
FORWARD, BACK = 38, 14

ROUTED = True  # one selector for everything, with routes into the tunnel
PORTS = True  # its two policies can name the ports that pass
SIGN = False  # works with the key Stratum stores, when that may write


def mask(network):
    network = IPv4Network(network)
    return f"{network.network_address} {network.netmask}"


def names(value):
    return {
        str(x.get("interface-name") or x.get("name"))
        for x in (value if isinstance(value, list) else [])
        if isinstance(x, dict)
    }


async def optional(api, path):
    try:
        return await table(api, path, "routes")
    except Problem:
        return []


async def facts(api):
    """What this end has: its interfaces, routes and tunnels. Raises Problem when Stratum
    cannot make a tunnel on this FortiGate."""
    whole = (await table(api, "cmdb/system/global", "user") or [{}])[0]
    if whole.get("vdom-mode") not in (None, "", "no-vdom", "disable"):
        raise Problem("This FortiGate uses VDOMs, where Stratum does not make tunnels yet.")  # fmt: skip
    boss = (await optional(api, "cmdb/system/central-management") or [{}])[0]
    if boss.get("type") == "fortimanager":
        raise Problem("A FortiManager runs this FortiGate and would undo the change. Make the tunnel there.")  # fmt: skip
    own = (await table(api, "cmdb/system/settings", "user") or [{}])[0]
    if own.get("ngfw-mode") == "policy-based" or own.get("opmode") == "transparent":
        raise Problem("This FortiGate works in policy-based or transparent mode, where Stratum does not make tunnels.")  # fmt: skip
    rows = await table(api, "cmdb/system/interface", "access")
    zones = {
        n: str(z.get("name"))
        for z in await optional(api, "cmdb/system/zone")
        for n in names(z.get("interface"))
    }
    live = {}  # an address from DHCP or PPPoE is only here
    for row in await optional(api, "monitor/system/interface"):
        # One reply holds all interfaces as an object by name.
        for item in row.values():
            if isinstance(item, dict) and item.get("name") and item.get("ip"):
                live[str(item["name"])] = f"{item['ip']}/{item.get('mask', 32)}"
    routes = []
    for row in await table(api, "monitor/router/ipv4", "routes"):
        at = side.net(row.get("ip_mask"))
        if at:
            routes.append({"to": str(at[1]), "link": str(row.get("interface") or "")[:64]})  # fmt: skip
    out = {r["link"] for r in routes if r["to"] == str(EVERY)}
    links = []
    for row in rows:
        name = str(row.get("name") or "")
        at = side.address(row.get("ip")) or side.address(live.get(name))
        if (
            not at
            or not name
            or row.get("type") == "tunnel"
            or row.get("status") == "down"
            or name.startswith("ssl.")
        ):
            continue
        links.append(
            {
                "name": name[:64],
                "address": str(at[0]),
                "network": str(at[1]),
                "wan": name in out or row.get("role") == "wan",
                "main": name in out,
                "moves": row.get("mode") in ("dhcp", "pppoe"),
                "group": zones.get(name, name)[:64],
            }
        )
    return {
        "links": sorted(links, key=lambda x: not x["main"])[:MANY],
        "routes": routes[:MANY],
        "tunnels": sorted(
            str(r.get("name"))[:64] for r in await table(api, ONE, "tunnel")
        )[:MANY],
        "place": None,
    }


def lines(found, task):
    """The review of this end. Raises Problem when something is in the way."""
    side.link(found, task)
    side.clear(found, task)
    inside = sorted({side.behind(found, n)[0] for n in task["local"]})
    here, there, name = (
        ", ".join(task["local"]),
        ", ".join(task["remote"]),
        task["name"],
    )
    return [
        line("tunnel", "change", f"Add the IPsec tunnel {name} on {task['link']} to {task['peer']}: IKEv2, {side.crypto(task)}, group {task['dh']}, with a key made by Stratum."),
        line("routes", "change", f"Send traffic for {there} into the tunnel, and drop it while the tunnel is down."),
        line("policy", "change", f"Allow {side.traffic(task)} between {here} (on {', '.join(inside)}) and {there}, both ways, with logging: the policies {name}-out and {name}-in, without security profiles."),
    ]  # fmt: skip


class End(setup.Gate):
    def note(self):
        return f"Made by Stratum: {self.task['name']}"

    async def add(self, part, path, key, body):
        """A new object with a name chosen here, so that its way back is known."""
        at = f"{path}/{quote(str(body[key]), safe='')}"
        await self.change(part, "POST", path, body, ("DELETE", at, None))

    async def write(self, account=None):
        t, name = self.task, self.task["name"]
        await self.add(
            "tunnel",
            ONE,
            "name",
            {
                "name": name,
                "type": "static",
                "interface": t["link"],
                "ike-version": "2",
                "peertype": "any",
                "net-device": "disable",
                "proposal": "aes{}-sha{}".format(*side.suite(t)),
                "dhgrp": str(t["dh"]),
                "keylife": side.life(t)[0] * 3600,
                "remote-gw": t["peer"],
                "localid-type": "address",
                "localid": t["public"],
                "nattraversal": "enable",
                "dpd": "on-idle",
                "psksecret": t["key"],
                "comments": self.note(),
            },
        )
        for n, (here, there) in enumerate(t["pairs"], 1):
            await self.add(
                "tunnel",
                TWO,
                "name",
                {
                    "name": name if n == 1 else f"{name}-{n}",
                    "phase1name": name,
                    "proposal": "aes{}-sha{}".format(*side.suite(t)),
                    "pfs": "enable",
                    "dhgrp": str(t["dh"]),
                    "keylifeseconds": side.life(t)[1] * 3600,
                    "auto-negotiate": "enable",
                    "src-addr-type": "subnet",
                    "src-subnet": mask(here),
                    "dst-addr-type": "subnet",
                    "dst-subnet": mask(there),
                    "comments": self.note(),
                },
            )
        sides = {}
        for way in ("local", "remote"):
            sides[way] = []
            for n, network in enumerate(t[way], 1):
                body = {
                    "name": f"{name}-{way}-{n}",
                    "type": "ipmask",
                    "subnet": mask(network),
                    "comment": self.note(),
                }
                await self.add("policy", ADDRESS, "name", body)
                sides[way].append({"name": body["name"]})
        inside = [
            {"name": n}
            for n in sorted({side.behind(self.found, x)[0] for x in t["local"]})
        ]
        service = "ALL"
        if ports := side.ports(t):
            # A service of its own, which the two policies name in place of ALL.
            service = f"{name}-ports"
            ranges = {f"{kind}-portrange": " ".join(ports[kind]) for kind in ("tcp", "udp") if ports.get(kind)}  # fmt: skip
            await self.add("policy", SERVICE, "name", {"name": service, **ranges, "comment": self.note()})  # fmt: skip
        await self.policies(inside, [{"name": name}], sides, service)
        number = max((int(r.get("seq-num") or 0) for r in await table(self.api, ROUTE, "routes")), default=0)  # fmt: skip
        for network in t["remote"]:
            for more in (
                {"device": name},
                {"blackhole": "enable", "distance": 254},
            ):
                number += 1
                body = {"seq-num": number, "dst": mask(network), "comment": self.note(), **more}  # fmt: skip
                await self.add("routes", ROUTE, "seq-num", body)
        await self.kept()

    async def policies(self, inside, tunnel, sides, service="ALL"):
        """Above the other policies, because one of them may deny everything, but below
        Stratum's own block lists. They only ever match traffic of the new tunnel."""
        rows = await table(self.api, POLICY, "policy")
        number = max((int(r.get("policyid") or 0) for r in rows), default=0)
        first = next((r for r in rows if not str(r.get("name")).startswith("stratum-")), None)  # fmt: skip
        ways = {
            "out": (inside, tunnel, sides["local"], sides["remote"]),
            "in": (tunnel, inside, sides["remote"], sides["local"]),
        }
        for name, (come, go, source, target) in ways.items():
            number += 1
            body = {
                "policyid": number,
                "name": f"{self.task['name']}-{name}",
                "srcintf": come,
                "dstintf": go,
                "srcaddr": source,
                "dstaddr": target,
                "action": "accept",
                "schedule": "always",
                "service": [{"name": service}],
                "logtraffic": "all",
                "nat": "disable",
                "status": "enable",
                "comments": self.note(),
            }
            await self.add("policy", POLICY, "policyid", body)
            if first:
                await self.send("policy", "PUT", f"{POLICY}/{number}?action=move&before={int(first['policyid'])}")  # fmt: skip

    async def kept(self):
        """Read back: every part is there."""
        t, name = self.task, self.task["name"]
        one = next((r for r in await table(self.api, ONE, "tunnel") if r.get("name") == name), {})  # fmt: skip
        two = [r for r in await table(self.api, TWO, "tunnel") if r.get("phase1name") == name]  # fmt: skip
        ways = [r for r in await table(self.api, ROUTE, "routes") if r.get("comment") == self.note()]  # fmt: skip
        rules = {r.get("name") for r in await table(self.api, POLICY, "policy")}
        if (
            one.get("remote-gw") != t["peer"]
            or one.get("interface") != t["link"]
            or len(two) != len(t["pairs"])
            or len(ways) != 2 * len(t["remote"])
            or not {f"{name}-out", f"{name}-in"} <= rules
        ):
            raise Problem("The FortiGate did not keep all of the tunnel.")

    async def remove(self):
        """Take away what has the name of the tunnel, in the order in which it is used."""
        name, note = self.task["name"], self.note()
        own = {f"{name}-out", f"{name}-in"}
        steps = (
            ("routes", ROUTE, "seq-num", lambda r: r.get("comment") == note or r.get("device") == name),
            ("policy", POLICY, "policyid", lambda r: r.get("name") in own),
            ("policy", SERVICE, "name", lambda r: r.get("name") == f"{name}-ports"),
            ("policy", ADDRESS, "name", lambda r: re.fullmatch(rf"{re.escape(name)}-(local|remote)-\d+", str(r.get("name")))),
            ("tunnel", TWO, "name", lambda r: r.get("phase1name") == name),
            ("tunnel", ONE, "name", lambda r: r.get("name") == name),
        )  # fmt: skip
        gone = 0
        for part, path, key, mine in steps:
            for row in filter(mine, await table(self.api, path, part)):
                try:
                    await self.send(part, "DELETE", f"{path}/{quote(str(row[key]), safe='')}")  # fmt: skip
                except Refused as problem:
                    if "needs Read/Write" in str(problem):
                        raise
                    raise Refused(f"{problem} Something else on the FortiGate may still use {row[key] if key == 'name' else name}. Take it out there, then try again.") from None  # fmt: skip
                gone += 1
        return gone


async def state(api, name):
    """ "up" or "down", or "gone"."""
    rows = await table(api, "monitor/vpn/ipsec", "tunnel")
    row = next((r for r in rows if r.get("name") == name), None)
    if row is None:
        there = any(r.get("name") == name for r in await table(api, ONE, "tunnel"))
        return "down" if there else "gone"
    parts = row.get("proxyid")
    parts = [p for p in parts if isinstance(p, dict)] if isinstance(parts, list) else []
    return "up" if any(p.get("status") == "up" for p in parts) else "down"


async def work(api, address, task):
    """{"setup", "vpn", "left"}. Raises Problem, with .left when something may be left."""
    op = task["op"]
    if op == "vpn-read":
        async with asyncio.timeout(20):
            return {"setup": [], "vpn": await facts(api)}
    if op == "vpn-state":
        async with asyncio.timeout(15):
            return {"setup": [line("tunnel", "ready", await state(api, task["name"]))]}
    end = End(api, address, task)
    if op == "vpn-remove":
        async with asyncio.timeout(FORWARD + BACK):
            gone = await end.remove()
        text = f"Deleted the tunnel {task['name']} with its routes and policies." if gone else "Nothing of this tunnel is on the firewall."  # fmt: skip
        return {"setup": [line("tunnel", "done", text)]}
    try:
        async with asyncio.timeout(FORWARD):
            end.found = await facts(api)
            said = lines(end.found, task)
            if setup.digest(said) != task["approve"]:
                raise Problem("The FortiGate was changed since you checked it. Check it again.")  # fmt: skip
            await end.write()
            return {"setup": [{**x, "state": "done"} for x in said], "vpn": end.found}
    except Problem as exc:
        problem = str(exc)
    except (TimeoutError, httpx.HTTPError):
        problem = "The FortiGate stopped answering during the change."
    except drivers.Denied:
        problem = "The FortiGate stopped accepting the sign-in during the change."
    except Exception:  # noqa: BLE001 - what was written is taken back whatever happened
        problem = "The FortiGate gave an answer Stratum cannot read."
    if not end.undo:
        raise Problem(problem)
    try:
        async with asyncio.timeout(BACK):
            clean = await end.back()
    except TimeoutError:
        clean = False
    failed = Problem(
        problem
        + (
            " Stratum took its changes back."
            if clean
            else f" Stratum could not take all of its changes back. Look for {task['name']} on the FortiGate."
        )
    )
    failed.left = not clean
    raise failed


async def run(where, account, task, transport=None):
    """With the key stored for the FortiGate, or as the administrator in task["sign"]."""
    token, port, pin = drivers.api_login(*account)
    admin = task.get("sign")

    async def job():
        if not admin:
            async with drivers.FortiApi(where, token, port, pin, transport, 8) as api:
                return await work(api, where, task)
        import firewall_makes

        async with firewall_makes.FortiSession(where, "", port, pin, transport, 10) as api:  # fmt: skip
            await api.sign_in(*admin)
            try:
                return await work(api, where, task)
            finally:
                await api.sign_out()

    found = await side.answer("FortiGate", where, port, task, job())
    if admin and "reason" in found:  # fortigate_setup.py speaks of its token
        found["reason"] = (
            found["reason"]
            .replace(
                "The token's administrator profile needs", "This administrator needs"
            )
            .replace("The token may not read", "This administrator may not read")
        )
    return found
