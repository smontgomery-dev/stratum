"""The quarantine network on a FortiGate, over its REST API (quarantine_network.py asks for
it). site_vpn_fortigate.py does the same kind of work for a tunnel.

Adds, after a review, and takes away again. Every name begins with stratum-quarantine:

- a VLAN interface under the chosen interface (IFACE, because FortiOS allows 15 letters,
  with the whole name stratum-quarantine-vlan as its alias), with an address, no
  management access and a DHCP server,
- address and service objects,
- policies, above the administrator's own: remote access in from the chosen networks,
  DNS and the internet out, every private network blocked, and everything else to the
  internet denied with a log line. Whatever no policy allows, a FortiGate denies anyway;
  when a policy of the administrator's names the interface "any", which would match the
  new VLAN too, two more policies deny everything from and to it.

Nothing of the administrator's is changed: the chosen interface only becomes the parent of
a new one. Writes are read back, and all are taken back when one fails.

Refused before anything is written: VDOMs, transparent or policy-based mode, a
FortiManager, a cluster that is not in sync, and an interface that cannot carry a VLAN.

FortiOS paths and fields (Fortinet's Ansible collection for FortiOS, checked 2027-01-01):
system/interface {type vlan, interface, vlanid, ip, allowaccess, alias, role}, system.dhcp/
server {interface, default-gateway, netmask, dns-service, dns-server1, ip-range, lease-time},
firewall/address {type ipmask | fqdn}, firewall.service/custom, firewall/policy. A wildcard
FQDN is filled from the DNS answers that pass the FortiGate (administration guide, "Using
wildcard FQDN addresses in firewall policies"), which is why DNS is allowed through it and
not around it. Not yet tried on a real FortiGate.
"""

import asyncio
from ipaddress import IPv4Network
from urllib.parse import quote

import httpx

import drivers
import fortigate_setup as setup
import quarantine_network_side as side
import site_vpn_side as vpn
from fortigate_setup import Problem, Refused, table
from quarantine_network_side import MANY, NAME, NOTE

LINK = "cmdb/system/interface"
DHCP = "cmdb/system.dhcp/server"
ADDRESS = "cmdb/firewall/address"
SERVICE = "cmdb/firewall.service/custom"
POLICY = "cmdb/firewall/policy"
IFACE = "stratum-quar"  # an interface name has at most 15 letters
FORWARD, BACK = 50, 20
PARENTS = ("physical", "aggregate", "hard-switch", "switch", "redundant")
TITLE = "FortiGate"


def mask(network):
    network = IPv4Network(network)
    return f"{network.network_address} {network.netmask}"


async def optional(api, path):
    try:
        return await table(api, path, "vlan")
    except Problem:
        return []


def members(row):
    found = row.get("member")
    return {
        str(x.get("interface-name") or x.get("name"))
        for x in (found if isinstance(found, list) else [])
        if isinstance(x, dict)
    }


async def facts(api):
    """What the firewall has. Raises Problem when Stratum must not add a network here."""
    whole = (await table(api, "cmdb/system/global", "user") or [{}])[0]
    if whole.get("vdom-mode") not in (None, "", "no-vdom", "disable"):
        raise Problem("This FortiGate uses VDOMs, where Stratum does not add the quarantine network yet.")  # fmt: skip
    boss = (await optional(api, "cmdb/system/central-management") or [{}])[0]
    if boss.get("type") == "fortimanager":
        raise Problem("A FortiManager runs this FortiGate and would undo the change. Add the quarantine network there.")  # fmt: skip
    own = (await table(api, "cmdb/system/settings", "user") or [{}])[0]
    if own.get("ngfw-mode") == "policy-based" or own.get("opmode") == "transparent":
        raise Problem("This FortiGate works in policy-based or transparent mode, where Stratum does not add the quarantine network.")  # fmt: skip
    cluster = (await optional(api, "cmdb/system/ha") or [{}])[0]
    if cluster.get("mode") not in (None, "", "standalone"):
        sums = {
            str((x.get("checksum") or {}).get("all"))
            for x in await optional(api, "monitor/system/ha-checksums")
        }
        if len(sums) != 1 or sums == {"None"}:
            raise Problem("The members of this cluster do not have the same configuration now, or do not say so. Wait until the cluster is in sync.")  # fmt: skip
    rows = await table(api, LINK, "vlan")
    routes = []
    for row in await table(api, "monitor/router/ipv4", "routes"):
        at = vpn.net(row.get("ip_mask"))
        if at:
            routes.append((str(at[1]), str(row.get("interface") or "")))
    out = {link for to, link in routes if to == str(side.EVERY)}
    inside = set().union(*(members(r) for r in rows))
    links, vlans = [], set()
    for row in rows:
        name, kind = str(row.get("name") or ""), str(row.get("type") or "")
        if kind == "vlan" and row.get("vlanid"):
            vlans.add(int(row["vlanid"]))
        at = vpn.address(row.get("ip"))
        if not name or kind in ("tunnel", "loopback") or name.startswith("ssl."):
            continue
        wan = name in out or row.get("role") == "wan"
        fit = ""
        if kind not in PARENTS:
            fit = (
                f"{name} is not a port or a group of ports, so it cannot carry a VLAN."
            )
        elif name in inside:
            fit = f"{name} is a member of another interface. Choose that one."
        elif row.get("fortilink") == "enable":
            fit = f"{name} is the FortiLink to managed FortiSwitches. Stratum does not add the quarantine network there yet."  # fmt: skip
        elif wan:
            fit = f"{name} leads to the internet."
        elif row.get("status") == "down":
            fit = f"{name} is turned off."
        links.append(
            {
                "name": name[:64],
                "network": str(at[1]) if at else "",
                "wan": wan,
                "fit": fit,
                # A port that already carries VLANs is the one the switches are on.
                "tagged": any(r.get("type") == "vlan" and r.get("interface") == name and r.get("name") != IFACE for r in rows),
                "vlan": int(row["vlanid"]) if kind == "vlan" and row.get("vlanid") else None,
            }
        )  # fmt: skip
    mine = next((r for r in rows if r.get("name") == IFACE), None)
    dns = (await optional(api, "cmdb/system/dns") or [{}])[0]
    return {
        "links": links[:MANY],
        "routes": sorted({to for to, _ in routes})[:MANY],
        "ways": [{"to": to, "link": link[:64]} for to, link in routes][:MANY],
        "vlans": sorted(vlans)[:MANY],
        "dns": [str(dns[k]) for k in ("primary", "secondary") if dns.get(k)],
        "present": mine is not None,
        "vlan": int(mine["vlanid"]) if mine and mine.get("vlanid") else None,
        "subnet": str(at[1]) if mine and (at := vpn.address(mine.get("ip"))) else None,
        "link": str(mine.get("interface"))[:64] if mine else None,
        "typed": False,
    }


def behind(found, network, out=False):
    """The interface behind which a network is. out: also by the default route, for an
    address on the internet."""
    network = IPv4Network(network)
    options = [
        (at.prefixlen, x["link"])
        for x in found["ways"]
        if ((at := IPv4Network(x["to"])) != side.EVERY or out) and network.subnet_of(at)
    ] + [
        (at.prefixlen, x["name"])
        for x in found["links"]
        if x["network"] and network.subnet_of(at := IPv4Network(x["network"]))
    ]
    if not options or not max(options)[1]:
        raise Problem(f"This firewall has no route to {network}, so Stratum cannot tell which interface it is behind.")  # fmt: skip
    return max(options)[1]


def lines(found, task):
    """The review. Raises Problem when something is in the way."""
    said = side.said(found, task, TITLE)
    for source in task["access"]:
        if behind(found, source) in (IFACE, task["link"]) and IPv4Network(source).overlaps(side.net(task["subnet"])):  # fmt: skip
            raise Problem(f"{source} is the quarantine network itself.")
    if not any(x["wan"] for x in found["links"]):
        raise Problem("This FortiGate shows no interface to the internet, so Stratum cannot tell where the internet is reached.")  # fmt: skip
    for ip in side.servers(found, task):
        behind(found, f"{ip}/32", True)
    return said


class End(setup.Gate):
    async def add(self, part, path, key, body):
        """A new object with a name chosen here, so that its way back is known."""
        at = f"{path}/{quote(str(body[key]), safe='')}"
        await self.change(part, "POST", path, body, ("DELETE", at, None))

    def wans(self):
        return sorted(x["name"] for x in self.found["links"] if x["wan"])

    async def write(self, account=None):
        t, found = self.task, self.found
        network = side.net(t["subnet"])
        await self.add(
            "vlan",
            LINK,
            "name",
            {
                "name": IFACE,
                "alias": side.VLAN,
                "vdom": "root",
                "type": "vlan",
                "interface": t["link"],
                "vlanid": t["vlan"],
                "mode": "static",
                "ip": f"{side.gateway(t)} {network.netmask}",
                "allowaccess": "",  # the firewall's own pages are not for a quarantined client
                "role": "lan",
                "status": "up",
                "description": NOTE,
            },
        )
        first, last = side.pool(t)
        numbers = [int(r.get("id") or 0) for r in await table(self.api, DHCP, "dhcp")]
        dns = side.servers(found, t)
        await self.add(
            "dhcp",
            DHCP,
            "id",
            {
                "id": max(numbers, default=0) + 1,
                "status": "enable",
                "interface": IFACE,
                "default-gateway": str(side.gateway(t)),
                "netmask": str(network.netmask),
                "lease-time": side.HOURS * 3600,
                "ip-range": [{"id": 1, "start-ip": str(first), "end-ip": str(last)}],
                **(
                    {"dns-service": "specify", **{f"dns-server{n}": str(ip) for n, ip in enumerate(dns, 1)}}
                    if dns
                    else {"dns-service": "default"}
                ),
            },
        )  # fmt: skip
        await self.add("policy", ADDRESS, "name", {"name": f"{NAME}-net", "type": "ipmask", "subnet": mask(network), "comment": NOTE})  # fmt: skip
        sources = {}  # the interface they come from -> their address objects
        for n, source in enumerate(t["access"], 1):
            body = {"name": f"{NAME}-from-{n}", "type": "ipmask", "subnet": mask(source), "comment": NOTE}  # fmt: skip
            await self.add("policy", ADDRESS, "name", body)
            sources.setdefault(behind(found, source), []).append({"name": body["name"]})
        ports = " ".join(str(port) for _, _, port in side.REMOTE)
        await self.add("policy", SERVICE, "name", {"name": f"{NAME}-remote", "tcp-portrange": ports, "comment": NOTE})  # fmt: skip
        await self.add("policy", SERVICE, "name", {"name": f"{NAME}-ping", "protocol": "ICMP", "icmptype": 8, "comment": NOTE})  # fmt: skip
        mine, everything = [{"name": f"{NAME}-net"}], [{"name": "all"}]
        rules = []
        for n, (link, objects) in enumerate(sorted(sources.items()), 1):
            rules.append(
                {
                    "name": f"{NAME}-access" + (f"-{n}" if n > 1 else ""),
                    "srcintf": [{"name": link}],
                    "dstintf": [{"name": IFACE}],
                    "srcaddr": objects,
                    "dstaddr": mine,
                    "action": "accept",
                    "service": [{"name": f"{NAME}-remote"}, {"name": f"{NAME}-ping"}],
                    "nat": "disable",
                }
            )
        outside = set(self.wans())
        if dns:
            await self.add("policy", SERVICE, "name", {"name": f"{NAME}-names", "tcp-portrange": "53", "udp-portrange": "53", "comment": NOTE})  # fmt: skip
        for n, ip in enumerate(dns, 1):
            # Before the block of private networks: the DNS server may be one of yours.
            body = {"name": f"{NAME}-dns-{n}", "type": "ipmask", "subnet": f"{ip} 255.255.255.255", "comment": NOTE}  # fmt: skip
            await self.add("policy", ADDRESS, "name", body)
            link = behind(found, f"{ip}/32", True)
            rules.append(
                {
                    "name": f"{NAME}-dns-{n}",
                    "srcintf": [{"name": IFACE}],
                    "dstintf": [{"name": link}],
                    "srcaddr": mine,
                    "dstaddr": [{"name": body["name"]}],
                    "action": "accept",
                    "service": [{"name": f"{NAME}-names"}],
                    "nat": "enable" if link in outside else "disable",
                }
            )
        private = []
        for n, network in enumerate(side.PRIVATE, 1):
            body = {"name": f"{NAME}-private-{n}", "type": "ipmask", "subnet": mask(network), "comment": NOTE}  # fmt: skip
            await self.add("policy", ADDRESS, "name", body)
            private.append({"name": body["name"]})
        rows = await table(self.api, POLICY, "policy")
        # A policy on "any" interface would match the new VLAN as well.
        loose = any("any" in setup_names(r.get(k)) for r in rows for k in ("srcintf", "dstintf"))  # fmt: skip
        deny = {"srcaddr": everything, "dstaddr": everything, "action": "deny", "service": [{"name": "ALL"}]}  # fmt: skip
        ways = ["any"] if loose else self.wans()
        for n, link in enumerate(ways, 1):
            # A private network the firewall reaches through the internet side, too.
            rules.append({"name": f"{NAME}-private" + (f"-{n}" if n > 1 else ""), "srcintf": [{"name": IFACE}], "dstintf": [{"name": link}], **deny, "dstaddr": private})  # fmt: skip
        for n, link in enumerate(self.wans(), 1):
            rules.append(
                {
                    "name": f"{NAME}-internet" + (f"-{n}" if n > 1 else ""),
                    "srcintf": [{"name": IFACE}],
                    "dstintf": [{"name": link}],
                    "srcaddr": mine,
                    "dstaddr": everything,
                    "action": "accept",
                    "service": [{"name": "ALL"}],
                    "nat": "enable",
                }
            )
        if loose:
            rules.append({"name": f"{NAME}-block", "srcintf": [{"name": IFACE}], "dstintf": [{"name": "any"}], **deny})  # fmt: skip
            rules.append({"name": f"{NAME}-block-in", "srcintf": [{"name": "any"}], "dstintf": [{"name": IFACE}], **deny})  # fmt: skip
        number = max((int(r.get("policyid") or 0) for r in rows), default=0)
        first_ = next((r for r in rows if not str(r.get("name")).startswith("stratum-")), None)  # fmt: skip
        for rule in rules:
            number += 1
            body = {"policyid": number, **rule, "schedule": "always", "logtraffic": "all", "status": "enable", "comments": NOTE}  # fmt: skip
            await self.add("policy", POLICY, "policyid", body)
            if first_:
                await self.send("policy", "PUT", f"{POLICY}/{number}?action=move&before={int(first_['policyid'])}")  # fmt: skip
        problems = await missing(self.api, t)
        if problems:
            raise Problem("The FortiGate did not keep all of the quarantine network: " + problems[0])  # fmt: skip

    async def remove(self):
        """Take away what has Stratum's names, in the order in which it is used."""
        own = lambda r: str(r.get("name") or "").startswith(NAME + "-")
        steps = (
            ("policy", POLICY, "policyid", own),
            ("policy", SERVICE, "name", own),
            ("policy", ADDRESS, "name", own),
            ("dhcp", DHCP, "id", lambda r: r.get("interface") == IFACE),
            ("vlan", LINK, "name", lambda r: r.get("name") == IFACE),
        )
        gone = 0
        for part, path, key, mine in steps:
            for row in filter(mine, await table(self.api, path, part)):
                try:
                    await self.send(part, "DELETE", f"{path}/{quote(str(row[key]), safe='')}")  # fmt: skip
                except Refused as problem:
                    if "needs Read/Write" in str(problem):
                        raise
                    raise Refused(f"{problem} Something else on the FortiGate may still use {row.get('name') or IFACE}. Take it out there, then try again.") from None  # fmt: skip
                gone += 1
        return gone


def setup_names(value):
    return {str(x.get("name")) for x in (value if isinstance(value, list) else []) if isinstance(x, dict)}  # fmt: skip


async def missing(api, task):
    """What of the quarantine network is not as Stratum made it, in sentences."""
    out = []
    row = next((r for r in await table(api, LINK, "vlan") if r.get("name") == IFACE), None)  # fmt: skip
    if row is None:
        return [f"The interface {IFACE} ({side.VLAN}) is gone."]
    at = vpn.address(row.get("ip"))
    if int(row.get("vlanid") or 0) != task["vlan"] or row.get("interface") != task["link"]:  # fmt: skip
        out.append(f"{IFACE} is no longer VLAN {task['vlan']} on {task['link']}.")
    if not at or str(at[1]) != str(side.net(task["subnet"])):
        out.append(f"{IFACE} no longer has the network {task['subnet']}.")
    if row.get("status") == "down":
        out.append(f"{IFACE} is turned off.")
    if setup.words(row.get("allowaccess")):
        out.append(f"{IFACE} now allows management access to the firewall.")
    served = [r for r in await table(api, DHCP, "dhcp") if r.get("interface") == IFACE]
    if not served or served[0].get("status") == "disable":
        out.append("Its DHCP server is gone or turned off.")
    rows = await table(api, POLICY, "policy")
    names = [str(r.get("name")) for r in rows]
    own = [r for r in rows if str(r.get("name")).startswith(NAME + "-")]
    if not any(n.startswith(f"{NAME}-access") for n in names):
        out.append(f"The policy {NAME}-access is gone.")
    stops = [i for i, n in enumerate(names) if n.startswith(f"{NAME}-private")]
    opens = [i for i, n in enumerate(names) if n.startswith(f"{NAME}-internet")]
    if not stops:
        out.append(f"The policy {NAME}-private is gone: private networks are no longer blocked.")  # fmt: skip
    elif opens and max(stops) > min(opens):
        out.append(f"The policy {NAME}-private is below {NAME}-internet now, so it blocks nothing.")  # fmt: skip
    if any(r.get("action") == "deny" and r.get("status") != "disable" and str(r.get("name")).startswith(f"{NAME}-private") and len(r.get("dstaddr") or []) != len(side.PRIVATE) for r in rows):  # fmt: skip
        out.append(f"The policy {NAME}-private no longer names every private network.")
    if any(r.get("status") == "disable" for r in own):
        out.append("A policy of the quarantine network is turned off.")
    # Another policy that names the interface could let a client out.
    for r in rows:
        if r in own or r.get("action") != "accept" or r.get("status") == "disable":
            continue
        if IFACE in setup_names(r.get("srcintf")) | setup_names(r.get("dstintf")):
            out.append(f"The policy {str(r.get('name'))[:40]} now allows traffic of the quarantine network.")  # fmt: skip
    blocks = [i for i, n in enumerate(names) if n.startswith(f"{NAME}-block")]
    loose = [i for i, r in enumerate(rows) if r not in own and r.get("action") == "accept" and r.get("status") != "disable" and "any" in setup_names(r.get("srcintf")) | setup_names(r.get("dstintf"))]  # fmt: skip
    if blocks and loose and (min(loose) < max(blocks) or not any(n == f"{NAME}-block-in" for n in names)):  # fmt: skip
        out.append("A policy on any interface now stands above or beside the block, so it can let a quarantined client through.")  # fmt: skip
    return out


async def work(api, address, task):
    """{"setup", "qnet"}. Raises Problem, with .left when something may be left."""
    op = task["op"]
    if op == "qnet-read":
        async with asyncio.timeout(25):
            return {"setup": [], "qnet": await facts(api)}
    if op == "qnet-state":
        async with asyncio.timeout(25):
            found = await missing(api, task)
        return {"setup": [setup.line("vlan", "fail", x) for x in found[:8]] or [setup.line("vlan", "ready", "Everything is in place.")]}  # fmt: skip
    end = End(api, address, task)
    if op == "qnet-remove":
        async with asyncio.timeout(FORWARD + BACK):
            gone = await end.remove()
        text = f"Removed {side.VLAN} with its DHCP server and policies." if gone else "Nothing of the quarantine network is on the firewall."  # fmt: skip
        return {"setup": [setup.line("vlan", "done", text)]}
    try:
        async with asyncio.timeout(FORWARD):
            end.found = await facts(api)
            said = lines(end.found, task)
            if setup.digest(said) != task["approve"]:
                raise Problem("The FortiGate was changed since you checked it. Check it again.")  # fmt: skip
            await end.write()
            return {"setup": side.done(said)}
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
        # By name and not by the list of what was sent: a write without an answer may or
        # may not have been done, and only what is there can be removed.
        async with asyncio.timeout(BACK):
            await end.remove()
            clean = not await end.remove()
    except (TimeoutError, httpx.HTTPError, Problem, drivers.Denied):
        clean = False
    failed = Problem(problem + (" Stratum took its changes back." if clean else " Stratum could not take all of its changes back. Take it back on the page when the FortiGate answers again."))  # fmt: skip
    failed.left = not clean  # type: ignore[attr-defined]
    raise failed


async def run(where, account, task, transport=None):
    """With the key stored for the FortiGate, or as the administrator in task["sign"]."""
    token, port, pin = drivers.api_login(*account)
    admin = task.get("sign")
    port, pin = task.get("port") or port, task.get("pin") or pin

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

    shaped = {**task, "op": {"qnet-apply": "vpn-apply", "qnet-remove": "vpn-remove"}.get(task["op"], "vpn-read")}  # fmt: skip
    found = await vpn.answer(TITLE, where, port, shaped, job())
    if admin and "reason" in found:  # fortigate_setup.py speaks of its token
        found["reason"] = found["reason"].replace("The token's administrator profile needs", "This administrator needs").replace("The token may not read", "This administrator may not read")  # fmt: skip
    return found
