"""One end of a site-to-site VPN on a firewall with a command line, over SSH: Cisco ASA,
Juniper SRX and MikroTik (site_vpn.py asks for it). The sessions are those of
firewall_makes.py, with an administrator's sign-in that is used for the job and not stored,
and only after the SSH key of the firewall was confirmed.

Each make adds what has the name of the tunnel, after a review, and takes it away again:

  asa       An entry in the crypto map of the internet interface, with an access list, an
            IPsec proposal, a tunnel group for the other firewall, and a NAT exemption above
            the other NAT rules. "write memory" at the end.
  srx       IKE and IPsec proposals, policies and a gateway, a VPN on a new st0 unit in a zone
            of its own, global addresses and two security policies. "commit confirmed 5":
            Junos takes it back by itself unless the second commit follows.
  mikrotik  An IPsec profile, proposal, peer, identity and one policy for each pair of
            networks, a NAT bypass and firewall rules, above the other rules.

An ASA and RouterOS match traffic by networks, so the other end gets one selector for each
pair of networks (ROUTED is False). When a step fails, what was written is taken back.

Sources, read 2026-12-29: Cisco's "Configure a Site-to-Site IKEv2 Tunnel between ASA and
Router" (crypto map, ikev2 policy, tunnel-group, show crypto ikev2 sa) and its NAT exemption
with "no-proxy-arp route-lookup"; MikroTik's manual, IPsec › Site to site (profile, proposal,
peer, identity, policy, NAT bypass, place-before); Juniper's "Traffic Selectors in Route-Based
VPNs" and "Route-Based VPN with IKEv2". What the show commands print is read leniently.
None of this has been tried on a real firewall.
"""

import asyncio
import re
from ipaddress import IPv4Address, IPv4Network

import firewall_makes as makes
import fortigate_setup as setup
import site_vpn_side as side
from fortigate_setup import Problem, line
from site_vpn_side import EVERY, MANY

READING, FORWARD, BACK = 30, 54, 20
IP = r"\d+\.\d+\.\d+\.\d+"
GROUPS = {14: ("14", "group14", "modp2048"), 20: ("20", "group20", "ecp384")}


def mask(network):
    network = IPv4Network(network)
    return f"{network.network_address} {network.netmask}"


def rows(text):
    return [r.strip() for r in str(text).split("\n") if r.strip()]


def holder(links, ip):
    """The interface in whose network an address is."""
    for x in links:
        if IPv4Address(ip) in IPv4Network(x["network"]):
            return x["name"]
    return ""


def routed(task):
    return task["pairs"] == [[str(EVERY)] * 2]


class End:
    """What the three have in common. Mixed into a session of firewall_makes.py."""

    ROUTED = False
    SIGN = True  # Stratum stores no sign-in that may change this make
    PORT = 22
    saved = ""  # what stays when the tunnel is removed, for the review

    @classmethod
    async def run(cls, where, account, task, transport=None):
        port = task.get("port") or cls.PORT

        async def job():
            if not task.get("sign"):
                raise Problem(f"Sign in as an administrator of the {cls.title}.")
            make = cls(
                where,
                tuple(task["sign"]),
                {"port": port, "pin": task.get("pin"), "relays": [], "secret": task.get("enable") or ""},
                transport,
            )  # fmt: skip
            return await make.work(task)

        return await side.answer(cls.title, where, port, task, job())

    async def work(self, task):
        op, name = task["op"], task.get("name", "")
        if op in ("vpn-read", "vpn-state"):
            async with asyncio.timeout(READING), self.open():
                if op == "vpn-read":
                    return {"setup": [], "vpn": await self.facts()}
                return {"setup": [line("tunnel", "ready", await self.state(task))]}
        if op == "vpn-watch":
            async with asyncio.timeout(FORWARD), self.open():
                await self.confirm(name)
            return {"setup": [line("commit", "done", "The firewall committed the changes.")], "job": None}  # fmt: skip
        if op == "vpn-remove":
            async with asyncio.timeout(FORWARD), self.open():
                gone = await self.remove(name)
            text = f"Deleted the tunnel {name} with what belongs to it." if gone else "Nothing of this tunnel is on the firewall."  # fmt: skip
            return {"setup": [line("tunnel", "done", text)]}
        found = None
        try:
            async with asyncio.timeout(FORWARD), self.open():
                found = await self.facts()
                said = type(self).lines(
                    found, task
                )  # Make keeps a list under this name
                if setup.digest(said) != task["approve"]:
                    raise Problem("The firewall was changed since you checked it. Check it again.")  # fmt: skip
                await self.build(found, task)
            waits = self.job is not None
            return {
                "setup": [{**x, "state": "change" if waits and x["part"] == "commit" else "done"} for x in said],
                "vpn": found,
                "job": self.job,
            }  # fmt: skip
        except makes.Unknown:
            raise
        except Problem as exc:
            problem = str(exc)
        except makes.GONE:
            problem = "The firewall stopped answering during the change."
        except Exception:  # noqa: BLE001 - what was written is taken back whatever happened
            problem = "The firewall gave an answer Stratum cannot read."
        if not self.undo:
            raise Problem(problem)
        clean = False
        try:
            async with asyncio.timeout(BACK), self.open():
                clean = await self.back()
        except Exception:  # noqa: BLE001 - said below
            clean = False
        failed = Problem(
            problem
            + (
                " Stratum took its changes back."
                if clean
                else f" Stratum could not take all of its changes back. Look for {name} on the firewall."
            )
        )
        failed.left = not clean  # type: ignore[attr-defined]
        raise failed

    async def confirm(self, name):
        raise Problem("This firewall has no commit to follow.")


# ---------------------------------------------------------------- Cisco ASA


class Asa(End, makes.Asa):
    POLICY = ("encryption aes-256", "integrity sha256", "prf sha256")
    CIPHERS, HASHES = (
        (256,),
        (256,),
    )  # the others are not checked against Cisco's reference yet

    async def facts(self):
        if "multiple" in await self.ask("show mode"):
            raise Problem("This ASA has several security contexts, where Stratum does not make tunnels yet.")  # fmt: skip
        if re.search(r"This host:.*Standby", await self.ask("show failover")):
            raise Problem("This is the standby unit of a failover pair. Use the active one.")  # fmt: skip
        links = {}
        for row in rows(await self.ask("show ip")):
            # Interface, name, address, mask, how it got them.
            found = re.fullmatch(rf"(\S+)\s+(\S+)\s+({IP})\s+({IP})\s+(\S+)", row)
            at = found and side.address(f"{found[3]} {found[4]}")
            if at and found[2] not in links:
                links[found[2]] = {
                    "name": found[2][:64],
                    "address": str(at[0]),
                    "network": str(at[1]),
                    "wan": False,
                    "main": False,
                    "moves": found[5].upper() not in ("CONFIG", "MANUAL"),
                    "group": found[2][:64],
                }
        routes = []
        for row in rows(await self.ask("show route")):
            # "S*  0.0.0.0 0.0.0.0 [1/0] via 198.51.100.1, outside", "C  ... is directly connected, inside"
            found = re.match(rf"([A-Z][A-Z0-9* ]*?)\s+({IP}) ({IP}) .*, (\S+)$", row)
            to = found and side.net(f"{found[2]} {found[3]}")
            if to and not found[1].startswith("L"):
                routes.append({"to": str(to[1]), "link": found[4][:64]})
        for r in routes:
            if r["to"] == str(EVERY) and r["link"] in links:
                links[r["link"]] |= {"wan": True, "main": True}
        crypto = rows(await self.ask("show running-config crypto map"))
        crypto += rows(await self.ask("show running-config crypto ikev2"))
        crypto += rows(await self.ask("show running-config sysopt"))
        groups = rows(await self.ask("show running-config tunnel-group"))
        lists = rows(await self.ask("show running-config access-list"))
        tunnels = {r.split()[1] for r in groups if r.startswith("tunnel-group ")}
        tunnels |= {r.split()[1] for r in lists if r.startswith("access-list ")}
        return {
            "links": sorted(links.values(), key=lambda x: not x["main"])[:MANY],
            "routes": routes[:MANY],
            "tunnels": sorted(t[:64] for t in tunnels)[:MANY],
            "place": None,
            "config": [r[:200] for r in crypto][:MANY],
        }

    @staticmethod
    def place(found, task):
        """(crypto map, whether it is new, entry, IKEv2 policy to add or 0, whether IKEv2
        has to be turned on, whether tunnel traffic is checked against access lists)."""
        config, link = found["config"], task["link"]
        bound = next((r.split()[2] for r in config if re.fullmatch(rf"crypto map \S+ interface {re.escape(link)}", r)), None)  # fmt: skip
        name = bound or "stratum-map"
        used = {int(m[1]) for r in config if (m := re.match(rf"crypto map {re.escape(name)} (\d+) ", r))}  # fmt: skip
        entry = next(n for n in range(10, 65000, 10) if n not in used)
        policies, now = {}, None
        for r in config:
            if m := re.fullmatch(r"crypto ikev2 policy (\d+)", r):
                now = policies.setdefault(int(m[1]), [])
            elif now is not None and not r.startswith("crypto "):
                now.append(r)
            else:
                now = None
        wanted = [*Asa.POLICY, f"group {task['dh']}"]
        fits = any(all(any(re.fullmatch(rf"{w.split()[0]} (.* )?{w.split()[1]}( .*)?", r) for r in body) for w in wanted) for body in policies.values())  # fmt: skip
        policy = 0 if fits else next(n for n in range(100, 65000) if n not in policies)
        on = f"crypto ikev2 enable {link}" in [r.split(" client-services")[0] for r in config]  # fmt: skip
        return name, not bound, entry, policy, not on, "no sysopt connection permit-vpn" in config  # fmt: skip

    @classmethod
    def lines(cls, found, task):
        link = side.link(found, task)
        if task["public"] != link["address"]:
            raise Problem(f"The ASA names itself by the address of {link['name']}, {link['address']}, so it cannot be behind a router that translates it. Give {link['name']} the internet address.")  # fmt: skip
        if task["peer"] in found["tunnels"]:
            raise Problem(f"This ASA already has a tunnel group for {task['peer']}. Remove that tunnel first.")  # fmt: skip
        side.clear(found, task)
        inside = sorted({side.behind(found, n)[0] for n in task["local"]})
        if link["name"] in inside:
            raise Problem(f"One of the chosen networks is behind {link['name']}, the internet interface.")  # fmt: skip
        name, new, entry, policy, off, checked = cls.place(found, task)
        here, there = ", ".join(task["local"]), ", ".join(task["remote"])
        more = (f" The crypto map {name} is new on {link['name']}." if new else "") + (f" IKEv2 policy {policy} is added and IKEv2 turned on at {link['name']}." if policy and off else f" IKEv2 policy {policy} is added." if policy else f" IKEv2 is turned on at {link['name']}." if off else "")  # fmt: skip
        stays = " The policy and IKEv2 stay when the tunnel is removed." if policy or off else ""  # fmt: skip
        return [
            line("tunnel", "change", f"Add the IPsec tunnel {task['name']} on {link['name']} to {task['peer']}: entry {entry} of the crypto map {name}, IKEv2, AES-256, SHA-256, group {task['dh']}, with a key made by Stratum.{more}{stays}"),
            line("nat", "change", f"Keep traffic between {here} (on {', '.join(inside)}) and {there} from being translated: a NAT exemption above the other NAT rules."),
            line("policy", "skip", f"This ASA checks tunnel traffic against the access list of {link['name']} (no sysopt connection permit-vpn). Allow {there} to reach {here} there yourself.") if checked
            else line("policy", "ready", f"Traffic from the tunnel is allowed without an access list (sysopt connection permit-vpn), so {there} and {here} reach each other. Access lists on {', '.join(inside)} still count for traffic that leaves."),
            line("commit", "change", "Save the configuration (write memory). Changes of others that are not saved yet are saved with it."),
        ]  # fmt: skip

    async def build(self, found, task):
        t, name, peer = task, task["name"], task["peer"]
        link = t["link"]
        inside = sorted({side.behind(found, n)[0] for n in t["local"]})
        crypto, new, entry, policy, off, _ = self.place(found, t)
        no, what = self.undoing, "the tunnel"
        await self.do("configure terminal", what)
        for way in ("local", "remote"):
            group = f"object-group network {name}-{way}"
            await self.do(group, what, no("no " + group))
            for network in t[way]:
                await self.do(f"network-object {mask(network)}", what)
        for here, there in t["pairs"]:
            row = f"access-list {name} extended permit ip {mask(here)} {mask(there)}"
            await self.do(row, what, no("no " + row))
        for zone in inside:
            row = f"source static {name}-local {name}-local destination static {name}-remote {name}-remote no-proxy-arp route-lookup"  # fmt: skip
            await self.do(f"nat ({zone},{link}) 1 {row}", what, no(f"no nat ({zone},{link}) {row}"))  # fmt: skip
        proposal = f"crypto ipsec ikev2 ipsec-proposal {name}"
        await self.do(proposal, what, no("no " + proposal))
        await self.do("protocol esp encryption aes-256", what)
        await self.do("protocol esp integrity sha-256", what)
        if policy:
            await self.do(f"crypto ikev2 policy {policy}", what, no(f"no crypto ikev2 policy {policy}"))  # fmt: skip
            for row in (
                *self.POLICY,
                f"group {t['dh']}",
                f"lifetime seconds {side.life(t)[0] * 3600}",
            ):
                await self.do(row, what)
        group = f"tunnel-group {peer}"
        await self.do(f"{group} type ipsec-l2l", what, no(f"clear configure tunnel-group {peer}"))  # fmt: skip
        await self.do(f"{group} ipsec-attributes", what)
        for way in ("remote", "local"):
            await self.do(f"ikev2 {way}-authentication pre-shared-key {t['key']}", "the key")  # fmt: skip
        at = f"crypto map {crypto} {entry}"
        for row in (
            f"match address {name}",
            f"set peer {peer}",
            f"set ikev2 ipsec-proposal {name}",
            f"set pfs group{t['dh']}",
            f"set security-association lifetime seconds {side.life(t)[1] * 3600}",
        ):
            await self.do(f"{at} {row}", what, no(f"no {at} {row}"))
        if new:
            row = f"crypto map {crypto} interface {link}"
            await self.do(row, what, no("no " + row))
        if off:
            row = f"crypto ikev2 enable {link}"
            await self.do(row, what, no("no " + row))
        await self.do("end", what)
        kept = rows(await self.ask("show running-config crypto map"))
        if f"{at} set peer {peer}" not in kept or f"{at} match address {name}" not in kept:  # fmt: skip
            raise Problem("The ASA did not keep all of the tunnel.")
        await self.do("write memory", "saving", seconds=30)

    async def back(self):
        good = await super().back()
        try:
            await self.do("write memory", "saving", seconds=30)
        except (Problem, *makes.GONE):
            return False
        return good

    async def own(self, name):
        """The commands that take away what has the name of the tunnel, in the order in
        which it is used."""
        out = []
        crypto = rows(await self.ask("show running-config crypto map"))
        for r in crypto:
            if m := re.fullmatch(rf"(crypto map \S+ \d+) match address {re.escape(name)}", r):  # fmt: skip
                entry = [x for x in crypto if x.startswith(m[1] + " ")]
                out += ["no " + x for x in entry]
                out += [f"clear configure tunnel-group {x.split()[-1]}" for x in entry if re.fullmatch(rf".* set peer {IP}", x)]  # fmt: skip
                # A crypto map Stratum made for this, with nothing else in it, goes too.
                chart = m[1].split()[2]
                rest = [x for x in crypto if x.startswith(f"crypto map {chart} ") and x not in entry]  # fmt: skip
                if chart == "stratum-map" and all(" interface " in x for x in rest):
                    out += ["no " + x for x in rest]
        nat = rows(await self.ask("show running-config nat"))
        out += ["no " + r for r in nat if f" {name}-local " in r and r.startswith("nat ")]  # fmt: skip
        lists = rows(await self.ask(f"show running-config access-list {name}"))
        out += ["no " + r for r in lists if r.startswith(f"access-list {name} ")]
        if f"crypto ipsec ikev2 ipsec-proposal {name}" in rows(await self.ask("show running-config crypto ipsec")):  # fmt: skip
            out.append(f"no crypto ipsec ikev2 ipsec-proposal {name}")
        groups = rows(await self.ask("show running-config object-group"))
        out += ["no " + r for r in groups if r in (f"object-group network {name}-local", f"object-group network {name}-remote")]  # fmt: skip
        return out

    async def remove(self, name):
        commands = await self.own(name)
        if not commands:
            return False
        await self.do("configure terminal", "the removal")
        try:
            for command in commands:
                await self.do(command, "the removal")
        finally:
            await self.do("end", "the removal")
        if await self.own(name):
            raise Problem("The ASA did not delete all of the tunnel.")
        await self.do("write memory", "saving", seconds=30)
        return True

    async def state(self, task):
        crypto = await self.ask("show running-config crypto map")
        if f" match address {task['name']}" not in crypto:
            return "gone"
        said = await self.ask(f"show crypto ipsec sa peer {task['peer']}")
        return "up" if re.search(r"(?i)\bspi\b", said) else "down"


# ---------------------------------------------------------------- Juniper SRX


class Srx(End, makes.Srx):
    ROUTED = True  # one selector for everything, or one for each pair of networks
    PORTS = True  # its policies can name the ports that pass
    CIPHERS, HASHES = (
        (256,),
        (256,),
    )  # the others are not checked against Juniper's reference yet

    async def facts(self):
        links, moving = [], set()
        for r in await self.config("interfaces"):
            if m := re.match(r"set interfaces (\S+) unit (\d+) family inet dhcp", r):
                moving.add(f"{m[1]}.{m[2]}")
        zones = {}
        for r in await self.config("security zones"):
            if m := re.match(r"set security zones security-zone (\S+) interfaces (\S+)", r):  # fmt: skip
                zones[m[2]] = m[1]
        for row in rows(await self.ask("show interfaces terse | no-more")):
            found = re.match(rf"(\S+)\s+up\s+up\s+inet\s+({IP}/\d+)", row)
            at = found and side.address(found[2])
            if not at or found[1].startswith(("st0", "lo0", "fxp", "em", "jsrv", "vlan.32")):  # fmt: skip
                continue
            links.append(
                {
                    "name": found[1][:64],
                    "address": str(at[0]),
                    "network": str(at[1]),
                    "wan": False,
                    "main": False,
                    "moves": found[1] in moving,
                    "group": zones.get(found[1], "")[:64],
                }
            )
        routes = []
        for row in rows(await self.ask("show route table inet.0 terse | no-more")):
            # "* ? 0.0.0.0/0  S  5  >198.51.100.1", "* ? 10.1.0.0/24  D  0  >ge-0/0/1.0"
            found = re.match(rf"\*\s+\S\s+({IP}/\d+)\s+([A-Z])\s.*?>(\S+)", row)
            to = found and side.net(found[1])
            if not to or found[2] == "L" or to[1].prefixlen == 32:
                continue
            hop = found[3]
            routes.append({"to": str(to[1]), "link": (holder(links, hop) if re.fullmatch(IP, hop) else hop)[:64]})  # fmt: skip
        for x in links:
            x["wan"] = x["main"] = any(r["to"] == str(EVERY) and r["link"] == x["name"] for r in routes)  # fmt: skip
        units = {int(m[1]) for r in await self.config("interfaces st0") if (m := re.match(r"set interfaces st0 unit (\d+)", r))}  # fmt: skip
        tunnels = set()
        for path in ("security ike gateway", "security ipsec vpn"):
            tunnels |= {r.split()[4] for r in await self.config(path) if len(r.split()) > 4}  # fmt: skip
        allowed = [
            r
            for r in await self.config("security zones")
            if " host-inbound-traffic system-services " in r
        ]
        return {
            "links": sorted(links, key=lambda x: not x["main"])[:MANY],
            "routes": routes[:MANY],
            "tunnels": sorted(t[:64] for t in tunnels)[:MANY],
            "place": {"unit": next(n for n in range(1, 10000) if n not in units)},
            "config": [r[:200] for r in allowed][:MANY],
        }

    @staticmethod
    def ike(found, link):
        """The line that lets IKE reach the SRX from the internet, or None when it can."""
        zone = f"set security zones security-zone {link['group']}"
        at = f"{zone} interfaces {link['name']} host-inbound-traffic system-services"
        own = any(r.startswith(at + " ") for r in found["config"])
        path = at if own else f"{zone} host-inbound-traffic system-services"
        rows_ = found["config"]
        if f"{path} ike" in rows_ or (f"{path} all" in rows_ and f"{path} ike except" not in rows_):  # fmt: skip
            return None
        return f"{path} ike"

    @staticmethod
    def zones(found, task):
        """The zones of this site's networks."""
        zones = sorted({side.behind(found, n)[0] for n in task["local"]})
        if "" in zones:
            raise Problem("One of the chosen networks is behind an interface without a security zone.")  # fmt: skip
        if side.link(found, task)["group"] in zones:
            raise Problem("One of the chosen networks is in the zone of the internet interface.")  # fmt: skip
        return zones

    @classmethod
    def lines(cls, found, task):
        link = side.link(found, task)
        if not link["group"]:
            raise Problem(f"The interface {link['name']} is in no security zone.")
        side.clear(found, task)
        zones = cls.zones(found, task)
        name, unit = task["name"], found["place"]["unit"]
        here, there = ", ".join(task["local"]), ", ".join(task["remote"])
        allow = f" IKE is allowed to the SRX itself from the zone {link['group']}, which stays when the tunnel is removed." if cls.ike(found, link) else ""  # fmt: skip
        return [
            line("tunnel", "change", f"Add the IPsec tunnel {name} on {link['name']} to {task['peer']}: IKEv2, AES-256, SHA-256, group {task['dh']}, with a key made by Stratum. It is the new interface st0.{unit}, in a new zone {name}.{allow}"),
            line("routes", "change", f"Send traffic for {there} into the tunnel." if routed(task) else f"The SRX sends traffic for {there} into the tunnel by itself while the tunnel is up."),
            line("policy", "change", f"Allow {side.traffic(task)} between {here} (zone {', '.join(zones)}) and {there}, both ways, with logging: the policies {name}-out and {name}-in."),
            line("commit", "change", "Commit. Junos takes the changes back by itself after five minutes unless Stratum confirms them."),
        ]  # fmt: skip

    async def build(self, found, task):
        t, name, unit = task, task["name"], f"st0.{found['place']['unit']}"
        link = side.link(found, t)
        zones = self.zones(found, t)
        group = GROUPS[t["dh"]][1]
        ike, ipsec = "set security ike", "set security ipsec"
        sets = [
            f"set interfaces st0 unit {found['place']['unit']} family inet",
            f"{ike} proposal {name} authentication-method pre-shared-keys",
            f"{ike} proposal {name} dh-group {group}",
            f"{ike} proposal {name} authentication-algorithm sha-256",
            f"{ike} proposal {name} encryption-algorithm aes-256-cbc",
            f"{ike} proposal {name} lifetime-seconds {side.life(t)[0] * 3600}",
            f"{ike} policy {name} proposals {name}",
            f'{ike} policy {name} pre-shared-key ascii-text "{t["key"]}"',
            f"{ike} gateway {name} ike-policy {name}",
            f"{ike} gateway {name} address {t['peer']}",
            f"{ike} gateway {name} external-interface {link['name']}",
            f"{ike} gateway {name} version v2-only",
            f"{ike} gateway {name} local-identity inet {t['public']}",
            f"{ike} gateway {name} remote-identity inet {t['peer']}",
            f"{ipsec} proposal {name} protocol esp",
            f"{ipsec} proposal {name} authentication-algorithm hmac-sha-256-128",
            f"{ipsec} proposal {name} encryption-algorithm aes-256-cbc",
            f"{ipsec} proposal {name} lifetime-seconds {side.life(t)[1] * 3600}",
            f"{ipsec} policy {name} perfect-forward-secrecy keys {group}",
            f"{ipsec} policy {name} proposals {name}",
            f"{ipsec} vpn {name} bind-interface {unit}",
            f"{ipsec} vpn {name} ike gateway {name}",
            f"{ipsec} vpn {name} ike ipsec-policy {name}",
            f"{ipsec} vpn {name} establish-tunnels immediately",
            f"set security zones security-zone {name} interfaces {unit}",
        ]
        if routed(t):
            sets += [f"set routing-options static route {n} next-hop {unit}" for n in t["remote"]]  # fmt: skip
        else:
            sets += [f"{ipsec} vpn {name} traffic-selector t{n} local-ip {a} remote-ip {b}" for n, (a, b) in enumerate(t["pairs"], 1)]  # fmt: skip
        book = "set security address-book global address"
        for way in ("local", "remote"):
            sets += [f"{book} {name}-{way}-{n} {network}" for n, network in enumerate(t[way], 1)]  # fmt: skip
        application = "any"
        if ports := side.ports(t):
            # An application of its own with one term for each port or range, as in
            # Juniper's "Security Policy Applications and Application Sets".
            application, n = name, 0
            for kind in ("tcp", "udp"):
                for port in ports.get(kind) or []:
                    n += 1
                    low, _, high = port.partition("-")
                    sets.append(f"set applications application {name} term t{n} protocol {kind} destination-port {low}-{high or low}")  # fmt: skip
        for zone in zones:
            for rule, come, go, source, target in (
                (f"{name}-out", zone, name, "local", "remote"),
                (f"{name}-in", name, zone, "remote", "local"),
            ):
                at = (
                    f"set security policies from-zone {come} to-zone {go} policy {rule}"
                )
                sets += [f"{at} match source-address {name}-{source}-{n}" for n, _ in enumerate(t[source], 1)]  # fmt: skip
                sets += [f"{at} match destination-address {name}-{target}-{n}" for n, _ in enumerate(t[target], 1)]  # fmt: skip
                sets += [f"{at} match application {application}", f"{at} then permit", f"{at} then log session-close"]  # fmt: skip
        if allow := self.ike(found, link):
            sets.append(allow)
        await self.alone()
        for row in sets:
            await self.do(row, "the tunnel")
        try:
            said = await self.do(
                "commit confirmed 5", "the commit", seconds=makes.COMMIT
            )
        except makes.Refused:
            await self.do("rollback 0", "the way back")
            raise
        if "commit complete" not in said and "commit confirmed" not in said:
            raise Problem("The SRX did not confirm the commit.")
        self.job = 1

    async def confirm(self, name):
        """The second commit, which keeps the first."""
        await self.alone()
        if not await self.ask(f"show security ipsec vpn {name}"):
            failed = Problem("The SRX refused the commit or took it back, so nothing changed.")  # fmt: skip
            failed.left = False  # type: ignore[attr-defined]
            raise failed
        said = await self.do("commit", "the commit", seconds=makes.COMMIT)
        if "commit complete" not in said:
            raise Problem("The SRX did not confirm the commit.")

    async def own(self, name):
        """The statements of this tunnel, as the paths to delete."""
        mine = re.compile(rf"(?<![\w-]){re.escape(name)}(?![\w.])")
        whole = await self.ask("show configuration | display set | no-more")
        found = [r for r in rows(whole) if r.startswith("set ")]
        unit = next((m[1] for r in found if (m := re.fullmatch(rf"set security ipsec vpn {re.escape(name)} bind-interface (st0\.\d+)", r))), None)  # fmt: skip
        depth = (
            (r"set security (?:ike|ipsec) (?:proposal|policy|gateway|vpn) \S+", True),
            (r"set security zones security-zone \S+", True),
            (r"set security policies from-zone \S+ to-zone \S+ policy \S+", True),
            (r"set security address-book global address \S+", True),
            (r"set applications application \S+", True),
            (r"set routing-options static route \S+", False),
            (r"set interfaces st0 unit \d+", False),
        )
        out = []
        for r in found:
            for pattern, named in depth:
                m = re.match(pattern, r)
                if not m:
                    continue
                path = m[0]
                last = path.split()[-1]
                yes = (
                    bool(mine.search(last)) or (last.startswith(name + "-") and "address" in path)
                    if named
                    else unit is not None and (r.endswith(f"next-hop {unit}") or path == f"set interfaces st0 unit {unit.split('.')[1]}")
                )  # fmt: skip
                if yes and path not in out:
                    out.append(path)
        # What uses something goes first.
        order = ("policies", "zones", "routing-options", "ipsec vpn", "ipsec policy", "ipsec proposal", "ike gateway", "ike policy", "ike proposal", "address-book", "applications", "interfaces")  # fmt: skip
        out.sort(key=lambda p: next(n for n, k in enumerate(order) if k in p))
        return ["delete " + p.removeprefix("set ") for p in out]

    async def remove(self, name):
        commands = await self.own(name)
        if not commands:
            return False
        await self.alone()
        for command in commands:
            await self.do(command, "the removal")
        try:
            said = await self.do("commit", "the commit", seconds=makes.COMMIT)
        except makes.Refused:
            await self.do("rollback 0", "the way back")
            raise Problem("The SRX refused the commit, so the tunnel is still there. Something else may use a part of it.") from None  # fmt: skip
        if "commit complete" not in said:
            raise Problem("The SRX did not confirm the commit.")
        return True

    async def state(self, task):
        name = task["name"]
        if not await self.config(f"security ipsec vpn {name}"):
            return "gone"
        said = await self.ask(f"show security ipsec security-associations vpn-name {name} | no-more")  # fmt: skip
        return "up" if re.search(r"(?i)\bESP:", said) else "down"


# ---------------------------------------------------------------- MikroTik


class MikroTik(End, makes.MikroTik):
    HASHES = (256, 512)  # a proposal has no SHA-384

    async def pairs(self, command):
        """The rows of a terse print as (flags, {name: value})."""
        out = []
        for row in rows(await self.ask(command)):
            found = re.match(r"\d+\s+(?:([A-Za-z]+)\s+)?(?=[\w-]+=)(.*)", row)
            if found:
                out.append((found[1] or "", dict(re.findall(r'([\w-]+)=("[^"]*"|\S*)', found[2]))))  # fmt: skip
        return out

    async def facts(self):
        release = makes.fact(await self.ask("/system resource print"), r"^\s*version: (\d+\.\d+)")  # fmt: skip
        if not release or tuple(map(int, release.split("."))) < (6, 44):
            raise Problem("This router has a RouterOS before 6.44, where IPsec is set up in another way. Update it first.")  # fmt: skip
        links = []
        for flags, x in await self.pairs("/ip address print terse"):
            at = side.address(x.get("address"))
            if not at or "X" in flags or "I" in flags:
                continue
            name = (x.get("actual-interface") or x.get("interface") or "")[:64]
            links.append({"name": name, "address": str(at[0]), "network": str(at[1]), "wan": False, "main": False, "moves": "D" in flags, "group": name})  # fmt: skip
        routes = []
        for flags, x in await self.pairs("/ip route print terse"):
            to = side.net(x.get("dst-address"))
            if not to or "A" not in flags:
                continue
            # RouterOS 7 has the interface in immediate-gw, 6 in gateway-status.
            hop = x.get("immediate-gw", "").split("%")[-1] or x.get("gateway", "")
            routes.append({"to": str(to[1]), "link": (holder(links, hop) if re.fullmatch(IP, hop) else hop)[:64]})  # fmt: skip
        for x in links:
            x["wan"] = x["main"] = any(r["to"] == str(EVERY) and r["link"] == x["name"] for r in routes)  # fmt: skip
        peers = [x.get("name", "").strip('"')[:64] for _, x in await self.pairs("/ip ipsec peer print terse")]  # fmt: skip
        return {
            "links": sorted(links, key=lambda x: not x["main"])[:MANY],
            "routes": routes[:MANY],
            "tunnels": sorted(filter(None, peers))[:MANY],
            "place": {
                "nat": await self.number("/ip firewall nat find"),
                "filter": await self.number("/ip firewall filter find"),
            },
        }

    @classmethod
    def lines(cls, found, task):
        link = side.link(found, task)
        side.clear(found, task)
        for n in task["local"]:
            side.behind(found, n)
        here, there, name = ", ".join(task["local"]), ", ".join(task["remote"]), task["name"]  # fmt: skip
        top = " above the other rules" if found["place"]["filter"] else ""
        return [
            line("tunnel", "change", f"Add the IPsec peer {name} on {link['name']} to {task['peer']}: IKEv2, {side.crypto(task)}, group {task['dh']}, with a key made by Stratum, and a policy for each pair of networks."),
            line("nat", "change", f"Keep traffic between {here} and {there} from being translated: a NAT bypass{' above the other NAT rules' if found['place']['nat'] else ''}."),
            line("policy", "change", f"Allow all traffic between {here} and {there}, both ways, and IKE and ESP from {task['peer']} to this router: firewall rules with the comment {name},{top or ' as the only rules'}."),
        ]  # fmt: skip

    def gone(self, name):
        """What takes everything of the tunnel away. Nothing found is no error."""
        return [
            f'/ip firewall filter remove [find comment="{name}"]',
            f'/ip firewall nat remove [find comment="{name}"]',
            f'/ip ipsec policy remove [find comment="{name}"]',
            f'/ip ipsec identity remove [find comment="{name}"]',
            f'/ip ipsec peer remove [find name="{name}"]',
            f'/ip ipsec proposal remove [find name="{name}"]',
            f'/ip ipsec profile remove [find name="{name}"]',
        ]

    async def build(self, found, task):
        t, name, peer = task, task["name"], task["peer"]
        link = side.link(found, t)
        group = GROUPS[t["dh"]][2]
        note = f'comment="{name}"'
        first = {k: " place-before=0" if found["place"][k] else "" for k in ("nat", "filter")}  # fmt: skip
        me = "" if t["public"] == link["address"] else f" my-id=address:{t['public']}"
        aes, bits = side.suite(t)
        commands = [
            f"/ip ipsec profile add name={name} dh-group={group} enc-algorithm=aes-{aes} hash-algorithm=sha{bits} lifetime={side.life(t)[0]}h nat-traversal=yes dpd-interval=30s",
            f"/ip ipsec proposal add name={name} auth-algorithms=sha{bits} enc-algorithms=aes-{aes}-cbc pfs-group={group} lifetime={side.life(t)[1]}h",
            f"/ip ipsec peer add name={name} address={peer}/32 local-address={link['address']} exchange-mode=ike2 profile={name} {note}",
            f'/ip ipsec identity add peer={name} auth-method=pre-shared-key secret="{t["key"]}"{me} {note}',
        ]  # fmt: skip
        for here, there in t["pairs"]:
            commands += [
                f"/ip ipsec policy add peer={name} tunnel=yes src-address={here} dst-address={there} proposal={name} {note}",
                f"/ip firewall nat add chain=srcnat action=accept src-address={here} dst-address={there} {note}{first['nat']}",
                f"/ip firewall filter add chain=forward action=accept src-address={here} dst-address={there} {note}{first['filter']}",
                f"/ip firewall filter add chain=forward action=accept src-address={there} dst-address={here} {note}{first['filter']}",
            ]  # fmt: skip
            first = dict.fromkeys(first, " place-before=0")
        commands += [
            f"/ip firewall filter add chain=input action=accept protocol=udp dst-port=500,4500 src-address={peer} {note} place-before=0",
            f"/ip firewall filter add chain=input action=accept protocol=ipsec-esp src-address={peer} {note} place-before=0",
        ]  # fmt: skip
        self.undo.append(self.undoing(*self.gone(name)))
        for command in commands:
            await self.do(command, "the tunnel")
        if await self.number(f'/ip ipsec policy find comment="{name}"') != len(t["pairs"]):  # fmt: skip
            raise Problem("RouterOS did not keep all of the tunnel.")

    async def remove(self, name):
        if not await self.number(f'/ip ipsec peer find name="{name}"') and not await self.number(f'/ip firewall filter find comment="{name}"'):  # fmt: skip
            return False
        for command in self.gone(name):
            await self.do(command, "the removal")
        if await self.number(f'/ip ipsec peer find name="{name}"'):
            raise Problem("RouterOS did not delete all of the tunnel.")
        return True

    async def state(self, task):
        name = task["name"]
        if not await self.number(f'/ip ipsec peer find name="{name}"'):
            return "gone"
        up = await self.number(f'/ip ipsec policy find comment="{name}" ph2-state=established')  # fmt: skip
        return "up" if up else "down"
