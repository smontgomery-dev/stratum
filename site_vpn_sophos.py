"""One end of a site-to-site VPN on a Sophos Firewall, over its XML API on port 4444
(site_vpn.py asks for it). With an administrator's sign-in that is given for the job and
not stored, and only after the certificate of the firewall was confirmed.

It adds, with the name of the tunnel (underscores for hyphens, as Sophos wants names):

  VPNProfile            an IPsec profile: IKEv2, AES-256, SHA2-256, group 14
  IPHost                one for each network of both sites
  VPNIPSecConnection    site to site, with the key made by Stratum
  FirewallRule          two at the top: this site to the other through the zone VPN, and back

When a step fails, what was added is removed again, last first.

Sources, read 2026-12-29: Sophos Firewall API documentation 21.5 at docs.sophos.com, the
operations Add VPN Policy, Add IP Host, Add IPSEC Connection, Add firewall rule, Interface,
Unicast Route and their Delete operations; and Sophos' own Ansible module
sfos_ipsec_connection (github.com/sophos/sophosfirewall-ansible), for what the documentation
does not show: one LocalSubnet tag for each network, the port in both LocalWANPort and
AliasLocalWANPort, the removal of a connection through its Configuration, and where the
replies carry their status. A reply's status is not at the same depth for every kind, and
the removal of something in use answers 201, so Stratum reads every code of a reply and
then reads back what is there. What a Get says about a tunnel that is up is not documented,
so Stratum does not ask. None of this has been tried on a real firewall.
"""

import asyncio
from ipaddress import IPv4Network

import firewall_makes as makes
import flare_paloalto as pan
import fortigate_setup as setup
import site_vpn_side as side
from fortigate_setup import Problem, line
from site_vpn_side import EVERY, MANY

READING, FORWARD, BACK = 30, 54, 20


def tag(name, value):
    return f"<{name}>{pan.esc(str(value))}</{name}>"


def named(name):
    return name.replace("-", "_")


def codes(node):
    """Every status code in a reply, at any depth."""
    own = [makes.fact(s.tag, r"""code\s*=\s*["'](\d+)""") or "" for s in node.all("Status")]  # fmt: skip
    return [c for c in own if c] + [c for k in node.kids for c in codes(k)]


def called(row):
    """The name of a row. A connection has it one level down, in Configuration."""
    inner = row.one("Configuration")
    return row.get("Name") or (inner.get("Name") if inner else "") or ""


class End(makes.Sophos):
    ROUTED = False  # the connection names the networks of both sites
    SIGN = True
    DH = (14,)
    PORTS = True  # its two rules can name the ports that pass
    MESH = True  # every network of this site with every network of the other
    PORT = 4444

    @classmethod
    async def run(cls, where, account, task, transport=None):
        port = task.get("port") or cls.PORT

        async def job():
            if not task.get("sign"):
                raise Problem("Sign in as an administrator of the Sophos Firewall.")
            make = cls(where, tuple(task["sign"]), {"port": port, "pin": task.get("pin"), "relays": ["the address of Stratum"]}, transport)  # fmt: skip
            return await make.work(task)

        return await side.answer(cls.title, where, port, task, job())

    async def facts(self):
        links = []
        for r in await self.rows("Interface"):
            at = side.address(f"{r.get('IPAddress')} {r.get('Netmask')}")
            port = r.get("Hardware") or r.get("Name")
            if not at or not port:
                continue
            zone = r.get("NetworkZone") or "None"
            links.append(
                {
                    "name": port[:64],
                    "address": str(at[0]),
                    "network": str(at[1]),
                    "wan": zone == "WAN",
                    "main": zone == "WAN",
                    "moves": (r.get("IPv4Assignment") or "Static") != "Static",
                    "group": zone[:64],
                }
            )
        routes = []
        for r in await self.rows("UnicastRoute"):
            to = side.net(f"{r.get('DestinationIP')} {r.get('Netmask')}")
            if to and to[1] != EVERY and (r.get("Status") or "ON") == "ON":
                routes.append({"to": str(to[1]), "link": (r.get("Interface") or "")[:64]})  # fmt: skip
        there = {called(r) for r in await self.rows("VPNIPSecConnection")}
        return {
            "links": sorted(links, key=lambda x: not x["main"])[:MANY],
            "routes": routes[:MANY],
            # As the other makes say them: with the hyphens of Stratum's names.
            "tunnels": sorted({n.replace("_", "-")[:64] for n in there if n})[:MANY],
            "place": None,
        }

    @staticmethod
    def zones(found, task):
        zones = sorted({side.behind(found, n)[0] for n in task["local"]})
        if {"None", "WAN", "VPN"} & set(zones):
            raise Problem("One of the chosen networks is behind an interface in the zone WAN or VPN, or in no zone.")  # fmt: skip
        return zones

    @classmethod
    def lines(cls, found, task):
        link = side.link(found, task)
        side.clear(found, task)
        zones = cls.zones(found, task)
        name = named(task["name"])
        here, there = ", ".join(task["local"]), ", ".join(task["remote"])
        return [
            line("tunnel", "change", f"Add the IPsec connection {name} on {link['name']} to {task['peer']}, site to site, with the new IPsec profile {name}: IKEv2, {side.crypto(task, "SHA2")}, group {task['dh']}, with a key made by Stratum."),
            line("policy", "change", f"Allow {side.traffic(task)} between {here} (zone {', '.join(zones)}) and {there} (zone VPN), both ways, with logging and without scanning: the firewall rules {name}_out and {name}_in at the top, and an IP host for each network."),
        ]  # fmt: skip

    def bodies(self, found, task):
        """(what it is, its XML, its kind and name) in the order to add."""
        t, name = task, named(task["name"])
        zones = "".join(tag("Zone", z) for z in self.zones(found, t))
        hosts = {way: [f"{name}_{way}_{n}" for n, _ in enumerate(t[way], 1)] for way in ("local", "remote")}  # fmt: skip
        out = [
            (
                "the IPsec profile",
                f"<VPNProfile>{tag('Name', name)}<Description>Made by Stratum</Description><KeyingMethod>Automatic</KeyingMethod><AllowReKeying>Enable</AllowReKeying><KeyNegotiationTries>0</KeyNegotiationTries><AuthenticationMode>MainMode</AuthenticationMode><PassDataInCompressedFormat>Disable</PassDataInCompressedFormat><keyexchange>ikev2</keyexchange>"
                + f"<Phase1><EncryptionAlgorithm1>AES{side.suite(t)[0]}</EncryptionAlgorithm1><AuthenticationAlgorithm1>SHA2_{side.suite(t)[1]}</AuthenticationAlgorithm1><SupportedDHGroups><DHGroup>14(DH2048)</DHGroup></SupportedDHGroups><KeyLife>{side.life(t)[0] * 3600}</KeyLife><ReKeyMargin>360</ReKeyMargin><RandomizeRe-KeyingMarginBy>50</RandomizeRe-KeyingMarginBy><DeadPeerDetection>Enable</DeadPeerDetection><CheckPeerAfterEvery>30</CheckPeerAfterEvery><WaitForResponseUpto>120</WaitForResponseUpto><ActionWhenPeerUnreachable>ReInitiate</ActionWhenPeerUnreachable></Phase1>"
                + f"<Phase2><EncryptionAlgorithm1>AES{side.suite(t)[0]}</EncryptionAlgorithm1><AuthenticationAlgorithm1>SHA2_{side.suite(t)[1]}</AuthenticationAlgorithm1><PFSGroup>SameAsPhase1</PFSGroup><KeyLife>{side.life(t)[1] * 3600}</KeyLife></Phase2></VPNProfile>",
                ("VPNProfile", name),
            )
        ]  # fmt: skip
        for way in ("local", "remote"):
            for host, network in zip(hosts[way], map(IPv4Network, t[way]), strict=True):
                out.append(
                    (
                        "the networks",
                        f"<IPHost>{tag('Name', host)}<IPFamily>IPv4</IPFamily><HostType>Network</HostType>{tag('IPAddress', network.network_address)}{tag('Subnet', network.netmask)}</IPHost>",
                        ("IPHost", host),
                    )
                )  # fmt: skip
        local = "".join(tag("LocalSubnet", h) for h in hosts["local"])
        remote = "".join(tag("Network", h) for h in hosts["remote"])
        out.append(
            (
                "the tunnel",
                f"<VPNIPSecConnection><Configuration>{tag('Name', name)}<Description>Made by Stratum</Description><ConnectionType>SiteToSite</ConnectionType>{tag('Policy', name)}<ActionOnVPNRestart>Initiate</ActionOnVPNRestart><AuthenticationType>PresharedKey</AuthenticationType>{tag('PresharedKey', t['key'])}<SubnetFamily>IPv4</SubnetFamily><EndpointFamily>IPv4</EndpointFamily>{tag('LocalWANPort', t['link'])}{tag('AliasLocalWANPort', t['link'])}{tag('RemoteHost', t['peer'])}{local}<LocalIDType>IP Address</LocalIDType>{tag('LocalID', t['public'])}<AllowNATTraversal>Enable</AllowNATTraversal><RemoteNetwork>{remote}</RemoteNetwork><RemoteIDType>IP Address</RemoteIDType>{tag('RemoteID', t['peer'])}<UserAuthenticationMode>Disable</UserAuthenticationMode><Protocol>ALL</Protocol><LocalPort>*</LocalPort><RemotePort>*</RemotePort><Status>Active</Status></Configuration></VPNIPSecConnection>",
                ("VPNIPSecConnection", name),
            )
        )  # fmt: skip
        services = ""
        if ports := side.ports(t):
            # One service with a detail for each port or range. A range has a colon, as
            # in Sophos' Ansible module sfos_service.
            details = "".join(
                f"<ServiceDetail><Protocol>{kind.upper()}</Protocol><SourcePort>1:65535</SourcePort>{tag('DestinationPort', port.replace('-', ':'))}</ServiceDetail>"
                for kind in ("tcp", "udp")
                for port in ports.get(kind) or []
            )  # fmt: skip
            out.append(
                (
                    "the ports",
                    f"<Services>{tag('Name', name + '_ports')}<Description>Made by Stratum</Description><Type>TCPorUDP</Type><ServiceDetails>{details}</ServiceDetails></Services>",
                    ("Services", name + "_ports"),
                )
            )  # fmt: skip
            services = f"<Services>{tag('Service', name + '_ports')}</Services>"
        nets = {way: "".join(tag("Network", h) for h in hosts[way]) for way in hosts}
        for rule, come, source, go, target in (
            (f"{name}_out", zones, "local", "<Zone>VPN</Zone>", "remote"),
            (f"{name}_in", "<Zone>VPN</Zone>", "remote", zones, "local"),
        ):
            out.append(
                (
                    "the firewall rules",
                    f"<FirewallRule>{tag('Name', rule)}<Description>Made by Stratum</Description><Status>Enable</Status><IPFamily>IPv4</IPFamily><Position>Top</Position><PolicyType>Network</PolicyType><NetworkPolicy><Action>Accept</Action><LogTraffic>Enable</LogTraffic><SourceZones>{come}</SourceZones><SourceNetworks>{nets[source]}</SourceNetworks>{services}<Schedule>All The Time</Schedule><DestinationZones>{go}</DestinationZones><DestinationNetworks>{nets[target]}</DestinationNetworks></NetworkPolicy></FirewallRule>",
                    ("FirewallRule", rule),
                )
            )  # fmt: skip
        return out

    async def put(self, what, body, kind, name):
        """Add one thing. Its removal is noted first, as a reply can get lost."""

        async def back():
            await self.drop(kind, name)

        self.undo.append(back)
        reply = await self.send(f'<Set operation="add">{body}</Set>')
        if not all(c.startswith("2") for c in codes(reply)):
            self.undo.pop()
            raise makes.Refused(f"The Sophos Firewall did not accept the change for {what}.")  # fmt: skip

    async def drop(self, kind, name):
        inner = tag("Name", name)
        if kind == "VPNIPSecConnection":
            inner = f"<Configuration>{inner}</Configuration>"
        await self.send(f"<Remove><{kind}>{inner}</{kind}></Remove>")

    async def build(self, found, task):
        bodies = self.bodies(found, task)
        for what, body, (kind, name) in bodies:
            await self.put(what, body, kind, name)
        if set(await self.own(task["name"])) != {mine for _, _, mine in bodies}:
            raise Problem("The Sophos Firewall did not keep all of the tunnel.")

    async def own(self, name):
        """(kind, name) of what belongs to the tunnel, in the order to remove."""
        name, out = named(name), []
        for kind in (
            "FirewallRule",
            "Services",
            "VPNIPSecConnection",
            "IPHost",
            "VPNProfile",
        ):
            for r in await self.rows(kind):
                got = called(r)
                if got == name or got.startswith(name + "_"):
                    out.append((kind, got))
        return out

    async def remove(self, name):
        mine = await self.own(name)
        for kind, got in mine:
            await self.drop(kind, got)
        if await self.own(name):
            raise Problem("The Sophos Firewall did not delete all of the tunnel. Something else may use a part of it.")  # fmt: skip
        return bool(mine)

    async def work(self, task):
        op, name = task["op"], task.get("name", "")
        if op in ("vpn-read", "vpn-state"):
            async with asyncio.timeout(READING), self.open():
                if op == "vpn-read":
                    return {"setup": [], "vpn": await self.facts()}
                there = ("VPNIPSecConnection", named(name)) in await self.own(name)
                return {"setup": [line("tunnel", "ready", "unknown" if there else "gone")]}  # fmt: skip
        if op == "vpn-remove":
            async with asyncio.timeout(FORWARD), self.open():
                gone = await self.remove(name)
            text = f"Deleted the tunnel {named(name)} with what belongs to it." if gone else "Nothing of this tunnel is on the firewall."  # fmt: skip
            return {"setup": [line("tunnel", "done", text)]}
        if op != "vpn-apply":
            raise Problem("This firewall has no commit to follow.")
        try:
            async with asyncio.timeout(FORWARD), self.open():
                found = await self.facts()
                said = type(self).lines(found, task)
                if setup.digest(said) != task["approve"]:
                    raise Problem("The firewall was changed since you checked it. Check it again.")  # fmt: skip
                await self.build(found, task)
            return {"setup": [{**x, "state": "done"} for x in said], "vpn": found, "job": None}  # fmt: skip
        except Problem as exc:
            problem = str(exc)
        except makes.GONE:
            if not self.undo:
                raise  # nothing was written: the certificate or the address
            problem = "The firewall stopped answering during the change."
        if not self.undo:
            raise Problem(problem)
        clean = False
        try:
            async with asyncio.timeout(BACK), self.open():
                await self.back()
                clean = not await self.own(name)  # a removal says little, so look
        except Exception:  # noqa: BLE001 - said below
            clean = False
        failed = Problem(problem + (" Stratum took its changes back." if clean else f" Stratum could not take all of its changes back. Look for {named(name)} on the firewall."))  # fmt: skip
        failed.left = not clean  # type: ignore[attr-defined]
        raise failed
