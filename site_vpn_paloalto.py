"""One end of a site-to-site VPN on a Palo Alto firewall, over its XML API (site_vpn.py asks
for it). site_vpn_fortigate.py is the same for a FortiGate.

Makes, after a review, and takes away again, everything with the name of the tunnel:

- crypto profiles, an IKE gateway (IKEv2, AES-256, SHA-256) and an IPsec tunnel on a new
  interface tunnel.N in a zone of its own,
- static routes to the other site's networks, and a discard route with metric 250 for each,
  so that nothing for that site leaves to the internet while the tunnel is down,
- two rules between the chosen networks, and one that lets the two firewalls negotiate.

All of it counts only after a commit, which takes minutes: "vpn-apply" and "vpn-remove"
start it, "vpn-watch" follows it. As in firewall_makes.py nothing starts while anybody's
changes wait, and Stratum holds the configuration lock until the commit is done. So a refused
commit is taken back by loading the running configuration, which nobody else has changed.

Refused before anything is written: several virtual systems, a firewall that Panorama runs,
the passive half of a pair, and the advanced routing engine.

XPaths and values as in Palo Alto's pan-os-python 1.13.1 (checked 2026-12-29). "show
interface", "show routing route" and "test vpn ipsec-sa" are operational commands of the CLI
reference. Not yet tried on a real Palo Alto firewall.
"""

import asyncio
import contextlib
import re

import httpx

import drivers
import fortigate_setup as setup
import site_vpn_side as side
from fortigate_setup import Problem, line
from site_vpn_side import MANY

HOST = "/config/devices/entry[@name='localhost.localdomain']"
NET = HOST + "/network"
CRYPTO = NET + "/ike/crypto-profiles"
IKE = CRYPTO + "/ike-crypto-profiles"
ESP = CRYPTO + "/ipsec-crypto-profiles"
GATEWAY = NET + "/ike/gateway"
TUNNEL = NET + "/tunnel/ipsec"
UNITS = NET + "/interface/tunnel/units"
ROUTERS = NET + "/virtual-router"
READING, FORWARD, BACK, WATCH, PAUSE = 25, 38, 14, 25, 4
APPS = ("ike", "ipsec-esp", "ipsec-esp-udp")

ROUTED = True  # one selector for everything, with routes into the tunnel
PORTS = True  # its two rules can name the ports that pass
SIGN = False  # works with the key Stratum stores, when that may write


def pan():  # it imports fortigate_setup, which imports this module
    import flare_paloalto

    return flare_paloalto


def at(table, name):
    return f"{table}/entry[@name='{pan().esc(name)}']"


def many(names):
    return "".join(f"<member>{pan().esc(n)}</member>" for n in names)


def leased(node):
    """The names of the interfaces with an address from DHCP or PPPoE."""
    out = set()
    for kid in node.kids:
        if kid.name == "entry":
            for part in (kid, kid.one("layer3")):
                if part and any(
                    (x := part.one(way)) and pan().yes(x, "enable") for way in ("dhcp-client", "pppoe")
                ):  # fmt: skip
                    out.add(pan().named(kid))
        out |= leased(kid)
    return out


async def facts(api):
    """What this end has. Raises Problem when Stratum cannot make a tunnel here."""
    gate = pan().Gate(api, {})
    await gate.fit(
        "Make the tunnel there by hand.", "Make the tunnel in Panorama instead."
    )
    own = await api.config("show", HOST + "/deviceconfig/setting", missing=True)
    if own and own.get("result", "setting", "advance-routing") == "yes":
        raise Problem("This firewall uses the advanced routing engine, where Stratum does not make tunnels yet.")  # fmt: skip
    found = await api.config("show", NET + "/interface", missing=True)
    moving = leased(found) if found else set()
    taken = {pan().named(e) for e in await api.entries("show", UNITS, "units")}
    routes = []
    for row in (await api.op("<show><routing><route></route></routing></show>")).all("entry"):  # fmt: skip
        flags = (row.get("flags") or "").split()
        to = side.net(row.get("destination"))
        if to and "A" in flags and "H" not in flags:
            routes.append(
                {
                    "to": str(to[1]),
                    "link": (row.get("interface") or "")[:64],
                    "router": (row.get("virtual-router") or "")[:64],
                }
            )
    out = {r["link"] for r in routes if r["to"] == str(side.EVERY)}
    links = []
    shown = (await api.op("<show><interface>all</interface></show>")).one("ifnet")
    for row in shown.all("entry") if shown else []:
        name, way = row.get("name") or "", row.get("fwd") or ""
        here = side.address(row.get("ip"))
        if not here or not way.startswith("vr:") or name.startswith("tunnel"):
            continue
        links.append(
            {
                "name": name[:64],
                "address": str(here[0]),
                "network": str(here[1]),
                "wan": name in out,
                "main": name in out,
                "moves": name in moving,
                "group": (row.get("zone") or "")[:64],
                "router": way[3:67],
            }
        )
    rules = await api.entries("show", pan().RULES, "rules")
    tunnels = {
        pan().named(e)
        for table, name in ((TUNNEL, "ipsec"), (GATEWAY, "gateway"))
        for e in await api.entries("show", table, name)
    }
    return {
        "links": sorted(links, key=lambda x: not x["main"])[:MANY],
        "routes": routes[:MANY],
        "tunnels": sorted(t[:64] for t in tunnels)[:MANY],
        "place": {
            "unit": next(n for n in range(1, 10000) if f"tunnel.{n}" not in taken),
            "log": pan().log_profile(rules),
        },
    }


def place(found, task):
    """(internet interface, zones of the networks, their virtual router)."""
    link = side.link(found, task)
    if not link["group"]:
        raise Problem(f"The interface {link['name']} has no zone.")
    inside = [side.behind(found, n) for n in task["local"]]
    routers = {router for _, router in inside}
    if len(routers) > 1:
        raise Problem("The chosen networks are in several virtual routers. Choose networks of one.")  # fmt: skip
    if not all(zone for zone, _ in inside):
        raise Problem("One of the chosen networks is behind an interface without a zone.")  # fmt: skip
    return link, sorted({zone for zone, _ in inside}), routers.pop()


def lines(found, task):
    """The review of this end. Raises Problem when something is in the way."""
    link, inside, router = place(found, task)
    side.clear(found, task, router)
    here, there, name = (
        ", ".join(task["local"]),
        ", ".join(task["remote"]),
        task["name"],
    )
    unit, log = found["place"]["unit"], found["place"]["log"]
    logged = f"forwarded with the profile {log}" if log else "logged on the firewall"
    return [
        line("tunnel", "change", f"Add the IPsec tunnel {name} on {link['name']} to {task['peer']}: IKEv2, {side.crypto(task)}, group {task['dh']}, with a key made by Stratum. It is the new interface tunnel.{unit}, in a new zone {name}."),
        line("routes", "change", f"Send traffic for {there} into the tunnel, in the virtual router {router}, and drop it while the tunnel is down."),
        line("policy", "change", f"Allow {side.traffic(task)} between {here} (zone {', '.join(inside)}) and {there}, both ways, {logged}: the rules {name}-out and {name}-in, without security profiles. The rule {name}-ike lets the two firewalls negotiate."),
        line("commit", "change", "Commit, which can take some minutes. Nobody else has changes waiting, so nothing else is committed."),
    ]  # fmt: skip


class End:
    def __init__(self, api, task):
        self.api, self.task, self.name = api, task, task.get("name", "")
        self.gate = pan().Gate(api, {})
        self.locked = self.wrote = self.started = False
        self.job = None

    async def lock(self):
        await self.api.op(f"<request><config-lock><add><comment>{self.name}</comment></add></config-lock></request>", vsys="shared")  # fmt: skip
        self.locked = True

    async def unlock(self):
        await self.api.op("<request><config-lock><remove></remove></config-lock></request>", vsys="shared")  # fmt: skip
        self.locked = False

    async def alone(self):
        if await self.gate.waiting():
            raise Problem("Changes are waiting for a commit on the firewall, and a commit by Stratum would apply them too. Commit or revert them there first.")  # fmt: skip

    async def begin(self):
        await self.gate.busy()
        await self.alone()
        await self.lock()
        await self.alone()
        self.wrote = True

    def services(self):
        """(name, element) of a service object for each protocol with chosen ports."""
        found = side.ports(self.task) or {}
        return [
            (f"{self.name}-{kind}", f"<protocol><{kind}><port>{','.join(found[kind])}</port></{kind}></protocol><description>Made by Stratum: {self.name}</description>")
            for kind in ("tcp", "udp")
            if found.get(kind)
        ]  # fmt: skip

    def rules(self):
        t, name, any_ = self.task, self.name, many(["any"])
        link, inside, _ = place(self.found, t)
        log = self.found["place"]["log"]
        ends = [link["address"], t["peer"]]
        only = [n for n, _ in self.services()] or ["any"]
        ways = (
            ("out", inside, [name], t["local"], t["remote"], ["any"], only),
            ("in", [name], inside, t["remote"], t["local"], ["any"], only),
            ("ike", [link["group"]], [link["group"]], ends, ends, APPS, ["any"]),
        )
        for way, come, go, source, target, apps, service in ways:
            yield (
                f"{name}-{way}",
                f"<from>{many(come)}</from><to>{many(go)}</to>"
                f"<source>{many(source)}</source><destination>{many(target)}</destination>"
                f"<source-user>{any_}</source-user><category>{any_}</category>"
                f"<application>{many(apps)}</application><service>{many(service)}</service>"
                "<action>allow</action><log-end>yes</log-end>"
                + (f"<log-setting>{pan().esc(log)}</log-setting>" if log else "")
                + f"<description>Made by Stratum: {name}</description>",
            )

    async def write(self):
        t, name, put = self.task, self.name, self.api.config
        link, _, router = place(self.found, t)
        unit = f"tunnel.{self.found['place']['unit']}"
        group, box = f"group{t['dh']}", ROUTERS + f"/entry[@name='{pan().esc(router)}']"
        selectors = ""
        if t["pairs"] != [[str(side.EVERY)] * 2]:
            rows = "".join(
                f'<entry name="{name}-{n}"><protocol><any/></protocol><local>{here}</local><remote>{there}</remote></entry>'
                for n, (here, there) in enumerate(t["pairs"], 1)
            )
            selectors = f"<proxy-id>{rows}</proxy-id>"
        aes, bits = side.suite(t)
        steps = [
            (at(IKE, name), f"<hash>{many([f'sha{bits}'])}</hash><dh-group>{many([group])}</dh-group><encryption>{many([f'aes-{aes}-cbc'])}</encryption><lifetime><hours>{side.life(t)[0]}</hours></lifetime>"),
            (at(ESP, name), f"<esp><authentication>{many([f'sha{bits}'])}</authentication><encryption>{many([f'aes-{aes}-cbc'])}</encryption></esp><dh-group>{group}</dh-group><lifetime><hours>{side.life(t)[1]}</hours></lifetime>"),
            (at(GATEWAY, name), (f"<authentication><pre-shared-key><key>{pan().esc(t['key'])}</key></pre-shared-key></authentication>"
                f"<protocol><version>ikev2</version><ikev2><ike-crypto-profile>{name}</ike-crypto-profile><dpd><enable>yes</enable></dpd></ikev2></protocol>"
                f"<local-address><interface>{pan().esc(link['name'])}</interface></local-address><peer-address><ip>{t['peer']}</ip></peer-address>"
                f"<local-id><type>ipaddr</type><id>{t['public']}</id></local-id><peer-id><type>ipaddr</type><id>{t['peer']}</id></peer-id>"
                "<protocol-common><nat-traversal><enable>yes</enable></nat-traversal></protocol-common>")),
            (at(UNITS, unit), f"<comment>Made by Stratum: {name}</comment>"),
            (pan().VSYS + "/import/network/interface", many([unit])),
            (box + "/interface", many([unit])),
            (at(pan().VSYS + "/zone", name) + "/network/layer3", many([unit])),
            (at(TUNNEL, name), f"<tunnel-interface>{unit}</tunnel-interface><auto-key><ike-gateway><entry name=\"{name}\"/></ike-gateway><ipsec-crypto-profile>{name}</ipsec-crypto-profile>{selectors}</auto-key>"),
        ]  # fmt: skip
        ways = f"{box}/routing-table/ip/static-route"
        for n, network in enumerate(t["remote"], 1):
            steps += [
                (at(ways, f"{name}-{n}"), f"<destination>{network}</destination><interface>{unit}</interface><metric>10</metric>"),
                (at(ways, f"{name}-{n}-down"), f"<destination>{network}</destination><nexthop><discard/></nexthop><metric>250</metric>"),
            ]  # fmt: skip
        steps += [(at(pan().VSYS + "/service", n), element) for n, element in self.services()]  # fmt: skip
        for path, element in steps:
            await put("set", path, element=element)
        # Above the other rules, because one may deny everything, but below Stratum's own
        # block lists. These rules only ever match traffic of the new tunnel.
        rows = [pan().named(r) for r in await self.api.entries("get", pan().RULES, "rules")]  # fmt: skip
        first = next((r for r in rows if not r.startswith("stratum-")), None)
        for rule, element in self.rules():
            await put("set", at(pan().RULES, rule), element=element)
            if first:
                await put("move", at(pan().RULES, rule), where="before", dst=first)
        await self.kept(unit, box)

    async def kept(self, unit, box):
        """Read back before the commit."""

        async def there(table, tag):
            return pan().find(await self.api.entries("get", table, tag), self.name)

        gateway = await there(GATEWAY, "gateway")
        tunnel = await there(TUNNEL, "ipsec")
        rules = {pan().named(r) for r in await self.api.entries("get", pan().RULES, "rules")}  # fmt: skip
        routes = {pan().named(r) for r in await self.api.entries("get", f"{box}/routing-table/ip/static-route", "static-route")}  # fmt: skip
        good = (
            gateway
            and gateway.get("peer-address", "ip") == self.task["peer"]
            and tunnel
            and tunnel.get("tunnel-interface") == unit
            and await there(pan().VSYS + "/zone", "zone")
            and {f"{self.name}-{w}" for w in ("out", "in", "ike")} <= rules
            and all(f"{self.name}-{n}" in routes for n, _ in enumerate(self.task["remote"], 1))
        )  # fmt: skip
        if not good:
            raise Problem("The firewall did not keep all of the tunnel.")

    async def standing(self, action):
        """The paths of everything of this tunnel, what uses something first."""
        read, name, out = self.api.entries, self.name, []
        for row in await read(action, pan().RULES, "rules"):
            if pan().named(row) in {f"{name}-{w}" for w in ("out", "in", "ike")}:
                out.append(at(pan().RULES, pan().named(row)))
        for row in await read(action, pan().VSYS + "/service", "service"):
            if pan().named(row) in (f"{name}-tcp", f"{name}-udp"):
                out.append(at(pan().VSYS + "/service", pan().named(row)))
        tunnel = pan().find(await read(action, TUNNEL, "ipsec"), name)
        unit = tunnel.get("tunnel-interface") if tunnel else None
        for box in await read(action, ROUTERS, "virtual-router"):
            path = at(ROUTERS, pan().named(box))
            table = box.one("routing-table", "ip", "static-route")
            for row in table.all("entry") if table else []:
                if re.fullmatch(rf"{re.escape(name)}-\d+(-down)?", pan().named(row)):
                    out.append(at(f"{path}/routing-table/ip/static-route", pan().named(row)))  # fmt: skip
            if unit and unit in pan().members(box, "interface"):
                out.append(f"{path}/interface/member[text()='{unit}']")
        for table, tag in (
            (TUNNEL, "ipsec"),
            (GATEWAY, "gateway"),
            (IKE, "ike-crypto-profiles"),
            (ESP, "ipsec-crypto-profiles"),
            (pan().VSYS + "/zone", "zone"),
        ):
            if pan().find(await read(action, table, tag), name):
                out.append(at(table, name))
        if unit and re.fullmatch(r"tunnel\.\d+", unit):
            out.append(f"{pan().VSYS}/import/network/interface/member[text()='{unit}']")
            out.append(at(UNITS, unit))
        return out

    async def leftover(self):
        """A try that lost its connection may have left its changes and its lock behind.
        Nobody else could write under that lock, so all that waits is Stratum's."""
        if not await self.gate.waiting():
            return
        if await self.standing("get") == await self.standing("show"):
            return  # somebody else's: alone() says so
        try:
            await self.unlock()
        except Problem:  # the lock is not Stratum's, so the changes may not be either
            return
        await self.lock()
        await self.revert()

    async def revert(self):
        await self.api.op("<load><config><from>running-config.xml</from></config></load>")  # fmt: skip

    async def remove(self):
        """Whether there was something to take away. It counts after the commit."""
        await self.gate.busy()
        await self.leftover()
        if self.locked:
            await self.unlock()
        paths = await self.standing("show")
        if not paths:
            return False
        await self.begin()
        for path in paths:
            await self.api.config("delete", path, missing=True)
        if await self.standing("get"):
            raise Problem("The firewall did not delete all of the tunnel.")
        await self.commit()
        return True

    async def commit(self):
        self.started = True
        try:
            answer = await self.api.ask("Commit", type="commit", cmd=f"<commit><description>Stratum: {self.name}</description></commit>")  # fmt: skip
        except Problem:
            self.started = False  # an answer: no commit has started
            raise
        self.job = answer.whole("result", "job", low=1, high=2**31)
        if self.job is None:
            self.started = False
            raise Problem("The firewall did not start the commit.")

    async def back(self):
        """True when the firewall is as it was."""
        if self.started:
            return False
        try:
            if self.wrote:
                await self.revert()
        finally:
            if self.locked:
                await self.unlock()
        return True

    async def guarded(self, work):
        """Do it, or leave nothing behind and say why."""
        try:
            async with asyncio.timeout(FORWARD):
                return await work
        except Problem as exc:
            problem = str(exc)
        except (TimeoutError, httpx.HTTPError):
            problem = "The firewall stopped answering during the change."
        except drivers.Denied:
            problem = "The firewall stopped accepting the sign-in during the change."
        except Exception:  # noqa: BLE001 - what was written is taken back whatever happened
            problem = "The firewall gave an answer Stratum cannot read."
        clean = False
        with contextlib.suppress(Exception):
            async with asyncio.timeout(BACK):
                clean = await self.back()
        if not clean:
            problem += f" Stratum could not take all of its changes back. Look at the pending changes and locks on the firewall, and for {self.name}."  # fmt: skip
        elif self.wrote:
            problem += " Stratum took its changes back, and nothing was committed."
        failed = Problem(problem)
        failed.left = not clean  # type: ignore[attr-defined]
        raise failed

    async def watch(self):
        """Whether the commit is done. Raises Problem when the firewall refused it."""
        job, number = None, int(self.task["job"])
        end = asyncio.get_running_loop().time() + WATCH
        while job is None or job.get("status") != "FIN":
            with contextlib.suppress(httpx.HTTPError):  # its web server can restart
                job = (await self.api.op(f"<show><jobs><id>{number}</id></jobs></show>")).one("job")  # fmt: skip
                if job is not None and job.get("status") == "FIN":
                    break
            if asyncio.get_running_loop().time() > end:
                return False
            await asyncio.sleep(PAUSE)
        if job.get("result") == "OK":
            with contextlib.suppress(Exception):  # the commit dropped it already
                await self.unlock()
            return True
        self.wrote = self.locked = True
        clean = False
        with contextlib.suppress(Exception):
            async with asyncio.timeout(BACK):
                clean = await self.back()
        kept = "Stratum took its changes back" if clean else "Stratum could not take all of its changes back"  # fmt: skip
        failed = Problem(f"The firewall refused the commit, so nothing changed. {kept}. Job {number} under Tasks on the firewall says why.")  # fmt: skip
        failed.left = not clean  # type: ignore[attr-defined]
        raise failed


async def state(api, name):
    """ "up", "down" or "gone". Asking also starts a tunnel that is down."""
    if not pan().find(await api.entries("show", TUNNEL, "ipsec"), name):
        return "gone"
    with contextlib.suppress(Problem):  # a key without this right can still look
        await api.op(f"<test><vpn><ipsec-sa><tunnel>{name}</tunnel></ipsec-sa></vpn></test>")  # fmt: skip
    found = await api.op(f"<show><vpn><ipsec-sa><tunnel>{name}</tunnel></ipsec-sa></vpn></show>")  # fmt: skip
    entries = found.one("entries")
    return "up" if entries and entries.all("entry") else "down"


async def work(api, task):
    op, end = task["op"], End(api, task)
    if op == "vpn-read":
        async with asyncio.timeout(READING):
            return {"setup": [], "vpn": await facts(api)}
    if op == "vpn-state":
        async with asyncio.timeout(READING):
            return {"setup": [line("tunnel", "ready", await state(api, task["name"]))]}
    if op == "vpn-watch":
        done = await end.watch()
        text = "The firewall committed the changes." if done else "The firewall is committing."  # fmt: skip
        return {
            "setup": [line("commit", "done" if done else "change", text)],
            "job": None if done else int(task["job"]),
        }
    if op == "vpn-remove":
        there = await end.guarded(end.remove())
        text = f"Deleted the tunnel {end.name} with its routes and rules." if there else "Nothing of this tunnel is on the firewall."  # fmt: skip
        return {"setup": [line("tunnel", "done", text)], "job": end.job}

    async def make():
        end.found = await facts(api)
        said = lines(end.found, task)
        if setup.digest(said) != task["approve"]:
            raise Problem("The firewall was changed since you checked it. Check it again.")  # fmt: skip
        await end.begin()
        await end.write()
        await end.commit()
        return said

    said = await end.guarded(make())
    return {
        "setup": [{**x, "state": "change" if x["part"] == "commit" else "done"} for x in said],
        "vpn": end.found,
        "job": end.job,
    }  # fmt: skip


async def run(where, account, task, transport=None):
    """With the key stored for the firewall, or as the administrator in task["sign"]."""
    key, port, pin = drivers.api_login(*account)
    admin = task.get("sign")

    async def job():
        token = key
        if admin:
            import firewall_makes

            make = firewall_makes.MAKES["panos"](
                where,
                admin,
                {"port": port, "pin": pin, "relays": []},
                transport,
            )
            token = await make.key()
        async with pan().Api(where, token, port, pin, transport) as api:
            return await work(api, task)

    return await side.answer("firewall", where, port, task, job())
