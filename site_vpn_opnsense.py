"""One end of a site-to-site VPN on OPNsense, over its API (site_vpn.py asks for it). With
an API key and secret that the administrator gives for the job and Stratum does not store,
and only after the certificate of the firewall was confirmed.

It adds, with the name of the tunnel as description:

  VPN › IPsec › Pre-Shared Keys   one key, for the two internet addresses
  VPN › IPsec › Connections       a connection (IKEv2), its local and remote authentication
                                  and one child with policies for each pair of networks
  Firewall › Rules                IKE and ESP from the other firewall on the internet
                                  interface, and the other site's networks on IPsec

and turns IPsec on when it is off, which stays. Then it applies the rules and reconfigures
IPsec. When a step fails, what was added is deleted again, last first.

Source, read 2026-12-29 in OPNsense's own code (opnsense/core, master): the models
IPsec/Swanctl.xml, IPsec/IPsec.xml and Firewall/Filter.xml, and the controllers
IPsec/Api/Connections, PreSharedKeys, Sessions and Service, Firewall/Api/Filter,
Interfaces/Api/Overview and Diagnostics/Api/Interface; and the API reference at
docs.opnsense.org/development/api/core/ipsec.html. Rules over the API need OPNsense 23.7
or later. None of this has been tried on a real firewall.
"""

import asyncio

import firewall_makes as makes
import fortigate_setup as setup
import site_vpn_side as side
from fortigate_setup import Problem, line
from site_vpn_side import EVERY, MANY

READING, FORWARD, BACK = 30, 54, 20
PROPOSAL = (
    "aes{}-sha{}-modp2048"  # AES-128 or 256 with SHA-256 or 512: the ones in the list
)
IPSEC = "VPN: IPsec"
RULES = "Firewall: Rules"
# (what is searched, what deletes one) for all that carries the name, in the order to delete
OWN = (
    ("firewall/filter/search_rule", "firewall/filter/del_rule", RULES),
    ("ipsec/connections/search_child", "ipsec/connections/del_child", IPSEC),
    ("ipsec/connections/search_local", "ipsec/connections/del_local", IPSEC),
    ("ipsec/connections/search_remote", "ipsec/connections/del_remote", IPSEC),
    ("ipsec/connections/search_connection", "ipsec/connections/del_connection", IPSEC),
    ("ipsec/pre_shared_keys/search_item", "ipsec/pre_shared_keys/del_item", IPSEC),
)


def mine(row, name):
    text = str(row.get("description") or "")
    return text == name or text.startswith(name + " ")


class End(makes.OpnSense):
    ROUTED = False  # children with policies, one for each pair of networks
    SIGN = True
    DH = (14,)
    HASHES = (256, 512)
    PORT = 443

    @classmethod
    async def run(cls, where, account, task, transport=None):
        port = task.get("port") or cls.PORT

        async def job():
            if not task.get("sign"):
                raise Problem("Sign in as an administrator of the OPNsense: give an API key and its secret.")  # fmt: skip
            make = cls(where, tuple(task["sign"]), {"port": port, "pin": task.get("pin"), "relays": []}, transport)  # fmt: skip
            return await make.work(task)

        return await side.answer(cls.title, where, port, task, job())

    async def rows(self, path, what):
        said = await self.call(path, what=what)
        if said is None or not isinstance(said.get("rows"), list):
            raise Problem(f"OPNsense gave an answer Stratum cannot read. The user of the API key needs the privilege for {what}.")  # fmt: skip
        return [r for r in said["rows"] if isinstance(r, dict)]

    async def facts(self):
        links = []
        for r in await self.rows("interfaces/overview/interfaces_info", "Interfaces: Overview"):  # fmt: skip
            first = next((a for a in r.get("ipv4") or [] if isinstance(a, dict)), {})
            at = side.address(first.get("ipaddr"))
            if not at or not r.get("identifier") or not r.get("device"):
                continue
            links.append(
                {
                    "name": str(r["identifier"])[:64],
                    "address": str(at[0]),
                    "network": str(at[1]),
                    "wan": False,
                    "main": False,
                    "moves": str(r.get("link_type")) not in ("static", "none"),
                    "group": str(r["device"])[:64],  # the device, which routes name
                }
            )
        by = {x["group"]: x["name"] for x in links}
        said = await self.client.get("/api/diagnostics/interface/get_routes")
        table = said.json() if said.status_code == 200 else None
        if not isinstance(table, list):
            raise Problem("OPNsense gave an answer Stratum cannot read. The user of the API key needs the privilege for System: Routes: Status.")  # fmt: skip
        routes = []
        for r in table:
            if not isinstance(r, dict) or r.get("proto") != "ipv4":
                continue
            to = side.net("0.0.0.0/0" if r.get("destination") == "default" else r.get("destination"))  # fmt: skip
            if not to or to[1].prefixlen == 32 or str(r.get("netif")) not in by:
                continue
            routes.append({"to": str(to[1]), "link": by[str(r["netif"])]})
        for x in links:
            x["wan"] = x["main"] = any(r["to"] == str(EVERY) and r["link"] == x["name"] for r in routes)  # fmt: skip
            x["group"] = x["name"]
        on = await self.call("ipsec/connections/is_enabled", what=IPSEC)
        if on is None:
            raise Problem(f"The user of this API key may not read IPsec. Give it the privilege for {IPSEC}.")  # fmt: skip
        names = [str(r.get("description") or "")[:64] for r in await self.rows("ipsec/connections/search_connection", IPSEC)]  # fmt: skip
        return {
            "links": sorted(links, key=lambda x: not x["main"])[:MANY],
            "routes": routes[:MANY],
            "tunnels": sorted(filter(None, names))[:MANY],
            "place": None,
            "config": ["ipsec on" if on.get("enabled") else "ipsec off"],
        }

    @classmethod
    def lines(cls, found, task):
        link = side.link(found, task)
        side.clear(found, task)
        inside = sorted({side.behind(found, n)[0] for n in task["local"]})
        if link["name"] in inside:
            raise Problem(f"One of the chosen networks is behind {link['name']}, the internet interface.")  # fmt: skip
        name = task["name"]
        here, there = ", ".join(task["local"]), ", ".join(task["remote"])
        off = " IPsec is turned on, which stays when the tunnel is removed." if "ipsec off" in found["config"] else ""  # fmt: skip
        return [
            line("tunnel", "change", f"Add the IPsec connection {name} on {link['name']} to {task['peer']}: IKEv2, {side.crypto(task)}, group {task['dh']}, with a key made by Stratum, and a child for each pair of networks.{off}"),
            line("policy", "change", f"Allow IKE and ESP from {task['peer']} on {link['name']}, and all traffic from {there} to {here} on the IPsec interface: firewall rules with the description {name}. What {here} may send is decided by your rules on {', '.join(inside)}."),
            line("commit", "change", "Apply the firewall rules and reconfigure IPsec."),
        ]  # fmt: skip

    async def add(self, path, key, body, what):
        """One new entry. How to delete it again is noted when OPNsense says its id."""
        said = await self.call(path, {key: body}, what)
        uid = said.get("uuid")
        if said.get("result") != "saved" or not isinstance(uid, str) or not uid.replace("-", "").isalnum():  # fmt: skip
            raise makes.Refused(f"OPNsense did not accept the change for {what}.")
        gone = path.replace("/add_", "/del_")

        async def back():
            await self.call(f"{gone}/{uid}", {}, what)

        self.undo.append(back)
        return uid

    async def build(self, found, task):
        t, name, link = task, task["name"], side.link(found, task)
        if "ipsec off" in found["config"]:
            await self.call("ipsec/connections/toggle/1", {}, IPSEC)
        self.undo.append(self.apply)  # runs last on the way back
        await self.add(
            "ipsec/pre_shared_keys/add_item",
            "preSharedKey",
            {"ident": t["public"], "remote_ident": t["peer"], "keyType": "PSK", "Key": t["key"], "description": name},
            "the key",
        )  # fmt: skip
        uid = await self.add(
            "ipsec/connections/add_connection",
            "connection",
            {"enabled": "1", "proposals": PROPOSAL.format(*side.suite(t)), "version": "2", "local_addrs": link["address"], "remote_addrs": t["peer"], "rekey_time": str(side.life(t)[0] * 3600), "dpd_delay": "30", "description": name},
            "the tunnel",
        )  # fmt: skip
        for way, who in (("local", t["public"]), ("remote", t["peer"])):
            await self.add(f"ipsec/connections/add_{way}", way, {"enabled": "1", "connection": uid, "round": "0", "auth": "psk", "id": who, "description": name}, "the tunnel")  # fmt: skip
        for n, (here, there) in enumerate(t["pairs"], 1):
            await self.add(
                "ipsec/connections/add_child",
                "child",
                {"enabled": "1", "connection": uid, "mode": "tunnel", "policies": "1", "start_action": "start", "esp_proposals": PROPOSAL.format(*side.suite(t)), "local_ts": here, "remote_ts": there, "rekey_time": str(side.life(t)[1] * 3600), "description": f"{name} {n}"},
                "the tunnel",
            )  # fmt: skip
        rule = {"enabled": "1", "action": "pass", "quick": "1", "direction": "in", "ipprotocol": "inet", "log": "1"}  # fmt: skip
        peer = f"{t['peer']}/32"
        rules = [
            {"interface": link["name"], "protocol": "UDP", "source_net": peer, "destination_net": link["address"], "destination_port": "500", "description": f"{name} IKE"},
            {"interface": link["name"], "protocol": "UDP", "source_net": peer, "destination_net": link["address"], "destination_port": "4500", "description": f"{name} NAT-T"},
            {"interface": link["name"], "protocol": "ESP", "source_net": peer, "destination_net": link["address"], "description": f"{name} ESP"},
        ]  # fmt: skip
        rules += [{"interface": "enc0", "protocol": "any", "source_net": there, "destination_net": here, "description": f"{name} in"} for here, there in t["pairs"]]  # fmt: skip
        for one in rules:
            await self.add("firewall/filter/add_rule", "rule", {**rule, **one}, "the firewall rules")  # fmt: skip
        await self.apply()
        kept = [r for r in await self.rows("ipsec/connections/search_child", IPSEC) if mine(r, name)]  # fmt: skip
        if len(kept) != len(t["pairs"]):
            raise Problem("OPNsense did not keep all of the tunnel.")

    async def apply(self):
        await self.call("firewall/filter/apply", {}, RULES)
        said = await self.call("ipsec/service/reconfigure", {}, IPSEC)
        if said.get("status") not in ("ok", None) and "ok" not in str(said.get("status")).lower():  # fmt: skip
            raise makes.Refused("OPNsense did not reconfigure IPsec.")

    async def remove(self, name):
        gone = 0
        for search, delete, what in OWN:
            for r in await self.rows(search, what):
                if (
                    mine(r, name)
                    and str(r.get("uuid") or "").replace("-", "").isalnum()
                ):
                    await self.call(f"{delete}/{r['uuid']}", {}, what)
                    gone += 1
        if gone:
            await self.apply()
        if any(mine(r, name) for r in await self.rows(OWN[4][0], IPSEC)):
            raise Problem("OPNsense did not delete all of the tunnel.")
        return bool(gone)

    async def state(self, task):
        found = [r for r in await self.rows(OWN[4][0], IPSEC) if mine(r, task["name"])]
        if not found:
            return "gone"
        up = await self.rows("ipsec/sessions/search_phase1", "VPN: IPsec: Status")
        return "up" if any(r.get("name") == found[0].get("uuid") and r.get("connected") for r in up) else "down"  # fmt: skip

    async def work(self, task):
        op, name = task["op"], task.get("name", "")
        if op in ("vpn-read", "vpn-state"):
            async with asyncio.timeout(READING), self.open():
                if op == "vpn-read":
                    return {"setup": [], "vpn": await self.facts()}
                return {"setup": [line("tunnel", "ready", await self.state(task))]}
        if op == "vpn-remove":
            async with asyncio.timeout(FORWARD), self.open():
                gone = await self.remove(name)
            text = f"Deleted the tunnel {name} with what belongs to it." if gone else "Nothing of this tunnel is on the firewall."  # fmt: skip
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
                clean = await self.back()
        except Exception:  # noqa: BLE001 - said below
            clean = False
        failed = Problem(problem + (" Stratum took its changes back." if clean else f" Stratum could not take all of its changes back. Look for {name} on the firewall."))  # fmt: skip
        failed.left = not clean  # type: ignore[attr-defined]
        raise failed
