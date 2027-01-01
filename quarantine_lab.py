"""A demo site for the quarantine network: a FortiGate and a Firebox that keep their state.

Both are simulations built from the vendors' documentation. They hold what a real firewall
holds, and they refuse what a real one refuses: a name that is taken, an object that is
still used, a policy that names something missing, a VLAN on an interface that cannot carry
one. So a wrong request from Stratum fails here as it would fail there, and a test can
compare everything that existed before with what is there afterwards.

Each can be told to fail at its n-th change: refuse it, lose the answer before or after
doing it, or stop answering for good. test_quarantine_network.py runs the setup with every
one of those at every change.

What no simulation can show: that a real release takes exactly these requests, and what its
show commands print. Nothing here was captured from a device.
"""

import copy
import json
import re
from ipaddress import IPv4Address, IPv4Interface, IPv4Network
from urllib.parse import unquote

import asyncssh
import httpx

KEY = "onlyfortestingkey0123"
ADMIN = ("admin", "only-for-testing")
ACCOUNT = ("stratum", "authentication-one\nprivacy-password-2\n" + KEY)
FORTI, BOX = "192.0.2.10", "192.0.2.30"
HOST_KEY = asyncssh.generate_private_key("ecdsa-sha2-nistp256")

LINK, DHCP = "cmdb/system/interface", "cmdb/system.dhcp/server"
ADDRESS, SERVICE, POLICY = "cmdb/firewall/address", "cmdb/firewall.service/custom", "cmdb/firewall/policy"  # fmt: skip
KEYS = {LINK: "name", DHCP: "id", ADDRESS: "name", SERVICE: "name", POLICY: "policyid"}


class Fault:
    """When a simulated firewall stops doing what it is asked. n counts its changes."""

    def __init__(self, at=0, how=""):
        # refuse: says no. lost: no answer, and not done. done: no answer, but done.
        # dead: from this change on it answers nothing at all, as after a power cut.
        self.at, self.how, self.count, self.dead = at, how, 0, False

    def next(self):
        self.count += 1
        if self.count == self.at and self.how == "dead":
            self.dead = True
        return self.how if self.count == self.at else ""


class Forti:
    """A FortiGate's REST API over its tables."""

    def __init__(self, fault=None):
        self.fault = fault or Fault()
        self.glob, self.own, self.boss = {"vdom-mode": "no-vdom"}, {"ngfw-mode": "profile-based", "opmode": "nat"}, {"type": "none"}  # fmt: skip
        self.ha, self.sums = {"mode": "standalone"}, []
        self.dns = {"primary": "96.45.45.45", "secondary": "96.45.46.46"}
        self.tables = {
            LINK: [
                {"name": "wan1", "ip": "8.8.4.10 255.255.255.0", "type": "physical", "role": "wan", "status": "up", "allowaccess": "ping"},
                {"name": "internal", "ip": "10.1.0.1 255.255.255.0", "type": "hard-switch", "role": "lan", "status": "up", "allowaccess": "ping https ssh snmp"},
                {"name": "voice", "ip": "10.1.9.1 255.255.255.0", "type": "vlan", "interface": "internal", "vlanid": 20, "role": "lan", "status": "up", "allowaccess": "ping"},
                {"name": "dmz", "ip": "0.0.0.0 0.0.0.0", "type": "physical", "role": "dmz", "status": "down"},
                {"name": "fortilink", "ip": "169.254.1.1 255.255.255.0", "type": "aggregate", "fortilink": "enable", "status": "up"},
                {"name": "ssl.root", "ip": "0.0.0.0 0.0.0.0", "type": "tunnel", "status": "up"},
            ],
            DHCP: [{"id": 1, "interface": "internal", "status": "enable", "ip-range": [{"id": 1, "start-ip": "10.1.0.50", "end-ip": "10.1.0.200"}]}],
            ADDRESS: [{"name": "all", "type": "ipmask", "subnet": "0.0.0.0 0.0.0.0"}, {"name": "servers", "type": "ipmask", "subnet": "10.1.0.0 255.255.255.128"}],
            SERVICE: [{"name": "ALL", "protocol": "IP"}, {"name": "HTTPS", "tcp-portrange": "443"}],
            POLICY: [
                {"policyid": 3, "name": "stratum-flare-in", "srcintf": [{"name": "wan1"}], "dstintf": [{"name": "internal"}], "srcaddr": [{"name": "all"}], "dstaddr": [{"name": "all"}], "service": [{"name": "ALL"}], "action": "deny"},
                {"policyid": 7, "name": "lan out", "srcintf": [{"name": "internal"}], "dstintf": [{"name": "wan1"}], "srcaddr": [{"name": "all"}], "dstaddr": [{"name": "all"}], "service": [{"name": "ALL"}], "action": "accept", "status": "enable"},
                {"policyid": 9, "name": "voice out", "srcintf": [{"name": "voice"}], "dstintf": [{"name": "wan1"}], "srcaddr": [{"name": "all"}], "dstaddr": [{"name": "all"}], "service": [{"name": "HTTPS"}], "action": "accept", "status": "enable"},
            ],
        }  # fmt: skip
        self.live = [
            {"ip_mask": "0.0.0.0/0", "interface": "wan1"},
            {"ip_mask": "10.1.0.0/24", "interface": "internal"},
            {"ip_mask": "10.1.9.0/24", "interface": "voice"},
            {
                "ip_mask": "10.44.0.0/16",
                "interface": "internal",
            },  # a routed core behind it
        ]
        self.sent: list = []
        self.readonly = False
        self.signed = 0

    def state(self):
        return json.loads(json.dumps(self.tables))

    def own_objects(self):
        """Everything with Stratum's names that the firewall holds now."""
        return sorted(
            str(r.get("name"))
            for t, rows in self.tables.items()
            for r in rows
            if str(r.get("name", "")).startswith("stratum-qu") or (t == DHCP and r.get("interface") == "stratum-quar")
        )  # fmt: skip

    def reaches(self, source, target):
        """Whether the policies let traffic pass from one interface to another, in the
        order a FortiGate reads them: the first that matches decides."""
        for r in self.tables[POLICY]:
            if r.get("status") == "disable":
                continue
            come = {x["name"] for x in r["srcintf"]}
            go = {x["name"] for x in r["dstintf"]}
            if come & {source, "any"} and go & {target, "any"}:
                return r
        return None

    def passes(self, source, target, to):
        """The first policy that matches a packet to an address, as for reaches()."""
        named = {r["name"]: r for r in self.tables[ADDRESS]}

        def within(row):
            for x in row["dstaddr"]:
                if x["name"] == "all":
                    return True
                a, m = named[x["name"]]["subnet"].split()
                if IPv4Address(to) in IPv4Network(f"{a}/{m}"):
                    return True
            return False

        for r in self.tables[POLICY]:
            if r.get("status") == "disable":
                continue
            come = {x["name"] for x in r["srcintf"]}
            go = {x["name"] for x in r["dstintf"]}
            if come & {source, "any"} and go & {target, "any"} and within(r):
                return r
        return None

    # ---- what a FortiGate refuses

    def _wrong(self, table, body, rows):
        names = lambda key: {x["name"] for x in body.get(key) or []}
        links = {r["name"] for r in self.tables[LINK]}
        if table == LINK:
            parent = next((r for r in rows if r["name"] == body.get("interface")), None)
            if len(body["name"]) > 15 or len(body.get("alias", "")) > 25:
                return "a name too long"
            if (
                body.get("type") != "vlan"
                or not parent
                or parent["type"]
                not in ("physical", "aggregate", "hard-switch", "switch")
            ):
                return "no parent that carries VLANs"
            if any(
                r.get("interface") == parent["name"]
                and r.get("vlanid") == body["vlanid"]
                for r in rows
            ):
                return "the VLAN is on this interface already"
            mine = IPv4Interface(body["ip"].replace(" ", "/")).network
            for r in rows:
                there = IPv4Interface(r["ip"].replace(" ", "/"))
                if int(there.ip) and there.network.overlaps(mine):
                    return "subnets overlap"
        elif table == DHCP:
            link = next(
                (r for r in self.tables[LINK] if r["name"] == body.get("interface")),
                None,
            )
            if not link or any(r["interface"] == body["interface"] for r in rows):
                return "no interface for it, or it has a server"
            net = IPv4Interface(link["ip"].replace(" ", "/")).network
            if any(
                IPv4Interface(x[k] + "/32").ip not in net
                for x in body["ip-range"]
                for k in ("start-ip", "end-ip")
            ):
                return "a range outside the interface"
        elif table == ADDRESS:
            if body.get("type") == "fqdn" and not body.get("fqdn"):
                return "no name"
        elif table == SERVICE:
            if not (
                body.get("tcp-portrange")
                or body.get("udp-portrange")
                or body.get("protocol") == "ICMP"
            ):
                return "no ports"
        elif table == POLICY:
            if len(body["name"]) > 35 or any(r["name"] == body["name"] for r in rows):
                return "a policy name that is too long or taken"
            if not names("srcintf") <= links | {"any"} or not names(
                "dstintf"
            ) <= links | {"any"}:
                return "an interface that is not there"
            if not names("srcaddr") | names("dstaddr") <= {
                r["name"] for r in self.tables[ADDRESS]
            }:
                return "an address that is not there"
            if not names("service") <= {r["name"] for r in self.tables[SERVICE]}:
                return "a service that is not there"
        return ""  # fmt: skip

    def _used(self, table, row):
        """Whether something else still names this object."""
        name = row.get("name")
        others = [r for t, rows in self.tables.items() if t != table for r in rows]
        if table == LINK:
            return any(r.get("interface") == name for r in self.tables[DHCP] + self.tables[LINK]) or f'"{name}"' in json.dumps(self.tables[POLICY])  # fmt: skip
        if table in (ADDRESS, SERVICE):
            return f'{{"name": "{name}"}}' in json.dumps(others)
        return False

    def __call__(self, request):
        if self.fault.dead:
            raise httpx.ConnectError("no answer")
        path = unquote(request.url.path).removeprefix("/api/v2/")
        good = request.headers.get("authorization")
        if path == "authentication":
            if request.method == "DELETE":
                return httpx.Response(200)
            body = json.loads(request.content)
            if (body["username"], body["password"]) != ADMIN:
                return httpx.Response(200, json={"status_message": "LOGIN_FAILED"})
            self.signed += 1
            return httpx.Response(200, json={"status_message": "LOGIN_SUCCESS", "session_key": "asadmin"})  # fmt: skip
        if good not in ("Bearer " + KEY, "Bearer asadmin"):
            return httpx.Response(401)
        if request.method == "GET":
            found = {
                "cmdb/system/global": self.glob,
                "cmdb/system/settings": self.own,
                "cmdb/system/central-management": self.boss,
                "cmdb/system/ha": self.ha,
                "monitor/system/ha-checksums": self.sums,
                "cmdb/system/dns": self.dns,
                "monitor/router/ipv4": self.live,
                **self.tables,
            }.get(path)
            if found is None:
                return httpx.Response(404)
            return httpx.Response(200, json={"results": found, "vdom": "root", "status": "success"})  # fmt: skip
        self.sent.append((request.method, path))
        fault = self.fault.next()
        if self.fault.dead or fault == "lost":
            raise httpx.ReadTimeout("gone")
        table = max((t for t in self.tables if path.startswith(t)), key=len)
        if fault == "refuse" or (self.readonly and good != "Bearer asadmin"):
            return httpx.Response(403)
        rows, uid = self.tables[table], KEYS[table]
        key = path.removeprefix(table).strip("/")
        row = next((r for r in rows if str(r[uid]) == key), None)
        body = json.loads(request.content or b"null")
        if request.method == "POST":
            if any(str(r[uid]) == str(body[uid]) for r in rows) or self._wrong(table, body, rows):  # fmt: skip
                return httpx.Response(500, json={"status": "error"})
            rows.append(body)
        elif row is None:
            return httpx.Response(404, json={"status": "error"})
        elif request.method == "DELETE":
            if self._used(table, row):
                return httpx.Response(500, json={"status": "error"})
            rows.remove(row)
        elif request.url.params.get("action") == "move":
            before = next(r for r in rows if str(r[uid]) == request.url.params["before"])  # fmt: skip
            rows.remove(row)
            rows.insert(rows.index(before), row)
        else:
            row.update(body)  # a change to something that is there: Stratum sends none
        if fault == "done":
            raise httpx.ReadTimeout("gone")
        return httpx.Response(200, json={"status": "success"})


class Box:
    """The parts of Fireware that the quarantine network reads and writes, over real SSH."""

    def __init__(self, fault=None):
        self.fault = fault or Fault()
        self.users = {ADMIN[0]: ADMIN[1]}
        # By number. Only an interface of the type VLAN carries VLANs.
        self.ports = {0: "External", 1: "Trusted", 2: "Optional", 3: "VLAN", 4: "Disabled"}  # fmt: skip
        self.vlans = {"staff": {"id": 10, "zone": "trusted", "address": "10.2.10.1/24", "members": {3: "tagged"}}}  # fmt: skip
        self.rules = {
            "WatchGuard": {"type": "WG-Firebox-Mgmt", "from": "alias Any-Trusted", "to": "alias Firebox", "action": "allowed"},
            "Outgoing": {"type": "TCP-UDP", "from": "alias Any-Trusted", "to": "alias Any-External", "action": "allowed"},
        }  # fmt: skip
        self.seen: list = []
        self.tags = ""
        self.locked = False
        self.broken = ""  # a network of the customer's that a command took down

    def state(self):
        return copy.deepcopy([self.ports, self.vlans, self.rules])

    def own_objects(self):
        return sorted(x for x in [*self.vlans, *self.rules] if x.startswith("stratum-"))

    def factory(self):
        box = self

        class Server(asyncssh.SSHServer):
            def begin_auth(self, username):
                return True

            def password_auth_supported(self):
                return True

            def validate_password(self, username, password):
                return box.users.get(username) == password and not box.fault.dead

        return Server()

    def aliases(self):
        return {"Any", "Any-Trusted", "Any-Optional", "Any-External", "Trusted", "Optional", "External", "Firebox", *self.vlans}  # fmt: skip

    def _bad_rule(self, draft):
        """An alias in a policy that the Firebox does not have."""
        for side in (draft.get("from", ""), draft.get("to", "")):
            for name in re.findall(r"alias (\S+)", side):
                if name not in self.aliases():
                    return True
        return not draft.get("type")

    async def shell(self, process):
        mode, name, draft = [], None, {}
        out = process.stdout.write
        out("\r\n--\r\n-- WatchGuard Fireware OS\r\n--\r\n")
        while True:
            where = f"({'/'.join(mode)})" if mode else ""
            out(f"WG{self.tags}{where}#")
            command = (await process.stdin.readline()).strip()
            if self.fault.dead:
                return process.exit(1)
            out(command + "\r\n")
            self.seen.append(command)
            word = command.split()
            if not word:
                continue
            if command == "exit":
                if not mode:
                    return process.exit(0)
                mode.pop()
                continue
            if word[0] == "show":
                out(self.show(command[5:]).replace("\n", "\r\n") + "\r\n")
                continue
            if command == "configure" and not mode:
                if self.locked:
                    out("% Error: the configuration is locked\r\n")
                else:
                    mode = ["config"]
                continue
            if command == "policy" and mode == ["config"]:
                mode.append("policy")
                continue
            if word[0] == "vlan" and mode == ["config"]:
                # Entering a mode changes nothing yet.
                name, draft = word[1], copy.deepcopy(self.vlans.get(word[1], {}))
                mode.append(f"vlan-{name}")
                continue
            if word[0] == "rule" and mode[-1:] == ["policy"]:
                name, draft = word[1], dict(self.rules.get(word[1], {}))
                mode.append(f"rule-{name}")
                continue
            if mode and mode[-1].startswith("rule-") and command != "apply":
                if word[0] == "policy-type":
                    source, target = command.split(" from ")[1].split(" to ")
                    draft.update(type=word[1], **{"from": source, "to": target})
                elif word[0] == "firewall" and word[1] in ("allowed", "denied"):
                    draft["action"] = word[1]
                elif command == "logging log-message enable":
                    draft["log"] = True
                else:
                    out("% Unrecognized command.\r\n")
                continue
            # From here on the command changes the Firebox.
            fault = self.fault.next()
            if self.fault.dead or fault == "lost":
                return process.exit(1)
            if fault == "refuse":
                out("% Error: not now\r\n")
                continue
            problem = self.change(mode, word, command, name, draft)
            if fault == "done":
                return process.exit(1)
            if problem:
                out(f"% Error: {problem}\r\n")

    def change(self, mode, word, command, name, draft):
        """Do one command. Why not, or ""."""
        if word[:2] == ["no", "vlan"] and mode == ["config"]:
            if word[2] not in self.vlans:
                return "no such VLAN"
            if any(f"alias {word[2]}" in f"{r['from']} {r['to']}" for r in self.rules.values()):  # fmt: skip
                return "the VLAN is used by a policy"
            del self.vlans[word[2]]
        elif word[:2] == ["no", "rule"] and mode[-1:] == ["policy"]:
            if word[2] not in self.rules:
                return "no such policy"
            draft.clear()
            draft.update(gone=word[2])  # counts with the next apply, as on a Firebox
            del self.rules[word[2]]
        elif command == "apply" and "policy" in mode:
            if mode[-1].startswith("rule-"):
                if self._bad_rule(draft):
                    return "the policy names something that is not there"
                self.rules[name] = dict(draft)
        elif mode and mode[-1].startswith("vlan-"):
            if word[0] == "vlan-id":
                found = re.fullmatch(r"vlan-id (\d+) security-zone (\w+) (\S+)((?: member \d+ (?:tagged|untagged))+)", command)  # fmt: skip
                if not found:
                    return "Invalid input"
                members = {int(n): how for n, how in re.findall(r"member (\d+) (\w+)", found[4])}  # fmt: skip
                if any(v["id"] == int(found[1]) for k, v in self.vlans.items() if k != name):  # fmt: skip
                    return "the VLAN ID is in use"
                mine = IPv4Interface(found[3]).network
                if any(IPv4Interface(v["address"]).network.overlaps(mine) for k, v in self.vlans.items() if k != name):  # fmt: skip
                    return "the network overlaps another interface"
                for n in members:
                    if self.ports.get(n) != "VLAN":
                        # A real Firebox may refuse this, or may make the port a VLAN port
                        # and take its network away. The simulation assumes the worse.
                        self.broken = (
                            f"interface {n} ({self.ports.get(n)}) lost its network"
                        )
                        return "the interface is not of the type VLAN"
                self.vlans[name] = {"id": int(found[1]), "zone": found[2], "address": found[3], "members": members}  # fmt: skip
            elif word[0] == "dhcpserver" and name in self.vlans:
                self.vlans[name]["dhcp"] = command
            elif command == "intra-vlan-inspection enable" and name in self.vlans:
                self.vlans[name]["inspect"] = True
            else:
                return "Invalid input"
        else:
            return "Unrecognized command"
        return ""

    def show(self, what):
        if what == "sysinfo":
            return "System Name : edge-box\nModel : M470\nVersion : 12.12.6.B999999"
        if what.startswith("vlan"):
            asked = what[5:].strip()
            rows = {k: v for k, v in self.vlans.items() if not asked or k == asked}
            return "\n".join(f"{k}  id {v['id']}  {v['zone']}  {v['address']}" for k, v in rows.items()) or "% No such VLAN"  # fmt: skip
        if what == "rule":
            return "\n".join(self.rules)
        if what == "ip dns":
            return "DNS servers: 9.9.9.9 149.112.112.112"
        if what.startswith("interface "):
            n = int(what.split()[1])
            if n not in self.ports:
                return "% Invalid interface"
            return f"Interface {n}\n  Type : {self.ports[n]}\n  Status : up"
        return "% Unrecognized command"

    async def listen(self):
        server = await asyncssh.listen("127.0.0.1", 0, server_host_keys=[HOST_KEY], server_factory=self.factory, process_factory=self.shell, line_editor=False)  # fmt: skip
        return server, server.sockets[0].getsockname()[1]
