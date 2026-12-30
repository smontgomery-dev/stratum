"""One end of a site-to-site VPN on a Cisco ASA, a Juniper SRX and a MikroTik router
(site_vpn_shells.py), and tunnels between makes (site_vpn.py).

The firewalls are simulations of their command lines, written from the vendors' command
references. Nothing here was captured from a device, and no key here opens anything."""

import asyncio
import json
import re
import types
import typing

import asyncssh
import httpx
import pytest

import drivers
import fortigate_setup as setup
import remote_results
import site_vpn
import site_vpn_shells as shells
import test_firewall_setup as base
import test_site_vpn as two
import test_watchguard_setup as wgt
from test_firewall_setup import ADMIN, PIN
from test_site_vpn import post

NAME = "st-aus-dal-4f1a"
KEY = "presharedkeyfortestingonly"
ASA, SRX, TIK = "192.0.2.30", "192.0.2.40", "192.0.2.50"
WAN = {ASA: "8.8.4.30", SRX: "8.8.4.40", TIK: "8.8.4.50"}
PEER = "8.8.8.20"


class Asa(base.Asa):
    address = ASA
    up = False
    fail = ""  # the beginning of a command it loses the session at

    async def shell(self, process):
        self.process = process
        await super().shell(process)

    def start(self):
        return [
            "crypto ikev2 policy 1",
            " encryption aes-256",
            " integrity sha",
            " group 5",
            " prf sha",
            "nat (inside,outside) source dynamic any interface",
            "access-list outside_in extended permit icmp any any",
        ]

    def run(self, command):
        if self.mode == ">":
            assert command == "enable"
            self.asked = "Password: "
            return ""
        if self.fail and command.startswith(self.fail):
            self.process.channel.get_connection().abort()
            return ""
        if command.startswith("show "):
            return self.show(command[5:])
        if command == "terminal pager 0":
            return ""
        if command == "configure terminal":
            self.mode, self.under = "c", None
            return ""
        if command == "end":
            self.mode, self.under = "#", None
            return ""
        if command == "write memory":
            self.saved = list(self.state)
            return "Building configuration...\n[OK]"
        assert self.mode == "c", command
        s = self.state
        if command.startswith("clear configure tunnel-group "):
            self.drop(command.removeprefix("clear configure "))
            return ""
        if command.startswith("no "):
            what = command[3:]
            if what.startswith("object-group") and any(f" {what.split()[-1]} " in r + " " for r in s if r.startswith("nat ")):  # fmt: skip
                return "ERROR: unable to delete object-group. It is being used."
            self.drop(what)
            return ""
        head = re.match(r"(object-group network \S+|crypto ipsec ikev2 ipsec-proposal \S+|crypto ikev2 policy \d+|tunnel-group \S+ ipsec-attributes)$", command)  # fmt: skip
        if head:
            self.under = command
            if command not in s:
                s.append(command)
            return ""
        if re.match(r"(network-object|protocol esp|encryption|integrity|prf|group|lifetime|ikev2 (local|remote)-authentication) ", command):  # fmt: skip
            assert self.under, command
            if command.startswith("ikev2 "):
                command = command.rsplit(" ", 1)[0] + " *****"
            at = s.index(self.under) + 1
            while at < len(s) and s[at].startswith(" "):
                at += 1
            s.insert(at, " " + command)
            return ""
        self.under = None
        if command.startswith("nat ("):
            words = command.split()
            assert words[2] == "1", "above the other NAT rules"
            assert f"object-group network {words[5]}" in s
            s.insert(next(n for n, r in enumerate(s) if r.startswith("nat ")), " ".join(words[:2] + words[3:]))  # fmt: skip
            return ""
        if " match address " in command:
            assert any(r.startswith(f"access-list {command.split()[-1]} ") for r in s)
        if " set ikev2 ipsec-proposal " in command:
            assert f"crypto ipsec ikev2 ipsec-proposal {command.split()[-1]}" in s
        assert re.match(r"(access-list \S+ extended permit ip|crypto map \S+ (\d+ (match|set)|interface) |crypto ikev2 enable |tunnel-group \S+ type ipsec-l2l)", command), command  # fmt: skip
        if command not in s:
            s.append(command)
        return ""

    def drop(self, what):
        s, keep, gone = self.state, [], False
        for r in s:
            if r.startswith(" "):
                if not gone:
                    keep.append(r)
                continue
            gone = r == what or r.startswith(what + " ")
            if not gone:
                keep.append(r)
        self.state = keep

    def show(self, what):
        if what == "mode":
            return "Security context mode: single"
        if what == "failover":
            return "Failover Off"
        if what == "ip":
            return f"System IP Addresses:\nInterface   Name    IP address   Subnet mask    Method\nEthernet1/1 outside {WAN[ASA]} 255.255.255.0 CONFIG\nEthernet1/2 inside  10.3.0.1    255.255.255.0 CONFIG\nCurrent IP Addresses:\nInterface   Name    IP address   Subnet mask    Method\nEthernet1/1 outside {WAN[ASA]} 255.255.255.0 CONFIG\nEthernet1/2 inside  10.3.0.1    255.255.255.0 CONFIG"  # fmt: skip
        if what == "route":
            return "Codes: L - local, C - connected, S - static\nGateway of last resort is 8.8.4.1 to network 0.0.0.0\n\nS*       0.0.0.0 0.0.0.0 [1/0] via 8.8.4.1, outside\nC        8.8.4.0 255.255.255.0 is directly connected, outside\nC        10.3.0.0 255.255.255.0 is directly connected, inside\nL        10.3.0.1 255.255.255.255 is directly connected, inside\nS        10.3.9.0 255.255.255.0 [1/0] via 10.3.0.254, inside"  # fmt: skip
        if what.startswith("crypto ipsec sa peer"):
            return "    current outbound spi: 0A1B2C3D" if self.up else f"There are no ipsec sas for peer {what.split()[-1]}"  # fmt: skip
        part, out, inside = what.removeprefix("running-config "), [], False
        for r in self.state:
            if not r.startswith(" "):
                inside = r.removeprefix("no ").startswith(part)
            if inside:
                out.append(r)
        return "\n".join(out)


class Srx(base.Srx):
    address = SRX
    up = False

    def start(self):
        self.draft = self.before = None
        return [
            "set interfaces ge-0/0/0 unit 0 family inet address 8.8.4.40/24",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.4.0.1/24",
            "set interfaces st0 unit 1 family inet",
            "set security zones security-zone untrust interfaces ge-0/0/0.0",
            "set security zones security-zone untrust host-inbound-traffic system-services ssh",
            "set security zones security-zone trust interfaces ge-0/0/1.0",
            "set security zones security-zone trust host-inbound-traffic system-services all",
        ]

    def run(self, command):
        if command.startswith("set cli"):
            return "Screen length set to 0"
        if command == "configure exclusive":
            self.mode, self.draft = "e", list(self.state)
            return "warning: uncommitted changes will be discarded on exit\nEntering configuration mode"  # fmt: skip
        if command.startswith("show"):
            return self.show(command)
        assert self.mode, command
        if command.startswith("set "):
            assert re.match(r"set (applications application \S+ term t\d+ protocol (tcp|udp) destination-port \d+-\d+$|interfaces st0 unit \d+ family inet$|security (ike|ipsec|zones|policies|address-book) |routing-options static route )", command), command  # fmt: skip
            if command not in self.draft:
                self.draft.append(command)
            return ""
        if command.startswith("delete "):
            what = "set " + command[7:]
            self.draft = [r for r in self.draft if r != what and not r.startswith(what + " ")]  # fmt: skip
            return ""
        if command == "rollback 0":
            self.draft = list(self.state)
            return "load complete"
        if command == "commit confirmed 5":
            if "error" in self.outcome:
                return self.outcome
            self.before, self.state = self.state, list(self.draft)
            return "commit confirmed will be automatically rolled back in 5 minutes unless confirmed\n" + self.outcome  # fmt: skip
        assert command == "commit", command
        if "error" in self.outcome:
            return self.outcome
        self.before, self.state = None, list(self.draft)
        return "commit complete"

    def late(self):
        """Five minutes without the second commit."""
        self.state, self.before = self.before, None

    def show(self, command):
        if "terse" in command and "interfaces" in command:
            return "Interface               Admin Link Proto    Local                 Remote\nge-0/0/0                up    up\nge-0/0/0.0              up    up   inet     8.8.4.40/24\nge-0/0/1.0              up    up   inet     10.4.0.1/24\nlo0.16384               up    up   inet     127.0.0.1           --> 0/0\nst0.1                   up    down inet"  # fmt: skip
        if "show route" in command:
            return "inet.0: 5 destinations, 5 routes (5 active, 0 holddown, 0 hidden)\n+ = Active Route, - = Last Active, * = Both\n\nA V Destination        P Prf   Metric 1   Metric 2  Next hop        AS path\n* ? 0.0.0.0/0          S   5                       >8.8.4.1\n* ? 8.8.4.0/24         D   0                       >ge-0/0/0.0\n* ? 8.8.4.40/32        L   0                        Local\n* ? 10.4.0.0/24        D   0                       >ge-0/0/1.0\n* ? 10.4.9.0/24        S   5                       >10.4.0.254"  # fmt: skip
        if "security-associations" in command:
            return "  Total active tunnels: 1\n  ID    Algorithm       SPI      Life:sec/kb  Mon lsys Port  Gateway\n  <131073 ESP:aes-cbc-256/sha256 6f2b 3402/ unlim - root 500 8.8.8.20" if self.up else "  Total active tunnels: 0"  # fmt: skip
        if found := re.match(r"show configuration ?(.*?) ?\| display set", command):
            return "\n".join(r for r in self.state if r.startswith(("set " + found[1]).strip()))  # fmt: skip
        assert self.mode, command  # in configuration mode: the candidate
        return "\n".join(r for r in self.draft if r.startswith("set " + command[5:] + " "))  # fmt: skip


class Router(base.Router):
    address = TIK
    up = False

    def start(self):
        return {
            "/ip address": [
                {"address": "8.8.4.50/24", "interface": "ether1", "actual-interface": "ether1"},
                {"address": "10.5.0.1/24", "interface": "bridge", "actual-interface": "bridge"},
            ],
            "/ip route": [
                {".flags": "As", "dst-address": "0.0.0.0/0", "gateway": "8.8.4.1", "immediate-gw": "8.8.4.1%ether1"},
                {".flags": "Ac", "dst-address": "10.5.0.0/24", "gateway": "bridge", "immediate-gw": "bridge"},
                {".flags": "As", "dst-address": "10.5.9.0/24", "gateway": "10.5.0.254", "immediate-gw": "10.5.0.254%bridge"},
            ],
            "/ip firewall nat": [{"chain": "srcnat", "action": "masquerade", "out-interface": "ether1"}],
            "/ip firewall filter": [{"chain": "forward", "action": "fasttrack-connection"}, {"chain": "input", "action": "drop"}],
            "/ip ipsec profile": [{"name": "default"}],
            "/ip ipsec proposal": [{"name": "default"}],
            "/ip ipsec peer": [],
            "/ip ipsec identity": [],
            "/ip ipsec policy": [{"template": "yes"}],
        }  # fmt: skip

    def run(self, command):
        s = self.state
        if command.startswith("/system resource"):
            return f"                   uptime: 1d\r\n                  version: {getattr(self, 'release', '7.16.1')} (stable)\r\n               board-name: RB5009\r\n"  # fmt: skip
        if found := re.fullmatch(r"(/ip [a-z ]+) print terse", command):
            return "".join(
                f"{n:2} {r.get('.flags', '')} " + " ".join(f"{k}={v}" for k, v in r.items() if k != ".flags") + "\r\n"
                for n, r in enumerate(s[found[1]])
            )  # fmt: skip
        if found := re.fullmatch(
            r":put \[:len \[(/ip [a-z ]+) find ?(.*)\]\]", command
        ):
            return f"{len(self.find(found[1], found[2]))}\r\n"
        if found := re.fullmatch(r"(/ip [a-z ]+) remove \[find (.*)\]", command):
            for row in self.find(found[1], found[2]):
                if row.get("name") and any(row["name"] in (x.get("peer"), x.get("profile"), x.get("proposal")) for t in s.values() for x in t if x is not row):  # fmt: skip
                    return "failure: it is in use\r\n"
                s[found[1]].remove(row)
            return ""
        found = re.fullmatch(r"(/ip [a-z ]+) add (.*)", command)
        assert found, command
        row = dict(re.findall(r'([\w-]+)="?([^"\s]*)"?', found[2]))
        table = s[found[1]]
        for k, there in (("peer", "/ip ipsec peer"), ("profile", "/ip ipsec profile"), ("proposal", "/ip ipsec proposal")):  # fmt: skip
            if k in row and not any(x.get("name") == row[k] for x in s[there]):
                return f"input does not match any value of {k}\r\n"
        if row.get("dh-group") == "ecp384" and getattr(self, "old", False):
            return "input does not match any value of dh-group\r\n"
        if "place-before" in row:
            assert table, "place-before needs a rule to be before"
            table.insert(int(row.pop("place-before")), row)
        else:
            table.append(row)
        if found[1] == "/ip ipsec policy":
            row["ph2-state"] = "established" if self.up else "no-phase2"
        return ""

    def find(self, table, where):
        want = dict(re.findall(r'([\w-]+)="?([^"\s]*)"?', where))
        return [r for r in self.state[table] if all(r.get(k) == v for k, v in want.items())]  # fmt: skip


BOXES = {"asa": Asa, "srx": Srx, "mikrotik": Router}
LINK = {"asa": "outside", "srx": "ge-0/0/0.0", "mikrotik": "ether1"}
NETS = {"asa": "10.3", "srx": "10.4", "mikrotik": "10.5"}


def task(make, **more):
    local = [f"{NETS[make]}.0.0/24", f"{NETS[make]}.9.0/24"]
    remote = ["10.2.0.0/24", "10.2.8.0/22"]
    return {
        "name": NAME,
        "public": WAN[BOXES[make].address],
        "peer": PEER,
        "local": local,
        "remote": remote,
        "pairs": [[a, b] for a in local for b in remote],
        "dh": 14,
        "link": LINK[make],
        "key": KEY,
        **more,
    }


@pytest.fixture(autouse=True)
def allowed(monkeypatch):
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")


async def serve(monkeypatch, boxes):
    """SSH to the address of each box goes to its simulation."""
    ports, listeners = {}, []
    for box in boxes:
        listener, ports[box.address] = await box.listen()
        listeners.append(listener)

    def connect(address, **kw):
        assert kw["port"] in (22, 4118)
        return base.CONNECT("127.0.0.1", **{**kw, "port": ports[address]})

    async def host_key(address, at=22, legacy=False):
        return await base.HOST_KEY("127.0.0.1", ports[address], legacy)

    monkeypatch.setattr(drivers, "ssh_connect", connect)
    monkeypatch.setattr(drivers, "host_key", host_key)
    return listeners


def run(monkeypatch, box, op, sign=ADMIN, pin=PIN, **more):
    job = {**task(box.make), "make": box.make, "op": "vpn-" + op, "approve": "", "sign": sign and list(sign), "pin": pin, "port": None, "enable": Asa.enable, **more}  # fmt: skip

    async def main():
        listeners = await serve(monkeypatch, [box])
        try:
            return await setup.run(box.address, ("stratum", "a\nb"), job)
        finally:
            for x in listeners:
                x.close()

    found = json.loads(json.dumps(asyncio.run(main())))
    remote_results.Check.model_validate(found)  # what a relay may answer
    return found


def apply(monkeypatch, box, **more):
    found = run(monkeypatch, box, "read", **more)
    assert found["status"] == "online", found
    own = {k: v for k, v in more.items() if k not in ("sign", "pin")}
    lines = site_vpn.MAKES[box.make].lines(found["vpn"], {**task(box.make), **own})
    return run(monkeypatch, box, "apply", approve=setup.digest(lines), **more)


def text(box):
    if hasattr(box, "vpn"):
        return json.dumps(box.vpn)
    s = box.state
    return "\n".join(s) if isinstance(s, list) else json.dumps(s)


# ---------------------------------------------------------------- each end


def test_what_an_asa_has(monkeypatch):
    found = run(monkeypatch, Asa(), "read")
    assert found["status"] == "online", found
    vpn = found["vpn"]
    assert [(x["name"], x["address"], x["wan"]) for x in vpn["links"]] == [("outside", "8.8.4.30", True), ("inside", "10.3.0.1", False)]  # fmt: skip
    assert {"to": "10.3.9.0/24", "link": "inside"} in vpn["routes"]
    assert not any(r["to"].endswith("/32") for r in vpn["routes"])


def test_an_end_on_an_asa(monkeypatch):
    box = Asa()
    before = list(box.state)
    found = apply(monkeypatch, box)
    assert found["status"] == "online", found
    assert [(x["part"], x["state"]) for x in found["setup"]] == [("tunnel", "done"), ("nat", "done"), ("policy", "done"), ("commit", "done")]  # fmt: skip
    assert "IKEv2 policy 100 is added and IKEv2 turned on at outside" in found["setup"][0]["detail"]  # fmt: skip
    s = box.state
    for row in (
        f"access-list {NAME} extended permit ip 10.3.9.0 255.255.255.0 10.2.8.0 255.255.252.0",
        f"crypto map stratum-map 10 match address {NAME}",
        f"crypto map stratum-map 10 set peer {PEER}",
        f"crypto map stratum-map 10 set ikev2 ipsec-proposal {NAME}",
        "crypto map stratum-map 10 set pfs group14",
        "crypto map stratum-map interface outside",
        "crypto ikev2 enable outside",
        f"tunnel-group {PEER} type ipsec-l2l",
        " ikev2 remote-authentication pre-shared-key *****",
        " protocol esp integrity sha-256",
        " group 14",
    ):  # fmt: skip
        assert row in s, row
    nat = [r for r in s if r.startswith("nat ")]
    assert nat[0] == f"nat (inside,outside) source static {NAME}-local {NAME}-local destination static {NAME}-remote {NAME}-remote no-proxy-arp route-lookup"  # fmt: skip
    assert len(nat) == 2 and box.saved == s
    assert KEY not in json.dumps(found)
    assert run(monkeypatch, box, "state")["setup"][0]["detail"] == "down"
    box.up = True
    assert run(monkeypatch, box, "state")["setup"][0]["detail"] == "up"
    # A second tunnel uses the crypto map and the policy that are there.
    again = task("asa", name="st-aus-hou-0b0b", peer="8.8.8.99", remote=["10.7.0.0/24"], pairs=[["10.3.0.0/24", "10.7.0.0/24"]], local=["10.3.0.0/24"])  # fmt: skip
    found = apply(monkeypatch, box, **again)
    assert found["status"] == "online", found
    assert "entry 20 of the crypto map stratum-map" in found["setup"][0]["detail"]
    assert "policy" not in found["setup"][0]["detail"].split("Stratum.")[1]
    assert run(monkeypatch, box, "remove", name="st-aus-hou-0b0b")["status"] == "online"
    assert "crypto map stratum-map interface outside" in box.state
    # The removal: the policy and IKEv2 stay, as the review said.
    found = run(monkeypatch, box, "remove")
    assert found["status"] == "online" and "Deleted" in found["setup"][0]["detail"]
    assert sorted(box.state) == sorted([*before, "crypto ikev2 policy 100", " encryption aes-256", " integrity sha256", " prf sha256", " group 14", " lifetime seconds 28800", "crypto ikev2 enable outside"])  # fmt: skip
    assert box.saved == box.state
    assert run(monkeypatch, box, "state")["setup"][0]["detail"] == "gone"
    assert "Nothing of this tunnel" in run(monkeypatch, box, "remove")["setup"][0]["detail"]  # fmt: skip


@pytest.mark.parametrize("at", ["access-list", "nat", "tunnel-group 8.8.8.20 type", "ikev2 local", "crypto map stratum-map 10 set pfs", "write"])  # fmt: skip
@pytest.mark.parametrize("how", ["refused", "lost"])
def test_an_asa_that_fails_is_left_as_it_was(monkeypatch, at, how):
    box = Asa()
    before = list(box.state)
    setattr(box, "refuse" if how == "refused" else "fail", at)
    found = apply(monkeypatch, box)
    assert found["status"] == "error", found
    if at == "write":  # the way back cannot be saved either
        assert found["left"] is True and "could not take all" in found["reason"]
        return
    assert found["left"] is False and "took its changes back" in found["reason"], found
    assert box.state == before
    assert KEY not in json.dumps(found)


def test_an_asa_that_does_not_fit(monkeypatch):
    box = Asa()
    found = run(monkeypatch, box, "read")["vpn"]
    lines = shells.Asa.lines
    with pytest.raises(setup.Problem, match="cannot be behind a router"):
        lines(found, task("asa", public="8.8.4.99"))
    with pytest.raises(setup.Problem, match="no route to 10.99.0.0/24"):
        lines(found, task("asa", local=["10.99.0.0/24"]))
    with pytest.raises(setup.Problem, match="has the network 10.3.0.0/24"):
        lines(found, task("asa", remote=["10.3.0.0/16"]))
    box.state += [f"tunnel-group {PEER} type ipsec-l2l", "no sysopt connection permit-vpn"]  # fmt: skip
    found = run(monkeypatch, box, "read")["vpn"]
    with pytest.raises(setup.Problem, match="already has a tunnel group"):
        lines(found, task("asa"))
    said = lines(found, task("asa", peer="8.8.8.21"))
    assert said[2]["state"] == "skip" and "yourself" in said[2]["detail"]
    # Changed after the review.
    box = Asa()
    seen = run(monkeypatch, box, "read")["vpn"]
    approve = setup.digest(lines(seen, task("asa")))
    box.state.append("crypto map outside_map interface outside")
    found = run(monkeypatch, box, "apply", approve=approve)
    assert "changed since you checked" in found["reason"] and found["left"] is False


def test_an_end_on_an_srx(monkeypatch):
    box = Srx()
    before = list(box.state)
    found = apply(monkeypatch, box)
    assert found["status"] == "online" and found["job"] == 1, found
    assert [(x["part"], x["state"]) for x in found["setup"]] == [("tunnel", "done"), ("routes", "done"), ("policy", "done"), ("commit", "change")]  # fmt: skip
    assert "st0.2" in found["setup"][0]["detail"] and "IKE is allowed" in found["setup"][0]["detail"]  # fmt: skip
    s = box.state
    for row in (
        "set interfaces st0 unit 2 family inet",
        f"set security ike gateway {NAME} address {PEER}",
        f"set security ike gateway {NAME} external-interface ge-0/0/0.0",
        f"set security ike gateway {NAME} version v2-only",
        f"set security ike proposal {NAME} dh-group group14",
        f"set security ipsec vpn {NAME} bind-interface st0.2",
        f"set security ipsec vpn {NAME} traffic-selector t4 local-ip 10.4.9.0/24 remote-ip 10.2.8.0/22",
        f"set security zones security-zone {NAME} interfaces st0.2",
        f"set security policies from-zone trust to-zone {NAME} policy {NAME}-out then permit",
        f"set security policies from-zone {NAME} to-zone trust policy {NAME}-in match source-address {NAME}-remote-2",
        "set security zones security-zone untrust host-inbound-traffic system-services ike",
    ):  # fmt: skip
        assert row in s, row
    assert not any("routing-options" in r for r in s), "the selectors make the routes"
    assert box.before == before, "Junos still waits for the second commit"
    found = run(monkeypatch, box, "watch", job=1)
    assert found["status"] == "online" and box.before is None, found
    assert KEY not in json.dumps(found)
    box.up = True
    assert run(monkeypatch, box, "state")["setup"][0]["detail"] == "up"
    assert run(monkeypatch, box, "remove")["status"] == "online"
    assert box.state == [*before, "set security zones security-zone untrust host-inbound-traffic system-services ike"]  # fmt: skip
    assert run(monkeypatch, box, "state")["setup"][0]["detail"] == "gone"


def test_an_srx_with_everything_through_the_tunnel(monkeypatch):
    box = Srx()
    found = apply(monkeypatch, box, pairs=[["0.0.0.0/0", "0.0.0.0/0"]], dh=20)
    assert found["status"] == "online", found
    assert "set routing-options static route 10.2.8.0/22 next-hop st0.2" in box.state
    assert not any("traffic-selector" in r for r in box.state)
    assert f"set security ike proposal {NAME} dh-group group20" in box.state
    run(monkeypatch, box, "watch", job=1)
    assert run(monkeypatch, box, "remove")["status"] == "online"
    assert not any(NAME in r or "st0.2" in r or "routing-options" in r for r in box.state)  # fmt: skip


def test_an_srx_that_was_not_confirmed_took_it_back(monkeypatch):
    box = Srx()
    before = list(box.state)
    assert apply(monkeypatch, box)["job"] == 1
    box.late()
    found = run(monkeypatch, box, "watch", job=1)
    assert found["status"] == "error" and found["left"] is False
    assert "took it back" in found["reason"] and box.state == before
    # A commit that is refused leaves nothing.
    box.outcome = "error: configuration check-out failed"
    found = apply(monkeypatch, box)
    assert found["status"] == "error" and box.state == before, found
    assert "rollback 0" in box.seen


def test_an_end_on_a_mikrotik(monkeypatch):
    box = Router()
    before = json.loads(json.dumps(box.state))
    found = apply(monkeypatch, box)
    assert found["status"] == "online", found
    assert [(x["part"], x["state"]) for x in found["setup"]] == [("tunnel", "done"), ("nat", "done"), ("policy", "done")]  # fmt: skip
    s = box.state
    assert s["/ip ipsec profile"][1] == {"name": NAME, "dh-group": "modp2048", "enc-algorithm": "aes-256", "hash-algorithm": "sha256", "lifetime": "8h", "nat-traversal": "yes", "dpd-interval": "30s"}  # fmt: skip
    assert s["/ip ipsec peer"][0] | {"comment": NAME} == {"name": NAME, "address": f"{PEER}/32", "local-address": "8.8.4.50", "exchange-mode": "ike2", "profile": NAME, "comment": NAME}  # fmt: skip
    assert s["/ip ipsec identity"][0]["secret"] == KEY
    assert len([p for p in s["/ip ipsec policy"] if p.get("peer") == NAME]) == 4
    nat = s["/ip firewall nat"]
    assert [r["action"] for r in nat] == ["accept"] * 4 + ["masquerade"], "the bypass is first"  # fmt: skip
    rules = s["/ip firewall filter"]
    assert [r.get("comment") for r in rules] == [NAME] * 10 + [None, None]
    assert rules[0] == {"chain": "input", "action": "accept", "protocol": "ipsec-esp", "src-address": PEER, "comment": NAME}  # fmt: skip
    assert KEY not in json.dumps(found)
    assert run(monkeypatch, box, "state")["setup"][0]["detail"] == "down"
    for p in s["/ip ipsec policy"]:
        p["ph2-state"] = "established"
    assert run(monkeypatch, box, "state")["setup"][0]["detail"] == "up"
    assert run(monkeypatch, box, "remove")["status"] == "online"
    for p in before["/ip ipsec policy"]:
        p["ph2-state"] = "established"
    assert box.state == before
    assert run(monkeypatch, box, "state")["setup"][0]["detail"] == "gone"


def test_a_mikrotik_behind_a_router_names_itself(monkeypatch):
    box = Router()
    assert apply(monkeypatch, box, public="8.8.4.77")["status"] == "online"
    assert box.state["/ip ipsec identity"][0]["my-id"] == "address:8.8.4.77"


@pytest.mark.parametrize("at", ["/ip ipsec proposal add", "/ip ipsec policy add", "/ip firewall nat add", "/ip firewall filter add chain=input"])  # fmt: skip
def test_a_mikrotik_that_fails_is_left_as_it_was(monkeypatch, at):
    box = Router()
    before = json.loads(json.dumps(box.state))
    box.refuse = at
    found = apply(monkeypatch, box)
    assert found["status"] == "error" and found["left"] is False, found
    assert "took its changes back" in found["reason"] and box.state == before


def test_an_old_routeros_is_refused(monkeypatch):
    box = Router()
    box.release = "6.40.9"
    assert "before 6.44" in run(monkeypatch, box, "read")["reason"]


# ---------------------------------------------------------------- the sign-in


@pytest.mark.parametrize("make", ["asa", "srx", "mikrotik"])
def test_nothing_is_sent_to_a_key_nobody_compared(monkeypatch, make):
    box = BOXES[make]()
    found = run(monkeypatch, box, "read", pin=None)
    assert found["status"] == "error" and found["fingerprint"] == PIN
    assert site_vpn._refused(found) and not box.seen
    found = run(monkeypatch, box, "apply", pin="0" * 64)
    assert found["fingerprint"] == PIN and found["left"] is False and not box.seen
    found = run(monkeypatch, box, "read", sign=("netadmin", "wrong"))
    assert site_vpn._refused(found) and "fingerprint" not in found and not box.seen
    found = run(monkeypatch, box, "read", sign=None)
    assert site_vpn._refused(found) and not box.seen


def test_the_enable_password_of_an_asa(monkeypatch):
    found = run(monkeypatch, Asa(), "read", enable="wrong")
    assert "enable password" in found["reason"] and site_vpn._refused(found)


# ---------------------------------------------------------------- between makes


@pytest.fixture
def two_pair(client, monkeypatch):
    """The pair of test_site_vpn.py, with an ASA, an SRX and a MikroTik beside it."""
    gen = two.pair.__wrapped__(client, monkeypatch)
    at = next(gen)
    at.shells = {ASA: Asa(), SRX: Srx(), TIK: Router()}
    at.asa = two.add("houston-fw", "Houston", "asa", ASA, key=None)
    at.srx = two.add("elpaso-fw", "El Paso", "srx", SRX, key=None)
    at.tik = two.add("waco-fw", "Waco", "mikrotik", TIK, key=None)
    box = BOXES["watchguard"]()  # with the administrator and the key of the others
    box.users, box.key = {ADMIN[0]: [ADMIN[1], "Device-Administrator"]}, base.KEY
    at.shells[box.address] = box
    at.wg = two.add("laredo-fw", "Laredo", "watchguard", box.address, key=None)
    at.webs = {Opn.address: Opn()}
    at.opn = two.add("tyler-fw", "Tyler", "opnsense", Opn.address, key=None)
    at.webs[Xg.address] = Xg()
    at.sph = two.add("lubbock-fw", "Lubbock", "sophos", Xg.address, key=None)
    inner = setup.run  # what the pair put there: the HTTPS simulations

    async def run(address, account, task, transport=None, opener=None):
        if address in at.webs:
            at.tasks.append((address, task))
            return await REAL(address, account, task, httpx.MockTransport(at.webs[address]))  # fmt: skip
        if address not in at.shells:
            return await inner(address, account, task, transport, opener)
        at.tasks.append((address, task))
        listeners = await serve(monkeypatch, [at.shells[address]])
        try:
            return await REAL(address, account, task)
        finally:
            for x in listeners:
                x.close()

    monkeypatch.setattr(setup, "run", run)
    yield at
    next(gen, None)


REAL = setup.run
SIGN = {"username": ADMIN[0], "password": ADMIN[1], "pin": PIN, "enable": Asa.enable}
SIDES = {
    "asa": {"link": "outside", "public": WAN[ASA], "networks": ["10.3.0.0/24", "10.3.9.0/24"]},
    "srx": {"link": "ge-0/0/0.0", "public": WAN[SRX], "networks": ["10.4.0.0/24"]},
    "tik": {"link": "ether1", "public": WAN[TIK], "networks": ["10.5.0.0/24"]},
    "forti": {"link": "wan1", "public": two.WAN[two.FORTI], "networks": ["10.1.0.0/24"]},
    "palo": {"link": "ethernet1/1", "public": two.WAN[two.PALO], "networks": ["10.2.0.0/24"]},
}  # fmt: skip
SIDES["wg"] = {"link": "External", "public": "8.8.4.60", "networks": ["10.6.0.0/24"]}
SIDES["opn"] = {"link": "wan", "public": "8.8.4.70", "networks": ["10.7.0.0/24"]}
SIDES["sph"] = {"link": "PortB", "public": "8.8.4.80", "networks": ["10.8.0.0/24"]}
SIGNED = ("asa", "srx", "tik", "wg", "opn", "sph")
OPN = {"username": "apikey0123", "password": "apisecret0123"}
SPH = {"username": ADMIN[0], "password": ADMIN[1]}
OWN = {"opn": OPN, "sph": SPH, "opnsense": OPN, "sophos": SPH}  # not the SSH sign-in


def want(at, a, b):
    return {"sides": [{"device": getattr(at, k), **SIDES[k], **({"sign": OWN.get(k, SIGN)} if k in SIGNED else {})} for k in (a, b)]}  # fmt: skip


def go(at, uid, sign=None):
    """Step after step, as the page does: a sign-in goes to the firewall it is for."""
    for _ in range(14):
        now = post(at, f"/{uid}/step")
        if "need" in now and sign and now["sides"][now["need"]]["platform"] in site_vpn.RIGHTS:  # fmt: skip
            raise AssertionError(now)
        if "need" in now and sign:
            mine = OWN.get(now["sides"][now["need"]]["platform"], sign)
            now = post(at, f"/{uid}/step", sign=mine)
        if now["state"] in ("active", "removed") or "need" in now or now.get("stuck"):
            return now
    raise AssertionError(now)


def build(at, a, b):
    body = want(at, a, b)
    seen = post(at, "/plan", **body)
    assert seen["ready"], seen
    for side, found in zip(body["sides"], seen["sides"], strict=True):
        side["approve"] = found["approve"]
        side.pop("sign", None)
    made = post(at, "", **body, name=seen["name"])
    return seen, go(at, made["id"], SIGN)


def test_the_list_says_which_firewalls_sign_in(two_pair):
    found = {f["name"]: f for f in two_pair.client.get("/site-vpn").json()["firewalls"]}
    assert found["houston-fw"] == {"id": two_pair.asa, "name": "houston-fw", "site": "Houston", "platform": "asa", "why": "", "sign": True, "enable": True}  # fmt: skip
    assert found["elpaso-fw"]["sign"] and not found["elpaso-fw"]["enable"]
    assert "sign" not in found["austin-fw"]


def test_a_firewall_over_ssh_asks_for_a_sign_in_and_its_key(two_pair):
    at = two_pair
    found = post(at, "/read", device=at.asa)
    assert found["sign"] is True and "Sign in as an administrator" in found["error"]
    assert not at.tasks, "no job without a sign-in"
    found = post(at, "/read", device=at.asa, sign={**SIGN, "pin": None})
    assert found["sign"] is True and found["fingerprint"] == PIN
    assert not at.shells[ASA].seen
    found = post(at, "/read", device=at.asa, sign=SIGN)
    assert found["links"][0] == {"name": "outside", "address": WAN[ASA], "moves": False, "open": True}  # fmt: skip
    assert [n["network"] for n in found["networks"] if n["ticked"]] == ["10.3.0.0/24", "10.3.9.0/24"]  # fmt: skip


@pytest.mark.parametrize(
    "a, b",
    [("asa", "forti"), ("palo", "asa"), ("srx", "forti"), ("srx", "palo"), ("tik", "forti"), ("asa", "srx"), ("asa", "tik"), ("srx", "tik"), ("wg", "forti"), ("palo", "wg"), ("wg", "asa"), ("srx", "wg"), ("wg", "tik"), ("sph", "forti"), ("palo", "sph"), ("sph", "asa"), ("srx", "sph"), ("sph", "opn"), ("wg", "sph"), ("opn", "forti"), ("palo", "opn"), ("opn", "asa"), ("srx", "opn"), ("opn", "wg")],
)  # fmt: skip
def test_any_two_makes(two_pair, a, b):
    at = two_pair
    seen, now = build(at, a, b)
    assert now["state"] == "active", now
    name = seen["name"]
    applied = {address: t for address, t in at.tasks if t["op"] == "vpn-apply"}
    assert len(applied) == 2
    routed = {a, b} <= {"srx", "forti", "palo"}
    for t in applied.values():
        assert (t["pairs"] == [["0.0.0.0/0"] * 2]) is routed
        if not routed:  # its own network first, at both ends
            assert all(p[0] in t["local"] and p[1] in t["remote"] for p in t["pairs"])
        assert t["dh"] == (14 if {"opn", "sph"} & {a, b} else 20)
    keys = {t["key"] for t in applied.values()}
    assert len(keys) == 1 and len(keys.pop()) == 40
    for address, box in at.shells.items():
        assert (name in text(box)) is (address in applied)
    assert (name in json.dumps(at.webs[Opn.address].rows)) is ("opn" in (a, b))
    assert bool(at.webs[Xg.address].mine()) is ("sph" in (a, b))
    row = two.stored()[0]
    assert row["secret"] is None and SIGN["password"] not in json.dumps(dict(row))
    assert PIN not in json.dumps(dict(row))
    # Asking whether it is up needs the sign-ins again, and says so without them.
    live = post(at, f"/{now['id']}/test")["sides"]
    assert sorted(x["sign"] for x in live) == sorted(k in SIGNED for k in (a, b))
    assert all(x["state"] == "unknown" for x in live if x["sign"])
    signs = {getattr(at, k): OWN.get(k, SIGN) for k in (a, b) if k in SIGNED}
    live = post(at, f"/{now['id']}/test", signs=signs)["sides"]
    assert all(x["state"] in ("up", "down") or {"wg", "sph"} & {a, b} for x in live), (
        live
    )
    # The removal asks for the sign-in too.
    post(at, f"/{now['id']}/remove")
    gone = go(at, now["id"])
    assert "need" in gone and "Sign in as an administrator" in gone["why"]
    assert go(at, now["id"], SIGN)["state"] == "removed"
    for box in at.shells.values():
        if hasattr(box, "vpn"):  # a Firebox can only disable it
            assert all(not g["enable"] for g in box.vpn["gateway"].values())
        else:
            assert name not in text(box)
    assert not at.webs[Xg.address].mine()
    assert not two.stored()


def test_when_the_second_end_fails_the_first_is_taken_back(two_pair):
    at = two_pair
    at.shells[TIK].refuse = "/ip ipsec policy add"
    seen, now = build(at, "asa", "tik")
    assert now["state"] == "removed" and "waco-fw" in now["error"], now
    assert seen["name"] not in text(at.shells[ASA]) + text(at.shells[TIK])
    assert not two.stored()


def test_a_key_that_changed_stops_the_build(two_pair):
    at = two_pair
    body = want(at, "asa", "forti")
    seen = post(at, "/plan", **body)
    for side, found in zip(body["sides"], seen["sides"], strict=True):
        side["approve"] = found["approve"]
        side.pop("sign", None)
    made = post(at, "", **body, name=seen["name"])
    now = go(at, made["id"], {**SIGN, "pin": "1" * 64})
    assert now["need"] is not None and now["fingerprint"] == PIN, now
    assert seen["name"] not in text(at.shells[ASA])
    assert go(at, made["id"], SIGN)["state"] == "active"


# ---------------------------------------------------------------- WatchGuard


class Firebox(wgt.Firebox):
    """Policy mode of Fireware, as far as a branch office VPN goes."""

    address = "192.0.2.60"
    make = "watchguard"

    def __init__(self):
        super().__init__()
        self.vpn = {"proposal": {}, "gateway": {}, "tunnel": {}}
        self.applied = None

    async def listen(self):
        listener = await asyncssh.listen("127.0.0.1", 0, server_host_keys=[getattr(self, "key", wgt.KEY)], server_factory=self.factory, process_factory=self.shell, line_editor=False)  # fmt: skip
        return listener, listener.sockets[0].getsockname()[1]

    async def shell(self, process):
        mode, at, out = [], None, process.stdout.write
        out("\r\n--\r\n-- WatchGuard Fireware OS\r\n--\r\n")
        while True:
            where = f"({'/'.join(mode)})" if mode else ""
            out(f"WG{self.tags}{where}#")
            command = (await process.stdin.readline()).strip()
            out(command + "\r\n")
            self.seen.append(command)
            word = command.split()
            if command == "exit":
                if not mode:
                    return process.exit(0)
                mode.pop()
            elif self.refuse and command.startswith(self.refuse):
                out("% Error: not now\r\n")
            elif word[:2] == ["show", "bovpn-gateway"]:
                g = self.vpn["gateway"].get(word[2])
                out(f"Name: {word[2]}\r\nEnabled: {g['enable']}\r\n" if g else "% Gateway not found\r\n")  # fmt: skip
            elif command == "configure" and not mode:
                mode = ["config"]
            elif command == "policy" and mode == ["config"]:
                mode.append("policy")
            elif word[:2] == ["proposal", "p2"] and mode[-1] == "policy":
                assert word[3:] == ["esp", "transform", "60", "0", "aes256", "SHA2-256"]
                self.vpn["proposal"][word[2]] = word[3:]
            elif word[0] in ("bovpn-gateway", "bovpn-tunnel") and mode[-1] == "policy":
                kind = word[0][6:]
                at = self.vpn[kind].setdefault(word[1], {"enable": True, "transforms": ["default"]} if kind == "gateway" else {})  # fmt: skip
                mode.append(word[0].replace("-", "") + "-" + word[1])
            elif mode[-1].startswith("bovpngateway-"):
                if word[0] == "credential-method":
                    assert word[1] == "pre-shared" and word[3] == "local-gateway" and word[6] == "remote-gateway" and word[7] == word[8]  # fmt: skip
                    at |= {"key": word[2], "local": word[4], "link": word[5], "peer": word[7]}  # fmt: skip
                elif command == "version IKEv2":
                    at["version"] = 2
                elif word[:2] == ["phase1", "transform"]:
                    assert re.fullmatch(r"SHA2-256 AES 8 encryp-key-length 32 unit hour Diffie-Hellman-Group(14|20)", " ".join(word[2:]))  # fmt: skip
                    at["transforms"].append(word[-1])
                elif command == "no phase1 transform 1":
                    assert len(at["transforms"]) == 2, "one must stay"
                    at["transforms"].pop(0)
                elif command == "no enable":
                    at["enable"] = False
                else:
                    assert command == "apply", command
                    self.applied = json.dumps(self.vpn)
            elif mode[-1].startswith("bovpntunnel-"):
                if word[0] == "gateway":
                    assert word[1] in self.vpn["gateway"] and word[2] == word[4] == "subnet"  # fmt: skip
                    at |= {"gateway": word[1], "pair": [word[3], word[5]]}
                elif word[:2] == ["phase2", "proposals"]:
                    assert word[2] in self.vpn["proposal"] and word[3:] == ["replace", "yes"]  # fmt: skip
                    at["proposal"] = word[2]
                elif word[:3] == ["phase2", "pfs", "enable"]:
                    at["pfs"] = word[3]
                elif command == "add-to-policy enable":
                    at["policy"] = True
                else:
                    assert command == "apply", command
                    self.applied = json.dumps(self.vpn)
            else:
                raise AssertionError(command)


BOXES["watchguard"] = Firebox
LINK["watchguard"], NETS["watchguard"] = "External", "10.6"
WAN[Firebox.address] = "8.8.4.60"
WG = {"sign": wgt.ADMIN, "pin": wgt.PIN}


def test_an_end_on_a_firebox(monkeypatch):
    box = Firebox()
    found = run(monkeypatch, box, "read", **WG)
    assert found["status"] == "online" and found["vpn"]["links"][0]["name"] == "External"  # fmt: skip
    assert box.seen == [], "nothing is asked that Stratum could not read"
    found = apply(monkeypatch, box, **WG)
    assert found["status"] == "online", found
    assert [(x["part"], x["state"]) for x in found["setup"]] == [("tunnel", "done"), ("policy", "done"), ("limit", "skip")]  # fmt: skip
    assert "cannot delete" in found["setup"][2]["detail"]
    gate = box.vpn["gateway"][NAME]
    assert gate == {"enable": True, "transforms": ["Diffie-Hellman-Group14"], "key": KEY, "local": "8.8.4.60", "link": "External", "peer": PEER, "version": 2}  # fmt: skip
    assert list(box.vpn["tunnel"]) == [f"{NAME}-{n}" for n in (1, 2, 3, 4)]
    assert box.vpn["tunnel"][f"{NAME}-4"] == {"gateway": NAME, "pair": ["10.6.9.0/24", "10.2.8.0/22"], "proposal": NAME, "pfs": "dh-group14", "policy": True}  # fmt: skip
    assert box.applied == json.dumps(box.vpn) and KEY not in json.dumps(found)
    assert run(monkeypatch, box, "state", **WG)["setup"][0]["detail"] == "unknown"
    # The same name again is refused: its leftover cannot be deleted from here.
    assert "already has a gateway" in apply(monkeypatch, box, **WG)["reason"]
    found = run(monkeypatch, box, "remove", **WG)
    assert found["status"] == "online" and "Disabled the gateway" in found["setup"][0]["detail"]  # fmt: skip
    assert "Fireware Web UI" in found["setup"][0]["detail"]
    assert gate["enable"] is False and box.applied == json.dumps(box.vpn)
    box.vpn["gateway"].clear()
    assert "Nothing of this tunnel" in run(monkeypatch, box, "remove", **WG)["setup"][0]["detail"]  # fmt: skip
    assert run(monkeypatch, box, "state", **WG)["setup"][0]["detail"] == "gone"


@pytest.mark.parametrize("at, left", [("proposal", "Nothing of it is on the Firebox"), ("version", "disabled the gateway"), ("gateway st-", "disabled the gateway"), ("add-to-policy", "disabled the gateway")])  # fmt: skip
def test_a_firebox_that_refuses_is_switched_off(monkeypatch, at, left):
    box = Firebox()
    box.refuse = at
    found = apply(monkeypatch, box, **WG)
    assert found["status"] == "error" and found["left"] is False, found
    assert left in found["reason"]
    assert all(not g["enable"] for g in box.vpn["gateway"].values())


def test_a_firebox_checks_the_key_and_the_name_of_the_interface(monkeypatch):
    box = Firebox()
    found = run(monkeypatch, box, "read", sign=wgt.ADMIN, pin=None)
    assert found["fingerprint"] == wgt.PIN and site_vpn._refused(found) and not box.seen
    found = run(monkeypatch, box, "read", sign=("admin", "wrong"), pin=wgt.PIN)
    assert site_vpn._refused(found)
    with pytest.raises(setup.Problem, match="name of the external interface"):
        site_vpn.MAKES["watchguard"].lines({}, task("watchguard", link="External; reboot"))  # fmt: skip


# ---------------------------------------------------------------- OPNsense


class Opn:
    """The API of OPNsense as far as a tunnel goes, from its models and controllers."""

    address = "192.0.2.70"
    make = "opnsense"
    SIGN = ("apikey0123", "apisecret0123")
    TABLES: typing.ClassVar = {
        "ipsec/pre_shared_keys": {"item": "preSharedKey"},
        "ipsec/connections": {"connection": "connection", "local": "local", "remote": "remote", "child": "child"},
        "firewall/filter": {"rule": "rule"},
    }  # fmt: skip

    def __init__(self):
        self.rows = {"item": {}, "connection": {}, "local": {}, "remote": {}, "child": {}, "rule": {"r0": {"description": "LAN out"}}}  # fmt: skip
        self.on, self.sent, self.applied, self.refuse, self.up = (
            False,
            [],
            [],
            "",
            False,
        )
        self.count = 0

    def __call__(self, request):
        path = request.url.path.removeprefix("/api/")
        if request.headers.get("authorization") != httpx.BasicAuth(*self.SIGN)._auth_header:  # fmt: skip
            return httpx.Response(401)
        if request.method == "GET":
            return httpx.Response(200, json=self.read(path))
        self.sent.append(path)
        if self.refuse and path.startswith(self.refuse):
            return httpx.Response(200, json={"result": "failed", "validations": {"x": "no"}})  # fmt: skip
        body = json.loads(request.content or b"{}")
        if path == "ipsec/connections/toggle/1":
            self.on = True
            return httpx.Response(200, json={"status": "ok"})
        if path in ("firewall/filter/apply", "ipsec/service/reconfigure"):
            self.applied.append((path, json.dumps(self.rows, sort_keys=True)))
            return httpx.Response(200, json={"status": "ok"})
        base, _, command = path.rpartition("/")
        if command.startswith("add_"):
            kind = command[4:]
            row = body[self.TABLES[base][kind]]
            if kind in ("local", "remote", "child"):
                assert row["connection"] in self.rows["connection"]
            if kind == "child":
                assert re.fullmatch(r"aes(128|256)-sha(256|512)-modp2048", row["esp_proposals"]) and row["policies"] == "1"  # fmt: skip
            self.count += 1
            uid = f"0000-{kind}-{self.count}"
            self.rows[kind][uid] = row
            return httpx.Response(200, json={"result": "saved", "uuid": uid})
        base, _, command = base.rpartition("/")
        assert command.startswith("del_"), path
        kind, uid = command[4:], path.rpartition("/")[2]
        if kind == "connection" and any(r["connection"] == uid for k in ("local", "remote", "child") for r in self.rows[k].values()):  # fmt: skip
            return httpx.Response(200, json={"result": "failed"})
        found = self.rows[kind].pop(uid, None)
        return httpx.Response(200, json={"result": "deleted" if found else "not found"})

    def read(self, path):
        if path == "interfaces/overview/interfaces_info":
            return {"rows": [
                {"identifier": "wan", "device": "igb0", "description": "WAN", "link_type": "static", "ipv4": [{"ipaddr": "8.8.4.70/24"}]},
                {"identifier": "lan", "device": "igb1", "description": "LAN", "link_type": "static", "ipv4": [{"ipaddr": "10.7.0.1/24"}]},
                {"identifier": "", "device": "enc0", "description": "", "ipv4": []},
            ]}  # fmt: skip
        if path == "diagnostics/interface/get_routes":
            return [
                {"proto": "ipv4", "destination": "default", "gateway": "8.8.4.1", "netif": "igb0"},
                {"proto": "ipv4", "destination": "10.7.0.0/24", "gateway": "link#2", "netif": "igb1"},
                {"proto": "ipv4", "destination": "10.7.0.1", "gateway": "link#2", "netif": "lo0"},
                {"proto": "ipv4", "destination": "10.7.9.0/24", "gateway": "10.7.0.254", "netif": "igb1"},
                {"proto": "ipv6", "destination": "fe80::/64", "gateway": "link#1", "netif": "igb0"},
            ]  # fmt: skip
        if path == "ipsec/connections/is_enabled":
            return {"enabled": self.on}
        if path == "ipsec/sessions/search_phase1":
            return {"rows": [{"name": uid, "connected": self.up} for uid in self.rows["connection"]]}  # fmt: skip
        command = path.rpartition("/")[2]
        assert command.startswith("search_"), path
        return {"rows": [{"uuid": uid, **{k: v for k, v in r.items() if k != "Key"}} for uid, r in self.rows[command[7:]].items()]}  # fmt: skip


BOXES["opnsense"] = Opn
LINK["opnsense"], NETS["opnsense"] = "wan", "10.7"
WAN[Opn.address] = "8.8.4.70"


def opn(box, op, sign=Opn.SIGN, **more):
    job = {**task("opnsense"), "make": "opnsense", "op": "vpn-" + op, "approve": "", "sign": sign and list(sign), "pin": None, "port": None, **more}  # fmt: skip
    found = asyncio.run(setup.run(box.address, ("stratum", "a\nb"), job, httpx.MockTransport(box)))  # fmt: skip
    found = json.loads(json.dumps(found))
    remote_results.Check.model_validate(found)
    return found


def opn_apply(box, **more):
    found = opn(box, "read")
    assert found["status"] == "online", found
    lines = site_vpn.MAKES["opnsense"].lines(found["vpn"], {**task("opnsense"), **more})
    return opn(box, "apply", approve=setup.digest(lines), **more)


def test_an_end_on_an_opnsense():
    box = Opn()
    before = json.dumps(box.rows)
    found = opn(box, "read")
    assert [(x["name"], x["address"], x["wan"]) for x in found["vpn"]["links"]] == [("wan", "8.8.4.70", True), ("lan", "10.7.0.1", False)]  # fmt: skip
    assert {"to": "10.7.9.0/24", "link": "lan"} in found["vpn"][
        "routes"
    ] and not box.sent
    found = opn_apply(box)
    assert found["status"] == "online", found
    assert "IPsec is turned on" in found["setup"][0]["detail"] and box.on
    r = box.rows
    assert next(iter(r["item"].values())) == {"ident": "8.8.4.70", "remote_ident": PEER, "keyType": "PSK", "Key": KEY, "description": NAME}  # fmt: skip
    (conn,) = r["connection"].values()
    assert conn["version"] == "2" and conn["local_addrs"] == "8.8.4.70" and conn["remote_addrs"] == PEER  # fmt: skip
    assert [(x["auth"], x["id"]) for x in (*r["local"].values(), *r["remote"].values())] == [("psk", "8.8.4.70"), ("psk", PEER)]  # fmt: skip
    assert [(c["local_ts"], c["remote_ts"]) for c in r["child"].values()] == [tuple(p) for p in task("opnsense")["pairs"]]  # fmt: skip
    rules = [x for x in r["rule"].values() if x["description"].startswith(NAME)]
    assert [(x["interface"], x["protocol"], x.get("destination_port")) for x in rules[:3]] == [("wan", "UDP", "500"), ("wan", "UDP", "4500"), ("wan", "ESP", None)]  # fmt: skip
    assert len(rules) == 7 and all(x["interface"] == "enc0" for x in rules[3:])
    assert [p for p, _ in box.applied[-2:]] == ["firewall/filter/apply", "ipsec/service/reconfigure"]  # fmt: skip
    assert box.applied[-1][1] == json.dumps(box.rows, sort_keys=True)
    assert KEY not in json.dumps(found)
    assert opn(box, "state")["setup"][0]["detail"] == "down"
    box.up = True
    assert opn(box, "state")["setup"][0]["detail"] == "up"
    with pytest.raises(setup.Problem, match="already a tunnel"):
        opn_apply(box)
    assert opn(box, "remove")["status"] == "online"
    assert json.dumps(box.rows) == before and box.on
    assert box.applied[-1][1] == json.dumps(box.rows, sort_keys=True)
    assert opn(box, "state")["setup"][0]["detail"] == "gone"
    assert "Nothing of this tunnel" in opn(box, "remove")["setup"][0]["detail"]


@pytest.mark.parametrize("at", ["ipsec/pre_shared_keys/add", "ipsec/connections/add_remote", "ipsec/connections/add_child", "firewall/filter/add_rule", "ipsec/service/reconfigure"])  # fmt: skip
def test_an_opnsense_that_refuses_is_left_as_it_was(at):
    box = Opn()
    before = json.dumps(box.rows)
    box.refuse = at
    found = opn_apply(box)
    assert found["status"] == "error", found
    if at == "ipsec/service/reconfigure":  # the way back cannot be applied either
        assert found["left"] is True
    else:
        assert found["left"] is False and "took its changes back" in found["reason"]
    assert json.dumps(box.rows) == before


def test_an_opnsense_wants_its_key():
    box = Opn()
    assert site_vpn._refused(opn(box, "read", sign=None))
    found = opn(box, "read", sign=("apikey0123", "wrong"))
    assert site_vpn._refused(found) and "refuses this API key" in found["reason"]


def test_a_certificate_nobody_compared_is_shown_first(two_pair, monkeypatch):
    at = two_pair

    async def untrusted(user, session, data, request, device=None, task=None):
        assert "pin" in task and task["pin"] is None
        return {"status": "error", "reason": "The certificate of the OPNsense is not trusted yet, so no sign-in was sent. Trust it on the firewall's page.", "fingerprint": "ab" * 32, "left": False}  # fmt: skip

    monkeypatch.setattr(site_vpn.connection_checks, "run_check", untrusted)
    found = post(at, "/read", device=at.opn, sign=OPN)
    assert found["sign"] is True and found["fingerprint"] == "ab" * 32
    assert found["error"].startswith("Compare the certificate")


# ---------------------------------------------------------------- Sophos Firewall


class Xg:
    """The XML API of a Sophos Firewall as far as a tunnel goes: what its API documentation
    21.5 says of the entities, and Sophos' Ansible module of the replies for a connection."""

    address = "192.0.2.80"
    make = "sophos"
    START: typing.ClassVar = {
        "Interface": {
            "PortA": "<Name>PortA</Name><Hardware>PortA</Hardware><NetworkZone>LAN</NetworkZone><IPv4Assignment>Static</IPv4Assignment><IPAddress>10.8.0.1</IPAddress><Netmask>255.255.255.0</Netmask>",
            "PortB": "<Name>PortB</Name><Hardware>PortB</Hardware><NetworkZone>WAN</NetworkZone><IPv4Assignment>Static</IPv4Assignment><IPAddress>8.8.4.80</IPAddress><Netmask>255.255.255.0</Netmask>",
            "PortC": "<Name>PortC</Name><Hardware>PortC</Hardware><NetworkZone>None</NetworkZone><IPv4Assignment>Static</IPv4Assignment><IPAddress></IPAddress><Netmask></Netmask>",
        },
        "UnicastRoute": {"r": "<DestinationIP>10.8.9.0</DestinationIP><Netmask>255.255.255.0</Netmask><Gateway>10.8.0.2</Gateway><Interface>PortA</Interface><Status>ON</Status>"},
        "IPHost": {"Mail": "<Name>Mail</Name><IPFamily>IPv4</IPFamily><HostType>IP</HostType><IPAddress>10.8.0.9</IPAddress>"},
        "FirewallRule": {"Out": "<Name>Out</Name><Status>Enable</Status>"},
        "VPNProfile": {"IKEv2": "<Name>IKEv2</Name>"},
        "VPNIPSecConnection": {},
        "Services": {"HTTPS": "<Name>HTTPS</Name><Type>TCPorUDP</Type>"},
    }  # fmt: skip
    USES: typing.ClassVar = {"IPHost": ("VPNIPSecConnection", "FirewallRule"), "VPNProfile": ("VPNIPSecConnection",), "Services": ("FirewallRule",)}  # fmt: skip

    def __init__(self):
        self.tables = {k: dict(v) for k, v in self.START.items()}
        self.refuse, self.sent, self.lose = "", [], ""

    def mine(self):
        return sorted(n for k in ("IPHost", "FirewallRule", "VPNProfile", "VPNIPSecConnection", "Services") for n in self.tables[k] if n not in self.START[k])  # fmt: skip

    def check(self, kind, entity):
        """What the firewall would refuse: a name it cannot take, or something that is not there."""
        hosts = self.tables["IPHost"]
        if kind == "VPNIPSecConnection":
            c = entity.find("Configuration")
            assert re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,99}", c.findtext("Name"))
            assert c.findtext("Policy") in self.tables["VPNProfile"]
            assert c.findtext("LocalWANPort") == c.findtext("AliasLocalWANPort") == "PortB"  # fmt: skip
            assert 5 <= len(c.findtext("PresharedKey")) <= 64
            used = [x.text for x in c.findall("LocalSubnet")] + [x.text for x in c.findall("RemoteNetwork/Network")]  # fmt: skip
            assert used and all(u in hosts for u in used)
            assert (c.findtext("ConnectionType"), c.findtext("AuthenticationType"), c.findtext("Status")) == ("SiteToSite", "PresharedKey", "Active")  # fmt: skip
        if kind == "FirewallRule":
            used = [x.text for x in entity.iter("Network")]
            assert len(used) >= 2 and all(u in hosts for u in used)
            assert {z.text for z in entity.iter("Zone")} <= {"LAN", "VPN", "DMZ"}
            assert entity.findtext("NetworkPolicy/Action") == "Accept"
            assert all(
                x.text in self.tables["Services"] for x in entity.iter("Service")
            )
        if kind == "Services":
            details = entity.findall("ServiceDetails/ServiceDetail")
            assert entity.findtext("Type") == "TCPorUDP" and details
            for d in details:
                assert d.findtext("Protocol") in ("TCP", "UDP") and d.findtext("SourcePort") == "1:65535"  # fmt: skip
                assert re.fullmatch(r"\d+(:\d+)?", d.findtext("DestinationPort"))
        if kind == "VPNProfile":
            assert entity.findtext("keyexchange") == "ikev2"
            assert entity.findtext("Phase1/SupportedDHGroups/DHGroup") == "14(DH2048)"
            assert entity.findtext("Phase1/EncryptionAlgorithm1") == entity.findtext("Phase2/EncryptionAlgorithm1") in ("AES128", "AES256")  # fmt: skip
        if kind == "IPHost":
            assert entity.findtext("HostType") == "Network" and entity.findtext("Subnet")  # fmt: skip

    def __call__(self, request):
        from urllib.parse import parse_qs
        from xml.etree import ElementTree as ET

        assert request.url.path == "/webconsole/APIController" and request.url.port == 4444  # fmt: skip
        root = ET.fromstring(parse_qs(request.content.decode())["reqxml"][0])

        def reply(inner):
            return httpx.Response(200, text=f'<?xml version="1.0"?><Response APIVersion="2105.1" IPS_CAT_VER="1">{inner}</Response>')  # fmt: skip

        if (root.findtext("Login/Username"), root.findtext("Login/Password")) != ADMIN:
            return reply("<Login><status>Authentication Failure</status></Login>")
        inner = "<Login><status>Authentication Successful</status></Login>"
        for ask in list(root)[1:]:
            entity = ask[0]
            kind, table = entity.tag, self.tables[entity.tag]
            if ask.tag == "Get":
                none = "<Status>No. of records Zero.</Status>"
                if kind == "VPNIPSecConnection":
                    none = f"<Configuration>{none}</Configuration>"
                inner += "".join(f"<{kind}>{row}</{kind}>" for row in table.values()) or f"<{kind}>{none}</{kind}>"  # fmt: skip
                continue
            name = entity.findtext("Configuration/Name" if kind == "VPNIPSecConnection" else "Name")  # fmt: skip
            assert name, "a connection is named in its Configuration"
            self.sent.append((ask.tag, kind, name))
            body = "".join(ET.tostring(e, encoding="unicode") for e in entity)
            code = 200
            if ask.tag == "Remove":
                users = "".join(row for k in self.USES.get(kind, ()) for row in self.tables[k].values())  # fmt: skip
                if name not in table:
                    code = 500
                elif f">{name}<" in users:
                    code = 201  # in use, and still there
                else:
                    del table[name]
            elif kind == self.refuse or name in table:
                code = 502
            else:
                self.check(kind, entity)
                table[name] = body
                if kind == self.lose:
                    raise httpx.ReadError("gone")
            said = f'<Status code="{code}">said</Status>'
            if kind != "VPNIPSecConnection":
                inner += f'<{kind} transactionid="">{said}</{kind}>'
            elif ask.tag == "Remove":
                inner += f"<VPNIPSecConnection><Configuration>{said}</Configuration></VPNIPSecConnection>"  # fmt: skip
            else:
                inner += f"<Configuration>{said}</Configuration>"
        return reply(inner)


BOXES["sophos"] = Xg
LINK["sophos"], NETS["sophos"] = "PortB", "10.8"
WAN[Xg.address] = "8.8.4.80"
SNAME = NAME.replace("-", "_")


def sph(box, op, sign=ADMIN, **more):
    job = {**task("sophos"), "make": "sophos", "op": "vpn-" + op, "approve": "", "sign": sign and list(sign), "pin": None, "port": None, **more}  # fmt: skip
    found = asyncio.run(setup.run(box.address, ("stratum", "a\nb"), job, httpx.MockTransport(box)))  # fmt: skip
    found = json.loads(json.dumps(found))
    remote_results.Check.model_validate(found)
    return found


def sph_apply(box, **more):
    found = sph(box, "read")
    assert found["status"] == "online", found
    lines = site_vpn.MAKES["sophos"].lines(found["vpn"], {**task("sophos"), **more})
    return sph(box, "apply", approve=setup.digest(lines), **more)


def test_an_end_on_a_sophos_firewall():
    box = Xg()
    before = json.dumps(box.tables)
    found = sph(box, "read")
    assert [(x["name"], x["address"], x["wan"], x["group"]) for x in found["vpn"]["links"]] == [("PortB", "8.8.4.80", True, "WAN"), ("PortA", "10.8.0.1", False, "LAN")]  # fmt: skip
    assert found["vpn"]["routes"] == [{"to": "10.8.9.0/24", "link": "PortA"}] and not box.sent  # fmt: skip
    found = sph_apply(box)
    assert found["status"] == "online", found
    assert [x["part"] for x in found["setup"]] == ["tunnel", "policy"]
    hosts = [f"{SNAME}_{way}_{n}" for way in ("local", "remote") for n in (1, 2)]
    assert box.mine() == sorted([SNAME, SNAME, *hosts, SNAME + "_in", SNAME + "_out"])
    assert [k for _, k, _ in box.sent] == ["VPNProfile", *["IPHost"] * 4, "VPNIPSecConnection", "FirewallRule", "FirewallRule"]  # fmt: skip
    conn = box.tables["VPNIPSecConnection"][SNAME]
    assert f"<PresharedKey>{KEY}</PresharedKey>" in conn and f"<RemoteHost>{PEER}</RemoteHost>" in conn  # fmt: skip
    assert f"<LocalSubnet>{hosts[0]}</LocalSubnet><LocalSubnet>{hosts[1]}</LocalSubnet>" in conn  # fmt: skip
    assert "<LocalID>8.8.4.80</LocalID>" in conn and f"<RemoteID>{PEER}</RemoteID>" in conn  # fmt: skip
    assert "<IPAddress>10.2.8.0</IPAddress><Subnet>255.255.252.0</Subnet>" in box.tables["IPHost"][hosts[3]]  # fmt: skip
    out = box.tables["FirewallRule"][SNAME + "_out"]
    assert "<SourceZones><Zone>LAN</Zone></SourceZones>" in out and "<DestinationZones><Zone>VPN</Zone></DestinationZones>" in out  # fmt: skip
    assert KEY not in json.dumps(found)
    assert found["vpn"]["tunnels"] == [] and sph(box, "read")["vpn"]["tunnels"] == [NAME]  # fmt: skip
    assert sph(box, "state")["setup"][0]["detail"] == "unknown"
    with pytest.raises(setup.Problem, match="already a tunnel"):
        sph_apply(box)
    assert sph(box, "remove")["status"] == "online"
    assert json.dumps(box.tables) == before
    assert [k for _, k, _ in box.sent[-8:]] == ["FirewallRule", "FirewallRule", "VPNIPSecConnection", *["IPHost"] * 4, "VPNProfile"]  # fmt: skip
    assert sph(box, "state")["setup"][0]["detail"] == "gone"
    assert "Nothing of this tunnel" in sph(box, "remove")["setup"][0]["detail"]


@pytest.mark.parametrize("at", ["VPNProfile", "IPHost", "VPNIPSecConnection", "FirewallRule"])  # fmt: skip
def test_a_sophos_firewall_that_refuses_is_left_as_it_was(at):
    box = Xg()
    before = json.dumps(box.tables)
    box.refuse = at
    found = sph_apply(box)
    assert found["status"] == "error", found
    assert found["left"] is False
    assert ("took its changes back" in found["reason"]) is (at != "VPNProfile")
    assert json.dumps(box.tables) == before


def test_a_reply_that_got_lost_is_taken_back_too():
    box = Xg()
    before = json.dumps(box.tables)
    box.lose = "VPNIPSecConnection"  # kept by the firewall, and the answer never came
    found = sph_apply(box)
    assert found["status"] == "error" and "took its changes back" in found["reason"], found  # fmt: skip
    assert json.dumps(box.tables) == before


def test_a_part_that_something_else_uses_is_said():
    box = Xg()
    assert sph_apply(box)["status"] == "online"
    box.tables["FirewallRule"]["Other"] = f"<Name>Other</Name><Network>{SNAME}_local_1</Network>"  # fmt: skip
    found = sph(box, "remove")
    assert found["status"] == "error" and "did not delete all" in found["reason"], found


def test_a_sophos_firewall_wants_an_administrator_and_a_lan():
    box = Xg()
    assert site_vpn._refused(sph(box, "read", sign=None))
    found = sph(box, "read", sign=("admin", "wrong"))
    assert site_vpn._refused(found) and "refuses this user name" in found["reason"]
    seen = sph(box, "read")["vpn"]
    with pytest.raises(setup.Problem, match="zone WAN"):
        site_vpn.MAKES["sophos"].lines(seen, {**task("sophos"), "local": ["8.8.4.0/24"]})  # fmt: skip


# ---------------------------------------------------------------- Advanced


@pytest.mark.parametrize(
    "make, ike, child",
    [
        (Asa, "lifetime seconds 14400", "security-association lifetime seconds 7200"),
        (Srx, "lifetime-seconds 14400", "lifetime-seconds 7200"),
        (Router, '"lifetime": "4h"', '"lifetime": "2h"'),
    ],
)
def test_the_hours_of_the_keys_reach_a_firewall_over_ssh(monkeypatch, make, ike, child):
    box = make()
    found = apply(monkeypatch, box, life=[4, 2])
    assert found["status"] == "online", found
    assert ike in text(box) and child in text(box)
    assert "28800" not in text(box).replace("ike-lifetime", "") or make is Asa


def test_the_hours_of_the_keys_reach_the_others():
    import site_vpn_watchguard as wg

    said = " | ".join(c for c, _ in wg.commands({**task("watchguard"), "life": [4, 2]}))
    assert "esp transform 120 0 aes256" in said and "SHA2-256 AES 4 encryp-key-length 32 unit hour" in said  # fmt: skip
    old = " | ".join(c for c, _ in wg.commands(task("watchguard")))
    assert "esp transform 60 0 aes256" in old and "SHA2-256 AES 8 encryp-key-length" in old  # fmt: skip
    box = Opn()
    assert opn_apply(box, life=[4, 2])["status"] == "online"
    assert next(iter(box.rows["connection"].values()))["rekey_time"] == "14400"
    assert {c["rekey_time"] for c in box.rows["child"].values()} == {"7200"}
    box = Xg()
    assert sph_apply(box, life=[4, 2])["status"] == "online"
    assert box.tables["VPNProfile"][SNAME].count("<KeyLife>14400</KeyLife>") == 1
    assert box.tables["VPNProfile"][SNAME].count("<KeyLife>7200</KeyLife>") == 1


def test_only_the_chosen_pairs_between_two_makes(two_pair):
    """An ASA and a MikroTik with two networks each side, and one pair left out."""
    at = two_pair
    body = want(at, "asa", "tik")
    body["sides"][1]["networks"] = ["10.5.0.0/24", "10.5.9.0/24"]
    pairs = [["10.3.0.0/24", "10.5.0.0/24"], ["10.3.9.0/24", "10.5.9.0/24"], ["10.3.9.0/24", "10.5.0.0/24"]]  # fmt: skip
    body["advanced"] = {"pairs": pairs}
    seen = post(at, "/plan", **body)
    assert seen["ready"], seen
    assert "Only these networks reach each other" in seen["advanced"][0]
    for side, found in zip(body["sides"], seen["sides"], strict=True):
        side["approve"] = found["approve"]
        side.pop("sign", None)
    made = post(at, "", **body, name=seen["name"])
    assert go(at, made["id"], SIGN)["state"] == "active"
    applied = {address: t for address, t in at.tasks if t["op"] == "vpn-apply"}
    assert sorted(applied[ASA]["pairs"]) == sorted(pairs)
    assert sorted(applied[TIK]["pairs"]) == sorted(p[::-1] for p in pairs)
    asa, tik = text(at.shells[ASA]), text(at.shells[TIK])
    assert "10.3.0.0 255.255.255.0 10.5.0.0 255.255.255.0" in asa
    assert "10.3.0.0 255.255.255.0 10.5.9.0 255.255.255.0" not in asa
    assert '"src-address": "10.5.9.0/24", "dst-address": "10.3.9.0/24"' in tik
    assert '"src-address": "10.5.9.0/24", "dst-address": "10.3.0.0/24"' not in tik
    assert '"src-address": "10.5.0.0/24", "dst-address": "10.3.0.0/24"' in tik


def test_ports_on_an_srx_and_a_sophos_firewall(monkeypatch):
    ports = {"tcp": ["443", "8000-8100"], "udp": ["53"]}
    box = Srx()
    found = apply(monkeypatch, box, ports=ports)
    assert found["status"] == "online", found
    assert "Allow only TCP 443, 8000-8100 and UDP 53 between" in found["setup"][2]["detail"]  # fmt: skip
    said = text(box)
    for row in ("term t1 protocol tcp destination-port 443-443", "term t2 protocol tcp destination-port 8000-8100", "term t3 protocol udp destination-port 53-53"):  # fmt: skip
        assert f"set applications application {NAME} {row}" in said
    assert said.count(f"match application {NAME}") == 2 and "match application any" not in said.replace("policy allow-ike", "")  # fmt: skip
    assert run(monkeypatch, box, "remove")["status"] == "online"
    assert NAME not in text(box)
    box = Xg()
    before = json.dumps(box.tables)
    found = sph_apply(box, ports=ports)
    assert found["status"] == "online", found
    made = box.tables["Services"][SNAME + "_ports"]
    assert made.count("<ServiceDetail>") == 3 and "<Protocol>TCP</Protocol><SourcePort>1:65535</SourcePort><DestinationPort>8000:8100</DestinationPort>" in made  # fmt: skip
    assert all(f"<Services><Service>{SNAME}_ports</Service></Services>" in box.tables["FirewallRule"][SNAME + w] for w in ("_out", "_in"))  # fmt: skip
    assert sph(box, "remove")["status"] == "online"
    assert json.dumps(box.tables) == before


def test_the_end_that_can_holds_the_ports(two_pair):
    """An ASA cannot, an SRX can: the SRX gets them, and the review says who holds them."""
    at = two_pair
    body = want(at, "asa", "srx") | {"advanced": {"ports": ["tcp/443"]}}
    seen = post(at, "/plan", **body)
    assert seen["ready"], seen
    assert seen["advanced"][0].endswith("elpaso-fw holds the ports in its rules.")
    for side, found in zip(body["sides"], seen["sides"], strict=True):
        side["approve"] = found["approve"]
        side.pop("sign", None)
    made = post(at, "", **body, name=seen["name"])
    assert go(at, made["id"], SIGN)["state"] == "active"
    applied = {address: t for address, t in at.tasks if t["op"] == "vpn-apply"}
    assert applied[ASA]["ports"] is None and applied[SRX]["ports"] == {"tcp": ["443"], "udp": []}  # fmt: skip
    assert "destination-port 443-443" in text(at.shells[SRX])
    body = want(at, "asa", "tik") | {"advanced": {"ports": ["tcp/443"]}}
    r = at.client.post("/site-vpn/plan", json=body)
    assert r.status_code == 422 and "Neither of these two" in r.json()["detail"]


def test_the_chosen_encryption_reaches_the_makes_that_take_it(monkeypatch):
    import site_vpn_watchguard as wg

    said = " | ".join(c for c, _ in wg.commands({**task("watchguard"), "cipher": 128, "hash": 384}))  # fmt: skip
    assert "esp transform 60 0 aes128 SHA2-384" in said and "phase1 transform SHA2-384 AES 8 encryp-key-length 16 unit hour" in said  # fmt: skip
    box = Opn()
    assert opn_apply(box, cipher=128, hash=512)["status"] == "online"
    assert next(iter(box.rows["connection"].values()))["proposals"] == "aes128-sha512-modp2048"  # fmt: skip
    assert {c["esp_proposals"] for c in box.rows["child"].values()} == {"aes128-sha512-modp2048"}  # fmt: skip
    box = Xg()
    found = sph_apply(box, cipher=128, hash=384)
    assert found["status"] == "online", found
    assert "AES-128, SHA2-384" in found["setup"][0]["detail"]
    made = box.tables["VPNProfile"][SNAME]
    assert made.count("<EncryptionAlgorithm1>AES128</EncryptionAlgorithm1><AuthenticationAlgorithm1>SHA2_384</AuthenticationAlgorithm1>") == 2  # fmt: skip
    box = Router()
    assert apply(monkeypatch, box, cipher=128, hash=512)["status"] == "online"
    assert '"enc-algorithm": "aes-128", "hash-algorithm": "sha512"' in text(box)
    assert '"auth-algorithms": "sha512", "enc-algorithms": "aes-128-cbc"' in text(box)


def test_a_make_is_asked_only_for_what_it_takes():
    N = types.SimpleNamespace
    plan = lambda **adv: site_vpn.Plan(sides=[{"device": "1", "link": "wan", "public": "8.8.8.8", "networks": ["10.1.0.0/24"]}, {"device": "2", "link": "wan", "public": "8.8.4.4", "networks": ["10.2.0.0/24"]}], advanced=adv)  # fmt: skip
    for adv, makes, said in (
        ({"hash": 384}, ("fortigate", "asa"), "Stratum builds b with SHA-256, not with SHA-384."),
        ({"cipher": 128}, ("srx", "panos"), "Stratum builds a with AES-256, not with AES-128."),
        ({"hash": 384}, ("mikrotik", "panos"), "Stratum builds a with SHA-256 or SHA-512, not with SHA-384."),
        ({"hash": 512}, ("sophos", "meraki-mx"), "Stratum builds b with SHA-256, not with SHA-512."),
        ({"hash": 384}, ("watchguard", "opnsense"), "Stratum builds b with SHA-256 or SHA-512, not with SHA-384."),
    ):  # fmt: skip
        with pytest.raises(site_vpn.HTTPException) as failed:
            site_vpn._routed(plan(**adv), [N(platform=p, name=n) for p, n in zip(makes, "ab", strict=True)])  # fmt: skip
        assert said in failed.value.detail
    for adv, makes in (({"cipher": 128, "hash": 512}, ("mikrotik", "opnsense")), ({"cipher": 128}, ("meraki-mx", "watchguard")), ({"cipher": 128, "hash": 384}, ("fortigate", "sophos"))):  # fmt: skip
        site_vpn._routed(plan(**adv), [N(platform=p, name=p) for p in makes])
