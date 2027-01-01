"""Firewalls that Stratum sets up with one sign-in (firewall_setup.py, firewall_makes.py).

Every firewall here is a simulation built from the vendor's documentation: the command lines
over real SSH, the APIs with httpx.MockTransport, and SNMP over real UDP. Nothing here was
captured from a device."""

import asyncio
import base64
import copy
import hashlib
import json
import re
import shutil
import subprocess
from types import SimpleNamespace
from typing import ClassVar
from urllib.parse import parse_qs, parse_qsl
from xml.etree import ElementTree as ET

import asyncssh
import httpx
import pytest
from cryptography.fernet import Fernet

import db
import drivers
import firewall_makes as makes
import firewall_setup as server
import fortigate_setup as setup
import snmp_trap
from test_app import login
from test_approvals import people, require
from test_connectors import SITE
from test_flare_paloalto import Palo
from test_fortigate_setup import Fresh
from test_fortinet import TOKEN
from test_receiver_ports import paired, report
from test_site_relay import Lab, until
from test_snmp_query import serve

BOX = "192.0.2.1"
ADMIN = ("netadmin", "the-admins-own-1")
KEY = asyncssh.generate_private_key("ecdsa-sha2-nistp256")
PIN = hashlib.sha256(KEY.public_data).hexdigest()
RELAY = {"address": "192.0.2.5", "port": 5514}
NEW = ["NewAuth12345678901234567", "NewPriv12345678901234567"]
OPEN = drivers.Query.open
CONNECT, HOST_KEY = drivers.ssh_connect, drivers.host_key
SERVER = asyncssh.SSHServer


@pytest.fixture(autouse=True)
def key(monkeypatch):
    monkeypatch.setenv("STRATUM_KEY", Fernet.generate_key().decode())


# ---------------------------------------------------------------- simulated command lines


class Shell:
    """A firewall with a command line. ``state`` is its running configuration."""

    make = ""
    old = False  # a release without SHA-256
    refuse = ""  # the beginning of commands it does not accept

    def __init__(self):
        self.seen, self.agent, self.saved = [], None, None
        self.state = self.start()

    def signs_in(self, user, auth, priv, how):
        assert (auth, priv) == tuple(NEW), "each password goes where it belongs"
        if self.agent:
            self.agent.credentials = snmp_trap.Credentials(user, how, auth, "aes", priv)

    def factory(self):
        class Server(SERVER):
            def begin_auth(self, username):
                return True

            def password_auth_supported(self):
                return True

            def validate_password(self, username, password):
                return (username, password) == ADMIN

        return Server()

    async def shell(self, process):
        out = process.stdout.write
        self.mode, self.asked = self.first, None
        out("\r\nAuthorized use only\r\n")
        while True:
            out(self.asked or self.prompt())
            command = (await process.stdin.readline()).rstrip("\n")
            asked, self.asked = self.asked, None
            out("\r\n" if asked else command + "\r\n")  # a password is not echoed
            if asked:
                self.answer(command)
                continue
            self.seen.append(command)
            if self.refuse and command.startswith(self.refuse):
                out(self.no + "\r\n")
                continue
            if said := self.run(command):
                out(said.replace("\n", "\r\n") + "\r\n")

    async def listen(self):
        listener = await asyncssh.listen(
            "127.0.0.1",
            0,
            server_host_keys=[KEY],
            server_factory=self.factory,
            process_factory=self.shell,
            line_editor=False,
        )
        return listener, listener.sockets[0].getsockname()[1]


class Asa(Shell):
    make, first, no = "asa", ">", "ERROR: % Invalid input detected"
    enable = "another-one-2"

    def start(self):
        return [
            "logging enable",
            "logging trap warnings",
            "logging host inside 192.0.2.77",
        ]

    def prompt(self):
        return {">": "edge-asa/pri/act> ", "#": "edge-asa/pri/act# ", "c": "edge-asa/pri/act(config)# "}[self.mode]  # fmt: skip

    def answer(self, text):
        if text == self.enable:
            self.mode = "#"
        else:
            self.asked = "Password: "

    def run(self, command):
        words = command.split()
        if self.mode == ">":
            assert command == "enable"
            self.asked = "Password: "
            return ""
        if command.startswith("show "):
            return self.show(command[5:])
        if command == "terminal pager 0":
            return ""
        if command == "configure terminal":
            self.mode = "c"
            return ""
        if command == "end":
            self.mode = "#"
            return ""
        if command == "write memory":
            self.saved = list(self.state)
            return "Building configuration...\n[OK]"
        assert self.mode == "c", command
        if command.startswith("no "):
            row = command[3:].replace(" udp/", " 17/")
            for r in [r for r in self.state if r.startswith(row)]:
                self.state.remove(r)
            return ""
        if words[:2] == ["snmp-server", "user"]:
            if words[6] == "sha256" and self.old:
                return self.no
            self.signs_in(words[2], words[7], words[11], words[6])
            command = f"snmp-server user {NAME} {NAME} v3 engineID 8000 encrypted auth {words[6]} aa priv aes 128 bb"  # fmt: skip
        single = " ".join(words[:2]) + " "
        if words[:2] == ["logging", "trap"] or words[1] == "user":
            self.state = [r for r in self.state if not r.startswith(single)]
        if command not in self.state:
            self.state.append(command.replace(" udp/", " 17/"))
        return ""

    def show(self, what):
        if what == "version":
            return "Cisco Adaptive Security Appliance Software Version 9.18(4)\nHardware:   FPR-1120, 5274 MB RAM\nSerial Number: JAD00000000"  # fmt: skip
        if what == "mode":
            return "Security context mode: single"
        if what == "failover":
            return "Failover On\n  This host: Primary - Active"
        if what == "ip":
            return f"System IP Addresses:\nInterface   Name    IP address   Subnet mask    Method\nEthernet1/1 outside 198.51.100.2 255.255.255.0 CONFIG\nEthernet1/2 inside  {BOX}    255.255.255.0 CONFIG"  # fmt: skip
        part = what.removeprefix("running-config ")
        return "\n".join(r for r in self.state if r.startswith(part))


NAME = "stratum"


class Srx(Shell):
    make, first, no = "srx", "", "                ^\nsyntax error."
    outcome = "commit complete"

    def start(self):
        self.draft = self.before = None
        return [
            "set security zones security-zone trust interfaces ge-0/0/1.0",
            "set security zones security-zone trust host-inbound-traffic system-services ssh",
            "set security log mode stream",
            "set security policies from-zone trust to-zone untrust policy out then permit",
            'set security policies from-zone trust to-zone untrust policy "old one" then permit application-services',
            'set security policies from-zone trust to-zone untrust policy "old one" then log session-close',
            "set security policies global policy rest then deny",
        ]

    def prompt(self):
        edit = "\r\n[edit]\r\n" if self.mode else "\r\n"
        return f"{edit}netadmin@edge-srx{'#' if self.mode else '>'} "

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
            if "authentication-sha256" in command and self.old:
                return self.no
            if command not in self.draft:
                self.draft.append(command)
            return ""
        if command == "rollback 0":
            self.draft = list(self.state)
            return "load complete"
        if command == "commit confirmed 5":
            if "error" in self.outcome:
                return self.outcome
            self.before, self.state = self.state, self.draft
            text = "\n".join(self.state)
            auth = re.search(r"authentication-(sha\d*) authentication-password (\S+)", text)  # fmt: skip
            priv = re.search(r"privacy-password (\S+)", text)
            self.signs_in(NAME, auth[2], priv[1], auth[1])
            return "commit confirmed will be automatically rolled back in 5 minutes unless confirmed\n" + self.outcome  # fmt: skip
        assert command == "commit"
        self.before = None
        return "commit complete"

    def show(self, command):
        if command.startswith("show version"):
            return "Hostname: edge-srx\nModel: srx345\nJunos: 21.4R3.15"
        if "chassis" in command:
            return "Chassis                                CZ0000AF0000      SRX345"
        if "terse" in command:
            return f"ge-0/0/1.0              up    up   inet     {BOX}/24"
        path = command.removeprefix("show configuration ").split(" |")[0]
        return "\n".join(r for r in self.state if r.startswith("set " + path))


class Gaia(Shell):
    make, first, no = "checkpoint", "", "CLINFR0771  Config lock is owned by admin."

    def start(self):
        return ["set snmp agent off", "set snmp agent-version any"]

    def prompt(self):
        return "edge-gw> "

    def run(self, command):
        words = command.split()
        if command.startswith("show configuration"):
            part = words[2]
            return "\n".join(r for r in self.state if r.split()[1] == part)
        if command == "show version all":
            return "Product version Check Point Gaia R81.20\nOS build 627"
        if command == "show asset system":
            return "Platform: Quantum 6200\nSerial Number: 1234567"
        if command == "set clienv rows 0":
            return ""
        if command == "save config":
            self.saved = list(self.state)
            return ""
        if words[0] == "delete":
            gone = "add " + command.removeprefix("delete ")
            self.state = [r for r in self.state if not r.startswith(gone)]
            return ""
        if words[:4] == ["add", "snmp", "usm", "user"]:
            how = {"SHA256": "sha256", "SHA1": "sha"}[words[-1]]
            if self.old and how == "sha256":
                return "Invalid value SHA256"
            self.signs_in(words[4], words[8], words[10], how)
            command = f"add snmp usm user {words[4]} security-level authPriv auth-pass-phrase-hashed 0x00"  # fmt: skip
        if words[0] == "set":
            self.state = [r for r in self.state if r.split()[:3] != words[:3]]
        self.state.append(command)
        return ""


class Router(Shell):
    """RouterOS: every command in a session of its own."""

    make = "mikrotik"

    def start(self):
        return {
            "agent": "false",
            "public": "yes",
            "community": {},
            "filter": ["drop"],
            "action": {},
            "logging": [],
            "mangle": [],
            "logged": False,
        }

    async def shell(self, process):
        self.seen.append(process.command)
        refused = self.refuse and process.command.startswith(self.refuse)
        process.stdout.write("failure: not allowed\r\n" if refused else self.run(process.command) or "")  # fmt: skip
        process.exit(0)

    def run(self, command):
        s = self.state
        if command.startswith("/system resource"):
            return "                   uptime: 1d\r\n                  version: 7.16.1 (stable)\r\n               board-name: RB5009\r\n"  # fmt: skip
        if command.startswith("/system routerboard"):
            return "       serial-number: HEX00000000\r\n"
        if command.startswith("/system identity"):
            return "  name: edge-mt\r\n"
        if command.startswith(":put [:len ["):
            find = command[12:-2]
            count = (
                len(s["mangle"])
                if "mangle" in find
                else s["filter"].count("drop") * (not s["logged"])
                if "log=no" in find
                else len(s["community"])
                if "community" in find
                else s["filter"].count("stratum")
                if "comment" in find
                else s["filter"].count("drop")
                if "filter" in find
                else len(s["action"])
            )
            return f"{count}\r\n"
        if command == ":put [/snmp get enabled]":
            return s["agent"] + "\r\n"
        if command.startswith(":put [/system logging action get"):
            return s["action"][NAME] + "\r\n"
        value = dict(re.findall(r'([\w-]+)="?([^"\s]*)"?', command))
        if command.startswith("/snmp community add"):
            how = value["authentication-protocol"]
            if self.old and how == "SHA256":
                return "input does not match any value of authentication-protocol\r\n"
            self.signs_in(value["name"], value["authentication-password"], value["encryption-password"], {"SHA256": "sha256", "SHA1": "sha"}[how])  # fmt: skip
            s["community"][value["name"]] = value["addresses"]
        elif command.startswith("/snmp community remove"):
            s["community"].clear()
        elif command.startswith("/snmp community set"):
            s["public"] = value["read-access"]
        elif command.startswith("/snmp set"):
            s["agent"] = {"yes": "true", "no": "false"}[value["enabled"]]
        elif command.startswith("/ip firewall filter add"):
            s["filter"].insert(0 if "place-before" in command else 99, "stratum")
        elif command.startswith("/ip firewall filter remove"):
            s["filter"] = [r for r in s["filter"] if r != "stratum"]
        elif command.startswith("/ip firewall mangle add"):
            assert "action=log" in command  # which only logs and goes on
            s["mangle"].append(value["log-prefix"])
        elif command.startswith("/ip firewall filter set [find"):
            assert command.endswith('] log=yes log-prefix="stratum-drop"')
            s["logged"] = True
        elif command.startswith("/system logging action add"):
            s["action"][value["name"]] = value["remote"]
        elif command.startswith("/system logging action set"):
            s["action"][NAME] = value["remote"]
        elif command.startswith("/system logging action remove"):
            s["action"].clear()
        elif command.startswith("/system logging add"):
            s["logging"].append(value["topics"])
        elif command.startswith("/system logging remove"):
            s["logging"].clear()
        else:
            return "bad command name\r\n"
        return ""


# ---------------------------------------------------------------- simulated APIs


class Forti(Fresh):
    """A FortiGate before Stratum has a key, for an administrator who signs in."""

    make = "fortigate"
    old = False  # FortiOS before /api/v2/authentication
    token = "TheNewKeyOfStratum1234567890"

    def __init__(self):
        super().__init__(BOX)
        for log in self.logs.values():
            log |= {"mode": "udp", "format": "default", "source-ip": ""}
        self.agent_, self.admins, self.profiles, self.open = None, {}, {}, 0
        self.on_user = self.signs_in
        self.policies = {1: "utm", 2: "all", 3: "disable"}
        self.implicit = "disable"

    def whole(self):
        return [self.state(), self.admins, self.profiles, self.policies, self.implicit]

    def signs_in(self, body):
        assert [body["auth-pwd"], body["priv-pwd"]] == NEW
        if self.agent_:
            self.agent_.credentials = snmp_trap.Credentials(NAME, "sha256", NEW[0], "aes", NEW[1])  # fmt: skip

    def __call__(self, request):
        path, method = request.url.path, request.method
        body = request.content.decode()
        if path == "/logincheck":
            form = dict(parse_qsl(body))
            good = (form["username"], form["secretkey"]) == ADMIN
            self.open += good
            return httpx.Response(200, text="1document.location=/" if good else "0", headers={"set-cookie": 'ccsrftoken="CROSS"; path=/'})  # fmt: skip
        if path == "/logout":
            self.open -= 1
            return httpx.Response(200)
        if path == "/api/v2/authentication":
            if self.old:
                return httpx.Response(404)
            if method == "DELETE":
                self.open -= 1
                return httpx.Response(200)
            sent = json.loads(body)
            good = (sent["username"], sent["password"]) == ADMIN
            self.open += good
            answer = {"status_code": 5, "status_message": "LOGIN_SUCCESS", "session_key": "SESSION"} if good else {"status_code": -1, "status_message": "LOGIN_FAILED"}  # fmt: skip
            return httpx.Response(200, json=answer)
        said = request.headers.get("authorization", "")
        if self.old and not said:
            assert self.open and (method == "GET" or request.headers["x-csrftoken"] == "CROSS")  # fmt: skip
        else:
            assert said in ("Bearer SESSION", "Bearer " + self.token), said
            if said.endswith(self.token) and NAME not in self.admins:
                return httpx.Response(401)
        short = path.removeprefix("/api/v2/")
        for name, table in (("accprofile", self.profiles), ("api-user", self.admins)):
            if short.startswith("cmdb/system/" + name):
                if method == "GET":
                    return self.reply(list(table.values()))
                if short in self.refused:
                    return httpx.Response(500, json={"status": "error"})
                self.sent.append((method, short, json.loads(body or "null")))
                if method == "DELETE":
                    del table[NAME]
                else:
                    table[NAME] = {"name": NAME, **json.loads(body)}
                return httpx.Response(200, json={"status": "success"})
        if short == "cmdb/system/global":
            return self.reply({"vdom-mode": "no-vdom"})
        if short == "monitor/system/api-user/generate-key":
            assert json.loads(body) == {"api-user": NAME}
            return httpx.Response(200, json={"status": "success", "results": {"access_token": self.token}})  # fmt: skip
        if method != "GET" and any(short.startswith(p) for p in self.refused):
            return httpx.Response(500, json={"status": "error"})
        if short == "cmdb/firewall/policy":
            return self.reply([{"policyid": k, "action": "accept", "logtraffic": v} for k, v in self.policies.items()])  # fmt: skip
        if short == "cmdb/log/setting" and method == "GET":
            return self.reply({"fwpolicy-implicit-log": self.implicit})
        if short == "cmdb/log/setting" or short.startswith("cmdb/firewall/policy/"):
            assert said.endswith("SESSION") or not said  # never with the key it keeps
            sent = json.loads(body)
            self.sent.append((method, short, sent))
            if short == "cmdb/log/setting":
                self.implicit = sent["fwpolicy-implicit-log"]
            else:
                assert list(sent) == ["logtraffic"]
                self.policies[int(short.split("/")[-1])] = sent["logtraffic"]
            return httpx.Response(200, json={"status": "success"})
        request.headers["authorization"] = "Bearer " + TOKEN
        return super().__call__(request)

    @staticmethod
    def reply(rows):
        return httpx.Response(200, json={"results": rows, "status": "success", "vdom": "root"})  # fmt: skip


HOST = "/config/devices/entry[@name='localhost.localdomain']"
PALO = f"""<config><shared><log-settings/></shared><devices><entry name="localhost.localdomain">
<deviceconfig><system><service><disable-snmp>yes</disable-snmp></service><snmp-setting><access-setting><version><v3/></version></access-setting></snmp-setting></system></deviceconfig>
<network><interface><ethernet><entry name="ethernet1/2"><layer3><ip><entry name="{BOX}/24"/></ip><interface-management-profile>inside</interface-management-profile></layer3></entry></ethernet></interface>
<profiles><interface-management-profile><entry name="inside"><https>yes</https></entry></interface-management-profile></profiles></network>
<vsys><entry name="vsys1"><rulebase><security><rules>
<entry name="web in"><action>allow</action><log-setting>to-siem</log-setting></entry>
<entry name="out &amp; about"><action>allow</action></entry></rules></security></rulebase></entry></vsys>
</entry></devices></config>"""


class PanOs(Palo):
    """test_flare_paloalto.Palo with the whole configuration, and with sign-ins."""

    make = "panos"
    key = "TheKeyOfThisAdmin1234567890=="
    old = False

    def __init__(self):
        super().__init__()
        self.running, self.candidate = ET.fromstring(PALO), ET.fromstring(PALO)
        node = ET.SubElement(self.logs(self.running), "profiles")
        node.append(ET.fromstring('<entry name="to-siem"><match-list><entry name="all"><log-type>traffic</log-type></entry></match-list></entry>'))  # fmt: skip
        self.candidate = copy.deepcopy(self.running)
        self.management, self.agent_ = "198.51.100.9", None

    @staticmethod
    def logs(root):
        return root.find("shared/log-settings")

    def __call__(self, request):
        q = dict(parse_qsl(request.content.decode()))
        assert request.url.path == "/api/" and not request.url.query
        if q["type"] == "keygen":
            if (q["user"], q["password"]) != ADMIN:
                return httpx.Response(403, text='<response status="error" code="403"><result><msg>Invalid Credential</msg></result></response>')  # fmt: skip
            return httpx.Response(200, text=f"<response status='success'><result><key>{self.key}</key></result></response>")  # fmt: skip
        if request.headers["x-pan-key"] != self.key:
            return httpx.Response(403, text='<response status="error" code="403"><msg><line>Invalid credentials.</line></msg></response>')  # fmt: skip
        request.headers["x-pan-key"] = "only-for-testing-key"
        return super().__call__(request)

    def op(self, cmd):
        if "<system><info>" in cmd:
            return f'<response status="success"><result><system><hostname>edge-pa</hostname><ip-address>{self.management}</ip-address><model>PA-440</model><serial>0000</serial><sw-version>11.1.4</sw-version><multi-vsys>{self.multi}</multi-vsys></system></result></response>'  # fmt: skip
        if "running-config.xml" in cmd:
            assert self.lock == "stratum"
            self.candidate = copy.deepcopy(self.running)
            return '<response status="success"><result/></response>'
        said = super().op(cmd)
        if "FIN" in said and self.agent_ and self.outcome == "OK":
            user = self.running.find(f".//v3/users/entry[@name='{NAME}']")
            how = {"SHA-256": "sha256", None: "sha"}[user.findtext("authproto")]
            assert [user.findtext("authpwd"), user.findtext("privpwd")] == NEW
            self.agent_.credentials = snmp_trap.Credentials(NAME, how, NEW[0], "aes", NEW[1])  # fmt: skip
        return said

    def config(self, kind, q):
        node, above = self.running if kind == "show" else self.candidate, None
        steps = re.findall(r"/([\w-]+)(?:\[@name='([^']+)'\])?", q["xpath"])
        assert steps[0] == ("config", "")
        for tag, name in steps[1:]:
            above = node
            name = name.replace("&amp;", "&")
            node = next((e for e in above if e.tag == tag and e.get("name") == (name or None)), None)  # fmt: skip
            if node is None:
                if kind == "show":
                    return '<response status="error"><msg><line>No such node</line></msg></response>'  # fmt: skip
                if kind == "get":
                    return '<response status="success" code="7"><result/></response>'
                node = ET.SubElement(above, tag, {"name": name} if name else {})
        if kind in ("show", "get"):
            return f'<response status="success"><result>{ET.tostring(node).decode()}</result></response>'  # fmt: skip
        if kind == "edit":
            new = ET.fromstring(q["element"])
            if self.old and new.find("authproto") is not None:
                return '<response status="error" code="12"><msg><line>authproto unexpected here</line></msg></response>'  # fmt: skip
            for part in list(node):
                node.remove(part)
            node.extend(list(new))
            self.edits = getattr(self, "edits", 0) + 1
            node.set("oldname", str(self.edits))  # the same passwords, encrypted again
        else:
            self.merge(node, ET.fromstring(f"<x>{q['element']}</x>"))
        return '<response status="success" code="20"><msg>command succeeded</msg></response>'  # fmt: skip

    def merge(self, node, new):
        for part in new:
            there = next((e for e in node if e.tag == part.tag and e.get("name") == part.get("name") and part.tag != "member"), None)  # fmt: skip
            if there is None:
                node.append(part)
            else:
                there.text = part.text
                self.merge(there, part)


class OpnSense:
    make = "opnsense"
    old = False

    def __init__(self):
        self.installed, self.left = False, 0
        self.users, self.enabled, self.logs = {}, "0", {}
        self.sent, self.agent_, self.fails = [], None, ""
        self.open = 0
        self.rules = {
            "0a6e7a0c-0000-4000-8000-000000000001": {"enabled": "1", "log": "0", "description": "web"},
            "0a6e7a0c-0000-4000-8000-000000000002": {"enabled": "1", "log": "1", "description": "seen"},
            "f00d": {"enabled": "1", "log": "0", "legacy": True, "description": "old"},
        }  # fmt: skip

    def whole(self):
        return copy.deepcopy([self.users, self.enabled, self.logs, list(self.rules.values())])  # fmt: skip

    TOKEN = "TheTokenOfTheForm12345"

    def page(self, request):
        """The sign-in page, for an administrator without an API key."""
        if "logout" in str(request.url.query):
            self.open -= 1
        if request.method == "GET":
            return httpx.Response(200, text=f'<form><input type="hidden" name="Qm9yZXI" value="{self.TOKEN}" autocomplete="new-password" /></form>'.replace("Qm9yZXI", "QmFja2JvbmU"))  # fmt: skip
        form = dict(parse_qsl(request.content.decode()))
        assert form["QmFja2JvbmU"] == self.TOKEN and form["login"] == "1"
        if (form["usernamefld"], form["passwordfld"]) != ADMIN:
            return httpx.Response(200, text="Wrong username or password")
        self.open += 1
        return httpx.Response(302, headers={"location": "/index.php", "set-cookie": "PHPSESSID=abc; path=/"})  # fmt: skip

    def __call__(self, request):
        if not request.url.path.startswith("/api/"):
            return self.page(request)
        if self.open:
            assert request.headers["x-csrftoken"] == self.TOKEN
            assert "PHPSESSID=abc" in request.headers["cookie"]
        elif request.headers["authorization"] != httpx.BasicAuth(*ADMIN)._auth_header:
            return httpx.Response(401, json={"status": 401})
        path = request.url.path.removeprefix("/api/")
        if request.method == "GET":
            return httpx.Response(200, json=self.get(path))
        body = json.loads(request.content)
        self.sent.append(path)
        if self.fails and path.startswith(self.fails):
            return httpx.Response(200, json={"result": "failed", "validations": {}})
        return httpx.Response(200, json=self.post(path, body))

    def get(self, path):
        if path == "core/firmware/info":
            return {"product_version": "24.7.9", "plugin": [{"name": "os-net-snmp", "installed": str(int(self.installed))}]}  # fmt: skip
        if path == "core/firmware/upgradestatus":
            self.left -= 1
            self.installed = self.installed or self.left < 0
            return {"status": "running" if self.left >= 0 else "done", "log": ""}
        if path == "netsnmp/user/search_user":
            return {"rows": [{"uuid": k, **v} for k, v in self.users.items()]}
        if path == "netsnmp/general/get":
            return {"general": {"enabled": self.enabled}}
        if path == "firewall/filter/search_rule":
            return {"rows": [{"uuid": k, **v} for k, v in self.rules.items()]}
        assert path == "syslog/settings/search_destinations", path
        return {"rows": [{"uuid": k, **v} for k, v in self.logs.items()]}

    def post(self, path, body):
        what = path.rsplit("/", 1)
        if path == "core/firmware/install/os-net-snmp":
            return {"status": "ok", "msg_uuid": "x"}
        if path == "netsnmp/user/add_user":
            self.users["u1"] = body["user"]
            return {"result": "saved", "uuid": "u1"}
        if what[0] == "netsnmp/user/del_user":
            del self.users[what[1]]
        elif path == "netsnmp/general/set":
            self.enabled = body["general"]["enabled"]
        elif path == "netsnmp/service/reconfigure":
            if self.users and self.enabled == "1" and self.agent_:
                user = self.users["u1"]
                assert [user["password"], user["enckey"]] == NEW
                self.agent_.credentials = snmp_trap.Credentials(NAME, "sha", *NEW[:1], "aes", NEW[1])  # fmt: skip
            return {"status": "ok"}
        elif path == "syslog/settings/add_destination":
            self.logs["d1"] = body["destination"]
            return {"result": "saved", "uuid": "d1"}
        elif what[0] == "syslog/settings/del_destination":
            del self.logs[what[1]]
        elif path == "firewall/filter/add_rule":
            rule = body["rule"]
            assert (rule["destination_net"], rule["destination_port"]) == ("(self)", "161")  # fmt: skip
            self.rules["r1"] = rule
            return {"result": "saved", "uuid": "r1"}
        elif what[0] == "firewall/filter/del_rule":
            del self.rules[what[1]]
        elif what[0] == "firewall/filter/set_rule":
            assert body == {"rule": {"log": "1"}}
            self.rules[what[1]]["log"] = "1"
        elif path == "firewall/filter/apply":
            return {"status": "OK\n\n"}
        else:
            assert path == "syslog/service/reconfigure", path
            return {"status": "ok"}
        return {"result": "saved"}


class SophosFw:
    make = "sophos"

    def __init__(self):
        self.tables = {"SNMPAgentConfiguration": {"": {"Configuration": "Disable", "Name": "edge", "Description": "", "Location": "Site", "ContactPerson": "Administrator", "ManagerPort": "161"}}}  # fmt: skip
        self.tables["FirewallRule"] = {}
        for name, log in (("LAN &amp; out", "Disable"), ("web", "Enable"), ("guests", "Disable")):  # fmt: skip
            self.tables["FirewallRule"][name] = f"<Name>{name}</Name><Status>Enable</Status><NetworkPolicy><Action>Accept</Action><LogTraffic>{log}</LogTraffic><SourceZones><Zone>LAN</Zone></SourceZones></NetworkPolicy>"  # fmt: skip
        self.forgets = False  # a release whose API loses a part of a rule
        self.api, self.version, self.refuse = True, "2000.2", ""
        self.agent_, self.sent = None, []

    NAMES: ClassVar[dict] = {"SNMPv3User": "Username", "LocalServiceACL": "RuleName"}

    def whole(self):
        return copy.deepcopy({k: v for k, v in self.tables.items() if v})

    def __call__(self, request):
        assert request.url.path == "/webconsole/APIController" and request.url.port == 4444  # fmt: skip
        root = ET.fromstring(parse_qs(request.content.decode())["reqxml"][0])

        def reply(inner):
            return httpx.Response(200, text=f'<?xml version="1.0"?><Response APIVersion="{self.version}" IPS_CAT_VER="1">{inner}</Response>')  # fmt: skip

        if not self.api:
            return reply('<Status code="532">Request made from an unauthorized or not allowed IP</Status>')  # fmt: skip
        sign_in = (root.findtext("Login/Username"), root.findtext("Login/Password"))
        if sign_in != ADMIN:
            return reply("<Login><status>Authentication Failure</status></Login>")
        inner = "<Login><status>Authentication Successful</status></Login>"
        for ask in list(root)[1:]:
            entity = ask[0]
            table = self.tables.setdefault(entity.tag, {})
            if entity.tag == "FirewallRule":
                if ask.tag == "Get":
                    inner += "".join(f'<FirewallRule transactionid="">{x}</FirewallRule>' for x in table.values())  # fmt: skip
                    continue
                assert ask.get("operation") == "update"
                whole = "".join(ET.tostring(x).decode() for x in entity)
                name = re.search("<Name>(.*?)</Name>", whole)[1]
                assert name in table
                if self.forgets and "<LogTraffic>Enable" in whole:
                    whole = re.sub("<SourceZones>.*</SourceZones>", "", whole)
                table[name] = whole
                inner += '<FirewallRule transactionid=""><Status code="200">said</Status></FirewallRule>'  # fmt: skip
                continue
            if ask.tag == "Get":
                rows = "".join(f"<{entity.tag}>{''.join(f'<{k}>{v}</{k}>' for k, v in row.items())}</{entity.tag}>" for row in table.values())  # fmt: skip
                inner += rows or f"<{entity.tag}><Status>No. of records Zero.</Status></{entity.tag}>"  # fmt: skip
                continue
            self.sent.append((ask.tag, entity.tag))
            name = entity.findtext(self.NAMES.get(entity.tag, "Name")) if entity.tag != "SNMPAgentConfiguration" else ""  # fmt: skip
            code = 500 if entity.tag == self.refuse else 200
            if code == 200 and ask.tag == "Remove":
                del table[name]
            elif code == 200:
                table[name] = {e.tag: e.text or "" for e in entity}
                if entity.tag == "SNMPv3User" and self.agent_:
                    assert [entity.findtext(k + "Password") for k in ("Authentication", "Encryption")] == NEW  # fmt: skip
                    self.agent_.credentials = snmp_trap.Credentials(NAME, "sha256", NEW[0], "aes", NEW[1])  # fmt: skip
            inner += f'<{entity.tag} transactionid=""><Status code="{code}">said</Status></{entity.tag}>'  # fmt: skip
        return reply(inner)


class Pf:
    """pfSense: the sign-in, the page that runs PHP, and what the scripts there do."""

    make = "pfsense"
    TOKEN = "sid:0123456789abcdef,1700000000;ip:0123456789abcdef,1700000000"

    def __init__(self):
        self.config = {
            "users": [],
            "on": False,
            "rules": [{"descr": "LAN to any"}, {"descr": "seen", "log": True}, {"descr": "off", "disabled": True}],
            "syslog": {"remoteserver": "192.0.2.77:514"},
        }  # fmt: skip
        self.installed, self.left, self.open = False, 0, 0
        self.built_in, self.address, self.fails = False, BOX, ""
        self.sent, self.agent_ = [], None

    def whole(self):
        return copy.deepcopy(self.config)

    def __call__(self, request):
        path, form = request.url.path, {}
        if request.method == "POST":
            body = request.content.decode()
            if "multipart" in request.headers["content-type"]:
                form = dict(
                    re.findall(r'name="(\w+)"\r\n\r\n(.*?)\r\n--', body, re.DOTALL)
                )
            else:
                form = dict(parse_qsl(body, keep_blank_values=True))
            assert form["__csrf_magic"] == self.TOKEN
        page = f"<form><input type='hidden' name='__csrf_magic' value=\"{self.TOKEN}\" /></form>"  # fmt: skip
        if "logout" in form:
            self.open -= 1
        elif "login" in form:
            if (form["usernamefld"], form["passwordfld"]) != ADMIN:
                return httpx.Response(200, text=page + "Username or Password incorrect")
            self.open += 1
            return httpx.Response(302, headers={"location": "/", "set-cookie": "PHPSESSID=abc; path=/"})  # fmt: skip
        elif form:
            assert self.open == 1 and path == "/diag_command.php"
            assert form["submit"] == "EXECPHP"
            page += f"<pre>{self.php(form['txtPHPCommand'])}</pre>"
        return httpx.Response(200, text=page)

    def php(self, code):
        data = json.loads(base64.b64decode(re.search(r"base64_decode\('([\w+/=]+)'\)", code)[1]))  # fmt: skip
        name = next(k for k in ("READ", "INSTALL", "WRITE", "LOGGING") if code.endswith(getattr(makes.PfSense, k)))  # fmt: skip
        assert NEW[0] not in code
        if name == self.fails:
            return "Fatal error"
        if name != "READ":
            self.sent.append(name)
        found = self.carry_out(name, data)
        return f"STRATUM[{base64.b64encode(json.dumps(found).encode()).decode()}]"

    def carry_out(self, name, data):
        c = self.config
        if name == "READ":
            assert data["plugin"] == "pfSense-pkg-net-snmp"
            self.left -= 1
            self.installed = self.installed or "INSTALL" in self.sent and self.left < 0
            log = c["syslog"]
            return {
                "hostname": "edge-pf",
                "release": "2.7.2-RELEASE",
                "model": "Netgate 4200",
                "serial": "0000",
                "plugin": self.installed,
                "built_in": self.built_in,
                "on": c["on"],
                "users": [u[0] for u in c["users"]],
                "link": "lan" if data["address"] == self.address else None,
                "rule": [r["from"] for r in c["rules"] if "from" in r],
                "bare": sum(
                    not {"log", "disabled", "from"} & set(r) for r in c["rules"]
                ),
                "logs": log.get("enable", False),
                "all": log.get("logall", False),
                "to": [log.get("remoteserver" + n, "") for n in ("", "2", "3")],
                "busy": not self.installed and self.left >= 0,
            }
        if name == "WRITE":
            c["users"] = [["stratum", *data["new"]]] if data["user"] else []
            c["on"] = c["on"] if data["agent"] is None else data["agent"]
            c["rules"] = [{"from": ip} for ip in data["rule"]] + [r for r in c["rules"] if "from" not in r]  # fmt: skip
            c["syslog"] = {k: v for k, v in (c["syslog"] | data["syslog"]).items() if v}
            if self.agent_ and c["users"] and c["on"]:
                assert data["new"] == NEW
                self.agent_.credentials = snmp_trap.Credentials(NAME, "sha", NEW[0], "aes", NEW[1])  # fmt: skip
        if name == "LOGGING":
            for rule in c["rules"]:
                if "from" not in rule and "disabled" not in rule:
                    rule["log"] = True
        return {"ok": True}


SHELLS = (Asa, Srx, Gaia, Router)
APIS = (Forti, PanOs, OpnSense, SophosFw, Pf)
PORTS = {**server.PORTS}


def whole(box):
    """The configuration of a simulated firewall, to compare."""
    if isinstance(box, Shell):
        rows = copy.deepcopy(box.state)
        return sorted(rows) if isinstance(rows, list) else rows
    if isinstance(box, PanOs):
        return box.text()
    return copy.deepcopy(box.whole())


def go(monkeypatch, box, op="read", works=True, admin=ADMIN, **task):
    """One job at a simulated firewall, with SNMP over real UDP."""
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    monkeypatch.setattr(makes, "WAITS", (0, 0.1))
    monkeypatch.setattr(makes, "PAUSE", 0)
    monkeypatch.setattr(makes, "TRYING", 20 if works else 1)
    shell = isinstance(box, Shell)
    port = PORTS.get(box.make, 443)

    async def main():
        transport, agent, udp = await serve(credentials=None)
        # Nobody signs in until the setup made the user.
        agent.credentials = snmp_trap.Credentials("nobody", "sha256", "x" * 8, "aes", "y" * 8)  # fmt: skip
        kept = getattr(box, "signed", None)
        if kept:
            agent.credentials = kept
        if not works:
            agent.datagram_received = lambda *_: None
        setattr(box, "agent" if shell else "agent_", agent)

        async def opener(address, _port, **sign_in):
            q = await OPEN("127.0.0.1", udp, **sign_in)
            q.timeout = q.timeout if works else 0.05
            return q

        listener = None
        if shell:
            listener, ssh = await box.listen()

            def connect(address, **kw):
                assert (address, kw["port"]) == (BOX, port)
                return CONNECT("127.0.0.1", **{**kw, "port": ssh})

            async def host_key(address, at=22, legacy=False):
                return await HOST_KEY("127.0.0.1", ssh, legacy)

            monkeypatch.setattr(drivers, "ssh_connect", connect)
            monkeypatch.setattr(drivers, "host_key", host_key)
        job = {"op": "firewall-" + op, "make": box.make, "port": port, "pin": PIN if shell else None, "relays": ["192.0.2.5"], "syslog": RELAY, "token": "", "secret": Asa.enable, "new": NEW, "approve": "", "partial": False, **task}  # fmt: skip
        try:
            found = await setup.run(BOX, admin, job, None if shell else httpx.MockTransport(box), opener)  # fmt: skip
        finally:
            if listener:
                listener.close()
            transport.close()
            box.signed = agent.credentials
            setattr(box, "agent" if shell else "agent_", None)
        return found

    return json.loads(json.dumps(asyncio.run(main())))


def states(found):
    return {x["part"]: x["state"] for x in found["setup"]}


def detail(found, part):
    return next(x["detail"] for x in found["setup"] if x["part"] == part)


def apply(monkeypatch, box, works=True, review=None, **task):
    """A review and the whole setup after it."""
    review = review or go(monkeypatch, box, **task)
    assert "setup" in review, review
    found = go(monkeypatch, box, "apply", works, approve=setup.digest(review["setup"]), **task)  # fmt: skip
    for _ in range(5):
        if not found.get("job"):
            return found
        found = go(monkeypatch, box, "finish", works, job=found["job"], lines=found["setup"], kept=server._kept(found["kept"]), **task)  # fmt: skip
    raise AssertionError("never done")


WANTED = {
    Asa: {"user", "access", "syslog", "commit"},
    Srx: {"user", "access", "syslog", "traffic", "commit"},
    Gaia: {"user", "agent", "syslog", "commit"},
    Router: {"user", "agent", "policy", "syslog", "traffic"},
    Forti: {"account", "user", "agent", "access", "syslog", "traffic"},
    PanOs: {"user", "access", "syslog", "traffic", "commit"},
    OpnSense: {"plugin", "user", "agent", "policy", "syslog", "traffic"},
    SophosFw: {"user", "agent", "policy", "syslog", "traffic"},
    Pf: {"plugin", "user", "agent", "policy", "syslog", "traffic"},
}


INSTALLS = (OpnSense, Pf)  # the SNMP plugin, when it is missing


@pytest.mark.parametrize("make", WANTED)
def test_the_review_writes_nothing_and_the_setup_does_what_it_said(monkeypatch, make):
    box = make()
    before = whole(box)
    found = go(monkeypatch, box)
    assert found["status"] == "online", found
    assert {p for p, s in states(found).items() if s == "change"} == WANTED[make]
    assert whole(box) == before and box.saved is None if isinstance(box, Shell) else not box.sent  # fmt: skip
    done = apply(monkeypatch, box, review=found)
    assert done["status"] == "online", done
    ready = {"plugin"} if make in INSTALLS else set()  # installed meanwhile
    assert {p for p, s in states(done).items() if s == "done"} == WANTED[make] - ready | {"snmp"}, done  # fmt: skip
    assert "192.0.2.5, UDP 5514" in detail(done, "syslog")
    said = json.dumps([found, done])
    for secret in (*ADMIN, *NEW, Asa.enable, Forti.token, PanOs.key):
        assert secret not in said
    # A second look finds everything in place, except the passwords.
    again = go(monkeypatch, box)
    left = {p for p, s in states(again).items() if s == "change"} - {"commit", "account"}  # fmt: skip
    assert left <= ({"user", "policy"} if make is Router else {"user"}), again
    assert "Replace" in detail(again, "user")
    # And a second setup over the first one ends the same way.
    after = whole(box)
    more = apply(monkeypatch, box, review=again)
    assert more["status"] == "online" and states(more)["snmp"] == "done", more
    assert whole(box) == after or make is PanOs


def test_what_each_firewall_has_afterwards(monkeypatch):
    asa = Asa()
    apply(monkeypatch, asa)
    assert "snmp-server host inside 192.0.2.5 poll version 3 stratum" in asa.state
    assert "logging host inside 192.0.2.5 17/5514" in asa.state
    assert "logging host inside 192.0.2.77" in asa.state  # in use, and kept
    assert "logging trap informational" in asa.state and asa.saved == asa.state
    srx = Srx()
    apply(monkeypatch, srx)
    assert srx.before is None  # confirmed
    assert "set security zones security-zone trust host-inbound-traffic system-services snmp" in srx.state  # fmt: skip
    assert "set security log stream stratum host 192.0.2.5" in srx.state
    gaia = Gaia()
    apply(monkeypatch, gaia)
    assert "set snmp agent-version v3-Only" in gaia.state and gaia.saved == gaia.state
    assert "add syslog log-remote-address 192.0.2.5 level info port 5514 protocol udp" in gaia.state  # fmt: skip
    router = Router()
    apply(monkeypatch, router)
    assert router.state["filter"] == ["stratum", "drop"]
    assert router.state["public"] == "no" and router.state["agent"] == "true"
    assert router.state["community"] == {NAME: "192.0.2.5"}
    forti = Forti()
    done = apply(monkeypatch, forti)
    assert forti.open == 0  # signed out
    assert server._kept(done["kept"])["token"] == forti.token
    admin, profile = forti.admins[NAME], forti.profiles[NAME]
    assert admin["trusthost"][0]["ipv4-trusthost"] == "192.0.2.5 255.255.255.255"
    assert profile["sysgrp-permission"]["cfg"] == "read" and "admin" in profile["sysgrp-permission"]  # fmt: skip
    palo = PanOs()
    apply(monkeypatch, palo)
    rules = palo.running.findall(".//security/rules/entry")
    assert [r.findtext("log-setting") for r in rules] == ["to-siem", NAME]
    assert [r.findtext("action") for r in rules] == ["allow", "allow"]
    lists = PanOs.logs(palo.running).findall("profiles/entry")
    assert [len(p.findall("match-list/entry")) for p in lists] == [3, 2]
    assert palo.running.findtext(".//interface-management-profile/entry[@name='inside']/snmp") == "yes"  # fmt: skip
    assert palo.running.findtext(".//service/disable-snmp") == "yes"  # not that one
    assert palo.lock is None
    opn = OpnSense()
    apply(monkeypatch, opn)
    assert opn.logs["d1"]["hostname"] == "192.0.2.5" and opn.users["u1"]["readwrite"] == "0"  # fmt: skip
    sophos = SophosFw()
    apply(monkeypatch, sophos)
    rule = sophos.tables["LocalServiceACL"]["Stratum SNMP"]
    assert rule["Action"] == "accept"
    assert sophos.tables["SNMPv3User"][NAME]["AuthorizedHosts"] == "192.0.2.5"
    pf = Pf()
    apply(monkeypatch, pf)
    assert pf.config["syslog"] == {"remoteserver": "192.0.2.77:514", "remoteserver2": "192.0.2.5:5514", "enable": True, "logall": True}  # fmt: skip
    assert pf.config["rules"][0] == {"from": "192.0.2.5"} and pf.open == 0


def logging(box):
    """What the rules of a simulated firewall log."""
    if isinstance(box, Srx):
        return [r.split(" policy ")[1] for r in box.state if "then log" in r]
    if isinstance(box, Router):
        return [box.state["mangle"], box.state["logged"]]
    if isinstance(box, Forti):
        return [*box.policies.values(), box.implicit]
    if isinstance(box, PanOs):
        return [r.findtext("log-setting") for r in box.running.findall(".//security/rules/entry")]  # fmt: skip
    if isinstance(box, OpnSense):
        return [r["log"] for r in box.rules.values() if r["description"] != "Stratum SNMP"]  # fmt: skip
    if isinstance(box, SophosFw):
        return re.findall("<LogTraffic>(.*?)<", "".join(box.tables["FirewallRule"].values()))  # fmt: skip
    return [r.get("log") for r in box.config["rules"] if "from" not in r]


@pytest.mark.parametrize(
    "make,logs",
    [
        (Srx, ['"old one" then log session-close', "out then log session-close", "rest then log session-init"]),
        (Router, [["stratum-allow"], True]),
        (Forti, ["all", "all", "all", "enable"]),
        (PanOs, ["to-siem", NAME]),
        (OpnSense, ["1", "1", "0"]),
        (SophosFw, ["Enable"] * 3),
        (Pf, [True, True, None]),
    ],
)  # fmt: skip
def test_the_rules_log_unless_that_is_not_wanted(monkeypatch, make, logs):
    box = make()
    before = logging(box)
    done = apply(monkeypatch, box, traffic=False)
    assert states(done)["traffic"] == "skip" and states(done)["snmp"] == "done", done
    assert logging(box) == before
    box = make()
    done = apply(monkeypatch, box)
    assert states(done)["traffic"] == "done" and logging(box) == logs, done


def test_a_rule_that_cannot_log_undoes_nothing(monkeypatch):
    box = SophosFw()
    before, box.forgets = list(box.tables["FirewallRule"].values()), True
    done = apply(monkeypatch, box)
    assert states(done)["traffic"] == "fail" and states(done)["snmp"] == "done", done
    assert "LAN & out" in detail(done, "traffic")
    assert list(box.tables["FirewallRule"].values()) == before
    for box, how in ((Pf(), "LOGGING"), (OpnSense(), "firewall/filter/set_rule")):
        box.fails = how
        done = apply(monkeypatch, box)
        assert states(done)["traffic"] == "fail" and states(done)["snmp"] == "done"


def test_opnsense_with_the_administrator(monkeypatch):
    box = OpnSense()
    done = apply(monkeypatch, box, login=True)
    assert states(done)["snmp"] == "done" and box.open == 0, done
    assert "1 more" not in detail(done, "traffic")
    found = go(monkeypatch, box, admin=("netadmin", "wrong"), login=True)
    assert "refuses this user name" in found["reason"]


def test_what_stops_at_a_pfsense(monkeypatch):
    for how, said in (({"built_in": True}, "built into pfSense"), ({"address": "192.0.2.9"}, "has the address")):  # fmt: skip
        box = Pf()
        vars(box).update(how)
        assert said in go(monkeypatch, box)["reason"]
    box = Pf()
    box.config["syslog"] = {"remoteserver" + n: "192.0.2.7" for n in ("", "2", "3")}
    assert states(go(monkeypatch, box))["syslog"] == "skip"
    # The package cannot be installed: nothing else was done yet.
    box = Pf()
    box.carry_out, real = lambda n, d: {**real(n, d), "plugin": False, "busy": False}, box.carry_out  # fmt: skip
    review = go(monkeypatch, box)
    first = go(monkeypatch, box, "apply", approve=setup.digest(review["setup"]))
    found = go(monkeypatch, box, "finish", job=first["job"], lines=first["setup"], kept=server._kept(first["kept"]))  # fmt: skip
    assert "could not install" in found["reason"] and "WRITE" not in box.sent


STUBS = """<?php
$GLOBALS['c'] = json_decode(file_get_contents($argv[1]), true);
function config_get_path($p, $d = null) { $at = $GLOBALS['c']; foreach (explode('/', $p) as $k) { if (!is_array($at) || !array_key_exists($k, $at)) { return $d; } $at = $at[$k]; } return $at; }
function config_set_path($p, $v) { $at = &$GLOBALS['c']; foreach (explode('/', $p) as $k) { $at = &$at[$k]; } $at = $v; }
function config_path_enabled($p, $k = 'enable') { $x = config_get_path("$p/$k"); return $x !== null && $x !== false; }
function write_config($why) { file_put_contents($GLOBALS['argv'][1], json_encode($GLOBALS['c'])); }
function get_configured_interface_with_descr() { return ['wan' => 'WAN', 'lan' => 'LAN']; }
function get_interface_ip($if) { return $if == 'lan' ? '192.0.2.1' : '198.51.100.2'; }
function system_identify_specific_platform() { return ['descr' => 'Netgate 4200']; }
function system_get_serial() { return '0000'; }
function is_pkg_installed($x) { return true; }
function is_process_running($x) { return false; }
function make_config_revision_entry() { return ['time' => 1, 'username' => 'x']; }
function filter_configure() {}
function system_syslogd_start() {}
"""  # fmt: skip


@pytest.mark.skipif(not shutil.which("php"), reason="needs php")
def test_the_scripts_for_pfsense_in_php(tmp_path):
    """The scripts themselves, with the functions of pfSense that they call replaced."""
    kept = tmp_path / "config.json"
    rows = [
        {"descr": "LAN"},
        {"descr": "off", "disabled": ""},
        {"descr": "seen", "log": ""},
    ]
    manager = {"username": "manager", "description": "manager", "rorwuser": "rwuser"}
    config = {
        "system": {"hostname": "edge-pf"},
        "filter": {"rule": rows},
        "syslog": {"remoteserver": "192.0.2.77"},
        "installedpackages": {"netsnmpusers": {"config": [manager]}},
    }
    kept.write_text(json.dumps(config))

    def php(which, **data):
        make = makes.PfSense
        script = getattr(make, which).replace("  require_once('/usr/local/pkg/net-snmp.inc');\n", "")  # fmt: skip
        start = make.START.replace("  require_once('/usr/local/pkg/net-snmp.inc');\n  netsnmp_resync();\n", "")  # fmt: skip
        code = start.replace("%s", base64.b64encode(json.dumps(data).encode()).decode())
        file = tmp_path / "script.php"
        file.write_text(STUBS + code + script)
        said = subprocess.run(["php", "-d", "display_errors=1", "-d", "error_reporting=-1", file, kept], capture_output=True, text=True, check=True).stdout  # fmt: skip
        found = re.fullmatch(r"(?s).*STRATUM\[([\w+/=]+)\]", said)
        assert found and "Warning" not in said and "Deprecated" not in said, said
        return json.loads(base64.b64decode(found[1]))

    found = php("READ", address=BOX, plugin="pfSense-pkg-net-snmp")
    assert (found["link"], found["bare"], found["rule"], found["users"]) == ("lan", 1, [], ["manager"])  # fmt: skip
    assert found["to"] == ["192.0.2.77", "", ""] and not found["on"]
    assert not found["logs"] and not found["all"]
    write = {"name": NAME, "address": BOX, "link": "lan", "new": ["a'; exit; //", NEW[1]]}  # fmt: skip
    php("WRITE", **write, user=True, agent=True, rule=["192.0.2.5", "192.0.2.6"], syslog={"remoteserver2": "192.0.2.5:5514", "enable": True, "logall": True, "other": 1})  # fmt: skip
    php("LOGGING")
    now = json.loads(kept.read_text())
    users = now["installedpackages"]["netsnmpusers"]["config"]
    assert users[0]["rorwuser"] == "rouser" and users[1]["password"] == "a'; exit; //"
    rules = now["filter"]["rule"]
    assert [r["source"]["address"] for r in rules[:2]] == ["192.0.2.5", "192.0.2.6"]
    assert [("log" in r) for r in rules] == [False, False, True, False, True]
    assert rules[0]["tracker"] != rules[1]["tracker"]
    assert now["syslog"] == {"remoteserver": "192.0.2.77", "remoteserver2": "192.0.2.5:5514", "enable": True, "logall": True}  # fmt: skip
    found = php("READ", address=BOX, plugin="pfSense-pkg-net-snmp")
    assert found["rule"] == ["192.0.2.5", "192.0.2.6"] and found["on"] and found["logs"] and found["all"]  # fmt: skip
    php("WRITE", **write, user=False, agent=False, rule=[], syslog={"remoteserver2": "", "enable": False, "logall": False})  # fmt: skip
    found = php("READ", address=BOX, plugin="pfSense-pkg-net-snmp")
    assert not found["rule"] and not found["on"] and not found["logs"] and not found["all"]  # fmt: skip
    assert found["users"] == ["manager"] and found["to"] == ["192.0.2.77", "", ""]


@pytest.mark.parametrize("make", [m for m in WANTED if m not in (PanOs, Srx)])
def test_without_an_snmp_answer_everything_goes_back(monkeypatch, make):
    box = make()
    if make in INSTALLS:
        box.installed = True
    before = whole(box)
    found = apply(monkeypatch, box, works=False)
    assert found["status"] == "error", found
    assert found["reason"].startswith("SNMP does not work yet") and "took its changes back" in found["reason"], found  # fmt: skip
    after = whole(box)
    if make is Gaia:
        assert after == ["set snmp agent off", "set snmp agent-version v3-Only"]
        after = before
    if make is Asa:
        before = sorted([*before, "logging timestamp"])
    assert after == before
    assert not getattr(box, "saved", None)
    # Unless the administrator wants to add it all the same.
    done = apply(monkeypatch, box, works=False, partial=True)
    assert done["status"] == "online" and states(done)["snmp"] == "fail", done


@pytest.mark.parametrize("make", [Asa, Srx, Gaia, Router, PanOs])
def test_an_older_release_gets_sha1(monkeypatch, make):
    box = make()
    box.old = True
    done = apply(monkeypatch, box)
    assert states(done)["snmp"] == "done", done
    kept = server._kept(done["kept"])
    assert kept == {"auth": "sha"}
    task = {"token": "", "port": 443, "pin": None}
    assert server.account(task, NEW, kept) == ("stratum;auth=sha", "\n".join(NEW))


@pytest.mark.parametrize(
    "make,how,said",
    [
        (Asa, {"refuse": "logging host"}, "syslog"),
        (Asa, {"refuse": "snmp-server group"}, "SNMP user"),
        (Srx, {"refuse": "set security log"}, "the setup"),
        (Srx, {"refuse": "configure exclusive"}, "Somebody else"),
        (Srx, {"outcome": "error: commit failed"}, "commit"),
        (Gaia, {"refuse": "add snmp usm"}, "lock"),
        (Gaia, {"refuse": "add syslog"}, "syslog"),
        (Router, {"refuse": "/system logging add"}, "syslog"),
        (Router, {"refuse": "/snmp community add"}, "SNMP user"),
        (Forti, {"refused": {"cmdb/log.syslogd"}}, "Log & Report"),
        (Forti, {"refused": {"cmdb/system/api-user"}}, "System"),
        (PanOs, {"refused": {"commit"}}, "Commit"),
        (PanOs, {"outcome": "FAIL"}, "refused the commit"),
        (OpnSense, {"installed": True, "fails": "syslog/settings/add"}, "Logging"),
        (OpnSense, {"installed": True, "fails": "firewall/filter/add"}, "Rules"),
        (Pf, {"fails": "WRITE"}, "administrator"),
        (SophosFw, {"refuse": "SyslogServers"}, "syslog"),
        (SophosFw, {"refuse": "SNMPv3User"}, "SNMP user"),
    ],
)
def test_a_step_that_is_refused_leaves_nothing_behind(monkeypatch, make, how, said):
    box = make()
    if make in INSTALLS:
        box.installed = True
    before, review = whole(box), go(monkeypatch, box)
    vars(box).update(how)
    found = apply(monkeypatch, box, review=review)
    assert found["status"] == "error" and said in found["reason"], found
    if make is not Gaia or how != {"refuse": "add syslog"}:
        now = whole(box)
        if make is Asa and "logging timestamp" in now:
            now.remove("logging timestamp")
        assert now == before
    if make is PanOs:
        assert box.lock is None and box.text("candidate") == box.text()
    if make is Forti:
        assert box.open == 0


def test_junos_takes_an_unconfirmed_commit_back_by_itself(monkeypatch):
    box = Srx()
    found = apply(monkeypatch, box, works=False)
    assert "by itself within five minutes" in found["reason"], found
    assert box.before is not None and "commit" not in box.seen


def test_a_palo_alto_that_gives_no_snmp_answer_is_added_all_the_same(monkeypatch):
    done = apply(monkeypatch, PanOs(), works=False)
    assert done["status"] == "online" and states(done)["snmp"] == "fail", done


def test_a_commit_and_an_installation_that_take_time(monkeypatch):
    box = OpnSense()
    review = go(monkeypatch, box)
    box.left = 3
    first = go(monkeypatch, box, "apply", approve=setup.digest(review["setup"]))
    assert first["job"] and states(first)["user"] == "change" and not box.users
    assert states(apply(monkeypatch, box, review=review))["snmp"] == "done"


def test_somebody_else_at_a_palo_alto(monkeypatch):
    box = PanOs()
    box.edited = True
    assert "waiting for a commit" in go(monkeypatch, box)["reason"]
    box = PanOs()
    review = go(monkeypatch, box)
    box.lock = "somebody"
    found = apply(monkeypatch, box, review=review)
    assert "holds a lock" in found["reason"] and box.lock == "somebody"


@pytest.mark.parametrize("make", WANTED)
def test_a_wrong_sign_in_and_a_changed_firewall(monkeypatch, make):
    box = make()
    found = go(monkeypatch, box, admin=("netadmin", "wrong"))
    assert found["status"] == "error" and "refuses" in found["reason"], found
    found = go(monkeypatch, box, "apply", approve="0" * 64)
    assert "changed since" in found["reason"], found


def test_an_old_fortigate_and_one_api_key_for_a_palo_alto(monkeypatch):
    box = Forti()
    box.old = True
    done = apply(monkeypatch, box)
    assert states(done)["snmp"] == "done" and box.open == 0, done
    done = apply(monkeypatch, PanOs(), admin=("", ""), token=PanOs.key)
    assert states(done)["snmp"] == "done", done


def test_the_api_of_a_sophos_that_is_off(monkeypatch):
    box = SophosFw()
    box.api = False
    found = go(monkeypatch, box)
    assert "Backup & firmware" in found["reason"] and "192.0.2.5" in found["reason"]


def test_what_cannot_be_set_up_is_named(monkeypatch):
    for make in (Asa, Srx):
        box = make()
        show = box.show
        box.show = lambda what, show=show: show(what).replace(BOX, "192.0.2.99")
        assert "has the address" in go(monkeypatch, box)["reason"]
    box = Asa()
    box.state.append("snmp-server host inside 192.0.2.5 community ***** version 2c")
    assert "another SNMP entry" in go(monkeypatch, box)["reason"]
    assert "enable password" in go(monkeypatch, Asa(), secret="wrong")["reason"]


def test_an_unknown_ssh_key_stops_before_the_password(monkeypatch):
    box = Asa()
    first = go(monkeypatch, box, pin=None)
    assert first["fingerprint"] == PIN and "not sent" in first["reason"]
    assert "changed" in go(monkeypatch, box, pin="0" * 64)["reason"] and not box.seen


def test_an_address_outside(monkeypatch):
    monkeypatch.setenv("MANAGEMENT_CIDRS", "10.0.0.0/8")
    job = {"op": "firewall-read", "make": "asa", "port": 22, "pin": None}
    assert "outside" in asyncio.run(setup.run(BOX, ADMIN, job))["reason"]


# ---------------------------------------------------------------- the server


ASK = {"site": SITE, "make": "asa", "address": BOX, "username": ADMIN[0], "password": ADMIN[1]}  # fmt: skip
START = {**ASK, "name": "edge", "approve": "a" * 64}


def test_who_may_and_when(client):
    login(client)
    r = client.post("/firewall-setup/check", json=ASK)
    assert r.status_code == 422 and "address the firewall sees" in r.text
    _, identity = paired(client)
    report(identity)
    wrong = (
        {"make": "watchguard"},
        {"make": "sonicwall"},
        {"password": "a\nreload"},
        {"password": ""},
        {"username": "a;b"},
        {"username": ""},
        {"enable": "x\ny"},
        {"token": PanOs.key},
        {"make": "panos", "token": "short"},
        {"pin": "x"},
        {"more": 1},
    )
    for bad in wrong:
        r = client.post("/firewall-setup/check", json=ASK | bad)
        assert r.status_code == 422, bad
        assert ADMIN[1] not in r.text or "password" in bad
    r = client.post("/firewall-setup", json=START | {"quarantine": True})
    assert r.status_code == 403
    people("second")
    require(client)
    r = client.post("/firewall-setup", json=START)
    assert r.status_code == 409 and "second administrator" in r.text
    login(client, "viewer")
    for path, body in (("/check", ASK), ("", START), ("/finish", {**ASK, "ticket": "x"})):  # fmt: skip
        assert client.post("/firewall-setup" + path, json=body).status_code == 403


def stored(uid):
    with db.engine.connect() as c:
        row = db.run(c, "SELECT secret,platform FROM devices WHERE id=:d", d=uid).one()
    return row.platform, *server._kept(row.secret)


@pytest.fixture
def site(client, monkeypatch):
    """A site with a relay, and the jobs run in place at the firewall in ``box``."""
    login(client)
    _, identity = paired(client)
    report(identity)
    at = SimpleNamespace(client=client, box=None)
    monkeypatch.setattr(setup, "_made", lambda n=[0]: (n.append(0), NEW[len(n) % 2])[1])

    async def run_check(user, session, data, request, device=None, task=None):
        import remote_results

        sign_in = (data.username, data.password.get_secret_value())
        found = await asyncio.to_thread(go, monkeypatch, at.box, task["op"].removeprefix("firewall-"), admin=sign_in, **{k: v for k, v in task.items() if k != "op"})  # fmt: skip
        remote_results.Check.model_validate(found)  # as it comes from a relay
        return found

    monkeypatch.setattr(server.connection_checks, "run_check", run_check)
    return at


@pytest.mark.parametrize("make", WANTED)
def test_a_firewall_is_added_with_what_was_made(site, make):
    client, site.box = site.client, make()
    ask = {**ASK, "make": make.make, "enable": Asa.enable} | ({"pin": PIN} if make in SHELLS else {})  # fmt: skip
    found = client.post("/firewall-setup/check", json=ask).json()
    assert found.get("approve"), found
    r = client.post("/firewall-setup", json={**ask, "name": "edge", "approve": found["approve"]})  # fmt: skip
    assert r.is_success, r.text
    made = r.json()
    assert bool(made.get("pending")) == (make in (Srx, PanOs, OpnSense, Pf))
    if made.get("pending"):
        ticket = made["ticket"]
        assert "id" not in made and all(x not in ticket for x in NEW)
        other = client.post("/firewall-setup/finish", json={**ask, "address": "192.0.2.9", "ticket": ticket})  # fmt: skip
        assert other.status_code == 409  # a ticket is for one firewall
        made = client.post("/firewall-setup/finish", json={**ask, "ticket": ticket}).json()  # fmt: skip
    assert made.get("id"), made
    assert states(made)["snmp"] == "done" and not {"kept", "ticket", "job"} & set(made)
    platform, username, password = stored(made["id"])
    assert platform == make.make
    auth = ";auth=sha" if make in INSTALLS else ""
    token = [Forti.token] if make is Forti else []
    assert (username, password) == ("stratum" + auth, "\n".join([*NEW, *token]))
    for secret in (*ADMIN, *NEW, Forti.token):
        assert secret not in json.dumps([found, made])
    with db.engine.connect() as c:
        log = db.run(c, "SELECT action,detail FROM audit WHERE action LIKE '%set up by Stratum'").one()  # fmt: skip
    assert ADMIN[1] not in str(log) and NEW[0] not in str(log)


def test_a_given_api_key_is_kept_and_quarantine_turned_on(site):
    client, site.box = site.client, PanOs()
    ask = {**ASK, "make": "panos", "username": "", "password": "", "token": PanOs.key}
    found = client.post("/firewall-setup/check", json=ask).json()
    body = {**ask, "name": "edge", "approve": found["approve"]}
    ticket = client.post("/firewall-setup", json=body).json()["ticket"]
    made = client.post("/firewall-setup/finish", json={**ask, "ticket": ticket}).json()
    assert stored(made["id"])[2].split("\n")[2] == PanOs.key
    # Its address and its name are taken now.
    again = client.post("/firewall-setup", json=body)
    assert again.status_code == 409 and "already registered" in again.text


def test_quarantine_at_a_fortigate(site):
    client, site.box = site.client, Forti()
    ask = {**ASK, "make": "fortigate"}
    found = client.post("/firewall-setup/check", json=ask).json()
    made = client.post("/firewall-setup", json={**ask, "name": "edge", "approve": found["approve"], "quarantine": True}).json()  # fmt: skip
    assert states(made)["quarantine"] == "ready", made
    with db.engine.connect() as c:
        assert db.run(c, "SELECT quarantine FROM firewall_access WHERE device=:d", d=made["id"]).scalar_one()  # fmt: skip


def test_a_late_junos_ticket_is_not_taken(site, monkeypatch):
    client, site.box = site.client, Srx()
    ask = {**ASK, "make": "srx", "pin": PIN}
    found = client.post("/firewall-setup/check", json=ask).json()
    made = client.post("/firewall-setup", json={**ask, "name": "edge", "approve": found["approve"]}).json()  # fmt: skip
    monkeypatch.setattr(server, "COMMIT", -1)
    r = client.post("/firewall-setup/finish", json={**ask, "ticket": made["ticket"]})
    assert r.status_code == 409 and "too long" in r.text


def test_the_whole_way_through_a_real_relay(client, monkeypatch, tmp_path):
    """The key to confirm, SSH, SNMP and the new firewall, all through the site's relay."""
    import site_relay

    lab, box = Lab(client, monkeypatch, tmp_path), Asa()
    monkeypatch.setattr(makes, "WAITS", (0, 0.2))
    monkeypatch.setattr(setup, "_made", lambda n=[0]: (n.append(0), NEW[len(n) % 2])[1])
    relay = {"name": "branch-1", "address": "192.0.2.5", "syslog": {"port": 514}}
    monkeypatch.setattr(setup, "receiver", lambda *_: (relay, [relay]))

    async def exercise():
        transport, agent, port = await serve(credentials=None)
        agent.credentials = snmp_trap.Credentials("nobody", "sha256", "x" * 8, "aes", "y" * 8)  # fmt: skip
        box.agent = agent
        listener, ssh = await box.listen()
        ask = {**ASK, "enable": Asa.enable}

        def post(path, body):
            return asyncio.to_thread(client.post, path, json=body)

        try:
            async with lab.running():
                lab.ports |= {161: port, 22: ssh}  # after the lab set its own
                await until(lambda: any(s.wire for s in site_relay.SITES.values()))
                first = (await post("/firewall-setup/check", ask)).json()
                pinned = ask | {"pin": first["fingerprint"]}
                found = (await post("/firewall-setup/check", pinned)).json()
                assert found.get("approve"), found
                body = {**pinned, "name": "edge", "approve": found["approve"]}
                made = await post("/firewall-setup", body)
                assert made.is_success, made.text
                return first, made.json()
        finally:
            listener.close()
            transport.close()

    first, made = asyncio.run(exercise())
    assert first["fingerprint"] == PIN
    assert states(made)["snmp"] == "done", made
    assert stored(made["id"])[1:] == ("stratum", "\n".join(NEW))
    said = lab.said()
    for secret in (ADMIN[1], Asa.enable, *NEW):
        assert secret.encode() not in said
