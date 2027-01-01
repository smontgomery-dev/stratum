"""A WatchGuard Firebox that Stratum sets up when it is added, and the passwords Stratum
changes on it later (watchguard_setup.py).

The Firebox is a simulation over real SSH, built from WatchGuard's Fireware CLI Reference:
its prompts, modes, commands and "%" errors. What its show commands print is made up, because
the reference does not show it. Nothing here was captured from a device."""

import asyncio
import hashlib
import json
import shlex

import asyncssh
import pytest

import db
import drivers
import snmp_trap
import watchguard_setup as setup
from test_app import login
from test_approvals import people, require
from test_connectors import SITE
from test_receiver_ports import paired, report
from test_site_relay import Lab, until
from test_snmp_query import SYS, serve

BOX = "192.0.2.30"
ADMIN = ("admin", "the-admins-own-1")
KEY = asyncssh.generate_private_key("ecdsa-sha2-nistp256")
PIN = hashlib.sha256(KEY.public_data).hexdigest()
RELAY = {"address": "192.0.2.5", "port": 514}
OPEN = drivers.Query.open
CONNECT, HOST_KEY = drivers.ssh_connect, drivers.host_key
SERVER = asyncssh.SSHServer


class Firebox:
    """The parts of Fireware that the setup reads and writes."""

    def __init__(self):
        self.users = {ADMIN[0]: [ADMIN[1], "Device-Administrator"]}
        self.logs = {1: None, 2: None, 3: None}
        self.snmp = self.disclaimer = None
        self.rules: dict = {}
        self.version, self.tags = "12.11.4.B712345", ""
        self.refuse: tuple = ()  # the beginnings of commands that get an error
        self.error = "% Error: not now"
        self.ignore: tuple = ()
        self.locked = False
        self.seen: list = []
        self.agent = None
        self.help: dict = {}  # what "?" prints after a command, and a form it takes
        self.policies = {
            "WatchGuard Web UI": {"log-message": False},
            "Outgoing": {"log-message": False},
            "Web out": {"log-message": False, "log-message-reports": False},
        }
        self.plain = False  # its list of syslog servers has no numbers
        self.shut = False  # lets no account named stratum in
        self.keep = False  # refuses to disable an account together with a password

    def state(self):
        return json.loads(json.dumps([self.users, self.logs, self.rules]))

    def writes(self):
        return [x for x in self.seen if not x.startswith(("show", "exit"))]

    def factory(self):
        box = self

        class Server(SERVER):
            def connection_made(self, conn):
                self.conn = conn

            def begin_auth(self, username):
                return True

            def password_auth_supported(self):
                return True

            def validate_password(self, username, password):
                kept = not (box.shut and username == "stratum") and box.users.get(username)  # fmt: skip
                return bool(kept and kept[0] == password and kept[1] != "Disabled")

        return Server()

    async def shell(self, process):
        role = self.users[process.get_extra_info("username")][1]
        sign = "#" if role == "Device-Administrator" else ">"
        mode, rule, draft = [], None, {}
        out = process.stdout.write
        out("\r\n--\r\n-- WatchGuard Fireware OS\r\n--\r\n")
        if self.disclaimer:
            out("I have read and accept the Logon Disclaimer message. (yes or no)? ")
            assert (await process.stdin.readline()).strip() == "yes"
            out("\r\n")
        while True:
            where = f"({'/'.join(mode)})" if mode else ""
            out(f"WG{self.tags}{where}{sign}")
            command = (await process.stdin.readline()).strip()
            out(command + "\r\n")
            self.seen.append(command)
            word = shlex.split(command)
            if command.endswith(" ?"):
                out(self.help.get(command[:-2], "% Unrecognized command.") + "\r\n")
                continue
            if command == "exit":
                if not mode:
                    return process.exit(0)
                mode.pop()
                continue
            if self.help.get("form") and command.startswith("log-setting"):
                if command != self.help["form"]:
                    out(self.error + "\r\n")
                    continue
                self.logs[1] = "192.0.2.5"
                continue
            if command.startswith(self.refuse) and self.refuse:
                out(self.error + "\r\n")
                continue
            if command.startswith(self.ignore) and self.ignore:
                continue
            if command == "configure" and not mode:
                if self.locked:
                    out("% Error: the configuration is locked\r\n")
                else:
                    mode = ["config"]
            elif command == "policy" and mode == ["config"]:
                mode.append("policy")
            elif word[0] == "rule" and mode[-1:] == ["policy"]:
                rule = word[1]
                draft = dict(self.policies.get(rule) or self.rules.get(rule, {}))
                mode.append(rule)
            elif word[:2] == ["no", "rule"] and mode[-1:] == ["policy"]:
                del self.rules[word[2]]
            elif word[0] == "policy-type" and len(mode) == 3:
                source, target = command.split(" from ")[1].split(" to ")
                draft = {"type": word[1], "from": source, "to": target}
            elif word[0] == "from" and len(mode) == 3:
                draft["from"] = command[5:]
            elif word[0] == "logging" and len(mode) == 3:
                if word[1] in draft:
                    draft[word[1]] = word[2] == "enable"
                else:
                    out("% Unrecognized command.\r\n")
            elif command == "firewall allowed" and len(mode) == 3:
                draft["action"] = "allowed"
            elif command == "apply" and "policy" in mode:
                if len(mode) == 3:
                    (self.policies if rule in self.policies else self.rules)[rule] = draft  # fmt: skip
            elif word[0] == "device-mgmt-user" and not mode:
                if word[3] == "role":
                    self.users[word[1]][1] = word[4]
                    continue
                name, server, _, password, _, role = word[1:]
                if self.keep and role == "Disabled":
                    out(self.error + "\r\n")
                    continue
                assert server == "Firebox-DB" and 8 <= len(password) <= 32
                self.users[name] = [password, role]
            elif word[:3] == ["snmp", "version", "v3"] and mode == ["config"]:
                _, _, _, name, sha, auth, des, priv = word
                assert (sha, des) == ("sha1", "des")
                self.snmp = [name, auth, priv]
                if self.agent:
                    self.agent.credentials = signs_in(self.snmp)
            elif word[:2] == ["log-setting", "syslog-server"] and mode == ["config"]:
                self.logs[int(word[2])] = word[-1] if "enable" in word else None
            elif word[0] == "show":
                out(self.show(command[5:]).replace("\n", "\r\n") + "\r\n")
            else:
                out("% Unrecognized command.\r\n")

    def show(self, what):
        if what == "sysinfo":
            return f"System Name : edge-box\nModel : T45\nSerial Number : D0XX00000000\nVersion : {self.version}\n--More--"[:-9]  # fmt: skip
        if what == "device-mgmt-user":
            return "\n".join(f"{n}   Firebox-DB   {r}" for n, (_, r) in self.users.items())  # fmt: skip
        if what == "snmp":
            return f"version v3 user {self.snmp[0]}" if self.snmp else "SNMP polling disabled"  # fmt: skip
        if what == "rule":
            rows = [f"{n}   Any-Trusted   Firebox" for n in self.policies]
            return "\n".join(["Name   From   To", *rows, *self.rules])
        if what.startswith("rule "):
            name = shlex.split(what)[1]
            if name not in self.policies | self.rules:
                return "% Invalid rule name"
            return f"Name : {name}\nAction : Allowed"
        assert what == "log-setting syslog-server"
        return (
            "\n".join(
                f"{'' if self.plain else n} enable {ip}"
                for n, ip in self.logs.items()
                if ip
            )
            or "disabled"
        )

    async def listen(self):
        server = await asyncssh.listen(
            "127.0.0.1",
            0,
            server_host_keys=[KEY],
            server_factory=self.factory,
            process_factory=self.shell,
            line_editor=False,
        )
        return server, server.sockets[0].getsockname()[1]


def signs_in(snmp):
    return snmp_trap.Credentials(snmp[0], "sha", snmp[1], "des", snmp[2])


def reach(monkeypatch, ssh, snmp, works=True):
    """Both ports of the Firebox, wherever its address is asked for."""

    def connect(address, **kw):
        assert (address, kw["port"]) == (BOX, 4118)
        return CONNECT("127.0.0.1", **{**kw, "port": ssh})

    async def host_key(address, port=22, legacy=False):
        assert (address, port) == (BOX, 4118)
        return await HOST_KEY("127.0.0.1", ssh, legacy)

    async def opener(address, _port, **sign_in):
        q = await OPEN("127.0.0.1", snmp, **sign_in)
        q.timeout = q.timeout if works else 0.05
        return q

    monkeypatch.setattr(drivers, "ssh_connect", connect)
    monkeypatch.setattr(drivers, "host_key", host_key)
    return opener


NEW = {"account": "NewAccount1234567890abcd", "snmp": ["NewAuth12345678901234567", "NewPriv12345678901234567"]}  # fmt: skip


def go(monkeypatch, box, op="read", works=True, admin=ADMIN, **task):
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    monkeypatch.setattr(setup, "WAITS", (0, 0.1))

    async def main():
        transport, agent, port = await serve(credentials=None)
        if works:
            box.agent = agent
            agent.credentials = signs_in(box.snmp or ["nobody", "x" * 8, "y" * 8])
        else:
            agent.datagram_received = lambda *_: None
        server, ssh = await box.listen()
        job = {"op": "watchguard-" + op, "port": 4118, "pin": PIN, "slot": None, "relays": ["192.0.2.5"], "syslog": RELAY, "new": NEW, "approve": "", "partial": False, **task}  # fmt: skip
        try:
            return await setup.run(BOX, admin, job, reach(monkeypatch, ssh, port, works))  # fmt: skip
        finally:
            server.close()
            transport.close()
            box.agent = None

    return json.loads(json.dumps(asyncio.run(main())))


def states(found):
    return {x["part"]: x["state"] for x in found["setup"]}


def detail(found, part):
    return next(x["detail"] for x in found["setup"] if x["part"] == part)


def approved(monkeypatch, box, **task):
    return setup.digest(go(monkeypatch, box, **task)["setup"])


# ---------------------------------------------------------------- at the Firebox


def test_the_review_writes_nothing_and_the_setup_does_what_it_said(monkeypatch):
    box = Firebox()
    found = go(monkeypatch, box)
    assert (found["status"], found["model"], found["hostname"]) == ("online", "T45", "edge-box"), found  # fmt: skip
    assert states(found) == dict.fromkeys(("account", "user", "policy", "syslog", "traffic"), "change")  # fmt: skip
    assert "one SNMP sign-in" in detail(found, "user")
    assert not box.writes()
    done = go(monkeypatch, box, "apply", approve=setup.digest(found["setup"]))
    assert done["status"] == "online", done
    assert set(states(done).values()) == {"done"} and states(done)["snmp"] == "done"
    assert box.users["stratum"] == [NEW["account"], "Device-Administrator"]
    assert box.users["admin"][0] == ADMIN[1]
    assert box.snmp == ["stratum", *NEW["snmp"]]
    assert box.rules == {"Stratum-SNMP": {"type": "SNMP", "from": "host-ip 192.0.2.5", "to": "alias Firebox", "action": "allowed"}}  # fmt: skip
    assert box.logs == {1: "192.0.2.5", 2: None, 3: None}
    assert box.policies["Web out"] == {"log-message": True, "log-message-reports": True}
    assert box.policies["Outgoing"] == {"log-message": True}
    for secret in (ADMIN[1], NEW["account"], *NEW["snmp"]):
        assert secret not in json.dumps([found, done])
    # A second look, and a second setup over the first one.
    again = go(monkeypatch, box, relays=["192.0.2.5", "192.0.2.6"])
    assert states(again)["syslog"] == "ready" and "stratum-2" in detail(
        again, "account"
    )
    more = go(monkeypatch, box, "apply", approve=setup.digest(again["setup"]), relays=["192.0.2.5", "192.0.2.6"])  # fmt: skip
    assert more["status"] == "online", more
    assert box.rules["Stratum-SNMP"]["from"] == "host-ip 192.0.2.5 host-ip 192.0.2.6"


def test_a_syslog_server_in_use_is_only_replaced_when_chosen(monkeypatch):
    box = Firebox()
    box.logs[1] = "192.0.2.77"
    found = go(monkeypatch, box)  # the next number is free
    assert states(found)["syslog"] == "change" and "server 2" in detail(found, "syslog")  # fmt: skip
    go(monkeypatch, box, "apply", approve=setup.digest(found["setup"]))
    assert box.logs == {1: "192.0.2.77", 2: "192.0.2.5", 3: None}
    box.logs[2], box.plain = (
        None,
        True,
    )  # the list does not say which numbers are in use
    found = go(monkeypatch, box)
    assert states(found)["syslog"] == "choose" and "192.0.2.77" in detail(found, "syslog")  # fmt: skip
    chosen = go(monkeypatch, box, slot=3)
    assert states(chosen)["syslog"] == "change" and "server 3" in detail(chosen, "syslog")  # fmt: skip
    none = go(monkeypatch, box, slot=0)
    assert states(none)["syslog"] == "skip" and "traffic" not in states(none)
    box.logs, box.plain = {1: "192.0.2.7", 2: "192.0.2.8", 3: "192.0.2.9"}, False
    assert states(go(monkeypatch, box))["syslog"] == "choose"


def test_a_relay_on_another_port(monkeypatch):
    """The reference has no port, so the Firebox is asked for one."""
    box, aim = Firebox(), {"address": "192.0.2.5", "port": 5514}
    found = go(monkeypatch, box, syslog=aim)
    assert states(found)["syslog"] == "change" and "5514" in detail(found, "syslog")
    done = go(monkeypatch, box, "apply", approve=setup.digest(found["setup"]), syslog=aim)  # fmt: skip
    assert states(done)["syslog"] == "fail" and "port 514" in detail(done, "syslog")
    assert states(go(monkeypatch, Firebox(), syslog=None))["syslog"] == "skip"


HEAD = "log-setting syslog-server 1"


@pytest.mark.parametrize(
    "help_",
    [
        {
            HEAD: "  default   Back to the defaults\r\n  host      Address of the server",
            f"{HEAD} host": "  A.B.C.D   IPv4 address",
            f"{HEAD} host 192.0.2.5": "  <1-65535>   Port\r\n  <cr>",
            "form": f"{HEAD} host 192.0.2.5",
        },
        {
            HEAD: "  enable    Enable\r\n  disable   Disable",
            f"{HEAD} enable": "  <ip>   Address of the syslog server",
            f"{HEAD} enable 192.0.2.5": "  port   Port of the syslog server",
            f"{HEAD} enable 192.0.2.5 port": "  <1-65535>   Port number",
            f"{HEAD} enable 192.0.2.5 port 514": "  <cr>   Execute",
            "form": f"{HEAD} enable 192.0.2.5 port 514",
        },
    ],
)
def test_the_firebox_itself_says_how_it_wants_the_command(monkeypatch, help_):
    box = Firebox()
    approve, box.help = approved(monkeypatch, box), help_
    found = go(monkeypatch, box, "apply", approve=approve)
    assert set(states(found).values()) == {"done"}, found
    assert box.logs[1] == "192.0.2.5"
    assert not [x for x in box.seen if "default" in x or "disable" in x]


def test_what_the_firebox_offers_instead_is_said(monkeypatch):
    box = Firebox()
    approve = approved(monkeypatch, box)
    box.help = {HEAD: "  cloud   WatchGuard Cloud\r\n  dimension", "form": "-"}
    found = go(monkeypatch, box, "apply", approve=approve)
    assert states(found)["syslog"] == "fail" and states(found)["snmp"] == "done"
    assert "it offers: cloud, dimension" in detail(found, "syslog")


def test_policies_that_do_not_log(monkeypatch):
    box = Firebox()
    box.policies["Odd one"] = {}
    done = go(monkeypatch, box, "apply", approve=approved(monkeypatch, box))
    assert states(done)["traffic"] == "fail" and "Odd one" in detail(done, "traffic")
    assert box.policies["Outgoing"]["log-message"] and states(done)["snmp"] == "done"
    assert list(box.rules) == ["Stratum-SNMP"]  # none was made by a wrong name
    box = Firebox()
    done = go(monkeypatch, box, "apply", approve=approved(monkeypatch, box), traffic=False)  # fmt: skip
    assert states(done)["traffic"] == "skip" and not box.policies["Outgoing"]["log-message"]  # fmt: skip


@pytest.mark.parametrize(
    "refuse,said",
    [
        ("device-mgmt-user", "service account"),
        ("snmp", "SNMP"),
        ("policy-type", "policy"),
        ("apply", "policy"),
        ("configure", "does not allow changes"),
    ],
)
def test_a_step_that_is_refused_leaves_nothing_behind(monkeypatch, refuse, said):
    box = Firebox()
    before, approve = box.state(), approved(monkeypatch, box)
    box.refuse = (refuse,)
    found = go(monkeypatch, box, "apply", approve=approve)
    assert found["status"] == "error" and said in found["reason"], found
    left = box.users.pop("stratum", None)
    assert left is None or left[1] == "Disabled"
    assert ": Error: not now" in found["reason"] or refuse == "configure"
    assert "could not take back" not in found["reason"]
    assert box.state() == before


def test_a_refused_syslog_server_does_not_stop_the_setup(monkeypatch):
    """As on an M470 with 12.12.6: the rest is set up, and the page says what to add."""
    box = Firebox()
    approve = approved(monkeypatch, box)
    box.refuse = ("log-setting",)
    # The ^ stands under "enable", behind the prompt.
    at = len("WG(config)#log-setting syslog-server 1 ")
    box.error = " " * at + "^\r\n% Invalid input detected at '^' marker."
    found = go(monkeypatch, box, "apply", approve=approve)
    assert found["status"] == "online", found
    assert states(found) == {"account": "done", "user": "done", "policy": "done", "syslog": "fail", "traffic": "skip", "snmp": "done"}  # fmt: skip
    said = detail(found, "syslog")
    assert 'Invalid input at "enable"' in said and "192.0.2.5, port 514" in said
    assert box.users["stratum"][1] == "Device-Administrator" and box.rules
    assert not box.logs[1]


def test_the_other_form_of_the_syslog_command(monkeypatch):
    box = Firebox()
    approve = approved(monkeypatch, box)
    box.refuse = ("log-setting syslog-server 1 enable",)
    found = go(monkeypatch, box, "apply", approve=approve)
    assert states(found)["syslog"] == "done" and box.logs[1] == "192.0.2.5"


def test_what_is_left_is_named_with_the_reason(monkeypatch):
    box = Firebox()
    approve = approved(monkeypatch, box)
    box.refuse = ("device-mgmt-user stratum Firebox-DB role",)
    box.keep = box.shut = True  # no account can be disabled
    box.error = f"% Error: no {NEW['account']}"
    found = go(monkeypatch, box, "apply", approve=approve)
    assert "could not take back: the account stratum." in found["reason"], found
    assert "the policy Stratum-SNMP" not in found["reason"]
    assert "Error: no ***" in found["reason"] and NEW["account"] not in found["reason"]


def test_an_account_that_is_there_is_never_changed(monkeypatch):
    box = Firebox()
    box.users["stratum"] = ["somebody-elses-1", "Device-Administrator"]
    before = dict(box.users)
    found = go(monkeypatch, box)
    assert "service account stratum-2" in detail(found, "account")
    assert "stays as it is" in detail(found, "account")
    done = go(monkeypatch, box, "apply", approve=setup.digest(found["setup"]))
    assert done["kept"] == "stratum-2" and done["status"] == "online", done
    assert box.users.pop("stratum-2") == [NEW["account"], "Device-Administrator"]
    assert box.users == before
    assert not [x for x in box.writes() if x.startswith("device-mgmt-user stratum ")]


def test_an_account_that_is_disabled_without_its_password(monkeypatch):
    box = Firebox()
    approve = approved(monkeypatch, box)
    box.keep = box.shut = True
    found = go(monkeypatch, box, "apply", approve=approve)
    assert "account stratum is disabled" in found["reason"]
    assert box.users["stratum"][1] == "Disabled"


def test_a_policy_the_firebox_drops_is_noticed(monkeypatch):
    box = Firebox()
    approve = approved(monkeypatch, box)
    box.ignore = ("apply",)
    found = go(monkeypatch, box, "apply", approve=approve)
    assert "did not keep the policy" in found["reason"]
    assert "stratum" not in box.users and box.logs[1] is None


def test_silent_snmp_takes_everything_back_or_is_added_anyway(monkeypatch):
    box = Firebox()
    approve = approved(monkeypatch, box)
    found = go(monkeypatch, box, "apply", False, approve=approve)
    # The page looks for these words (watchguard_setup.js).
    assert found["reason"].startswith("SNMP does not work yet.")
    assert "took its changes back" in found["reason"]
    assert "SNMP sign-in of the Firebox may have changed" in found["reason"]
    assert not box.rules and box.logs[1] is None
    assert "stratum" not in box.users
    approve = approved(monkeypatch, box)
    found = go(monkeypatch, box, "apply", False, approve=approve, partial=True)
    assert found["status"] == "online" and states(found)["snmp"] == "fail"
    assert box.users["stratum"][1] == "Device-Administrator" and box.rules


@pytest.mark.parametrize(
    "change,said",
    [
        ({"tags": "<managed-by-wsm>"}, "Management Server"),
        ({"tags": "<non-master>"}, "FireCluster"),
        ({"version": "12.1.3"}, "12.4 and later"),
        ({"users": {"admin": [ADMIN[1], "Device-Monitor"]}}, "may only read"),
        (
            {"users": {"admin": ["another", "Device-Administrator"]}},
            "refuses this user name",
        ),
    ],
)
def test_a_firebox_that_cannot_be_set_up_is_named(monkeypatch, change, said):
    box = Firebox()
    vars(box).update(change)
    found = go(monkeypatch, box)
    assert found["status"] == "error" and said in found["reason"], found
    assert not box.writes()


def test_a_disclaimer_is_accepted_and_a_changed_box_is_not_touched(monkeypatch):
    box = Firebox()
    box.disclaimer = True
    approve = approved(monkeypatch, box)
    box.logs[1] = "192.0.2.77"
    found = go(monkeypatch, box, "apply", approve=approve)
    assert "changed since" in found["reason"] and not box.writes()


def test_an_unknown_key_stops_before_the_password(monkeypatch):
    box = Firebox()
    first = go(monkeypatch, box, pin=None)
    assert first["fingerprint"] == PIN and "Compare" in first["reason"]
    other = go(monkeypatch, box, pin="0" * 64)
    assert other["fingerprint"] == PIN and "changed" in other["reason"]
    assert not box.seen


def test_an_address_outside_and_one_that_is_silent(monkeypatch):
    monkeypatch.setenv("MANAGEMENT_CIDRS", "10.0.0.0/8")
    job = {"op": "watchguard-read", "port": 4118, "pin": None}
    assert "outside" in asyncio.run(setup.run(BOX, ADMIN, job))["reason"]
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")

    async def silent(*_, **__):
        raise ConnectionRefusedError

    monkeypatch.setattr(drivers, "host_key", silent)
    found = asyncio.run(setup.run(BOX, ADMIN, job))
    assert "policy WatchGuard" in found["reason"] and "4118" in found["reason"]


# ---------------------------------------------------------------- changing the passwords

OLD = {"account": "OldAccount1234567890abcd", "snmp": ["OldAuth12345678901234567", "OldPriv12345678901234567"]}  # fmt: skip


def settled():
    box = Firebox()
    box.users["stratum"] = [OLD["account"], "Device-Administrator"]
    box.snmp = ["stratum", *OLD["snmp"]]
    return box


def turn(monkeypatch, box, op="rotate", **task):
    return go(monkeypatch, box, op, admin=("stratum", OLD["account"]), old=OLD, **task)


def test_both_passwords_change(monkeypatch):
    box = settled()
    found = turn(monkeypatch, box)
    assert states(found) == {"account": "done", "user": "done"}, found
    assert box.users["stratum"][0] == NEW["account"] and box.snmp[1:] == NEW["snmp"]
    assert NEW["account"] not in json.dumps(found)


@pytest.mark.parametrize(
    "how,account,user",
    [
        ({"refuse": ("device-mgmt-user",)}, "ready", "done"),
        ({"locked": True}, "ready", "ready"),
        ({"refuse": ("snmp",)}, "done", "ready"),
        ({"ignore": ("device-mgmt-user",)}, "ready", "ready"),
    ],
)
def test_a_change_that_is_refused_says_what_works(monkeypatch, how, account, user):
    box = settled()
    vars(box).update(how)
    assert states(turn(monkeypatch, box)) == {"account": account, "user": user}


def test_finding_out(monkeypatch):
    box = settled()
    assert states(turn(monkeypatch, box, "settle")) == {"account": "ready", "user": "ready"}  # fmt: skip
    box.users["stratum"][0] = NEW["account"]
    assert states(turn(monkeypatch, box, "settle")) == {"account": "done", "user": "ready"}  # fmt: skip
    box.users["stratum"][1] = "Disabled"
    assert states(turn(monkeypatch, box, "settle"))["account"] == "fail"


# ---------------------------------------------------------------- the server


ASK = {"site": SITE, "address": BOX, "username": "admin", "password": ADMIN[1]}
START = {**ASK, "name": "edge", "approve": "a" * 64, "pin": PIN}


def test_who_may_and_when(client):
    login(client)
    bare = client.get("/watchguard-setup", params={"site": SITE}).json()
    assert not bare["relays"] and not bare["blocked"]
    r = client.post("/watchguard-setup/check", json=ASK)
    assert r.status_code == 422 and "address the Firebox sees" in r.text
    _, identity = paired(client)
    report(identity)
    assert client.get("/watchguard-setup", params={"site": SITE}).json()["relays"] == ["192.0.2.5"]  # fmt: skip
    for wrong in ({"username": "a b"}, {"pin": "x"}, {"slot": 4}, {"more": 1}):  # fmt: skip
        r = client.post("/watchguard-setup/check", json=ASK | wrong)
        assert r.status_code == 422, wrong
    people("second")
    require(client)
    r = client.post("/watchguard-setup", json=START)
    assert r.status_code == 409 and "second administrator" in r.text
    login(client, "viewer")
    assert client.get("/watchguard-setup", params={"site": SITE}).status_code == 403
    assert client.post("/watchguard-setup/check", json=ASK).status_code == 403
    assert client.post("/watchguard-setup", json=START).status_code == 403


def kept(uid):
    with db.engine.connect() as c:
        row = db.run(c, "SELECT secret,pending FROM firewall_accounts WHERE device=:d", d=uid).one()  # fmt: skip
        stored = db.run(c, "SELECT secret FROM devices WHERE id=:d", d=uid).scalar_one()
    return setup._open(row.secret), setup._open(row.pending), setup._open(stored)


@pytest.fixture
def added(client, monkeypatch):
    """A Firebox in the inventory that Stratum set up, with the jobs run in place."""
    login(client)
    _, identity = paired(client)
    report(identity)
    box = Firebox()

    async def run_check(user, session, data, request, device=None, task=None):
        sign_in = (data.username, data.password.get_secret_value())
        if box.tags == "lost":
            return {"status": "error", "reason": "Connection timed out."}
        return await asyncio.to_thread(go, monkeypatch, box, task["op"].removeprefix("watchguard-"), admin=sign_in, **{k: v for k, v in task.items() if k != "op"})  # fmt: skip

    monkeypatch.setattr(setup.connection_checks, "run_check", run_check)
    pinned = ASK | {"pin": PIN}
    found = client.post("/watchguard-setup/check", json=pinned).json()
    made = client.post("/watchguard-setup", json={**pinned, "name": "edge", "approve": found["approve"]})  # fmt: skip
    assert made.is_success, made.text
    return client, box, made.json()["id"]


def test_the_stored_passwords_follow_the_firebox(added):
    client, box, uid = added
    path = f"/devices/{uid}/managed-passwords"
    first, pending, stored = kept(uid)
    assert first == ["stratum", box.users["stratum"][0]] and pending is None
    assert stored == ["stratum;auth=sha;priv=des", "\n".join(box.snmp[1:])]
    assert client.get(path).json()["managed"]
    r = client.post(path, json={"what": "rotate"}).json()
    assert not r["unsure"], r
    second, pending, stored = kept(uid)
    assert second[1] != first[1] and second[1] == box.users["stratum"][0]
    assert pending is None and stored[1] == "\n".join(box.snmp[1:])
    # Nobody saw how it ended: both are kept until Stratum found out.
    box.tags = "lost"
    r = client.post(path, json={"what": "rotate"}).json()
    assert r["unsure"] and client.get(path).json()["unsure"]
    third, pending, _ = kept(uid)
    assert third == second and pending
    assert client.post(path, json={"what": "rotate"}).status_code == 409
    box.users["stratum"][0] = pending["account"]  # it did arrive
    box.tags = ""
    assert not client.post(path, json={"what": "settle"}).json()["unsure"]
    fourth, left, stored = kept(uid)
    assert fourth[1] == pending["account"] and left is None
    assert stored[1] == "\n".join(box.snmp[1:])
    assert client.post(path, json={"what": "settle"}).status_code == 409
    for reply in (client.get(path).text, json.dumps(r)):
        assert fourth[1] not in reply
    login(client, "viewer")
    assert client.get(path).status_code == 403
    assert client.post(path, json={"what": "rotate"}).status_code == 403


def test_a_test_that_did_not_start_changes_nothing(added, monkeypatch):
    client, _, uid = added
    from fastapi import HTTPException

    async def busy(*_, **__):
        raise HTTPException(409, "A connection test is already running for your account.")  # fmt: skip

    monkeypatch.setattr(setup.connection_checks, "run_check", busy)
    path = f"/devices/{uid}/managed-passwords"
    assert client.post(path, json={"what": "rotate"}).status_code == 409
    assert kept(uid)[1] is None and not client.get(path).json()["unsure"]


def test_a_removed_firebox_leaves_no_password(added):
    _, _, uid = added
    import offboard

    with db.engine.begin() as c:
        offboard.purge(c, uid)
        assert not db.run(c, "SELECT count(*) FROM firewall_accounts").scalar_one()


def test_the_whole_way_through_a_real_relay(client, monkeypatch, tmp_path):
    """The key to confirm, SSH, SNMP and the new Firebox, all through the site's relay."""
    import site_relay

    lab, box = Lab(client, monkeypatch, tmp_path), Firebox()
    monkeypatch.setattr(setup, "WAITS", (0, 0.2))
    relay = {"name": "branch-1", "address": "192.0.2.5", "syslog": {"port": 514}}
    monkeypatch.setattr(setup.setup, "receiver", lambda *_: (relay, [relay]))

    async def exercise():
        transport, agent, port = await serve(credentials=None)
        agent.credentials = signs_in(["nobody", "x" * 8, "y" * 8])
        box.agent = agent
        server, ssh = await box.listen()
        lab.ports[161], lab.ports[4118] = port, ssh

        def post(path, body):
            return asyncio.to_thread(client.post, path, json=body)

        try:
            async with lab.running():
                await until(lambda: any(s.wire for s in site_relay.SITES.values()))
                first = (await post("/watchguard-setup/check", ASK)).json()
                pinned = ASK | {"pin": first["fingerprint"]}
                found = (await post("/watchguard-setup/check", pinned)).json()
                assert found.get("approve"), found
                body = {**pinned, "name": "edge", "approve": found["approve"]}
                made = await post("/watchguard-setup", body)
                assert made.is_success, made.text
                uid = made.json()["id"]
                before = kept(uid)
                turned = await post(f"/devices/{uid}/managed-passwords", {"what": "rotate"})  # fmt: skip
                return first, made.json(), before, turned.json(), kept(uid)
        finally:
            server.close()
            transport.close()

    first, made, before, turned, after = asyncio.run(exercise())
    assert first["fingerprint"] == PIN
    assert states(made)["snmp"] == "done", made
    assert states(turned) == {"account": "done", "user": "done"}, turned
    assert after[0][1] == box.users["stratum"][0] != before[0][1]
    said = lab.said()
    for secret in (ADMIN[1], before[0][1], after[0][1], *box.snmp[1:]):
        assert secret.encode() not in said


# ---------------------------------------------------------------- SNMP with DES


def test_a_poll_with_des(monkeypatch):
    async def main(login_):
        transport, _, port = await serve(credentials=signs_in(["stratum", "auth-password", "priv-password"]))  # fmt: skip
        _, how = drivers.snmp_login(*login_)
        q = await OPEN("127.0.0.1", port, **how)
        try:
            return await q.get([SYS + "5.0"])
        finally:
            q.close()
            transport.close()

    good = ("stratum;auth=sha;priv=des", "auth-password\npriv-password")
    assert asyncio.run(main(good)) == {SYS + "5.0": b"edge-fw"}
    with pytest.raises(drivers.QueryError, match="privacy"):
        asyncio.run(main((good[0], "auth-password\nanother-password")))


def test_des_as_the_standard_has_it():
    """RFC 3414: the key is octets 1 to 8, the IV octets 9 to 16 with the salt."""
    from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
    from cryptography.hazmat.primitives.ciphers import Cipher
    from cryptography.hazmat.primitives.ciphers.modes import CBC

    creds = signs_in(["stratum", "maplesyrup", "maplesyrup"])
    engine = bytes.fromhex("000000000000000000000002")
    key = bytes.fromhex("6695febc9288e36282235fc7151f1284")  # RFC 3414 A.3.2
    salt = b"\x00\x00\x00\x01\x00\x00\x00\x02"
    e = drivers._privacy(creds, engine, 1, 2, salt).encryptor()
    iv = bytes(a ^ b for a, b in zip(key[8:], salt, strict=True))
    want = Cipher(TripleDES(key[:8] * 3), CBC(iv)).encryptor()
    assert e.update(b"sixteen octets!!") == want.update(b"sixteen octets!!")


def test_des_only_where_it_was_asked_for():
    assert drivers.snmp_login("u", "a\nb")[1]["credentials"].priv == "aes"
    with pytest.raises(ValueError, match="auth"):
        drivers.snmp_login("u;priv=des", "a\nb")
    with pytest.raises(ValueError, match="Unsupported"):
        snmp_trap.Credentials.load({"username": "u", "auth": "sha", "auth_password": "a", "priv": "des", "priv_password": "b"})  # fmt: skip
