"""What Stratum does at a firewall that is set up when it is added (firewall_setup.py).

One class per make. Each reads what is there and says what it would change (plan), makes the
changes (write), keeps them once SNMP answers (settle), and takes them back when it does not
(back). The same things are set up on each: a read-only SNMPv3 user with passwords made here,
SNMP allowed for the site's Stratum Relays, and syslog to the relay. The administrator's
sign-in is used for this and never stored.

  fortigate   HTTPS, admin sign-in. Makes the REST API administrator "stratum" and then does
              what fortigate_setup.py does with its key.
  panos       XML API, admin sign-in or API key. Ends in a commit, which takes minutes.
  asa         SSH. "write memory" only after SNMP answered.
  srx         SSH. "commit confirmed 5": without the second commit Junos goes back by itself.
  mikrotik    SSH, one command at a time.
  checkpoint  SSH, Gaia Clish. Firewall rules and connection logs belong to its management.
  opnsense    HTTPS, admin sign-in or API key and secret. Installs the plugin os-net-snmp when
              it is missing.
  pfsense     HTTPS, admin sign-in. Runs fixed PHP scripts on its command page, and installs
              the package net-snmp when it is missing.
  sophos      XML API, admin sign-in.

A WatchGuard has its own module (watchguard_setup.py). panos, srx and a missing OPNsense
plugin take longer than one job may: their "apply" ends with "job" set, and "finish" goes on
from there until it is done.

Sources, read 2026-12-29: Fortinet's Ansible collection (/api/v2/authentication, /logincheck,
system.accprofile, system.api-user, generate-key); pan-os-python 1.13 (log settings) and
published set commands (snmp-setting); Check Point's Gaia admin guides R80.40 to R81.20;
OPNsense's own models (Netsnmp, Syslog); Sophos' API reference and Python SDK; Juniper's and
MikroTik's SNMP guides; Cisco's ASA configuration guides. SHA-256 is tried first and SHA-1
used where a release refuses it. Read 2027-01-01: the sources of OPNsense (sign-in, filter
rules) and of pfSense (sign-in, Command Prompt, configuration, net-snmp, syslog). Logging in
the rules is turned on last and never undoes the rest. None of this has been tried on a real firewall.
"""

import asyncio
import base64
import contextlib
import html
import json
import re

import asyncssh
import httpx

import db
import drivers
import flare_paloalto as pan
import fortigate_setup as setup
from fortigate_setup import Problem, line

NAME = "stratum"
SECONDS = 78  # of one job, with its way back. A page behind a proxy waits 100.
READING, FORWARD, BACK = 35, 54, 20
ANSWER = 15  # of one command
COMMIT = 45  # of a Junos commit
WAITS = (1, 3, 5)  # before each try of SNMP
TRYING = 20
LOGGING = 18  # for the logging of the rules, after everything else works
PAUSE = 4
MOST = 1048576
GONE = (OSError, TimeoutError, asyncssh.Error, httpx.HTTPError)


class Refused(Problem):
    """The firewall answered a change with an error, so it changed nothing."""


class Login(Problem):
    """The firewall did not accept the sign-in."""


class Unknown(Problem):
    """An SSH key nobody has confirmed. Nothing was sent."""

    def __init__(self, fingerprint):
        super().__init__("Compare the SSH key of the firewall. The password was not sent.")  # fmt: skip
        self.fingerprint = fingerprint


def has(text, word):
    return bool(re.search(rf"(?<![\w.-]){re.escape(word)}(?![\w.-])", text))


def fact(text, pattern):
    found = re.search(pattern, text, re.IGNORECASE | re.MULTILINE)
    return found[1].strip() if found else None


# ---------------------------------------------------------------- one make


class Make:
    title = "firewall"
    needs_source = True  # the address Stratum comes from is written on the firewall
    saves = False  # settle() only saves what already works
    snmp_user = "Create the read-only SNMPv3 user stratum, with SHA-256 (SHA-1 where this release has no SHA-256), AES and passwords made by Stratum."  # fmt: skip

    def __init__(self, address, sign_in, task, transport=None):
        self.address, self.task, self.transport = address, task, transport
        self.user, self.password = sign_in
        self.port, self.pin = task["port"], task.get("pin")
        self.relays = task["relays"]
        self.log = task.get("syslog")
        self.lines: list = []
        self.todo: dict = {}
        self.undo: list = []
        self.lost = ""  # what cannot be put back, in words
        self.kept: dict = {"auth": "sha256"}  # what Stratum needs to know afterwards
        self.about: dict = dict.fromkeys(("model", "serial", "release", "hostname"))
        self.job = None

    @property
    def new(self):
        return self.task["new"]

    def say(self, part, state, text):
        self.lines.append(line(part, state, text))

    def where(self):
        return f"{self.log['address']}, UDP {self.log['port']}"

    def no_logs(self):
        """True, and said, when the site has nothing that receives logs."""
        if not self.log:
            self.say("syslog", "skip", "This site has no Stratum Relay that can receive logs.")  # fmt: skip
        return not self.log

    def open(self):
        """An async context manager: a session at the firewall."""
        raise NotImplementedError

    async def plan(self):
        raise NotImplementedError

    async def write(self):
        raise NotImplementedError

    async def settle(self):
        """Keep the changes for good, after SNMP answered."""

    async def back(self):
        """Take the writes back, last one first. True when all of it worked."""
        good = True
        for step in reversed(self.undo):
            try:
                await step()
            except (Problem, *GONE):
                good = False
        return good

    async def ready(self):
        """For a make whose "apply" ended early: whether it can go on now."""
        return True

    # The logs of allowed connections. Turned on last, when everything else works, so a rule
    # that refuses it costs nothing else. Only logging changes, never what a rule lets through.

    late = False  # traffic() does it. Otherwise it is part of write()

    @property
    def wanted(self):
        return self.task.get("traffic") is not False

    async def traffic(self):
        """Turn the logging on. What was done, in words."""
        raise NotImplementedError

    def many(self, count, more=""):
        """The line of the review about rules that do not log."""
        if count:
            self.todo["traffic"] = True
            self.say("traffic", "change", f"Turn on logging in {count} {'rule' if count == 1 else 'rules'}{more}. What the rules allow or deny does not change.")  # fmt: skip
        else:
            self.say("traffic", "ready", "The rules log already.")


# ---------------------------------------------------------------- over SSH


ESCAPES = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b[=>]|\x08")
MORE = re.compile(r"(?i)<?-+ ?\(?more[^\n]{0,20}$")


async def offered(address, port):
    """(key line, whether only old algorithms fit, SHA-256 of the key)."""
    import watchguard_setup

    return await watchguard_setup.offered(address, port)


@contextlib.asynccontextmanager
async def ssh(make):
    """An SSH connection, only with the key that was confirmed."""
    text, old, found = await offered(make.address, make.port)
    if found != make.pin:
        raise Unknown(found)
    try:
        async with drivers.ssh_connect(
            make.address,
            legacy=old,
            port=make.port,
            username=make.user,
            password=make.password,
            known_hosts=drivers.ssh_trust(text),
            config=None,
            agent_path=None,
            client_keys=None,
            preferred_auth="password,keyboard-interactive",
            connect_timeout=8,
            login_timeout=10,
        ) as link:
            yield link
    except asyncssh.PermissionDenied:
        raise Login("The firewall refuses this user name and password.") from None


class Shell(Make):
    """A make with an interactive command line. What it prints never leaves this module."""

    PROMPT: re.Pattern  # (name, mode or "", sign)
    ERROR: re.Pattern  # a line that says the command was refused

    @contextlib.asynccontextmanager
    async def open(self):
        async with (
            ssh(self) as link,
            link.create_process(
                term_type="vt100",
                term_size=(500, 100),
                stderr=asyncssh.STDOUT,
                encoding="utf-8",
                errors="replace",
            ) as self.proc,
        ):
            self.host = None
            self.mode = self.sign = ""
            await self.until()
            await self.enter()
            yield self

    async def enter(self):
        """From the first prompt to the one that takes changes."""

    async def until(self, ask=None, echo=False, seconds=ANSWER):
        """What it prints up to the next prompt, or None at a question like ``ask``."""
        heard = ""
        async with asyncio.timeout(seconds):
            while True:
                block = await self.proc.stdout.read(65536)
                if not block:
                    raise Problem("The firewall closed the session.")
                heard = (heard + ESCAPES.sub("", block)).replace("\r", "")
                if len(heard) > MOST:
                    raise Problem("The firewall gave an answer Stratum cannot read.")
                # The command comes back first. A prompt in it is not the next one.
                said = heard.partition("\n")[2] if echo else heard
                if echo and "\n" not in heard:
                    continue
                if ask and re.search(ask, said):
                    return None
                if MORE.search(said):
                    heard = MORE.sub("", heard)
                    self.proc.stdin.write(" ")
                    continue
                found = self.PROMPT.search("\n" + said)
                if found and self.host in (None, found[1]):
                    self.host, self.mode, self.sign = (x or "" for x in found.groups())
                    return ("\n" + said)[: found.start()].strip("\n")

    async def ask(self, command, seconds=ANSWER):
        """What a read printed. An error counts as nothing."""
        self.proc.stdin.write(command + "\n")
        said = await self.until(echo=True, seconds=seconds) or ""
        return "" if self.ERROR.search(said) else said

    async def do(self, command, what, back=None, seconds=ANSWER):
        """One change. Its way back is noted first: without an answer it may have happened."""
        if back:
            self.undo.append(back)
        self.proc.stdin.write(command + "\n")
        said = await self.until(echo=True, seconds=seconds) or ""
        if self.ERROR.search(said):
            if back:
                self.undo.pop()
            raise Refused(f"The firewall did not accept the change for {what}.")
        return said

    def undoing(self, *commands):
        async def step():
            for command in commands:
                await self.do(command, "the way back")

        return step

    async def sha(self, command, back=None):
        """A command with {auth} in it, with SHA-256, or with SHA-1 where that is refused."""
        names = self.SHA
        try:
            await self.do(command.replace("{auth}", names[0]), "the SNMP user", back)
        except Refused:
            await self.do(command.replace("{auth}", names[1]), "the SNMP user", back)
            self.kept["auth"] = "sha"

    SHA = ("sha256", "sha")


class Asa(Shell):
    title = "ASA"
    saves = True
    PROMPT = re.compile(r"\n([\w./-]+)(\([^()\n]*\))?([>#]) ?$")
    ERROR = re.compile(r"(?m)^\s*(ERROR|% ?(Invalid|Incomplete|Ambiguous|Unrecognized)|Command authorization failed)")  # fmt: skip

    async def enter(self):
        if self.sign == ">":
            self.proc.stdin.write("enable\n")
            if await self.until(r"(?i)password: ?$", echo=True) is None:
                self.proc.stdin.write((self.task.get("secret") or self.password) + "\n")
                if await self.until(r"(?i)password: ?$", echo=True) is None:
                    raise Login("The ASA does not accept the enable password. Enter it under Enable password.")  # fmt: skip
            if self.sign != "#":
                raise Login("This account may not change the ASA. It needs privilege level 15.")  # fmt: skip
        await self.ask("terminal pager 0")

    async def plan(self):
        about = await self.ask("show version")
        self.about = {
            "model": fact(about, r"^Hardware:\s+([\w-]+)"),
            "serial": fact(about, r"^Serial Number:\s*(\w+)"),
            "release": fact(about, r"Software Version (\S+)"),
            "hostname": self.host.split("/")[0],
        }
        if "multiple" in await self.ask("show mode"):
            raise Problem("This ASA has several security contexts, which Stratum does not set up by itself yet. Set it up by hand.")  # fmt: skip
        if re.search(r"This host:.*Standby", await self.ask("show failover")):
            raise Problem("This is the standby unit of a failover pair. Use the address of the active one.")  # fmt: skip
        self.link = next(
            (
                row.split()[1]
                for row in (await self.ask("show ip")).split("\n")
                if len(row.split()) > 3 and row.split()[2] == self.address
            ),
            None,
        )
        if not self.link:
            raise Problem(f"No interface of this ASA has the address {self.address}. Use the address of the interface that faces the site.")  # fmt: skip
        snmp = await self.ask("show running-config snmp-server")
        there = has(snmp, NAME)
        self.say("user", "change", f"Replace the passwords of the SNMP user {NAME}, which is already there." if there else self.snmp_user)  # fmt: skip
        self.todo["there"] = there
        hosts = {}
        for ip in self.relays:
            row = next((r for r in snmp.split("\n") if r.startswith("snmp-server host") and has(r, ip)), "")  # fmt: skip
            if row and not row.rstrip().endswith("version 3 " + NAME):
                raise Problem(f"This ASA already has another SNMP entry for {ip}. Remove it on the ASA (show running-config snmp-server), then check again.")  # fmt: skip
            hosts[ip] = bool(row)
        self.todo["hosts"] = [ip for ip, known in hosts.items() if not known]
        self.todo["agent"] = "no snmp-server enable" in snmp
        self.say("access", "change" if self.todo["hosts"] else "ready", f"Allow SNMP from {', '.join(self.relays)} on the interface {self.link}.")  # fmt: skip
        if not self.no_logs():
            logs = await self.ask("show running-config logging")
            rows = [r.strip() for r in logs.split("\n")]
            trap = next((r.split()[2] for r in rows if r.startswith("logging trap ")), "")  # fmt: skip
            port = self.log["port"]
            end = (f"/{port}", self.log["address"])[port == 514]
            to = any(r.startswith("logging host") and has(r, self.log["address"]) and r.endswith(end) for r in rows)  # fmt: skip
            on = "logging enable" in rows
            enough = trap in ("informational", "debugging", "6", "7")
            if to and on and enough:
                self.say("syslog", "ready", f"Logs already go to the Stratum Relay at {self.where()}.")  # fmt: skip
            else:
                self.todo["log"] = {"to": to, "on": on, "trap": None if enough else trap}  # fmt: skip
                self.say("syslog", "change", f"Send logs to the Stratum Relay at {self.where()}." + (f" The level goes from {trap} to informational, also for the syslog servers in use." if trap and not enough else ""))  # fmt: skip
        self.say("commit", "change", "Save the configuration (write memory) once SNMP answers. Changes of others that are not saved yet are saved with it.")  # fmt: skip

    async def write(self):
        no = self.undoing
        await self.do("configure terminal", "the setup")
        group = f"snmp-server group {NAME} v3 priv"
        user = f"snmp-server user {NAME} {NAME} v3"
        await self.do(group, "the SNMP user", None if self.todo["there"] else no("no " + group))  # fmt: skip
        if self.todo["there"]:
            self.lost += f" The SNMP user {NAME} may have new passwords now."
        auth, priv = self.new
        await self.sha(f"{user} auth {{auth}} {auth} priv aes 128 {priv}", None if self.todo["there"] else no("no " + user))  # fmt: skip
        for ip in self.todo["hosts"]:
            host = f"snmp-server host {self.link} {ip} poll version 3 {NAME}"
            await self.do(host, "SNMP", no(f"no snmp-server host {self.link} {ip}"))
        if self.todo["agent"]:
            await self.do("snmp-server enable", "SNMP", no("no snmp-server enable"))
        if log := self.todo.get("log"):
            if not log["to"]:
                port = "" if self.log["port"] == 514 else f" udp/{self.log['port']}"
                host = f"logging host {self.link} {self.log['address']}{port}"
                await self.do(host, "syslog", no("no " + host))
            if log["trap"] is not None:
                old = f"logging trap {log['trap']}" if log["trap"] else "no logging trap"  # fmt: skip
                await self.do("logging trap informational", "syslog", no(old))
            await self.do("logging timestamp", "syslog")
            if not log["on"]:
                await self.do("logging enable", "syslog", no("no logging enable"))
        await self.do("end", "the setup")

    async def back(self):
        await self.do("configure terminal", "the way back")
        good = await super().back()
        await self.do("end", "the way back")
        return good

    async def settle(self):
        await self.do("write memory", "saving", seconds=30)


class Srx(Shell):
    title = "SRX"
    PROMPT = re.compile(r"\n(?:\{[^}\n]*\}(?:\[edit[^\n]*\])?\n+)?(?:\[edit[^\n]*\]\n)?([\w.-]+@[\w.-]*)(:[^\n]*)?([>#%]) ?$")  # fmt: skip
    ERROR = re.compile(r"(?im)^\s*(error:|syntax error|unknown command|missing argument|invalid )")  # fmt: skip
    SHA = ("authentication-sha256", "authentication-sha")

    async def enter(self):
        if self.sign == "%" or self.mode:  # root starts in the Unix shell
            self.host = None
            await self.do("cli", "the setup")
        await self.ask("set cli screen-length 0")
        await self.ask("set cli screen-width 0")

    async def config(self, path, only=""):
        only = f' | match "{only}"' if only else ""
        said = await self.ask(f"show configuration {path} | display set{only} | no-more")  # fmt: skip
        return [r.strip() for r in said.split("\n") if r.startswith("set ")]

    async def plan(self):
        about = await self.ask("show version | no-more")
        self.about = {
            "model": fact(about, r"^Model: (\S+)"),
            "serial": fact(
                await self.ask("show chassis hardware | match Chassis | no-more"),
                r"^Chassis\s+(\w+)",
            ),
            "release": fact(about, r"^Junos: (\S+)"),
            "hostname": fact(about, r"^Hostname: (\S+)"),
        }
        terse = await self.ask(f"show interfaces terse | match {self.address}/ | no-more")  # fmt: skip
        link = next((r.split()[0] for r in terse.split("\n") if has(r.replace("/", " "), self.address)), None)  # fmt: skip
        if not link:
            raise Problem(f"No interface of this SRX has the address {self.address}. Use the address of the interface that faces the site.")  # fmt: skip
        there = any(has(r, NAME) for r in await self.config("snmp"))
        self.say("user", "change", f"Replace the passwords of the SNMP user {NAME}, which is already there." if there else self.snmp_user)  # fmt: skip
        self.todo["access"] = self.access(link, await self.config("security zones"))
        if not self.no_logs():
            logs = await self.config("security log")
            system = await self.config("system syslog")
            ip = self.log["address"]
            stream = f"set security log stream {NAME} host {ip}"
            # The management port cannot send these, and event mode sends them as system logs.
            event = "set security log mode event" in logs
            self.todo["stream"] = not event and not link.startswith("fxp")
            known = any(r.startswith(f"set system syslog host {ip} any ") for r in system)  # fmt: skip
            if known and (not self.todo["stream"] or any(r.startswith(stream) for r in logs)):  # fmt: skip
                self.say("syslog", "ready", f"Logs already go to the Stratum Relay at {self.where()}.")  # fmt: skip
            else:
                self.todo["log"] = True
                more = "" if self.todo["stream"] or event else " The management port cannot send the logs of connections, so only system logs come."  # fmt: skip
                self.say("syslog", "change", f"Send system and security logs to the Stratum Relay at {self.where()}.{more}")  # fmt: skip
            self.silent = self.unlogged(
                await self.config("security policies", " then ")
            )
            self.many(len(self.silent))
        self.say("commit", "change", "Commit these changes. Junos takes them back by itself after five minutes unless SNMP answers and Stratum confirms.")  # fmt: skip

    POLICY = re.compile(r'(set security policies (?:global|from-zone \S+ to-zone \S+) policy (?:"[^"]*"|\S+)) then (permit|deny|reject|log)(?: |$)')  # fmt: skip

    def unlogged(self, rows):
        """The commands that make each policy log, for those that do not."""
        does, logs = {}, set()
        for row in rows:
            if found := self.POLICY.match(row):
                if found[2] == "log":
                    logs.add(found[1])
                else:
                    does.setdefault(found[1], found[2])
        # A denied connection has no end to log.
        return [f"{x} then log session-{'close' if how == 'permit' else 'init'}" for x, how in does.items() if x not in logs][: self.RULES]  # fmt: skip

    RULES = 400  # in one commit

    def access(self, link, zones):
        """The path that has to allow SNMP, or None."""
        own = next((r for r in zones if re.match(rf"set security zones (?:security-zone \S+|functional-zone management) interfaces {re.escape(link)}(?: |$)", r)), None)  # fmt: skip
        if not own:
            if link.startswith("fxp"):
                self.say("access", "ready", "The management port answers SNMP.")
            else:
                self.say("access", "skip", f"The interface {link} is in no security zone, so Stratum cannot allow SNMP there.")  # fmt: skip
            return None
        zone = own.split(" interfaces ")[0]
        at = f"{zone} interfaces {link}"
        # Set at the interface, the zone's own list does not count there.
        level = at if any(r.startswith(at + " host-inbound-traffic system-services") for r in zones) else zone  # fmt: skip
        path = f"{level} host-inbound-traffic system-services"
        if f"{path} snmp" in zones or (f"{path} all" in zones and f"{path} snmp except" not in zones):  # fmt: skip
            self.say("access", "ready", f"{link} allows SNMP.")
            return None
        said = zone.split()[-1]
        self.say("access", "change", f"Allow SNMP to the SRX itself on the interface {link}." if level == at else f"Allow SNMP to the SRX itself from the zone {said}.")  # fmt: skip
        return f"{path} snmp"

    async def alone(self):
        """Configuration mode, with nobody else's changes in what gets committed."""
        said = "error"
        with contextlib.suppress(Refused):
            said = await self.do("configure exclusive", "the setup")
        if self.sign != "#" or re.search(r"error|modified|not committed", said):
            raise Refused("Somebody else is changing the configuration of this SRX, or this account may not. Try again when they are done.")  # fmt: skip

    async def write(self):
        await self.alone()
        auth, priv = self.new
        user = f"set snmp v3 usm local-engine user {NAME}"
        vacm = "set snmp v3 vacm"
        group = f"group {NAME} default-context-prefix security-model usm security-level privacy read-view {NAME}"  # fmt: skip
        await self.sha(f"{user} {{auth}} authentication-password {auth}")
        rows = [
            f"{user} privacy-aes128 privacy-password {priv}",
            f"{vacm} security-to-group security-model usm security-name {NAME} group {NAME}",
            f"{vacm} access {group}",
            f"set snmp view {NAME} oid .1 include",
        ]
        if self.todo["access"]:
            rows.append(self.todo["access"])
        if self.todo.get("log"):
            ip, port = self.log["address"], self.log["port"]
            rows += [f"set system syslog host {ip} any any", f"set system syslog host {ip} port {port}"]  # fmt: skip
            if self.todo["stream"]:
                stream = f"set security log stream {NAME}"
                rows += [
                    "set security log mode stream",
                    f"set security log source-address {self.address}",
                    f"{stream} format sd-syslog",
                    f"{stream} host {ip}",
                    f"{stream} host port {port}",
                ]
        if self.todo.get("traffic") and self.wanted:
            rows += self.silent
        for row in rows:
            await self.do(row, "the setup")
        # Noted first: without an answer the commit may have happened. Junos takes it back:
        # "rollback 1" from here could hit the commit of somebody else instead.
        self.undo.append(None)
        try:
            said = await self.do("commit confirmed 5", "the commit", seconds=COMMIT)
        except Refused:
            self.undo.pop()  # nothing counts before the commit
            await self.do("rollback 0", "the way back")
            raise
        if "commit complete" not in said and "commit confirmed" not in said:
            raise Problem("The SRX did not confirm the commit.")
        self.job = 1

    async def settle(self):
        await self.alone()
        said = await self.do("commit", "the commit", seconds=COMMIT)
        if "commit complete" not in said:
            raise Problem("The SRX did not confirm the commit.")


class CheckPoint(Shell):
    title = "Check Point gateway"
    saves = True
    PROMPT = re.compile(r"\n(?:\[Global\] ?)?(\[?[\w.:@~/-]+\]?)()([>#]) ?$")
    ERROR = re.compile(r"(?m)^\s*(CLI[A-Z]+\d+|NMS[A-Z]+\d+|Invalid |Incomplete )")
    SHA = ("SHA256", "SHA1")

    async def enter(self):
        if self.host.startswith("[Expert"):
            self.host = None
            await self.do("clish", "the setup")
        await self.ask("set clienv rows 0")

    async def plan(self):
        about = await self.ask("show version all")
        asset = await self.ask("show asset system")
        self.about = {
            "model": fact(asset, r"^(?:Model|Platform): *(.+)$"),
            "serial": fact(asset, r"^Serial Number: *(\S+)"),
            "release": fact(about, r"^Product version (?:Check Point Gaia )?(\S+)"),
            "hostname": self.host.split(":")[0].strip("[]"),
        }
        snmp = await self.ask("show configuration snmp")
        self.todo["there"] = bool(re.search(rf"(?m)^add snmp usm user {NAME}(?: |$)", snmp))  # fmt: skip
        self.todo["agent"] = not re.search(r"(?m)^set snmp agent on", snmp)
        self.say("user", "change", f"Replace the SNMP user {NAME}, which is already there." if self.todo["there"] else self.snmp_user)  # fmt: skip
        if self.todo["agent"]:
            self.say("agent", "change", "Turn on the SNMP agent, for SNMP version 3 only.")  # fmt: skip
        else:
            self.say("agent", "ready", "The SNMP agent is on.")
        self.say("policy", "skip", f"The security policy comes from your management server. It must allow SNMP (UDP 161) from {', '.join(self.relays)} to this gateway.")  # fmt: skip
        if not self.no_logs():
            if has(await self.ask("show configuration syslog"), self.log["address"]):
                self.say("syslog", "ready", f"System logs already go to the Stratum Relay at {self.where()}.")  # fmt: skip
            else:
                self.todo["log"] = True
                self.say("syslog", "change", f"Send system logs to the Stratum Relay at {self.where()}. The logs of connections come from your management server: Log Exporter (cp_log_export) there sends them.")  # fmt: skip
        self.say("commit", "change", "Save the configuration (save config) once SNMP answers.")  # fmt: skip

    async def write(self):
        auth, priv = self.new
        gone = f"delete snmp usm user {NAME}"
        try:
            if self.todo["there"]:
                self.lost += f" The former SNMP user {NAME} is gone."
                await self.do(gone, "the SNMP user")
            await self.sha(f"add snmp usm user {NAME} security-level authPriv auth-pass-phrase {auth} privacy-pass-phrase {priv} privacy-protocol AES authentication-protocol {{auth}}", self.undoing(gone))  # fmt: skip
        except Refused:
            raise Refused("Gaia did not accept the SNMP user. Another administrator may hold the lock of its configuration, or this account may only read.") from None  # fmt: skip
        if self.todo["agent"]:
            await self.do("set snmp agent-version v3-Only", "the SNMP agent")
            await self.do("set snmp agent on", "the SNMP agent", self.undoing("set snmp agent off"))  # fmt: skip
        if self.todo.get("log"):
            ip, port = self.log["address"], self.log["port"]
            more = "" if port == 514 else f" port {port} protocol udp"
            await self.do(f"add syslog log-remote-address {ip} level info{more}", "syslog", self.undoing(f"delete syslog log-remote-address {ip}"))  # fmt: skip

    async def settle(self):
        await self.do("save config", "saving", seconds=30)


class MikroTik(Make):
    title = "MikroTik"
    TOPICS = ("firewall", "dhcp", "dns", "system")
    COMMUNITY = f"/snmp community remove [find name={NAME}]"
    late = True
    # What gets through the router passes postrouting once per new connection, after every
    # rule had its say, and with the address the client really has.
    PASSED = "chain=postrouting action=log"
    ALLOWED = f'/ip firewall mangle add {PASSED} connection-state=new log-prefix="{NAME}-allow" comment="Stratum traffic log"'
    QUIET = '/ip firewall filter find dynamic=no disabled=no log=no action~"^(drop|reject|tarpit)\\$"'

    @contextlib.asynccontextmanager
    async def open(self):
        async with ssh(self) as self.link:
            yield self

    async def ask(self, command):
        async with asyncio.timeout(ANSWER):
            done = await self.link.run(command, encoding="utf-8", errors="replace")
        return ESCAPES.sub("", str(done.stdout or "")).replace("\r", "").strip()

    async def number(self, find):
        """How many rows a find gives."""
        said = await self.ask(f":put [:len [{find}]]")
        if not said.isdigit():
            raise Problem("RouterOS gave an answer Stratum cannot read. The account needs the policies ssh, read, write, policy, test and sensitive.")  # fmt: skip
        return int(said)

    async def do(self, command, what, back=None):
        """One change. RouterOS prints nothing when it accepts one."""
        if back:
            self.undo.append(back)
        if await self.ask(command):
            if back:
                self.undo.pop()
            raise Refused(f"RouterOS did not accept the change for {what}. The account needs the policies ssh, read, write, policy, test and sensitive.")  # fmt: skip

    def undoing(self, *commands):
        async def step():
            for command in commands:
                await self.do(command, "the way back")

        return step

    async def plan(self):
        about = await self.ask("/system resource print")
        board = await self.ask("/system routerboard print")
        self.about = {
            "model": fact(about, r"^\s*board-name: (.+)$"),
            "serial": fact(board, r"^\s*serial-number: (\S+)"),
            "release": fact(about, r"^\s*version: (\S+)"),
            "hostname": fact(
                await self.ask("/system identity print"), r"^\s*name: (.+)$"
            ),
        }
        self.todo["there"] = await self.number(f"/snmp community find name={NAME}")
        self.say("user", "change", f"Replace the SNMP user {NAME}, which is already there." if self.todo["there"] else self.snmp_user + f" Only {', '.join(self.relays)} can use it.")  # fmt: skip
        if await self.ask(":put [/snmp get enabled]") in ("true", "yes"):
            self.say("agent", "ready", "SNMP is on.")
        else:
            self.todo["agent"] = True
            self.say("agent", "change", "Turn on SNMP. RouterOS comes with an open community named public, so Stratum takes away its right to read.")  # fmt: skip
        rule = await self.number('/ip firewall filter find comment="Stratum SNMP"')
        blocks = await self.number("/ip firewall filter find chain=input disabled=no action!=accept")  # fmt: skip
        self.todo["blocks"] = bool(blocks)
        if rule:
            self.todo["rule"] = "again"
            self.say("policy", "change", f"Set the firewall rule Stratum SNMP to {', '.join(self.relays)}.")  # fmt: skip
        elif blocks:
            self.todo["rule"] = "new"
            self.say("policy", "change", f"Add a firewall rule above the others: SNMP to this router from {', '.join(self.relays)} only.")  # fmt: skip
        else:
            self.say("policy", "ready", "No firewall rule keeps SNMP from this router.")
        if not self.no_logs():
            if await self.number(f"/system logging action find name={NAME}"):
                to = await self.ask(f":put [/system logging action get [find name={NAME}] remote]")  # fmt: skip
                self.todo["log"] = "again" if to != self.log["address"] else None
            else:
                self.todo["log"] = "new"
            if self.todo["log"]:
                self.say("syslog", "change", f"Send the logs of firewall, DHCP, DNS and system to the Stratum Relay at {self.where()}.")  # fmt: skip
            else:
                self.say("syslog", "ready", f"Logs already go to the Stratum Relay at {self.where()}.")  # fmt: skip
            self.todo["allowed"] = not await self.number('/ip firewall mangle find comment="Stratum traffic log"')  # fmt: skip
            self.todo["quiet"] = await self.number(self.QUIET)
            parts = ["log every new connection the router lets through, with one mangle rule that only logs"] * self.todo["allowed"]  # fmt: skip
            if n := self.todo["quiet"]:
                parts.append(f"turn on logging in {n} {'rule that blocks' if n == 1 else 'rules that block'}")  # fmt: skip
            if parts:
                self.todo["traffic"] = True
                text = " and ".join(parts)
                self.say("traffic", "change", f"{text[0].upper()}{text[1:]}. What gets through does not change.")  # fmt: skip
            else:
                self.say("traffic", "ready", "New and blocked connections are logged.")

    async def traffic(self):
        if self.todo["allowed"]:
            await self.do(self.ALLOWED, "the log of connections")
        if self.todo["quiet"]:
            await self.do(f'/ip firewall filter set [{self.QUIET.removeprefix("/ip firewall filter ")}] log=yes log-prefix="{NAME}-drop"', "the log of blocked connections")  # fmt: skip
        return "New and blocked connections are logged."

    async def write(self):
        auth, priv = self.new
        if self.todo["there"]:
            self.lost += f" The former SNMP user {NAME} is gone."
            await self.do(self.COMMUNITY, "the SNMP user")
        sources = ",".join(self.relays)
        add = f'/snmp community add name={NAME} security=private read-access=yes write-access=no addresses={sources} authentication-protocol=%s authentication-password="{auth}" encryption-protocol=AES encryption-password="{priv}"'  # fmt: skip
        try:
            await self.do(add % "SHA256", "the SNMP user", self.undoing(self.COMMUNITY))
        except Refused:
            await self.do(add % "SHA1", "the SNMP user", self.undoing(self.COMMUNITY))
            self.kept["auth"] = "sha"
        if self.todo.get("agent"):
            public = "/snmp community set [find default=yes] read-access="
            await self.do(public + "no", "SNMP", self.undoing(public + "yes"))
            await self.do("/snmp set enabled=yes", "SNMP", self.undoing("/snmp set enabled=no"))  # fmt: skip
        if self.todo.get("rule"):
            find = '[find comment="Stratum SNMP"]'
            first = " place-before=[:pick [/ip firewall filter find dynamic=no] 0]" if self.todo["blocks"] else ""  # fmt: skip
            gone = f"/ip firewall filter remove {find}"
            if self.todo["rule"] == "again":
                self.lost += " The firewall rule Stratum SNMP may have changed."
                await self.do(gone, "the firewall rule")
            for ip in self.relays:
                await self.do(f'/ip firewall filter add chain=input action=accept protocol=udp dst-port=161 src-address={ip} comment="Stratum SNMP"{first}', "the firewall rule", self.undoing(gone))  # fmt: skip
        if self.todo.get("log"):
            to = f"remote={self.log['address']} remote-port={self.log['port']}"
            if self.todo["log"] == "again":
                self.lost += f" The logging action {NAME} may have changed."
                await self.do(f"/system logging action set [find name={NAME}] {to}", "syslog")  # fmt: skip
                return
            await self.do(f"/system logging action add name={NAME} target=remote {to}", "syslog", self.undoing(f"/system logging action remove [find name={NAME}]"))  # fmt: skip
            for topic in self.TOPICS:
                await self.do(f"/system logging add topics={topic} action={NAME}", "syslog", self.undoing(f"/system logging remove [find action={NAME}]"))  # fmt: skip


# ---------------------------------------------------------------- over HTTPS


def web(make, **more):
    transport, verify = drivers.device_trust(make.transport, make.pin)
    host = make.address if make.port == 443 else f"{make.address}:{make.port}"
    return drivers.recorded(
        httpx.AsyncClient(
            base_url=f"https://{host}",
            verify=verify,
            trust_env=False,
            timeout=15,
            transport=transport,
            **more,
        )
    )


class FortiSession(drivers.FortiApi):
    """The REST API as an administrator who signed in, instead of with a token."""

    async def sign_in(self, user, password):
        del self.client.headers["Authorization"]
        r = await self.client.post(
            "/api/v2/authentication",
            json={
                "username": user,
                "secretkey": password,
                "password": password,
                "ack_pre_disclaimer": True,
                "ack_post_disclaimer": True,
                "request_key": True,
            },
        )
        self.old = r.status_code in (401, 404, 405)  # before FortiOS had this path
        if self.old:
            r = await self.client.post("/logincheck", data={"username": user, "secretkey": password, "ajax": "1"})  # fmt: skip
            good = r.status_code == 200 and r.text[:1] == "1"
        else:
            good = "LOGIN_SUCCESS" in r.text
        if not good:
            raise Login(
                "The FortiGate refuses this user name and password. An administrator with "
                "two-factor sign-in cannot be used here: take one without, or an API key."
            )
        with contextlib.suppress(ValueError, AttributeError):
            if key := r.json().get("session_key"):
                self.client.headers["Authorization"] = f"Bearer {key}"
        for name, value in self.client.cookies.items():
            if name.startswith(("ccsrftoken", "ccsrf_token")):
                self.client.headers["X-CSRFTOKEN"] = value.strip('"')

    async def sign_out(self):
        with contextlib.suppress(httpx.HTTPError):
            if self.old:
                await self.client.post("/logout")
            else:
                await self.client.delete("/api/v2/authentication")


class FortiGate(Make):
    """Makes the API administrator, then hands over to fortigate_setup.Gate."""

    title = "FortiGate"
    late = True

    @contextlib.asynccontextmanager
    async def open(self):
        async with FortiSession(self.address, "", self.port, self.pin, self.transport, 10) as api:  # fmt: skip
            await api.sign_in(self.user, self.password)
            self.api = api
            try:
                yield self
            finally:
                await api.sign_out()

    async def plan(self):
        about = (await self.api.replies("monitor/system/status") or [{}])[0]
        result = about.get("results")
        result = result if isinstance(result, dict) else {}
        self.about = {
            "model": " ".join(
                str(result.get(k) or "") for k in ("model_name", "model_number")
            ).strip(),
            "serial": about.get("serial"),
            "release": about.get("version"),
            "hostname": result.get("hostname"),
        }
        whole = (await setup.table(self.api, "cmdb/system/global", "user") or [{}])[0]
        self.vdoms = whole.get("vdom-mode") not in (None, "", "no-vdom", "disable")
        names = [
            {r.get("name") for r in await setup.table(self.api, path, "user")}
            for path in ("cmdb/system/accprofile", "cmdb/system/api-user")
        ]
        self.todo = {"profile": NAME in names[0], "admin": NAME in names[1]}
        only = f", which works only from {', '.join(self.relays)}"
        self.say(
            "account",
            "change",
            f"Give the API administrator {NAME}, which is already there, a new key and Stratum's profile{only}. Its former key stops working."
            if self.todo["admin"]
            else f"Create the API administrator {NAME} with a profile of its own{only}. Stratum keeps its key, and does not store the sign-in you gave.",
        )
        self.gate = setup.Gate(self.api, self.address, {"syslog": self.log})
        self.undo = self.gate.undo
        await self.gate.plan()
        # Asked as the administrator, but it will be the new key that does this.
        self.lines += self.gate.lines
        if self.log:
            rules = await setup.table(self.api, "cmdb/firewall/policy", "user", format="policyid|action|logtraffic")  # fmt: skip
            self.silent = [(r.get("policyid"), r.get("_vdom")) for r in rules if r.get("logtraffic") not in ("all", None)]  # fmt: skip
            logs = await setup.table(self.api, "cmdb/log/setting", "user")
            self.denied = [r.get("_vdom") for r in logs if r.get("fwpolicy-implicit-log") == "disable"]  # fmt: skip
            self.many(len(self.silent) + len(self.denied))

    async def traffic(self):
        """As the administrator: Stratum's own key may only read the policies."""
        self.gate.api = self.api  # a new session
        want = [(f"cmdb/firewall/policy/{int(uid)}", {"logtraffic": "all"}, vdom) for uid, vdom in self.silent]  # fmt: skip
        want += [("cmdb/log/setting", {"fwpolicy-implicit-log": "enable"}, vdom) for vdom in self.denied]  # fmt: skip
        left = 0
        for path, body, vdom in want:
            try:
                await self.gate.send("user", "PUT", path, body, vdom)
            except Problem:  # one that is special, for example with its own profile
                left += 1
        if left:
            raise Problem(f"{left} of {len(want)} policies did not take it. Set Log Allowed Traffic to All Sessions there.")  # fmt: skip
        return "Every policy logs all sessions."

    def profile(self):
        """The same rights as fortigate_setup.commands(), and none to change settings."""
        return {
            "name": NAME,
            **({"scope": "global"} if self.vdoms else {}),
            "sysgrp": "custom",
            "sysgrp-permission": {
                "admin": "none",
                "upd": "none",
                "cfg": "read",
                "mnt": "none",
            },
            "netgrp": "custom",
            "netgrp-permission": {
                "cfg": "read",
                "packet-capture": "none",
                "route-cfg": "read",
            },
            "loggrp": "custom",
            "loggrp-permission": {
                "config": "read",
                "data-access": "none",
                "report-access": "none",
                "threat-weight": "none",
            },
            "authgrp": "read-write",
            "fwgrp": "read",
            "vpngrp": "read",
            "wifi": "read",
        }

    async def put(self, path, there, body):
        at = f"cmdb/system/{path}"
        if there:
            self.lost += f" The {'profile' if path == 'accprofile' else 'API administrator'} {NAME} may have changed."  # fmt: skip
            return await self.gate.send("user", "PUT", f"{at}/{NAME}", body)
        return await self.gate.change("user", "POST", at, body, ("DELETE", f"{at}/{NAME}", None))  # fmt: skip

    async def write(self):
        await self.put("accprofile", self.todo["profile"], self.profile())
        await self.put(
            "api-user",
            self.todo["admin"],
            {
                "name": NAME,
                "accprofile": NAME,
                **({} if self.vdoms else {"vdom": [{"name": "root"}]}),
                "trusthost": [
                    {"id": n, "type": "ipv4-trusthost", "ipv4-trusthost": f"{ip} 255.255.255.255"}
                    for n, ip in enumerate(self.relays, 1)
                ],
            },
        )  # fmt: skip
        r = await self.api.send("POST", "monitor/system/api-user/generate-key", None, {"api-user": NAME})  # fmt: skip
        try:
            token = r.json()["results"]["access_token"]
        except (ValueError, KeyError, TypeError):
            token = None
        if not re.fullmatch(r"[A-Za-z0-9]{16,200}", str(token)):
            raise Problem("The FortiGate gave no API key. Make one by hand and choose API key.")  # fmt: skip
        self.kept["token"] = token
        if self.gate.todo["user"]:
            self.lost += f" The SNMP user {NAME} may have new passwords now."
        await self.gate.write((NAME, "\n".join(self.new)))
        # The new key works from here.
        async with drivers.FortiApi(self.address, token, self.port, self.pin, self.transport) as api:  # fmt: skip
            try:
                await api.replies("monitor/system/status")
            except drivers.Denied:
                raise Problem("The FortiGate does not accept its new API key from Stratum's address.") from None  # fmt: skip

    async def back(self):
        self.gate.api = self.api  # a new session
        return await self.gate.back()


class PaloAlto(Make):
    title = "Palo Alto firewall"
    needs_source = False
    HOST = "/config/devices/entry[@name='localhost.localdomain']"
    SNMP = HOST + "/deviceconfig/system/snmp-setting/access-setting/version/v3"
    LOGS = "/config/shared/log-settings"
    PROFILES = HOST + "/network/profiles/interface-management-profile"
    ENTRY = f"/entry[@name='{NAME}']"
    MOST = 200  # rules in one request

    async def key(self):
        """An API key for the administrator's sign-in."""
        async with web(self) as client:
            r = await client.post("/api/", data={"type": "keygen", "user": self.user, "password": self.password})  # fmt: skip
        key = None
        with contextlib.suppress(ValueError):
            reply = drivers.Xml.read(r.content)
            key = reply.get("response", "result", "key", limit=4000)
        if r.status_code in (401, 403) or not key:
            raise Login("The firewall refuses this user name and password, or the account may not use the XML API.")  # fmt: skip
        return key

    @contextlib.asynccontextmanager
    async def open(self):
        key = self.task.get("token") or await self.key()
        async with pan.Api(self.address, key, self.port, self.pin, self.transport) as api:  # fmt: skip
            self.api = api
            self.gate = pan.Gate(api, {})
            yield self

    async def waiting(self):
        if await self.gate.waiting():
            raise Problem("Changes are waiting for a commit on the firewall, and a commit by Stratum would apply them too. Commit or revert them there first.")  # fmt: skip

    async def plan(self):
        about = await self.gate.fit("Set it up by hand.", "Set up SNMP and logging in Panorama.")  # fmt: skip
        self.about = {
            "model": about.get("model"),
            "serial": about.get("serial"),
            "release": about.get("sw-version"),
            "hostname": about.get("hostname"),
        }
        await self.gate.busy()
        await self.waiting()
        two = await self.api.config("show", self.SNMP.removesuffix("v3") + "v2c", missing=True)  # fmt: skip
        if two and two.one("result", "v2c"):
            raise Problem("This firewall answers SNMP version 2c now, and it can only speak one version. Another system may use it. Turn SNMP version 2c off there first, or set it up by hand.")  # fmt: skip
        users = await self.api.entries("show", self.SNMP + "/users", "users")
        there = pan.find(users, NAME)
        self.say("user", "change", f"Replace the passwords of the SNMP user {NAME}, which is already there." if there else self.snmp_user)  # fmt: skip
        await self.access(about)
        if not self.no_logs():
            await self.logs()
        self.say("commit", "change", "Commit. The firewall applies these changes then, which can take some minutes. Nobody else has changes waiting, so nothing else is committed.")  # fmt: skip

    async def access(self, about):
        if about.get("ip-address") == self.address:
            system = self.HOST + "/deviceconfig/system/service"
            found = await self.api.config("show", system, missing=True)
            service = found.one("result", "service") if found else None
            if service and pan.yes(service, "disable-snmp"):
                self.todo["access"] = (system, "<disable-snmp>no</disable-snmp>")
                return self.say("access", "change", "Allow SNMP on the management port.")  # fmt: skip
            return self.say("access", "ready", "The management port allows SNMP.")
        found = await self.api.config("show", self.HOST + "/network/interface", missing=True)  # fmt: skip
        name = self.managed(found) if found else None
        profile = pan.find(await self.api.entries("show", self.PROFILES, "interface-management-profile"), name)  # fmt: skip
        if profile is None:
            return self.say("access", "skip", f"No interface with the address {self.address} has a management profile that Stratum can read. If SNMP does not answer, allow it in the management profile of that interface.")  # fmt: skip
        if pan.yes(profile, "snmp"):
            return self.say("access", "ready", f"The management profile {name} allows SNMP.")  # fmt: skip
        self.todo["access"] = (f"{self.PROFILES}/entry[@name='{pan.esc(name)}']", "<snmp>yes</snmp>")  # fmt: skip
        return self.say("access", "change", f"Allow SNMP in the interface management profile {name}. Its permitted addresses stay as they are.")  # fmt: skip

    def managed(self, node):
        """The management profile of the interface with this address."""
        for kid in node.kids:
            if (found := self.managed(kid)) is not None:
                return found
        profile = node.one("interface-management-profile")
        table = node.one("ip")
        if profile and table and any(pan.named(e).split("/")[0] == self.address for e in table.all("entry")):  # fmt: skip
            return profile.text.strip()
        return None

    async def logs(self):
        servers = pan.find(await self.api.entries("show", self.LOGS + "/syslog", "syslog"), NAME)  # fmt: skip
        entry = pan.find(servers.one("server").all("entry"), NAME) if servers and servers.one("server") else None  # fmt: skip
        right = entry and entry.get("server") == self.log["address"] and (entry.get("port") or "514") == str(self.log["port"])  # fmt: skip
        rules = await self.api.entries("show", pan.RULES, "rules")
        profiles = await self.api.entries("show", self.LOGS + "/profiles", "profiles")
        bare = [pan.named(r) for r in rules if not r.get("log-setting")]
        used = {r.get("log-setting", limit=63) for r in rules} - {None, "", NAME}
        ours = f"{NAME}-traffic"
        more = sorted(
            pan.named(p)
            for p in profiles
            if pan.named(p) in used
            and not (
                p.one("match-list") and pan.find(p.one("match-list").all("entry"), ours)
            )
        )
        own = pan.find(profiles, NAME)
        if right and own and not bare and not more:
            return self.say("syslog", "ready", f"Logs already go to the Stratum Relay at {self.where()}.")  # fmt: skip
        self.todo["logs"] = {"bare": bare, "more": more}
        self.say("syslog", "change", f"Add the syslog server {NAME} ({self.where()}) and send system and configuration logs there.")  # fmt: skip
        parts = []
        if bare:
            parts.append(f"{len(bare)} security {'rule has' if len(bare) == 1 else 'rules have'} no log forwarding and {'gets' if len(bare) == 1 else 'get'} the new profile {NAME}")  # fmt: skip
        if more:
            parts.append("the log forwarding " + ", ".join(more[:3]) + (f" and {len(more) - 3} more" if len(more) > 3 else "") + " also sends to Stratum")  # fmt: skip
        if parts:
            text = "; ".join(parts)
            self.say("traffic", "change", f"Logs of connections and threats: {text}. What the rules allow or deny does not change.")  # fmt: skip
        return None

    @staticmethod
    def forwarding():
        rows = "".join(
            f'<entry name="{NAME}-{kind}"><log-type>{kind}</log-type><filter>All Logs</filter>'
            f"<send-syslog><member>{NAME}</member></send-syslog></entry>"
            for kind in ("traffic", "threat")
        )
        return f"<match-list>{rows}</match-list>"

    async def write(self):
        op = self.api.op
        await op(f"<request><config-lock><add><comment>{NAME}</comment></add></config-lock></request>", vsys="shared")  # fmt: skip
        self.undo.append("lock")
        await self.waiting()
        self.undo.append("candidate")
        auth, priv = self.new
        put = self.api.config
        await put("set", f"{self.SNMP}/views{self.ENTRY}/view{self.ENTRY}", element="<oid>.1</oid><option>include</option><mask>0x80</mask>")  # fmt: skip
        user = f"<view>{NAME}</view><authpwd>{auth}</authpwd><privpwd>{priv}</privpwd>"
        at = f"{self.SNMP}/users{self.ENTRY}"
        try:
            await put("edit", at, element=f'<entry name="{NAME}">{user}<authproto>SHA-256</authproto><privproto>AES</privproto></entry>')  # fmt: skip
        except pan.Refused:  # a release that has only SHA-1 and AES-128
            await put("edit", at, element=f'<entry name="{NAME}">{user}</entry>')
            self.kept["auth"] = "sha"
        if self.todo.get("access"):
            path, element = self.todo["access"]
            await put("set", path, element=element)
        if logs := self.todo.get("logs"):
            if not self.wanted:
                logs = {"bare": [], "more": []}
            server = f"<server>{self.log['address']}</server><transport>UDP</transport><port>{self.log['port']}</port><format>BSD</format><facility>LOG_USER</facility>"  # fmt: skip
            await put("set", f"{self.LOGS}/syslog{self.ENTRY}/server{self.ENTRY}", element=server)  # fmt: skip
            send = f"<filter>All Logs</filter><send-syslog><member>{NAME}</member></send-syslog>"  # fmt: skip
            for kind in ("system", "config"):
                await put("set", f"{self.LOGS}/{kind}/match-list{self.ENTRY}", element=send)  # fmt: skip
            for name in [NAME, *logs["more"]]:
                await put("set", f"{self.LOGS}/profiles/entry[@name='{pan.esc(name)}']", element=self.forwarding())  # fmt: skip
            for n in range(0, len(logs["bare"]), self.MOST):
                rows = "".join(f'<entry name="{pan.esc(r)}"><log-setting>{NAME}</log-setting></entry>' for r in logs["bare"][n : n + self.MOST])  # fmt: skip
                await put("set", pan.RULES, element=rows)
        if not pan.find(await self.api.entries("get", self.SNMP + "/users", "users"), NAME):  # fmt: skip
            raise Problem("The firewall did not keep the change.")
        self.undo.append("commit")
        try:
            answer = await self.api.ask("Commit", type="commit", cmd="<commit><description>Stratum setup</description></commit>")  # fmt: skip
        except Problem:
            self.undo.pop()  # an answer: no commit has started
            raise
        self.job = answer.whole("result", "job", low=1, high=2**31)
        if self.job is None:
            self.undo.pop()
            raise Problem("The firewall did not start the commit.")
        # The lock stays until the commit is done, so that a refused one can be cleared.

    async def unlock(self):
        await self.api.op("<request><config-lock><remove></remove></config-lock></request>", vsys="shared")  # fmt: skip

    async def back(self):
        """Nobody else could change anything under the lock, so all that waits is Stratum's."""
        try:
            if "commit" in self.undo:  # it may be running
                return False
            if "candidate" in self.undo:
                await self.api.op("<load><config><from>running-config.xml</from></config></load>")  # fmt: skip
        finally:
            if "lock" in self.undo:
                await self.unlock()
        return True

    async def ready(self):
        """Whether the commit is done. Raises Problem when the firewall refused it."""
        cmd = f"<show><jobs><id>{int(self.task['job'])}</id></jobs></show>"
        end = asyncio.get_running_loop().time() + 25
        while True:
            job = None
            with contextlib.suppress(httpx.HTTPError):  # its web server can restart
                job = (await self.api.op(cmd)).one("job")
            if job is not None and job.get("status") == "FIN":
                break
            if asyncio.get_running_loop().time() > end:
                return False
            await asyncio.sleep(PAUSE)
        if job.get("result") == "OK":
            with contextlib.suppress(Problem, *GONE):  # the commit dropped it already
                await self.unlock()
            return True
        self.undo = ["lock", "candidate"]
        raise Refused(f"The firewall refused the commit, so nothing counts yet. Job {int(self.task['job'])} under Tasks on the firewall says why.")  # fmt: skip


class OpnSense(Make):
    title = "OPNsense"
    needs_source = False
    late = True
    PLUGIN = "os-net-snmp"
    RULE = "Stratum SNMP"
    RULES = "Firewall: Rules"

    @contextlib.asynccontextmanager
    async def open(self):
        if not self.task.get("login"):
            async with web(self, auth=(self.user, self.password)) as self.client:
                yield self
            return
        async with web(self) as self.client:
            await self.sign_in()
            try:
                yield self
            finally:
                with contextlib.suppress(httpx.HTTPError):
                    await self.client.get("/index.php?logout")

    async def sign_in(self):
        """As the pages of OPNsense do it: its API takes the session of an administrator who
        signed in there, with the token that the login form carries."""
        page = await self.client.get("/")
        found = re.search(r'<input type="hidden" name="([\w-]{8,64})" value="([\w-]{8,64})"', page.text)  # fmt: skip
        if not found:
            raise Problem("The sign-in page of OPNsense looks different than expected. Use an API key.")  # fmt: skip
        r = await self.client.post("/", data={found[1]: found[2], "usernamefld": self.user, "passwordfld": self.password, "login": "1"})  # fmt: skip
        if r.status_code not in (302, 303):
            raise Login("OPNsense refuses this user name and password. An administrator with a one-time code cannot be used here: take one without, or an API key.")  # fmt: skip
        if "user_portal" in r.headers.get("location", ""):
            raise Login("OPNsense wants this administrator to change the password first.")  # fmt: skip
        self.client.headers["X-CSRFToken"] = found[2]

    async def call(self, path, body=None, what=""):
        """The answer as a dictionary. A body makes it a change."""
        r = await (self.client.get(f"/api/{path}") if body is None else self.client.post(f"/api/{path}", json=body))  # fmt: skip
        if r.status_code == 401:
            raise Login("OPNsense ended the session." if self.task.get("login") else "OPNsense refuses this API key and secret.")  # fmt: skip
        if r.status_code == 403:
            raise Refused(f"This user of OPNsense may not do this. Give it the privilege for {what or 'all pages'}.")  # fmt: skip
        try:
            said = r.json() if r.status_code == 200 else None
        except ValueError:
            said = None
        if not isinstance(said, dict) or said.get("result") == "failed" or said.get("status") == "failure":  # fmt: skip
            if body is None:
                return None
            raise Refused(f"OPNsense did not accept the change for {what}.")
        return said

    async def plan(self):
        info = await self.call("core/firmware/info", what="System: Firmware") or {}
        product = info.get("product") if isinstance(info.get("product"), dict) else {}
        self.about = {
            "model": "OPNsense",
            "serial": None,
            "release": info.get("product_version") or product.get("product_version"),
            "hostname": None,
        }
        self.lines, self.todo = [], {}
        plugins = info.get("plugin") if isinstance(info.get("plugin"), list) else []
        there = any(p.get("name") == self.PLUGIN and str(p.get("installed")) == "1" for p in plugins if isinstance(p, dict))  # fmt: skip
        users = []
        if there:
            self.say("plugin", "ready", f"The plugin {self.PLUGIN} is installed.")
            rows = await self.call("netsnmp/user/search_user", what="Services: Net-SNMP") or {}  # fmt: skip
            users = [u for u in rows.get("rows") or [] if u.get("username") == NAME]
            general = await self.call("netsnmp/general/get", what="Services: Net-SNMP") or {}  # fmt: skip
            on = str((general.get("general") or {}).get("enabled")) == "1"
        else:
            on = False
            self.todo["plugin"] = True
            self.say("plugin", "change", f"Install OPNsense's own plugin {self.PLUGIN} (Net-SNMP).")  # fmt: skip
        self.todo["users"] = [u["uuid"] for u in users]
        self.todo["agent"] = not on
        self.say("user", "change", f"Replace the SNMP user {NAME}, which is already there." if users else f"Create the read-only SNMPv3 user {NAME}, with SHA-1, AES and passwords made by Stratum.")  # fmt: skip
        self.say("agent", "ready" if on else "change", "Net-SNMP is on." if on else "Turn on Net-SNMP.")  # fmt: skip
        rules = (await self.call("firewall/filter/search_rule", what=self.RULES) or {}).get("rows")  # fmt: skip
        rules = [r for r in rules or [] if isinstance(r, dict)]
        mine = [r for r in rules if r.get("description") == self.RULE]
        if not self.relays:
            self.say("policy", "skip", "This site has no Stratum Relay, so Stratum adds no firewall rule. OPNsense lets its LAN reach it.")  # fmt: skip
        elif {str(r.get("source_net", "")).split("/")[0] for r in mine} >= set(self.relays):  # fmt: skip
            self.say("policy", "ready", f"The firewall rule {self.RULE} is there.")
        else:
            self.todo["rules"] = [r["uuid"] for r in mine if r.get("uuid")]
            self.say("policy", "change", f"Add the firewall rule {self.RULE}: SNMP to the firewall from {', '.join(self.relays)} only.")  # fmt: skip
        if not self.no_logs():
            # Rules from before 26.1 are in another place, which the API only reads.
            bare = [r for r in rules if str(r.get("log")) != "1" and str(r.get("enabled")) == "1" and r not in mine]  # fmt: skip
            self.silent = [r["uuid"] for r in bare if re.fullmatch(r"[0-9a-f-]{36}", str(r.get("uuid"))) and not r.get("legacy")]  # fmt: skip
            old = sum(bool(r.get("legacy")) and "automatic" not in str(r.get("categories", "")).lower() for r in bare)  # fmt: skip
            self.many(len(self.silent), f". {old} more are old-style rules that OPNsense lets nobody change from outside: migrate them under Firewall, Rules" if old else "")  # fmt: skip
            rows = await self.call("syslog/settings/search_destinations", what="System: Settings: Logging") or {}  # fmt: skip
            if any(r.get("hostname") == self.log["address"] and str(r.get("port")) == str(self.log["port"]) and str(r.get("enabled")) == "1" for r in rows.get("rows") or []):  # fmt: skip
                self.say("syslog", "ready", f"Logs already go to the Stratum Relay at {self.where()}.")  # fmt: skip
            else:
                self.todo["log"] = True
                self.say("syslog", "change", f"Send all logs to the Stratum Relay at {self.where()}.")  # fmt: skip

    async def write(self):
        if self.todo.get("plugin"):
            await self.call(f"core/firmware/install/{self.PLUGIN}", {}, "the plugin")
            self.lost += f" The plugin {self.PLUGIN} may be installed now."
            self.job = 1
            return
        auth, priv = self.new
        self.kept["auth"] = "sha"  # what the plugin makes its users with
        what = "Services: Net-SNMP"
        apply = ("netsnmp/service/reconfigure", {}, what)

        def undoing(*calls):
            async def step():
                for path, body, area in calls:
                    await self.call(path, body, area)

            return step

        for uuid in self.todo["users"]:
            self.lost += f" The former SNMP user {NAME} is gone."
            await self.call(f"netsnmp/user/del_user/{uuid}", {}, what)
        user = {"enabled": "1", "username": NAME, "password": auth, "enckey": priv, "readwrite": "0"}  # fmt: skip
        made = await self.call("netsnmp/user/add_user", {"user": user}, what)
        self.undo.append(undoing((f"netsnmp/user/del_user/{made.get('uuid')}", {}, what), apply))  # fmt: skip
        if self.todo["agent"]:
            self.undo.append(undoing(("netsnmp/general/set", {"general": {"enabled": "0"}}, what)))  # fmt: skip
            await self.call("netsnmp/general/set", {"general": {"enabled": "1"}}, what)
        await self.call(*apply)
        if "rules" in self.todo:
            reload = ("firewall/filter/apply", {}, self.RULES)
            self.undo.append(undoing(reload))  # runs after the rules are gone
            for uuid in self.todo["rules"]:
                await self.call(f"firewall/filter/del_rule/{uuid}", {}, self.RULES)
            for ip in self.relays:
                rule = {"enabled": "1", "action": "pass", "quick": "1", "direction": "in", "ipprotocol": "inet", "protocol": "UDP", "source_net": f"{ip}/32", "destination_net": "(self)", "destination_port": "161", "log": "0", "description": self.RULE}  # fmt: skip
                made = await self.call("firewall/filter/add_rule", {"rule": rule}, self.RULES)  # fmt: skip
                self.undo.append(undoing((f"firewall/filter/del_rule/{made.get('uuid')}", {}, self.RULES)))  # fmt: skip
            await self.call(*reload)
        if self.todo.get("log"):
            area = "System: Settings: Logging"
            to = {
                "enabled": "1",
                "transport": "udp4",
                "program": "",
                "level": "",
                "facility": "",
                "hostname": self.log["address"],
                "port": str(self.log["port"]),
                "description": "Stratum",
            }
            made = await self.call("syslog/settings/add_destination", {"destination": to}, area)  # fmt: skip
            self.undo.append(undoing((f"syslog/settings/del_destination/{made.get('uuid')}", {}, area), ("syslog/service/reconfigure", {}, area)))  # fmt: skip
            await self.call("syslog/service/reconfigure", {}, area)

    async def traffic(self):
        done = 0
        for uuid in self.silent:
            with contextlib.suppress(Refused):
                await self.call(f"firewall/filter/set_rule/{uuid}", {"rule": {"log": "1"}}, self.RULES)  # fmt: skip
                done += 1
        await self.call("firewall/filter/apply", {}, self.RULES)
        if left := len(self.silent) - done:
            raise Problem(f"{left} of {len(self.silent)} rules did not take it. Tick Log there.")  # fmt: skip
        return "The rules log."

    async def ready(self):
        """The plugin is installed: the rest of the setup, which was reviewed with it."""
        end = asyncio.get_running_loop().time() + 25
        while True:
            said = await self.call("core/firmware/upgradestatus", what="System: Firmware") or {}  # fmt: skip
            if said.get("status") in ("done", "reboot"):
                break
            if asyncio.get_running_loop().time() > end:
                return False
            await asyncio.sleep(PAUSE)
        await self.plan()
        if self.todo.get("plugin"):
            raise Problem(f"OPNsense could not install the plugin {self.PLUGIN}. System, Firmware, Plugins there shows why; it may need an update first.")  # fmt: skip
        await self.write()
        return True


class Sophos(Make):
    title = "Sophos Firewall"
    late = True
    ACL = "Stratum SNMP"
    # Every log the firewall can send, by the names of its API.
    LOGS = (
        ("SecurityPolicy", "PolicyRules InvalidTraffic LocalACLs DoSAttack DroppedICMPRedirectedPacket DroppedSourceRoutedPacket DroppedFragmentedTraffic MACFiltering IP-MACPairFiltering IPSpoofPrevention SSLVPNTunnel ProtectedApplicationServer Heartbeat ICMPErrorMessage BridgeACLs"),
        ("IPS", "Anomaly Signatures"),
        ("AntiVirus", "HTTP FTP SMTP POP3 IMAP HTTPS SMTPS POPS IMAPS"),
        ("ContentFiltering", "WebFilter ApplicationFilter WebContentPolicy"),
        ("Events", "AdminEvents AuthenticationEvents SystemEvents"),
        ("WebServerProtection", "WAFEvents"),
        ("ATP", "ATPEvents"),
        ("Wireless", "AccessPoints_SSID"),
        ("Heartbeat", "EndpointStatus"),
        ("SystemHealth", "Usage"),
        ("ZeroDayProtection", "ZeroDayProtectionEvents"),
    )  # fmt: skip

    @contextlib.asynccontextmanager
    async def open(self):
        async with web(self) as self.client:
            yield self

    async def send(self, body, what=None):
        """The reply to one request. With ``what`` it is a change, and has to succeed."""
        login = f"<Login><Username>{pan.esc(self.user)}</Username><Password>{pan.esc(self.password)}</Password></Login>"  # fmt: skip
        r = await self.client.post("/webconsole/APIController", data={"reqxml": f"<Request>{login}{body}</Request>"}, timeout=30)  # fmt: skip
        reply = drivers.Xml.read(r.content).one("Response") if r.status_code == 200 else None  # fmt: skip
        self.raw = r.text
        if reply is None:
            raise Problem("The Sophos Firewall gave an answer Stratum cannot read.")
        whole = reply.one("Status")
        code = fact(whole.tag, r"""code\s*=\s*["'](\d+)""") if whole else None
        if code in ("532", "534"):
            raise Problem(f"The API of the Sophos Firewall is off, or does not take requests from {', '.join(self.relays)}. Turn it on under Backup & firmware, API, add {' and '.join(self.relays)} there, and check again.")  # fmt: skip
        login = reply.one("Login")
        if login and "success" not in (login.get("status") or "").lower():
            raise Login("The Sophos Firewall refuses this user name and password.")
        if what:
            codes = [fact(s.tag, r"""code\s*=\s*["'](\d+)""") or "" for k in reply.kids for s in k.all("Status")]  # fmt: skip
            if not codes or not all(c.startswith("2") for c in codes):
                raise Refused(f"The Sophos Firewall did not accept the change for {what}.")  # fmt: skip
        self.version = fact(reply.tag, r"""APIVersion\s*=\s*["'](\d+)""") or "0"
        return reply

    async def change(self, body, what, back=None, operation="add"):
        if back:
            self.undo.append(back)
        try:
            await self.send(f'<Set operation="{operation}">{body}</Set>', what)
        except Refused:
            if back:
                self.undo.pop()
            raise

    def removing(self, *bodies):
        async def step():
            for body in bodies:
                await self.send(f"<Remove>{body}</Remove>", "the way back")

        return step

    async def rows(self, name):
        reply = await self.send(f"<Get><{name}></{name}></Get>")
        return reply.all(name)

    def host(self, n):
        return f"Stratum Relay {n}"

    async def plan(self):
        users = await self.rows("SNMPv3User")
        self.about["release"] = self.version if self.version != "0" else None
        self.about["model"] = "Sophos Firewall"
        self.todo["there"] = any(u.get("Username") == NAME for u in users)
        self.say("user", "change", f"Replace the SNMP user {NAME}, which is already there." if self.todo["there"] else f"Create the read-only SNMPv3 user {NAME}, with SHA-256, AES and passwords made by Stratum. Only {', '.join(self.relays)} can use it.")  # fmt: skip
        agent = (await self.rows("SNMPAgentConfiguration") or [None])[0]
        self.agent = {k: (agent.get(k, limit=100) if agent else None) for k in ("Configuration", "Name", "Description", "Location", "ContactPerson", "ManagerPort")}  # fmt: skip
        self.todo["agent"] = self.agent["Configuration"] != "Enable"
        self.say("agent", "change" if self.todo["agent"] else "ready", "Turn on the SNMP agent." if self.todo["agent"] else "The SNMP agent is on.")  # fmt: skip
        acls = {r.get("RuleName") for r in await self.rows("LocalServiceACL")}
        hosts = {r.get("Name"): r.get("IPAddress") for r in await self.rows("IPHost")}
        names = {self.host(n): ip for n, ip in enumerate(self.relays, 1)}
        if any(hosts.get(n) not in (None, ip) for n, ip in names.items()):
            raise Problem("This firewall has a host named Stratum Relay with another address. Delete it and the local service rule Stratum SNMP there, then check again.")  # fmt: skip
        self.todo["hosts"] = {n: ip for n, ip in names.items() if n not in hosts}
        self.todo["acl"] = self.ACL not in acls
        self.say("policy", "change" if self.todo["acl"] else "ready", f"Add the local service rule {self.ACL}: SNMP to the firewall from {', '.join(self.relays)} only." if self.todo["acl"] else f"The local service rule {self.ACL} is there.")  # fmt: skip
        if not self.no_logs():
            servers = await self.rows("SyslogServers")
            if any(s.get("ServerAddress") == self.log["address"] and s.get("Port") == str(self.log["port"]) for s in servers):  # fmt: skip
                self.say("syslog", "ready", f"Logs already go to the Stratum Relay at {self.where()}.")  # fmt: skip
            elif any(s.get("Name") == "Stratum" for s in servers):
                raise Problem("This firewall has a syslog server named Stratum with another address. Delete it there, then check again.")  # fmt: skip
            else:
                self.todo["log"] = True
                self.say("syslog", "change", f"Add the syslog server Stratum ({self.where()}) and send every kind of log there.")  # fmt: skip
            self.many(len(await self.silent()))

    RULE = re.compile(r"<FirewallRule(?: [^>]*)?>(.*?)</FirewallRule>", re.DOTALL)
    LOG = re.compile(r"(<LogTraffic>\s*)Disable(\s*</LogTraffic>)")

    async def silent(self):
        """{name: the rule as the firewall wrote it} of those that do not log."""
        await self.rows("FirewallRule")
        rules = {fact(x, r"<Name>([^<]+)</Name>"): x for x in self.RULE.findall(self.raw)}  # fmt: skip
        return {k: x for k, x in rules.items() if k and self.LOG.search(x) and re.search(r"<Status>\s*Enable", x)}  # fmt: skip

    async def traffic(self):
        """The API takes only whole rules, so each goes back as it came, with one word
        changed. The first one shows whether this release keeps the rest."""
        rules = await self.silent()

        async def put(body):
            await self.send(f'<Set operation="update"><FirewallRule>{body}</FirewallRule></Set>', "a firewall rule")  # fmt: skip

        for n, (name, body) in enumerate(rules.items()):
            want = self.LOG.sub(r"\1Enable\2", body)
            await put(want)
            if n == 0:
                await self.rows("FirewallRule")
                now = next((x for x in self.RULE.findall(self.raw) if fact(x, r"<Name>([^<]+)</Name>") == name), "")  # fmt: skip
                if re.sub(r"\s+", "", now) != re.sub(r"\s+", "", want):
                    await put(body)
                    raise Problem(f"The firewall did not keep the rule {html.unescape(name)[:60]} as it was, so Stratum put it back and left the others alone. Turn on Log firewall traffic there.")  # fmt: skip
        return "Every rule logs its traffic."

    def snmp(self):
        auth, priv = self.new
        newer = int(self.version[:2] or 0) >= 22 and len(self.version) >= 4
        tag = "AuthorizedHostsIpv4" if newer else "AuthorizedHosts"
        yes, no = ("true", "false") if newer else ("Enable", "Disable")
        return (
            f"<SNMPv3User><Username>{NAME}</Username>"
            + (f"<Name>{NAME}</Name>" if newer else "")
            + f"<AcceptQueries>{yes}</AcceptQueries><SendTraps>{no}</SendTraps>"
            + "".join(f"<{tag}>{ip}</{tag}>" for ip in self.relays)
            + ("<AuthorizedHostsIpv6></AuthorizedHostsIpv6>" if newer else "")
            + f"<EncryptionAlgorithm>1</EncryptionAlgorithm><EncryptionPassword>{priv}</EncryptionPassword>"
            f"<AuthenticationAlgorithm>2</AuthenticationAlgorithm><AuthenticationPassword>{auth}</AuthenticationPassword></SNMPv3User>"
        )

    def switch(self, on):
        want = {**self.agent, "Configuration": "Enable" if on else "Disable"}
        want["Name"] = want["Name"] or "Sophos Firewall"
        want["Location"] = want["Location"] or "Site"
        want["ContactPerson"] = want["ContactPerson"] or "Administrator"
        want["ManagerPort"] = want["ManagerPort"] or "161"
        inner = "".join(f"<{k}>{pan.esc(v or '')}</{k}>" for k, v in want.items())
        return f"<SNMPAgentConfiguration>{inner}</SNMPAgentConfiguration>"

    async def write(self):
        gone = f"<SNMPv3User><Username>{NAME}</Username></SNMPv3User>"
        if self.todo["there"]:
            self.lost += f" The former SNMP user {NAME} is gone."
            await self.send(f"<Remove>{gone}</Remove>", "the SNMP user")
        await self.change(self.snmp(), "the SNMP user", self.removing(gone))
        if self.todo["agent"]:

            async def off():
                await self.change(self.switch(False), "the way back", None, "update")

            await self.change(self.switch(True), "the SNMP agent", off, "update")
        for name, ip in self.todo["hosts"].items():
            await self.change(f"<IPHost><Name>{name}</Name><IPFamily>IPv4</IPFamily><HostType>IP</HostType><IPAddress>{ip}</IPAddress></IPHost>", "the SNMP rule", self.removing(f"<IPHost><Name>{name}</Name></IPHost>"))  # fmt: skip
        if self.todo["acl"]:
            hosts = "".join(f"<Host>{self.host(n)}</Host>" for n in range(1, len(self.relays) + 1))  # fmt: skip
            await self.change(f"<LocalServiceACL><RuleName>{self.ACL}</RuleName><Description>Made by Stratum</Description><Position>Top</Position><IPFamily>IPv4</IPFamily><SourceZone>Any</SourceZone><Hosts>{hosts}</Hosts><Services><Service>SNMP</Service></Services><Action>accept</Action></LocalServiceACL>", "the SNMP rule", self.removing(f"<LocalServiceACL><RuleName>{self.ACL}</RuleName></LocalServiceACL>"))  # fmt: skip
        if self.todo.get("log"):
            logs = "".join(f"<{group}>" + "".join(f"<{x}>Enable</{x}>" for x in names.split()) + f"</{group}>" for group, names in self.LOGS)  # fmt: skip
            await self.change(f"<SyslogServers><Name>Stratum</Name><ServerAddress>{self.log['address']}</ServerAddress><Port>{self.log['port']}</Port><EnableSecureConnection>Disable</EnableSecureConnection><Facility>DAEMON</Facility><SeverityLevel>Information</SeverityLevel><Format>DeviceStandardFormat</Format><LogSettings>{logs}</LogSettings></SyslogServers>", "syslog", self.removing("<SyslogServers><Name>Stratum</Name></SyslogServers>"))  # fmt: skip


class PfSense(Make):
    """pfSense has no API. Its page Diagnostics, Command Prompt runs PHP for an administrator,
    and that is how the fixed scripts here get there. They use the functions that the pages
    of pfSense use themselves, and nothing a person types becomes part of a script: what
    varies goes along as data."""

    title = "pfSense"
    late = True
    PLUGIN = "pfSense-pkg-net-snmp"
    TOKEN = re.compile(r"""name=['"]__csrf_magic['"] value=['"]([^'"]{10,400})['"]""")

    START = """$in = json_decode(base64_decode('%s'), true);
function stratum_say($x) { echo "STRA" . "TUM[" . base64_encode(json_encode($x)) . "]"; }
if (!function_exists('config_get_path')) { stratum_say(['old' => true]); exit; }
function stratum_rows($path) { $x = config_get_path($path, []); return is_array($x) ? $x : []; }
function stratum_mine($r) { return ($r['descr'] ?? '') == 'Stratum SNMP'; }
function stratum_snmp() {
  require_once('/usr/local/pkg/net-snmp.inc');
  netsnmp_resync();
}
"""
    READ = """$link = null;
foreach (array_keys(get_configured_interface_with_descr()) as $if) {
  if (get_interface_ip($if) == $in['address']) { $link = $if; }
}
$bare = 0; $rule = [];
foreach (stratum_rows('filter/rule') as $r) {
  if (stratum_mine($r)) { $rule[] = $r['source']['address'] ?? ''; }
  elseif (!isset($r['log']) && !isset($r['disabled'])) { $bare++; }
}
$users = [];
foreach (stratum_rows('installedpackages/netsnmpusers/config') as $u) { $users[] = $u['username'] ?? ''; }
$to = [];
foreach (['remoteserver', 'remoteserver2', 'remoteserver3'] as $k) { $to[] = (string) config_get_path("syslog/$k", ''); }
stratum_say([
  'hostname' => config_get_path('system/hostname', ''),
  'release' => trim((string) @file_get_contents('/etc/version')),
  'model' => system_identify_specific_platform()['descr'] ?? '',
  'serial' => system_get_serial(),
  'plugin' => is_pkg_installed($in['plugin']) && file_exists('/usr/local/pkg/net-snmp.inc'),
  'built_in' => config_path_enabled('snmpd'),
  'on' => config_get_path('installedpackages/netsnmp/config/0/enable_snmpd') == 'on',
  'users' => $users, 'link' => $link, 'rule' => $rule, 'bare' => $bare,
  'logs' => config_path_enabled('syslog'), 'all' => config_path_enabled('syslog', 'logall'), 'to' => $to,
  'busy' => is_process_running('pkg-static') || is_process_running('pkg')]);
"""  # fmt: skip
    INSTALL = """mwexec_bg('/usr/local/sbin/pkg-static install -y ' . escapeshellarg($in['plugin']));
stratum_say(['ok' => true]);
"""
    WRITE = """$at = 'installedpackages/netsnmpusers/config';
$users = [];
foreach (stratum_rows($at) as $u) {
  // The package makes a user that may write without a password. Not once SNMP is on.
  if ($in['agent'] && ($u['username'] ?? '') == 'manager' && ($u['description'] ?? '') == 'manager') {
    $u['rorwuser'] = 'rouser'; $u['minseclevusm'] = 'priv';
  }
  if (($u['username'] ?? '') != $in['name']) { $users[] = $u; }
}
if ($in['user']) {
  $users[] = ['username' => $in['name'], 'snmpv3_type' => 'user', 'description' => 'Stratum', 'rorwuser' => 'rouser',
    'baseoid' => '', 'authtype' => 'SHA', 'password' => $in['new'][0], 'privacyprotocol' => 'AES',
    'passphrase' => $in['new'][1], 'minseclevusm' => 'priv'];
}
config_set_path($at, $users);
if ($in['agent'] !== null) {
  config_set_path('installedpackages/netsnmp/config/0/enable_snmpd', $in['agent'] ? 'on' : '');
  if ($in['agent'] && !stratum_rows('installedpackages/netsnmp/config/0/row')) {
    config_set_path('installedpackages/netsnmp/config/0/row', [['transport' => 'udp', 'ipaddress' => '', 'snmpport' => '161']]);
  }
}
$rules = array_values(array_filter(stratum_rows('filter/rule'), function ($r) { return !stratum_mine($r); }));
foreach (array_reverse($in['rule']) as $n => $ip) {
  array_unshift($rules, ['type' => 'pass', 'interface' => $in['link'], 'ipprotocol' => 'inet', 'protocol' => 'udp',
    'source' => ['address' => $ip], 'destination' => ['address' => $in['address'], 'port' => '161'],
    'descr' => 'Stratum SNMP', 'tracker' => (string) ((int) microtime(true) + $n), 'created' => make_config_revision_entry()]);
}
config_set_path('filter/rule', $rules);
foreach ($in['syslog'] as $k => $v) {
  if (in_array($k, ['enable', 'logall', 'remoteserver', 'remoteserver2', 'remoteserver3'])) { config_set_path("syslog/$k", $v); }
}
write_config('Stratum');
stratum_snmp();
filter_configure();
if ($in['syslog']) { system_syslogd_start(); }
stratum_say(['ok' => true]);
"""  # fmt: skip
    LOGGING = """$rules = stratum_rows('filter/rule');
foreach ($rules as &$r) {
  if (!stratum_mine($r) && !isset($r['disabled'])) { $r['log'] = true; }
}
unset($r);
config_set_path('filter/rule', $rules);
write_config('Stratum: log the traffic of the rules');
filter_configure();
stratum_say(['ok' => true]);
"""

    @contextlib.asynccontextmanager
    async def open(self):
        async with web(self) as self.client:
            token = self.token(await self.client.get("/"))
            r = await self.client.post("/index.php", data={"__csrf_magic": token, "usernamefld": self.user, "passwordfld": self.password, "login": "Sign In"})  # fmt: skip
            if r.status_code not in (302, 303):
                raise Login("pfSense refuses this user name and password.")
            try:
                yield self
            finally:
                with contextlib.suppress(Problem, httpx.HTTPError):
                    await self.client.post("/index.php", data={"__csrf_magic": self.token(await self.client.get("/diag_command.php")), "logout": ""})  # fmt: skip

    def token(self, page):
        found = self.TOKEN.search(page.text)
        if not found:
            raise Problem("The page of pfSense looks different than expected. Its administrator needs the right to open Diagnostics, Command Prompt.")  # fmt: skip
        return html.unescape(found[1])

    async def call(self, script, **data):
        """What one of the scripts says. They are fixed; ``data`` goes along encoded."""
        token = self.token(await self.client.get("/diag_command.php"))
        code = self.START.replace("%s", base64.b64encode(json.dumps(data).encode()).decode()) + script  # fmt: skip
        r = await self.client.post("/diag_command.php", files={k: (None, v) for k, v in {"__csrf_magic": token, "txtPHPCommand": code, "submit": "EXECPHP"}.items()}, timeout=40)  # fmt: skip
        found = re.search(r"STRATUM\[([A-Za-z0-9+/=]+)\]", r.text)
        if r.status_code != 200 or not found:
            raise Refused("pfSense did not carry out the setup. The account must be an administrator with access to all pages.")  # fmt: skip
        said = json.loads(base64.b64decode(found[1]))
        if said.get("old"):
            raise Problem("Stratum sets up pfSense CE 2.7 and pfSense Plus 23.01 or later. Update it, or set it up by hand.")  # fmt: skip
        return said

    async def plan(self):
        f = await self.call(self.READ, address=self.address, plugin=self.PLUGIN)
        self.about = {"model": f["model"] or "pfSense", "serial": f["serial"] or None, "release": f["release"], "hostname": f["hostname"]}  # fmt: skip
        self.lines, self.todo, self.found = [], {}, f
        if f["built_in"]:
            raise Problem("The SNMP service built into pfSense is on. It speaks only the old version without encryption, and another system may use it. Turn it off under Services, SNMP, then check again.")  # fmt: skip
        if not f["link"]:
            raise Problem(f"No interface of this pfSense has the address {self.address}. Use the address of the interface that faces the site.")  # fmt: skip
        if f["plugin"]:
            self.say("plugin", "ready", "The package net-snmp is installed.")
        else:
            self.todo["plugin"] = True
            self.say("plugin", "change", "Install pfSense's own package net-snmp, which can encrypt SNMP.")  # fmt: skip
        there = NAME in f["users"]
        self.todo["there"] = there
        self.say("user", "change", f"Replace the SNMP user {NAME}, which is already there." if there else f"Create the read-only SNMPv3 user {NAME}, with SHA-1, AES and passwords made by Stratum.")  # fmt: skip
        self.say("agent", "ready" if f["on"] else "change", "Net-SNMP is on." if f["on"] else "Turn on Net-SNMP.")  # fmt: skip
        right = sorted(f["rule"]) == sorted(self.relays)
        self.say("policy", "ready" if right else "change", "The firewall rule Stratum SNMP is there." if right else f"Add the firewall rule Stratum SNMP: SNMP to the firewall from {', '.join(self.relays)} only.")  # fmt: skip
        self.todo["syslog"], self.todo["back"] = {}, {}
        if self.no_logs():
            return
        aim = f"{self.log['address']}:{self.log['port']}"
        keys = ("remoteserver", "remoteserver2", "remoteserver3")
        same = {aim, self.log["address"]} if self.log["port"] == 514 else {aim}
        free = next((k for k, v in zip(keys, f["to"], strict=True) if not v), None)
        if f["logs"] and f["all"] and same & set(f["to"]):
            self.say("syslog", "ready", f"Logs already go to the Stratum Relay at {self.where()}.")  # fmt: skip
        elif not free and not same & set(f["to"]):
            self.say("syslog", "skip", "All three remote log servers are in use. Free one under Status, System Logs, Settings.")  # fmt: skip
        else:
            if not same & set(f["to"]):
                self.todo["syslog"][free], self.todo["back"][free] = aim, ""
            for key, on in (("enable", f["logs"]), ("logall", f["all"])):
                if not on:
                    self.todo["syslog"][key], self.todo["back"][key] = True, False
            others = " The servers in use get every kind of log too." if f["logs"] and not f["all"] and any(f["to"]) else ""  # fmt: skip
            self.say("syslog", "change", f"Send all logs to the Stratum Relay at {self.where()}.{others}")  # fmt: skip
        self.many(f["bare"])

    async def put(self, **data):
        await self.call(self.WRITE, **{"name": NAME, "address": self.address, "link": self.found["link"], "new": self.new, **data})  # fmt: skip

    async def write(self):
        if self.todo.get("plugin"):
            await self.call(self.INSTALL, plugin=self.PLUGIN)
            self.lost += " The package net-snmp may be installed now."
            self.job = 1
            return
        self.kept["auth"] = "sha"  # the strongest the package offers
        if self.todo["there"]:
            self.lost += f" The former SNMP user {NAME} is gone."
        on, rule = self.found["on"], self.found["rule"]

        async def back():
            await self.put(user=False, agent=None if on else False, rule=rule, syslog=self.todo["back"])  # fmt: skip

        self.undo.append(back)
        await self.put(user=True, agent=None if on else True, rule=self.relays, syslog=self.todo["syslog"])  # fmt: skip

    async def traffic(self):
        await self.call(self.LOGGING)
        return "Every rule logs its traffic."

    async def ready(self):
        """The package is installed: the rest of the setup, which was reviewed with it."""
        end = asyncio.get_running_loop().time() + 25
        while True:
            f = await self.call(self.READ, address=self.address, plugin=self.PLUGIN)
            if f["plugin"] and not f["busy"]:
                break
            if not f["busy"]:
                raise Problem("pfSense could not install the package net-snmp. System, Package Manager there shows why; it may need an update first.")  # fmt: skip
            if asyncio.get_running_loop().time() > end:
                return False
            await asyncio.sleep(PAUSE)
        await self.plan()
        await self.write()
        return True


MAKES = {
    "fortigate": FortiGate,
    "panos": PaloAlto,
    "asa": Asa,
    "srx": Srx,
    "mikrotik": MikroTik,
    "checkpoint": CheckPoint,
    "opnsense": OpnSense,
    "sophos": Sophos,
    "pfsense": PfSense,
}


# ---------------------------------------------------------------- one job


async def answers(make, platform, opener):
    """(whether SNMP signs in, why not)."""
    auth = make.kept["auth"]
    user = NAME if auth == "sha256" else f"{NAME};auth={auth}"
    why = "The firewall gives no SNMP answer."
    try:
        async with asyncio.timeout(TRYING):
            for wait in WAITS:
                await asyncio.sleep(wait)
                steps, _ = await drivers.SnmpSteps(platform, opener=opener).snmp(
                    make.address, user, "\n".join(make.new)
                )
                if steps[-1]["state"] in ("ok", "warn"):
                    return True, ""
                why = next(s["detail"] for s in steps if s["state"] == "fail")
    except TimeoutError:
        pass
    return False, why


def done(lines):
    return [{**x, "state": "done"} if x["state"] == "change" else x for x in lines]


async def _work(make, platform, opener, finish):
    """Set the firewall up, or go on after "apply" ended early. Raises Problem with the
    changes taken back. Leaves make.job set while there is more to come."""
    try:
        async with asyncio.timeout(FORWARD):
            await _forward(make, platform, opener, finish)
        if not make.job:
            await _traffic(make)
        return
    except Problem as exc:
        problem = str(exc)
        if not make.undo and not make.lost:
            raise
    except drivers.Denied:
        problem = "The firewall stopped accepting the sign-in during the setup."
    except GONE:
        problem = "The firewall stopped answering during the setup."
    except Exception:  # noqa: BLE001 - what was written is taken back whatever happened
        problem = "The firewall gave an answer Stratum cannot read."
    if not make.undo:
        raise Problem(problem + make.lost)
    if isinstance(make, Srx):
        raise Problem(problem + " The SRX takes the changes back by itself within five minutes.")  # fmt: skip
    try:
        async with asyncio.timeout(BACK), make.open():
            clean = await make.back()
    except Exception:  # noqa: BLE001 - said below
        clean = False
    said = (
        "Stratum took its changes back."
        if clean
        else f"Stratum could not take all of its changes back. Look for {NAME} on the firewall."
    )
    raise Problem(f"{problem} {said}{make.lost}")


async def _forward(make, platform, opener, finish):
    """The way there, without the way back."""
    task = make.task
    if finish:
        make.kept = dict(task["kept"])
        make.job = task["job"]
        make.lines = [dict(x) for x in task["lines"]]
        if isinstance(make, Srx):
            make.undo = [None]
        else:
            try:
                async with make.open():
                    if not await make.ready():
                        return
            except GONE:
                if isinstance(make, PaloAlto):
                    return  # its web server restarts in a commit. Asked again.
                raise
        make.job = None
    else:
        async with make.open():
            await make.plan()
            if setup.digest(make.lines) != task["approve"]:
                raise Problem("The firewall was changed since you checked it. Check it again.")  # fmt: skip
            await make.write()
        if make.job:
            return
    good, why = await answers(make, platform, opener)
    if not good and not task.get("partial") and not isinstance(make, PaloAlto):
        raise Problem("SNMP does not work yet. " + why)
    saved = True
    if type(make).settle is not Make.settle:
        try:
            async with make.open():
                await make.settle()
        except (Problem, *GONE):
            if not make.saves:
                raise
            saved = False
    make.lines = done(make.lines)
    if not saved:
        text = "Everything is set up, but the firewall did not save it. Save its configuration there, or a restart undoes it."  # fmt: skip
        make.lines = [line("commit", "fail", text) if x["part"] == "commit" else x for x in make.lines]  # fmt: skip
    make.say("snmp", *(("done", "SNMP answers with the new user.") if good else ("fail", why)))  # fmt: skip


async def _traffic(make):
    """The logging of the rules, last. What goes wrong here is said and undoes nothing."""
    at = next((i for i, x in enumerate(make.lines) if x["part"] == "traffic" and x["state"] == "done"), None)  # fmt: skip
    if at is None:
        return
    if not make.wanted:
        said = line("traffic", "skip", "Left as it is, as you chose.")
    elif not make.late:
        return
    else:
        try:
            async with asyncio.timeout(LOGGING), make.open():
                said = line("traffic", "done", await make.traffic())
        except Problem as exc:
            said = line("traffic", "fail", str(exc))
        except Exception:  # noqa: BLE001 - everything else is set up and stays
            said = line("traffic", "fail", "The firewall stopped answering before every rule was done. Turn on logging in the others there.")  # fmt: skip
    make.lines[at] = said


async def run(address, account, task, transport=None, opener=None):
    """One job at a firewall. The shape of a connection test, and never raises.

    task: {"op": "firewall-read"|"-apply"|"-finish", "make", "port", "pin", "relays",
    "syslog", "token", "secret", "new", "approve", "partial", and to finish "kept", "job"
    and "lines"}. "kept" in the answer is encrypted: it can hold a new API key."""
    empty = dict.fromkeys(("model", "serial", "release", "hostname"))

    def failed(reason, **more):
        if task["make"] == "fortigate":  # fortigate_setup.py speaks of its token
            reason = reason.replace("The token's administrator profile needs", "This administrator needs").replace("The token may not read", "This administrator may not read").replace("Give its administrator profile", "Give it")  # fmt: skip
        return {**empty, "status": "error", "reason": reason[:500], **more}

    if not drivers.permitted(address):
        return failed("This address is outside the permitted management networks.")
    platform, op = task["make"], task["op"].removeprefix("firewall-")
    make = MAKES[platform](address, account, task, transport)
    shell = isinstance(make, Shell | MikroTik)
    try:
        if op == "read":
            async with asyncio.timeout(READING), make.open():
                await make.plan()
        else:
            await _work(make, platform, opener, op == "finish")
    except Unknown as exc:
        text = "The SSH key of the firewall changed. Compare it again."
        return failed(text if task.get("pin") else str(exc), fingerprint=exc.fingerprint)  # fmt: skip
    except Problem as exc:
        return failed(str(exc))
    except drivers.Denied:
        return failed("The firewall refuses this sign-in.")
    except asyncssh.KeyExchangeFailed:
        return failed("The firewall offers no SSH algorithm Stratum accepts.")
    except (*GONE, drivers.PinMismatch) as exc:
        if not shell and not isinstance(exc, TimeoutError):
            problem = await drivers.api_problem(exc, address, make.port)
            if problem["fingerprint"]:
                return failed(
                    "The certificate changed. Compare it again."
                    if problem["state"] == "changed"
                    else "Compare the certificate of the firewall. The sign-in was not sent.",
                    fingerprint=problem["fingerprint"],
                )
        return failed(
            f"The firewall does not answer {'SSH' if shell else 'HTTPS'} at {address}, port "
            f"{make.port}. It must allow that from the address Stratum connects from."
        )
    except Exception:  # noqa: BLE001 - a fixed sentence, no device replies
        return failed("The firewall gave an answer Stratum cannot read.")

    def text(value):
        return drivers.FortiFabric.text(value, 80) or None if value else None

    about = {k: text(v) for k, v in make.about.items()}
    more = {}
    if op != "read":
        more = {"job": make.job, "kept": db.vault().encrypt(json.dumps(make.kept).encode()).decode()}  # fmt: skip
    return {**about, "status": "online", "setup": make.lines, **more}
