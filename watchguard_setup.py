"""A WatchGuard Firebox that is set up by Stratum when it is added, and the passwords Stratum
keeps for it afterwards.

The administrator gives the sign-in of a Device Administrator once. Stratum uses it for the
setup and does not store it. After a review that names every change it does this over the
Fireware command line (SSH, port 4118):

- sets the SNMPv3 user "stratum" with passwords made here. A Firebox has one SNMP sign-in,
- adds the policy "Stratum-SNMP": SNMP to the Firebox from the site's Stratum Relays only,
- sends the logs to the site's Stratum Relay, in a syslog server number that is free. When
  the Firebox refuses that, the rest goes on and the page says what to add by hand,
- last, makes a Device Administrator of its own, "stratum", with a password made here, and
  signs in with it. When that name is taken it is "stratum-2" and so on: an account that is
  there is never changed. A real Firebox refuses that anyway.

When a step fails, or SNMP does not answer afterwards, the policy, the syslog server and the
account are taken back. The former SNMP sign-in cannot be read, so it cannot be put back;
the review and the message say so.

rotate() changes both passwords later. The new ones are stored as "pending" before the
Firebox hears of them, and replace the old ones only after a sign-in with them worked. When
nobody saw how a change ended, settle() signs in to find out.

Commands, from WatchGuard's Fireware CLI Reference v2026.3/v12.12.2 (read 2026-12-29):
configure; policy; apply; exit; show sysinfo, device-mgmt-user, snmp, rule, log-setting
syslog-server; device-mgmt-user <name> Firebox-DB password <p> role <role>; snmp version v3
<user> sha1 <p> des <p>; rule <name>, policy-type SNMP from host-ip <ip> to alias Firebox;
firewall allowed; from host-ip <ip>; no rule <name>; log-setting syslog-server <1-3> enable <ip>, and default. An error starts
with "%". The reference has SHA-1 and DES as the strongest SNMP protocols, and no syslog
port. It does not show what the show commands print, so those are only searched for names
and addresses, and what counts is tried instead: a sign-in, an SNMP answer.
First tried on an M470 with Fireware 12.12.6 (2026-12-31): the sign-in, the show commands, a
new account and the SNMP sign-in worked. "log-setting syslog-server 1 enable <ip>" and
device-mgmt-user for an account that was there were refused, for a reason not known yet.

run() works on the server, for a site with a Stratum Relay over its relay.
"""

import asyncio
import base64
import contextlib
import hashlib
import json
import re
from ipaddress import IPv4Address
from types import SimpleNamespace

import asyncssh
from cryptography.fernet import InvalidToken
from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field, SecretStr

import config_save
import connection_checks
import db
import drivers
import fortigate_setup as setup
import port_config
import service_accounts
import tenancy
from fortigate_setup import Problem, digest, line

NAME = "stratum"  # the SNMPv3 user, and how the account on the Firebox begins
NAMES = (NAME, *(f"{NAME}-{n}" for n in range(2, 10)))  # the first free one
RULE = "Stratum-SNMP"
# What may be left on the Firebox, in words.
LEFT = {"policy": f"the policy {RULE}"}
PORT = 4118
SNMP = f"{NAME};auth=sha;priv=des"  # as drivers.snmp_login reads it
SYSLOG = 514  # the command line has no other port
OLDEST = (12, 4)  # the first release with numbered syslog servers
SECONDS = 78  # of a whole setup, with its way back. A page behind a proxy waits 100.
FORWARD, BACK = 54, 20
TRYING = 20
WAITS = (1, 3, 5)
ANSWER = 15  # of one command
HOLD = 130  # no poll while the SNMP passwords change
MOST = 262144

ESCAPES = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b[=>]")
# WG#  WG>  [Fault]WG#  WG<managed-by-wsm>#  WG(config)#  WG(config/policy)#
PROMPT = re.compile(
    r"(?:^|\n)[ \t]*(?:\[\w+\])?([\w.-]*)((?:<[\w-]+>)*)(\([^()\r\n]*\))?([#>])[ \t]*$"
)
DISCLAIMER = re.compile(r"(?i)disclaimer[^\n]*\(yes or no\)\?\s*$")
MORE = re.compile(r"(?i)-+ ?\(?more\)? ?-+[^\n]*$")
SIGN_IN = r"^[A-Za-z0-9_.@\\-]{1,64}$"
ADDRESS = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")


GONE = (OSError, TimeoutError, asyncssh.Error)


class Refused(Problem):
    """The Firebox answered a command with an error, so it changed nothing."""


class Login(Problem):
    """The Firebox did not accept the user name and password."""


class HostKey(Problem):
    """A key nobody has confirmed. Nothing was sent."""

    def __init__(self, fingerprint):
        super().__init__(
            "Compare the SSH key of the Firebox. The password was not sent."
        )
        self.fingerprint = fingerprint


# ---------------------------------------------------------------- the command line


class Shell:
    """One command line session. What the Firebox prints never leaves this module."""

    def __init__(self, proc, secrets=()):
        self.proc, self.secrets = proc, [x for x in secrets if x]
        self.name = None  # how every prompt of this Firebox begins
        self.tags = self.mode = self.sign = ""

    async def _until_prompt(self):
        heard, agreed = "", False
        async with asyncio.timeout(ANSWER):
            while True:
                block = await self.proc.stdout.read(65536)
                if not block:
                    raise Problem("The Firebox closed the session.")
                heard = (heard + ESCAPES.sub("", block)).replace("\r", "")
                if len(heard) > MOST:
                    raise Problem("The Firebox gave an answer Stratum cannot read.")
                if not agreed and DISCLAIMER.search(heard):
                    agreed = True
                    self.proc.stdin.write("yes\n")
                    continue
                if MORE.search(heard):
                    heard = MORE.sub("", heard)
                    self.proc.stdin.write(" ")
                    continue
                found = PROMPT.search(heard)
                if found and self.name in (None, found[1]):
                    self.name, self.tags, self.mode, self.sign = (
                        x or "" for x in found.groups()
                    )
                    return heard[: found.start()]

    async def start(self):
        await self._until_prompt()
        if self.sign == ">":
            raise Problem(
                "This account may only read. Sign in with one that has the role Device "
                "Administrator."
            )
        if "managed-by-wsm" in self.tags:
            raise Problem(
                "This Firebox is fully managed by a WatchGuard Management Server, which "
                "does not allow changes on the Firebox itself. Make them there."
            )
        if "non-master" in self.tags:
            raise Problem(
                "This is the passive member of a FireCluster. Use the address of the cluster."
            )

    async def run(self, command, what="the setup"):
        """What a command printed. Raises Refused when the Firebox called it an error."""
        prompt = len(self.name or "") + len(self.tags) + len(self.mode) + len(self.sign)
        self.proc.stdin.write(command + "\n")
        said = await self._until_prompt()
        lines = said.split("\n")
        # The command comes back as an echo.
        if lines and lines[0].strip().startswith(command.split(" ")[0]):
            lines = lines[1:]
        if any(x.lstrip().startswith("%") for x in lines):
            why = self._why(command, lines, prompt)
            raise Refused(f"The Firebox did not accept the change for {what}{why}.")
        return "\n".join(lines)

    def _why(self, command, lines, prompt):
        """The one line with the error, without passwords. ": Invalid input at ..." or ""."""
        said = next(x for x in lines if x.lstrip().startswith("%")).strip(" %.\t")
        if "marker" in said:
            # The ^ stands under the word of the command it means.
            mark = next((x.index("^") for x in lines if x.strip() == "^"), -1) - prompt
            word = next(
                (
                    m[0]
                    for m in re.finditer(r"\S+", command)
                    if m.start() <= mark < m.end()
                ),
                "",
            )
            said = said.split(" detected")[0] + (f' at "{word}"' if word else "")
        for secret in self.secrets:
            said = said.replace(secret, "***")
        said = "".join(x for x in said if x.isprintable())[:120].strip()
        return f": {said}" if said else ""

    async def configure(self):
        with contextlib.suppress(Refused):
            await self.run("configure")
        if not self.mode.startswith("(config"):
            raise Refused(
                "The Firebox does not allow changes now. Another administrator may have its "
                "configuration unlocked, or it is managed in WatchGuard Cloud. Then make "
                "the changes there."
            )

    async def main(self):
        """Back to the main mode, from any depth."""
        for _ in range(4):
            if not self.mode:
                return
            await self.run("exit")
        raise Problem("The Firebox gave an answer Stratum cannot read.")


async def offered(address, port):
    """(key line, whether only old algorithms fit, SHA-256 of the key)."""
    old = False
    try:
        key = await drivers.host_key(address, port)
    except asyncssh.KeyExchangeFailed:
        if not drivers.console_legacy():
            raise
        old = True
        key = await drivers.host_key(address, port, legacy=True)
    text = drivers.ssh_key_line(key.export_public_key("openssh").decode())
    if not text:
        raise Problem("The Firebox gave an SSH key Stratum cannot use.")
    return text, old, hashlib.sha256(base64.b64decode(text.split()[1])).hexdigest()


@contextlib.asynccontextmanager
async def session(address, port, pin, name, password, secrets=()):
    """A Shell in the main mode of the Firebox, only with the key that was confirmed."""
    text, old, found = await offered(address, port)
    if found != pin:
        raise HostKey(found)
    try:
        async with (
            drivers.ssh_connect(
                address,
                legacy=old,
                port=port,
                username=name,
                password=password,
                known_hosts=drivers.ssh_trust(text),
                config=None,
                agent_path=None,
                client_keys=None,
                preferred_auth="password,keyboard-interactive",
                connect_timeout=8,
                login_timeout=10,
            ) as link,
            # Wide, so the echo of a command is one line.
            link.create_process(
                term_type="vt100",
                term_size=(500, 100),
                stderr=asyncssh.STDOUT,
                encoding="utf-8",
                errors="replace",
            ) as proc,
        ):
            shell = Shell(proc, [password, *secrets])
            await shell.start()
            yield shell
    except asyncssh.PermissionDenied:
        raise Login("The Firebox refuses this user name and password.") from None


# ---------------------------------------------------------------- what is there


def has(text, word):
    return bool(re.search(rf"(?<![\w-]){re.escape(word)}(?![\w-])", text))


def fact(text, *names):
    """The value of a line like "Model : T45" of show sysinfo, or None."""
    for name in names:
        found = re.search(rf"(?im)^\s*{name}\s*[:=]\s*(\S[^\n]{{0,79}})$", text)
        if found:
            return found[1].strip()
    return None


def account_command(name, password, role):
    return f"device-mgmt-user {name} Firebox-DB password {password} role {role}"


def snmp_command(passwords):
    return f"snmp version v3 {NAME} sha1 {passwords[0]} des {passwords[1]}"


class Box:
    def __init__(self, address, admin, task):
        self.address, self.admin, self.task = address, admin, task
        self.port, self.pin = task["port"], task["pin"]
        self.lines: list = []
        self.todo: dict = {}
        self.undo: list = []
        self.about: dict = dict.fromkeys(("model", "serial", "release", "hostname"))
        self.lost = ""  # what cannot be put back, in words
        self.name = task.get("name") or NAME  # Stratum's own account, never another
        self.no_logs = ""  # why the syslog server could not be set
        sets = [task.get("new") or {}, task.get("old") or {}]
        self.secrets = [x for t in sets for x in (t.get("account"), *t.get("snmp", ()))]

    def open(self, name=None, password=None):
        name, password = (name, password) if name else self.admin
        return session(self.address, self.port, self.pin, name, password, self.secrets)

    async def plan(self, sh):
        """What is there and what has to change. Writes nothing."""
        self.lines, self.todo = [], {}
        info = await sh.run("show sysinfo")
        release = fact(info, "(?:software |fireware |os |system )?version")
        self.about = {
            "model": fact(info, "(?:system |device )?model(?: name)?"),
            "serial": fact(info, "serial(?: number)?"),
            "release": release,
            "hostname": fact(info, "(?:system|device) name"),
        }
        number = re.match(r"v?(\d+)\.(\d+)", release or "", re.IGNORECASE)
        if number and (int(number[1]), int(number[2])) < OLDEST:
            raise Problem("Stratum sets up Fireware 12.4 and later. Update the Firebox, or set it up by hand.")  # fmt: skip
        # An account that is there is somebody's, or left from an earlier try: never changed.
        users = await sh.run("show device-mgmt-user")
        free = [x for x in NAMES if not has(users, x)]
        if not free:
            raise Problem(f"The Firebox has too many accounts that begin with {NAME}. Delete those nobody uses under System, Users and Roles.")  # fmt: skip
        self.name = free[0]
        self.lines.append(
            line(
                "account",
                "change",
                f"Create the service account {self.name} with a password made by Stratum. No "
                "other account on the Firebox is changed, and the sign-in you gave is not "
                "stored."
                + (
                    f" The account {NAME} that is already there stays as it is. If it is left "
                    "from an earlier try, delete it."
                    if self.name != NAME
                    else ""
                ),
            )
        )
        own = has(await sh.run("show snmp"), NAME)
        self.lines.append(
            line(
                "user",
                "change",
                f"Set new SNMPv3 passwords for the user {NAME}, made by Stratum."
                if own
                else f"Set SNMP to version 3 with the read-only user {NAME}, SHA-1, DES and "
                "passwords made by Stratum. A Firebox has one SNMP sign-in: another "
                "system that reads this Firebox over SNMP stops working. The former "
                "sign-in cannot be put back by Stratum.",
            )
        )
        relays = ", ".join(self.task["relays"])
        if has(await sh.run("show rule"), RULE):
            # It may hold other addresses, and the CLI prints them in no documented way.
            self.todo["policy"] = "again"
            text = f"Set the policy {RULE} to allow SNMP to the Firebox from {relays}."
        else:
            self.todo["policy"] = "new"
            text = f"Add the policy {RULE}: SNMP to the Firebox from {relays} only."
        self.lines.append(line("policy", "change", text))
        self.syslog(await sh.run("show log-setting syslog-server"))

    def syslog(self, shown):
        aim, slot = self.task.get("syslog"), self.task.get("slot")

        def say(state, text):
            self.lines.append(line("syslog", state, text))

        if not aim:
            return say("skip", "This site has no Stratum Relay that can receive logs.")
        if aim["port"] != SYSLOG:
            return say(
                "skip",
                f"The Stratum Relay takes logs on port {aim['port']}, and the Firebox's "
                f"command line can only send to {SYSLOG}. Set the relay to {SYSLOG} and check "
                "again, or add the syslog server in Fireware Web UI.",
            )
        used = list(dict.fromkeys(x for x in ADDRESS.findall(shown) if x != "0.0.0.0"))
        where = f"{aim['address']}, UDP {SYSLOG}"
        if aim["address"] in used:
            return say("ready", f"Logs already go to the Stratum Relay at {where}.")
        if used and slot is None:
            return say(
                "choose",
                f"The Firebox already sends logs to {', '.join(used[:3])}. It has three syslog "
                "servers. Choose one that is free: what is in it is replaced. System, "
                "Logging, Syslog Server in Fireware Web UI shows them.",
            )
        if slot == 0:
            return say("skip", "You chose not to send logs to Stratum.")
        self.todo["syslog"] = (slot or 1, not used)
        return say(
            "change",
            f"Send logs to the Stratum Relay at {where}, as syslog server {slot or 1}."
            + (
                f" What syslog server {slot} holds now is replaced and cannot be put back."
                if used
                else ""
            ),
        )

    # ---- writing

    async def step(self, sh, what, command, back=None):
        """One write. Its way back is noted first: without an answer it may have happened."""
        if back:
            self.undo.append(back)
        try:
            await sh.run(command, what)
        except Refused:
            if back:
                self.undo.pop()
            raise

    async def make_account(self, sh):
        command = account_command(self.name, self.task["new"]["account"], "Device-Administrator")  # fmt: skip
        await self.step(sh, "the service account", command, "account")

    async def write(self, sh):
        await sh.configure()
        self.lost += " The SNMP sign-in of the Firebox may have changed."
        await self.step(sh, "SNMP", snmp_command(self.task["new"]["snmp"]))
        await sh.run("policy", "the policy")
        sources = " ".join(f"host-ip {ip}" for ip in self.task["relays"])
        if self.todo["policy"] == "new":
            self.undo.append("policy")
        await sh.run(f"rule {RULE}", "the policy")
        if self.todo["policy"] == "new":
            await sh.run(
                f"policy-type SNMP from {sources} to alias Firebox", "the policy"
            )
            await sh.run("firewall allowed", "the policy")
        else:
            self.lost += f" The policy {RULE} may have changed."
            await sh.run(f"from {sources}", "the policy")
        await sh.run("apply", "the policy")
        await sh.main()
        if not has(await sh.run("show rule"), RULE):
            raise Problem(f"The Firebox did not keep the policy {RULE}.")
        # Last, and never a reason to give up the rest: a person can add it by hand.
        if "syslog" in self.todo:
            await self.write_syslog(sh)

    async def write_syslog(self, sh):
        slot, free = self.todo["syslog"]
        aim = self.task["syslog"]["address"]
        if not free:
            self.lost += f" Syslog server {slot} may have changed."
        self.undo.append(f"syslog {slot}")
        await sh.configure()
        refusals: list = []
        # The reference describes this command in more than one way.
        for form in (f"enable {aim}", f"syslog enable {aim}", f"syslog {aim} enable"):
            try:
                await sh.run(f"log-setting syslog-server {slot} {form}", "the syslog server")  # fmt: skip
                break
            except Refused as exc:
                refusals.append(str(exc))
        else:
            self.undo.pop()
            self.no_logs = refusals[0]
        await sh.main()
        if not self.no_logs and aim not in await sh.run("show log-setting syslog-server"):  # fmt: skip
            self.no_logs = "The Firebox took the syslog server but does not list it."
        if self.no_logs:
            self.no_logs += (
                " Add it in Fireware Web UI under System, Logging, Syslog Server: "
                f"{aim}, port {SYSLOG}."
            )

    async def _disable(self, sh):
        """The command line can disable an account but not delete it."""
        await sh.main()
        try:
            await sh.run(account_command(self.name, self.task["new"]["account"], "Disabled"), f"the account {self.name}")  # fmt: skip
        except Refused:
            # As the reference shows it for accounts of other servers.
            await sh.run(f"device-mgmt-user {self.name} Firebox-DB role Disabled", f"the account {self.name}")  # fmt: skip

    async def _take_back(self, sh, part):
        if part == "account":
            return await self._disable(sh)
        await sh.main()
        await sh.configure()
        if part == "policy":
            await sh.run("policy")
            if has(await sh.run("show rule"), RULE):
                await sh.run(f"no rule {RULE}", f"the policy {RULE}")
                await sh.run("apply", f"the policy {RULE}")
        else:
            await sh.run(f"log-setting syslog-server {part.split()[1]} default", part)

    async def back(self):
        """Take the writes back, as the administrator who was there. What is left stays in
        undo. Returns why, in words."""
        why = ""
        # Twice: the session of the new administrator may still be there the first time.
        for wait in (0, 3):
            await asyncio.sleep(wait)
            try:
                async with self.open() as sh:
                    for part in reversed(self.undo[:]):
                        try:
                            await self._take_back(sh, part)
                            self.undo.remove(part)
                        except Problem as exc:
                            why = str(exc)
            except (Problem, *GONE) as exc:
                why = str(exc) if isinstance(exc, Problem) else "The Firebox stopped answering."  # fmt: skip
            if not self.undo:
                return ""
        return why


async def answers(address, passwords, opener, waits=None):
    """(whether SNMP signs in, why not)."""
    why = "The Firebox gives no SNMP answer."
    try:
        async with asyncio.timeout(TRYING):
            for wait in WAITS if waits is None else waits:
                await asyncio.sleep(wait)
                steps, _ = await drivers.SnmpSteps("watchguard", opener=opener).snmp(
                    address, SNMP, "\n".join(passwords)
                )
                if steps[-1]["state"] in ("ok", "warn"):
                    return True, ""
                why = next(s["detail"] for s in steps if s["state"] == "fail")
    except TimeoutError:
        pass
    return False, why


async def _apply(box, opener):
    """Returns the lines of what was done, or raises Problem after taking it back."""
    task, new = box.task, box.task["new"]
    end = asyncio.get_running_loop().time() + FORWARD + BACK
    try:
        async with asyncio.timeout(FORWARD):
            async with box.open() as sh:
                await box.plan(sh)
                if digest(box.lines) != task["approve"]:
                    raise Problem("The Firebox was changed since you checked it. Check it again.")  # fmt: skip
                await box.write(sh)
            good, why = await answers(box.address, new["snmp"], opener)
            if not good and not task.get("partial"):
                raise Problem("SNMP does not work yet. " + why)
            # The account comes last, so that a failure before it leaves none behind.
            async with box.open() as sh:
                await box.make_account(sh)
            # The admin's session is over: a Firebox may allow one administrator at a time.
            try:
                async with box.open(box.name, new["account"]):
                    pass
            except Login:
                raise Problem(f"The Firebox does not let the new account {box.name} in.") from None  # fmt: skip
            done = [{**x, "state": "done"} if x["state"] == "change" else x for x in box.lines]  # fmt: skip
            if box.no_logs:
                done = [line("syslog", "fail", box.no_logs) if x["part"] == "syslog" else x for x in done]  # fmt: skip
            done.append(line("snmp", "done", "SNMP answers with the new user.") if good else line("snmp", "fail", why))  # fmt: skip
            return done
    except Problem as exc:
        problem = str(exc)
        if not box.undo and not box.lost:
            raise
    except GONE:
        problem = "The Firebox stopped answering during the setup."
    except Exception:  # noqa: BLE001 - what was written is taken back whatever happened
        problem = "The Firebox gave an answer Stratum cannot read."
    if not box.undo:
        raise Problem(problem + box.lost)
    disabled, why = "account" in box.undo, ""
    try:
        # A slow Firebox gets what the way there has left.
        async with asyncio.timeout_at(end):
            why = await box.back()
    except (Problem, *GONE):
        why = "The Firebox stopped answering."
    left = [
        f"the account {box.name}"
        if x == "account"
        else LEFT.get(x) or f"syslog server {x.split()[1]}"
        for x in box.undo
    ]
    said = (
        f"Stratum could not take back: {', '.join(left)}. {why} Look at that on the Firebox."
        if left
        else f"Stratum took its changes back; the account {box.name} is disabled."
        if disabled
        else "Stratum took its changes back."
    )
    raise Problem(f"{problem} {said}{box.lost}")


# ---------------------------------------------------------------- changing the passwords


async def _works(box, password):
    try:
        async with box.open(box.name, password):
            return True
    except Login:
        return False


async def _find_out(box, opener):
    """Which passwords the Firebox has: done is the new one, ready the old one."""
    old, new = box.task["old"], box.task["new"]
    out = []
    if await _works(box, new["account"]):
        out.append(line("account", "done", "The new password works."))
    elif await _works(box, old["account"]):
        out.append(line("account", "ready", "The old password still works."))
    else:
        out.append(line("account", "fail", f"Neither password of {box.name} works. Somebody may have changed or disabled it on the Firebox."))  # fmt: skip
    for state, text, secret in (
        ("done", "SNMP answers with the new passwords.", new["snmp"]),
        ("ready", "SNMP answers with the old passwords.", old["snmp"]),
    ):
        if (await answers(box.address, secret, opener, (0, 2)))[0]:
            out.append(line("user", state, text))
            break
    else:
        out.append(line("user", "fail", "SNMP answers with neither the new nor the old passwords."))  # fmt: skip
    return out


async def _rotate(box, opener):
    old, new = box.task["old"], box.task["new"]
    refused, works, snmp = "", new["account"], True
    if box.task.get("own"):
        # Nobody is watching. An SNMP user that does not take the stored passwords was
        # changed on the Firebox by somebody: leave it alone.
        snmp = (await answers(box.address, old["snmp"], opener, (0, 2)))[0]
    try:
        async with box.open(box.name, old["account"]) as sh:
            # Asked first: a Firebox that takes no changes now gets none.
            await sh.configure()
            await sh.main()
            try:
                await sh.run(account_command(box.name, new["account"], "Device-Administrator"), "the password")  # fmt: skip
            except Refused as exc:
                try:
                    # The role stays as it is when only the password is named.
                    await sh.run(f"device-mgmt-user {box.name} Firebox-DB password {new['account']}", "the password")  # fmt: skip
                except Refused:
                    # The SNMP passwords can still change.
                    refused, works = str(exc), old["account"]
        if snmp:
            async with box.open(box.name, works) as sh:
                await sh.configure()
                await sh.run(snmp_command(new["snmp"]), "SNMP")
                await sh.main()
        if snmp and not (await answers(box.address, new["snmp"], opener))[0]:
            async with box.open(box.name, works) as sh:
                await sh.configure()
                await sh.run(snmp_command(old["snmp"]), "SNMP")
                await sh.main()
    except (Login, Refused):
        pass  # what the Firebox has now is found out next
    lines = await _find_out(box, opener)
    if not snmp:
        lines = [line("user", "left", "The SNMP user does not answer with the passwords Stratum has, so Stratum left it alone.") if x["part"] == "user" and x["state"] == "fail" else x for x in lines]  # fmt: skip
    return [line("account", x["state"], f"{refused} {x['detail']}") if refused and x["part"] == "account" else x for x in lines]  # fmt: skip


async def run(address, account, task, opener=None):
    """One job at a Firebox. The shape of a connection test, and never raises.

    task: {"op": "watchguard-read"|"-apply"|"-rotate"|"-settle", "port", "pin", "relays",
    "syslog", "slot", "new", "old", "approve", "partial"}."""
    empty = dict.fromkeys(("model", "serial", "release", "hostname"))

    def failed(reason, **more):
        return {**empty, "status": "error", "reason": reason[:500], **more}

    if not drivers.permitted(address):
        return failed("This address is outside the permitted management networks.")
    box = Box(address, account, task)
    op = task["op"].removeprefix("watchguard-")
    try:
        if op == "apply":
            lines = await _apply(box, opener)
        elif op == "rotate":
            lines = await _rotate(box, opener)
        elif op == "settle":
            lines = await _find_out(box, opener)
        else:
            async with asyncio.timeout(35), box.open() as sh:
                await box.plan(sh)
            lines = box.lines
    except HostKey as exc:
        return failed(
            "The SSH key of the Firebox changed. Compare it again."
            if task["pin"]
            else str(exc),
            fingerprint=exc.fingerprint,
        )
    except Problem as exc:
        return failed(str(exc))
    except asyncssh.KeyExchangeFailed:
        return failed("The Firebox offers no SSH algorithm Stratum accepts.")
    except GONE:
        return failed(
            f"The Firebox does not answer its command line at {address}, port "
            f"{task['port']}. Its policy WatchGuard has to allow the address Stratum "
            "connects from; by default it allows trusted and optional networks."
        )
    except Exception:  # noqa: BLE001 - a fixed sentence, no device replies
        return failed("The Firebox gave an answer Stratum cannot read.")

    def text(value):
        return drivers.FortiFabric.text(value, 80) or None

    about = {k: text(v) for k, v in box.about.items()}
    made = {"kept": box.name} if op == "apply" else {}
    return {**about, "status": "online", "setup": lines, **made}


# ---------------------------------------------------------------- what the page asks


class Ask(BaseModel):
    model_config = ConfigDict(extra="forbid")
    site: str = Field(min_length=1, max_length=80)
    address: IPv4Address
    username: str = Field(default="admin", pattern=SIGN_IN)
    password: SecretStr = Field(min_length=1, max_length=128)
    port: int = Field(default=PORT, ge=1, le=65535)
    pin: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    # The syslog server number to use when others are taken. 0: send no logs.
    slot: int | None = Field(default=None, ge=0, le=3)
    # Without a Stratum Relay: the address the Firebox sees Stratum come from.
    source: IPv4Address | None = None


class Start(Ask):
    name: str = Field(pattern=r"^[\w.-]{1,64}$")
    pin: str = Field(pattern=r"^[0-9a-f]{64}$")
    approve: str = Field(pattern=r"^[0-9a-f]{64}$")
    partial: bool = False


class Change(BaseModel):
    model_config = ConfigDict(extra="forbid")
    what: str = Field(pattern=r"^(rotate|settle)$")


def _in_scope(user, site):
    tenancy.require_admin(user)
    if user["scope"] and site != user["scope"]:
        raise HTTPException(404, "Site unavailable")


def about(user, site):
    """What the first step shows for a site."""
    _in_scope(user, site)
    with db.engine.connect() as c:
        relay, found = setup.receiver(c, user["tenant"], site)
        return {
            "blocked": setup.refusal(c, user),
            "relays": [r["address"] for r in found if r["address"]],
            "paired": len(found),
            "waiting": found[0]["syslog"]["text"] if found and not relay else "",
        }


def _made():
    # Letters and digits only: nothing here means more than text to a command line.
    return {"account": setup._made(), "snmp": [setup._made(), setup._made()]}


def _task(user, data, op):
    """The job for a site, after everything that can be checked without the Firebox."""
    site = data.site.strip()
    _in_scope(user, site)
    with db.engine.connect() as c:
        if why := setup.refusal(c, user):
            raise HTTPException(409, why + " Set it up by hand instead.")
        relay, found = setup.receiver(c, user["tenant"], site)
        if found and not relay:
            raise HTTPException(409, "The Stratum Relay of this site cannot receive logs yet: " + found[0]["syslog"]["text"])  # fmt: skip
        if (
            op == "apply"
            and db.run(
                c,
                "SELECT 1 FROM devices WHERE tenant=:t AND (name=:n OR address=:a)",
                t=user["tenant"],
                n=data.name,
                a=str(data.address),
            ).first()
        ):
            raise HTTPException(409, "Name or address already registered")
    relays = [r["address"] for r in found if r["address"]]
    if not relays:
        if not data.source:
            raise HTTPException(
                422, "Enter the address the Firebox sees Stratum come from"
            )
        relays = [str(data.source)]
    return {
        "op": f"watchguard-{op}",
        "port": data.port,
        "pin": data.pin,
        "slot": data.slot,
        "relays": relays,
        "syslog": {"address": relay["address"], "port": relay["syslog"]["port"]}
        if relay
        else None,
    }


async def _ask(user, session_, data, request, task, sign_in, device=None):
    found = await connection_checks.run_check(
        user,
        session_,
        SimpleNamespace(
            address=str(data.address),
            site=data.site.strip(),
            platform="watchguard",
            username=sign_in[0],
            password=SecretStr(sign_in[1]),
        ),
        request,
        device,
        task,
    )
    if "steps" in found or "setup" not in found and found.get("status") != "error":
        # An older Stratum Relay does not know the task and only tests the sign-in.
        return {
            "status": "error",
            "reason": "The Stratum Relay of this site is too old for this. Update it, "
            "or set the Firebox up by hand.",
        }
    return found


async def check(user, session_, data: Ask, request):
    """What Stratum would change on this Firebox. Writes nothing."""
    task = await asyncio.to_thread(_task, user, data, "read")
    sign_in = (data.username, data.password.get_secret_value())
    found = await _ask(user, session_, data, request, task, sign_in)
    if found.get("setup") is not None:
        found["approve"] = digest(found["setup"])
    return found


def _seal(value):
    return db.vault().encrypt(json.dumps(value).encode()).decode()


def _open(text):
    try:
        return json.loads(db.vault().decrypt(text.encode())) if text else None
    except (ValueError, TypeError, InvalidToken):
        return None


async def start(user, session_, data: Start, request, add):
    """Set the Firebox up and add it. add(username, password) puts it in the inventory."""
    task = await asyncio.to_thread(_task, user, data, "apply")
    new = _made()
    task |= {"approve": data.approve, "partial": data.partial, "new": new}
    sign_in = (data.username, data.password.get_secret_value())
    found = await _ask(user, session_, data, request, task, sign_in)
    lines = found.get("setup")
    if lines is None:
        return found
    name = found.pop("kept", None) or NAME
    changed = [x["detail"] for x in lines if x["state"] == "done"]

    def finish():
        try:
            uid = add(SNMP, "\n".join(new["snmp"]))
        except HTTPException as problem:
            raise HTTPException(
                problem.status_code,
                "The Firebox is set up, but Stratum could not add it: "
                f"{problem.detail}. Go back and check it again.",
            ) from None
        with db.engine.begin() as c:
            db.run(
                c,
                """INSERT INTO firewall_accounts(device,secret,host_key,port,actor,changed)
                VALUES(:d,:s,:k,:p,:a,:t)""",
                d=uid,
                s=_seal([name, new["account"]]),
                k=data.pin,
                p=data.port,
                a=user["name"],
                t=db.now(),
            )
            service_accounts.firebox(c, uid, user["name"])
            tenancy.log(
                c,
                user["name"],
                "Firebox set up by Stratum",
                uid,
                user["tenant"],
                data.site.strip(),
                {"changes": {"before": "", "after": " ".join(changed)[:2000]}},
            )
        return uid

    uid = await asyncio.to_thread(finish)
    return {**found, "id": uid}


# ---------------------------------------------------------------- the passwords later


def _row(c, user, uid):
    tenancy.require_admin(user)
    device = port_config._device(c, user, uid)
    if device["platform"] != "watchguard":
        raise HTTPException(404, "Firewall not found")
    row = db.run(c, "SELECT * FROM firewall_accounts WHERE device=:d", d=uid)
    return device, row.mappings().first()


def view(user, uid):
    """What Stratum keeps for this Firebox. Never a password."""
    with db.engine.connect() as c:
        _, row = _row(c, user, uid)
        if not row:
            return {"managed": False}
        return {
            "managed": True,
            "name": (_open(row["secret"]) or [NAME])[0],
            "changed": row["changed"],
            "actor": row["actor"],
            "unsure": bool(row["pending"]),
            "blocked": setup.refusal(c, user),
            "every": service_accounts.every(c, user["tenant"])
            if config_save.enabled(c, service_accounts.SETTING)
            else 0,
            **service_accounts.plan(c, uid),
        }


def account(c, uid):
    """Stratum's own account on a Firebox for another job of the server: {"name",
    "password", "port", "pin"}, for Box.open(). Call it in the transaction that starts
    the job, and hold the device there with devices.until_at: a scheduled change does not
    start on a device that is held (_begin). Raises 409 when there is none, or
    while its password is changing."""
    row = (
        db.run(c, "SELECT * FROM firewall_accounts WHERE device=:d", d=uid)
        .mappings()
        .first()
    )
    held = _open(row["secret"]) if row else None
    if not held:
        raise HTTPException(409, "Stratum has no account on this Firebox.")
    if row["pending"]:
        raise HTTPException(409, "The password of this Firebox is being changed. Try again in a few minutes.")  # fmt: skip
    return {
        "name": held[0],
        "password": held[1],
        "port": row["port"],
        "pin": row["host_key"],
    }


def _begin(user, uid, what, own=False):
    """(the Firebox, its job). New passwords are stored before the Firebox hears of them.
    own: Stratum's own schedule asks, which was agreed to with the account."""
    with db.engine.begin() as c:
        _, row = _row(c, user, uid)
        if not row:
            raise HTTPException(409, "Stratum has no account on this Firebox.")
        if not own and (why := setup.refusal(c, user)):
            raise HTTPException(409, why)
        if what == "auto":
            what = "settle" if row["pending"] else "rotate"
        stored = db.run(
            c, "SELECT address,site,secret FROM devices WHERE id=:d", d=uid
        ).mappings().one()  # fmt: skip
        account, snmp = _open(row["secret"]), _open(stored["secret"])
        if not account or not snmp:
            raise HTTPException(409, "The stored passwords cannot be read.")
        new = _open(row["pending"])
        if what == "rotate":
            if row["pending"]:
                raise HTTPException(409, "The last change is not settled. Find out first which passwords work.")  # fmt: skip
            if (
                own
                and db.run(
                    c,
                    "SELECT 1 FROM devices WHERE id=:d AND until_at>:t",
                    d=uid,
                    t=db.now(),
                ).first()
            ):
                raise HTTPException(409, "The Firebox is being read or changed right now. Try again in a moment.")  # fmt: skip
            if snmp[0] != SNMP:
                raise HTTPException(409, "The SNMP sign-in of this Firebox was changed by hand in Stratum, so Stratum does not replace it.")  # fmt: skip
            new = _made()
            if not db.run(
                c,
                "UPDATE firewall_accounts SET pending=:p WHERE device=:d AND pending IS NULL",
                p=_seal(new),
                d=uid,
            ).rowcount:
                raise HTTPException(409, "The passwords are being changed already.")
            db.run(c, "UPDATE devices SET due=:t WHERE id=:d", t=db.now() + HOLD, d=uid)
        elif not new:
            raise HTTPException(409, "There is nothing to find out.")
        lines = snmp[1].split("\n")
        task = {
            "op": f"watchguard-{what}",
            "port": row["port"],
            "pin": row["host_key"],
            "name": account[0],
            "relays": [],
            "new": new,
            "old": {"account": account[1], "snmp": [lines[0], lines[-1]]},
            "own": own,
        }
        target = SimpleNamespace(address=stored["address"], site=stored["site"])
        return target, task


def _finish(user, uid, target, task, found):
    """Keep what the Firebox was seen to have. Without word of it, pending stays."""
    lines = {x["part"]: x["state"] for x in found.get("setup") or []}
    settled = lines and "fail" not in lines.values()
    with db.engine.begin() as c:
        if lines.get("account") == "done":
            db.run(c, "UPDATE firewall_accounts SET secret=:s,actor=:a,changed=:t WHERE device=:d", s=_seal([task["name"], task["new"]["account"]]), a=user["name"], t=db.now(), d=uid)  # fmt: skip
            service_accounts.firebox(c, uid, user["name"])
        if lines.get("user") == "done":
            db.run(c, "UPDATE devices SET secret=:s WHERE id=:d", s=_seal([SNMP, "\n".join(task["new"]["snmp"])]), d=uid)  # fmt: skip
        if settled:
            db.run(
                c, "UPDATE firewall_accounts SET pending=NULL WHERE device=:d", d=uid
            )
        db.run(c, "UPDATE devices SET due=0 WHERE id=:d", d=uid)
        if "done" in lines.values():
            tenancy.log(c, user["name"], "Firebox passwords changed", uid, user["tenant"], target.site)  # fmt: skip
    return settled


def _forget(uid):
    with db.engine.begin() as c:
        db.run(c, "UPDATE firewall_accounts SET pending=NULL WHERE device=:d", d=uid)


async def change(user, session_, uid, data: Change, request):
    """Give the Firebox new passwords, or find out which ones it has."""
    target, task = await asyncio.to_thread(_begin, user, uid, data.what)
    found: dict = {}
    try:
        found = await _ask(user, session_, target, request, task, (task["name"], task["old"]["account"]), uid)  # fmt: skip
    except HTTPException as problem:
        # Not handed out at all: another test runs, or there were too many. Nothing changed.
        if data.what == "rotate" and problem.status_code in (409, 429):
            await asyncio.to_thread(_forget, uid)
        raise
    finally:
        settled = await asyncio.to_thread(_finish, user, uid, target, task, found)
    return {
        "status": found.get("status"),
        "reason": found.get("reason"),
        "setup": found.get("setup"),
        "unsure": not settled,
    }


async def scheduled(uid):
    """Stratum's own schedule (service_accounts.worker): new passwords, or first how the
    last change ended. Returns (worked, in words, whether a part of it changed). worked is
    None when the Firebox was not reached or not asked."""

    def prepare():
        with db.engine.connect() as c:
            row = db.run(c, "SELECT tenant FROM devices WHERE id=:d", d=uid).first()
        if not row:
            raise HTTPException(404, "Firewall not found")
        user = {"name": "Stratum", "tenant": row.tenant, "scope": "", "role": "admin", "platform_admin": False}  # fmt: skip
        return user, *_begin(user, uid, "auto", own=True)

    try:
        user, target, task = await asyncio.to_thread(prepare)
    except HTTPException as problem:
        if problem.detail.startswith("The Firebox is being read"):
            return None, "", False
        return False, problem.detail, False
    settling = task["op"] == "watchguard-settle"
    taken, found = True, None
    try:
        taken, found = await connection_checks.run_own(
            uid, user["tenant"], target, (task["name"], task["old"]["account"]), task
        )
    except HTTPException:
        # Not handed out at all, so nothing changed.
        if not settling:
            await asyncio.to_thread(_forget, uid)
        raise
    finally:
        await asyncio.to_thread(_finish, user, uid, target, task, found or {})
    if not taken:
        if not settling:
            await asyncio.to_thread(_forget, uid)
        return None, "Nobody took the job: is the Stratum Relay of this site connected?", False  # fmt: skip
    lines = {x["part"]: x for x in (found or {}).get("setup") or []}
    if not lines:
        why = (found or {}).get("reason") or "The Firebox did not answer in time."
        return False, why, False
    account, snmp = lines["account"], lines["user"]
    if account["state"] == "done" and snmp["state"] == "fail":
        return False, snmp["detail"], False
    if account["state"] == "done":
        return True, "" if snmp["state"] == "done" else snmp["detail"], False
    if settling and account["state"] == "ready":
        # The change before never arrived. The next round makes a new one.
        return None, "The last change did not reach the Firebox. Stratum tries again.", False  # fmt: skip
    return False, account["detail"], snmp["state"] == "done"
