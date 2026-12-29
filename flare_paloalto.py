"""Stratum Flare on a Palo Alto firewall, set up over its XML API (Security › Flare, Set
up the firewall). flare_setup.py asks for it, flare_fortigate.py is the same for a FortiGate.

Makes the list and two deny rules, after a review that names every change, or takes them
away again:

- the external dynamic list "stratum-flare", read every five minutes,
- the rule "stratum-flare-in": from any zone to any zone, from the list. A rule for all
  zones also counts for the firewall's own outside address, with GlobalProtect,
- the rule "stratum-flare-out": from any zone to any zone, to the list.

A change here counts only after a commit, and a commit takes along whatever anybody has
waiting. So Stratum does not start while changes wait or a commit runs. It takes the
configuration lock, looks again, writes, reads back, commits, and gives the lock back. Its
own commit therefore holds its own changes only.

A commit takes minutes, longer than one job may last. "paloalto-apply" starts it and answers
with its number, and "paloalto-watch" follows it. When anything fails, the parts with
Stratum's names are set back to what the running configuration has (back), so the way back
needs nothing remembered. When nobody watches a commit that fails, its leftovers wait on the
firewall until the next try, which sets them back first.

Refused before anything is written: a firewall with several virtual systems, one that
Panorama runs, and the passive half of a pair.

XML API as in Palo Alto's documentation and its pan-os-python 1.13.1 (checked 2026-12-29):
type=config with action show (running), get (candidate), set, edit, delete and move; type=op;
type=commit. Error 7 is "not there", 16 and 403 are "not allowed". Not yet tried on a real
Palo Alto firewall.
"""

import asyncio
import contextlib
import hashlib
import re

import httpx

import drivers
import fortigate_setup as setup
from fortigate_setup import Problem, line

NAME = "stratum-flare"
RULE = {"inbound": f"{NAME}-in", "outbound": f"{NAME}-out"}
VSYS = "/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']"
LISTS = VSYS + "/external-list"
RULES = VSYS + "/rulebase/security/rules"
FEED = f"{LISTS}/entry[@name='{NAME}']"
NOTE = "Made by Stratum. Internet addresses that scan or attack."
READING, FORWARD, BACK, WATCH = 25, 36, 18, 25
LIMIT = 24 * 1024 * 1024
OPS = ("paloalto-read", "paloalto-apply", "paloalto-watch")
_NAME = re.compile(r"""\sname\s*=\s*(?:"([^"<]*)"|'([^'<]*)')""")


class Refused(Problem):
    """The firewall said no."""


def esc(text):
    return (
        str(text)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )


def named(node):
    """The name attribute of an entry."""
    found = _NAME.search(node.tag)
    return drivers.Xml._plain(found[1] or found[2] or "") if found else ""


def dump(node):
    """An element as XML again, without the marks PAN-OS adds (admin, time)."""
    name = f' name="{esc(named(node))}"' if named(node) else ""
    inner = "".join(map(dump, node.kids)) or esc(node.text.strip())
    return f"<{node.name}{name}>{inner}</{node.name}>"


def members(node, name):
    part = node.one(name)
    return {m.text.strip() for m in part.all("member")} if part else set()


def yes(node, name):
    return node.get(name) == "yes"


class Api:
    """The XML API. The key goes in a header, never in the URL."""

    def __init__(self, address, key, port, pin, transport=None):
        transport, verify = drivers.device_trust(transport, pin)
        host = address if port == 443 else f"{address}:{port}"
        self.client = drivers.recorded(
            httpx.AsyncClient(
                base_url=f"https://{host}",
                verify=verify,
                headers={"X-PAN-KEY": key},
                trust_env=False,
                timeout=15,
                transport=transport,
            )
        )

    async def __aenter__(self):
        await self.client.__aenter__()
        return self

    async def __aexit__(self, *exc):
        await self.client.__aexit__(*exc)

    async def ask(self, what, missing=False, **data):
        """The answer to one request. ``what`` is the right it takes, for the refusal.
        With ``missing``, None says that the thing is not there."""
        reply = await self.client.post("/api/", data=data)
        if reply.status_code == 401:
            raise drivers.Denied()
        code = "403" if reply.status_code == 403 else ""
        answer = None
        if not code:
            if reply.status_code != 200 or len(reply.content) > LIMIT:
                raise Problem("The firewall gave an answer Stratum cannot read.")
            answer = drivers.Xml.read(reply.content).one("response")
            if answer is None:
                raise Problem("The firewall gave an answer Stratum cannot read.")
            found = re.search(r"""\scode\s*=\s*["'](\d+)["']""", answer.tag)
            code = found[1] if found else ""
        said = " ".join(self.texts(answer))[:400] if answer else ""
        if code == "7" or "No such node" in said or "Object not present" in said:
            if missing:
                return None
            raise Refused("The firewall does not have a part that this needs.")
        if answer is not None and re.search(
            r"""\sstatus\s*=\s*["']success""", answer.tag
        ):
            return answer
        if "Invalid credential" in said:
            raise drivers.Denied()
        if code in ("403", "16", "15"):
            raise Refused(
                f"The API key may not do this. Its administrator's role needs {what} "
                "under XML API."
            )
        if "lock" in said.lower():
            raise Refused(
                "Another administrator holds a lock on the firewall's configuration. Try "
                "again when it is gone."
            )
        raise Refused(f"The firewall did not accept a request for {what}.")

    @classmethod
    def texts(cls, node):
        yield node.text.strip()
        for kid in node.kids:
            yield from cls.texts(kid)

    async def op(self, cmd, **more):
        answer = await self.ask("Operational Requests", type="op", cmd=cmd, **more)
        return answer.one("result") or answer

    async def config(self, action, xpath, missing=False, **more):
        return await self.ask(
            "Configuration", missing, type="config", action=action, xpath=xpath, **more
        )

    async def entries(self, action, xpath, name):
        """The entries of a table, in their order."""
        answer = await self.config(action, xpath, missing=True)
        table = answer.one("result", name) if answer else None
        return table.all("entry") if table else []


# ------------------------------------------------------------------ what is there


def rule(way, log):
    """One of the two rules, without its name."""
    inbound = way == "inbound"
    every = "<member>any</member>"
    listed = f"<member>{NAME}</member>"
    parts = {
        "from": every,
        "to": every,
        "source": listed if inbound else every,
        "destination": every if inbound else listed,
        "source-user": every,
        "category": every,
        "application": every,
        "service": every,
        "action": "deny",
        "log-end": "yes",
        **({"log-setting": esc(log)} if log else {}),
        "description": NOTE,
    }
    return "".join(f"<{k}>{v}</{k}>" for k, v in parts.items())


def like(row, way):
    """Whether a rule on the firewall denies what this one should."""
    inbound = way == "inbound"
    wanted = {
        "from": "any",
        "to": "any",
        "source": NAME if inbound else "any",
        "destination": "any" if inbound else NAME,
        "application": "any",
        "service": "any",
    }
    return (
        all(members(row, k) == {v} for k, v in wanted.items())
        and (members(row, "source-user") or {"any"}) == {"any"}
        and (members(row, "category") or {"any"}) == {"any"}
        and row.get("action") in ("deny", "drop")
        and row.get("rule-type") in (None, "universal")
        and not row.get("schedule")
        and not any(
            yes(row, k) for k in ("disabled", "negate-source", "negate-destination")
        )
    )


async def standing(address, key, port, pin, transport=None):
    """Whether the two rules still deny the list, for flare_guard.py: {way: "", "off" or
    "gone"}. None when the key may not read them."""
    out = {}
    try:
        async with Api(address, key, port, pin, transport) as api:
            for way, name in RULE.items():
                answer = await api.config(
                    "show", f"{RULES}/entry[@name='{name}']", missing=True
                )
                row = answer.one("result", "entry") if answer else None
                if answer and row is None:
                    return None  # not in a form Stratum knows
                side = "source" if way == "inbound" else "destination"
                if not row or NAME not in members(row, side):
                    out[way] = "gone"
                elif yes(row, "disabled") or yes(row, "negate-" + side) or row.get("action") not in ("deny", "drop"):  # fmt: skip
                    out[way] = "off"
                else:
                    out[way] = ""
    except (Problem, drivers.Denied, drivers.PinMismatch, httpx.HTTPError, ValueError):
        return None
    return out


def log_profile(rules):
    """The log forwarding profile most rules use, so that these logs go there too."""
    used = [r.get("log-setting", limit=63) for r in rules]
    used = [u for u in used if u]
    return max(sorted(set(used)), key=used.count) if used else None


def find(rows, name):
    return next((r for r in rows if named(r) == name), None)


class Gate:
    def __init__(self, api, task):
        self.api, self.task = api, task
        self.lines: list = []
        self.todo: dict = {}
        self.locked = self.wrote = False
        self.job = None

    async def running(self):
        """(lists, rules) that count now."""
        return (
            await self.api.entries("show", LISTS, "external-list"),
            await self.api.entries("show", RULES, "rules"),
        )

    async def waiting(self):
        """Whether anybody has changes that are not committed."""
        found = await self.api.op("<check><pending-changes></pending-changes></check>")
        return " ".join(self.api.texts(found)).strip().lower() != "no"

    async def busy(self):
        jobs = await self.api.op("<show><jobs><processing></processing></jobs></show>")
        if any("commit" in (j.get("type") or "").lower() for j in jobs.all("job")):
            raise Problem(
                "A commit is running on the firewall. Try again when it is done."
            )

    async def fit(
        self, hand="Use the steps by hand.", boss="Make the list and the rules in Panorama."
    ):  # fmt: skip
        """Whether this firewall can be set up from here. The two texts say what to do
        when it cannot."""
        about = (await self.api.op("<show><system><info></info></system></show>")).one(
            "system"
        )
        if about is None:
            raise Problem("The firewall gave an answer Stratum cannot read.")
        if about.get("multi-vsys") == "on":
            raise Problem(
                "This firewall has several virtual systems, which Stratum does not set up "
                "here yet. " + hand
            )
        above = await self.api.op("<show><panorama-status></panorama-status></show>")
        if re.search(
            r"Panorama Server", " ".join(self.api.texts(above)), re.IGNORECASE
        ):
            raise Problem(
                "A Panorama runs this firewall, and its rules come before the ones made "
                "here. " + boss
            )
        pair = await self.api.op(
            "<show><high-availability><state></state></high-availability></show>"
        )
        state = pair.get("group", "local-info", "state") or ""
        if pair.get("enabled") == "yes" and not state.startswith("active"):
            raise Problem(
                "This firewall is not the active one of its pair. Set up the active one; "
                "it hands the change to the other."
            )
        return about

    async def plan(self):
        """What counts now and what has to change. Writes nothing."""
        self.lines, self.todo = [], {}
        await self.fit()
        await self.busy()
        feeds, rules = await self.running()
        if self.task.get("remove"):
            self.leaving(feeds, rules)
        else:
            self.feed(find(feeds, NAME))
            for way in RULE:
                self.policy(way, rules)
        if not self.todo:
            return
        text = (
            "Commit. The firewall applies these changes then, which can take some minutes. "
            "Nobody else has changes waiting, so nothing else is committed."
        )
        if await self.waiting():
            if not await self.differs(feeds, rules):
                raise Problem(
                    "Changes are waiting for a commit on the firewall, and a commit by "
                    "Stratum would apply them too. Commit or revert them there first."
                )
            text = (
                "Commit. An earlier try of this left changes waiting. Stratum clears them "
                "first, and stops if anybody else has changes waiting."
            )
        self.lines.append(line("commit", "change", text))

    async def differs(self, feeds, rules):
        """Whether what waits for a commit has parts with Stratum's names."""
        new = await self.api.entries("get", LISTS, "external-list")
        later = await self.api.entries("get", RULES, "rules")

        def same(a, b, name):
            old, now = find(a, name), find(b, name)
            return (old and dump(old)) == (now and dump(now))

        return not (
            same(feeds, new, NAME) and all(same(rules, later, n) for n in RULE.values())
        )

    # ---- what to make

    def right(self, feed):
        """Whether the list there reads what this site should read."""
        part = feed.one("type", "ip")
        at = part.get("url", limit=1000) if part else None
        if not at:
            return False
        if checksum := self.task.get("checksum"):  # at a secret address, known by this
            secret = at.removesuffix("/flare.txt").rsplit("/", 1)[-1]
            return hashlib.sha256(secret.encode()).hexdigest() == checksum
        return at == self.task.get("resource") and not self.task.get("direct")

    def feed(self, feed):
        where = self.task["shown"]
        if feed and self.right(feed):
            return self.lines.append(
                line(
                    "list", "ready", f"{NAME} is there and reads the list from {where}."
                )
            )
        if feed and feed.one("type", "ip") is None:
            raise Problem(
                f"This firewall has an external dynamic list {NAME} of another type. "
                "Rename or delete it, then check again."
            )
        self.todo["list"] = feed or True
        text = (
            f"Let the external dynamic list {NAME} read the list from {where}, every five "
            "minutes. It reads from another address now."
            if feed
            else f"Add the external dynamic list {NAME}, which reads the list from {where}, "
            "every five minutes. The firewall asks from its management port, unless a "
            "service route says otherwise."
        )
        return self.lines.append(line("list", "change", text))

    def policy(self, way, rules):
        name = RULE[way]
        there = find(rules, name)
        if there and like(there, way):
            text = f"The rule {name} is there."
            above = rules[: rules.index(there)]
            if any(
                r.get("action") == "allow" and not yes(r, "disabled") for r in above
            ):
                text += " Rules above it allow traffic before it counts. Move it up."
            return self.lines.append(line(way, "ready", text))
        if there:
            text = f"There is a rule {name} with other settings. Stratum leaves it as it is."
            return self.lines.append(line(way, "skip", text))
        log = log_profile(rules)
        self.todo[way] = rule(way, log)
        said = (
            "Deny everything from these addresses, to published servers and to the "
            "firewall's own outside address with GlobalProtect"
            if way == "inbound"
            else "Deny everything from inside to these addresses"
        )
        kept = (
            f"Logged, and forwarded with the profile {log}."
            if log
            else "Logged on the firewall. No rule there forwards logs, so Stratum does not "
            "get these."
        )
        return self.lines.append(
            line(way, "change", f"{said}: the rule {name}, above all others. {kept}")
        )

    def leaving(self, feeds, rules):
        for way, name in RULE.items():
            if find(rules, name):
                self.todo[way] = True
                self.lines.append(line(way, "change", f"Delete the rule {name}."))
        if find(feeds, NAME):
            self.todo["list"] = True
            self.lines.append(
                line("list", "change", f"Delete the external dynamic list {NAME}.")
            )
        if not self.lines:
            self.lines.append(
                line("list", "ready", "Nothing of Stratum Flare is on this firewall.")
            )

    # ---- writing

    async def lock(self):
        """Nobody else changes the configuration until the commit has started."""
        await self.api.op(
            "<request><config-lock><add><comment>Stratum Flare</comment></add></config-lock></request>",
            vsys="shared",
        )
        self.locked = True

    async def unlock(self):
        if self.locked:
            await self.api.op(
                "<request><config-lock><remove></remove></config-lock></request>",
                vsys="shared",
            )
            self.locked = False

    async def alone(self):
        """With the lock: nothing waits but what Stratum left there itself."""
        feeds, rules = await self.running()
        if await self.waiting() and await self.differs(feeds, rules):
            await self.back()
        if await self.waiting():
            raise Problem(
                "Changes are waiting for a commit on the firewall, and a commit by Stratum "
                "would apply them too. Commit or revert them there first."
            )

    async def write(self):
        self.wrote = True
        if self.task.get("remove"):
            for way, name in RULE.items():  # the rules first: they use the list
                if way in self.todo:
                    await self.api.config("delete", f"{RULES}/entry[@name='{name}']")
            if "list" in self.todo:
                try:
                    await self.api.config("delete", FEED)
                except Refused as problem:
                    raise Refused(
                        f"{problem} Another rule may still use the list {NAME}."
                    ) from None
            return
        if "list" in self.todo:
            url = f"<url>{esc(self.task['resource'])}</url>"
            often = "<recurring><five-minute/></recurring>"
            if self.todo["list"] is True:
                body = f"<type><ip>{url}{often}<description>{NOTE}</description></ip></type>"
                await self.api.config("set", FEED, element=body)
            else:
                for name, body in (("url", url), ("recurring", often)):
                    await self.api.config(
                        "edit", f"{FEED}/type/ip/{name}", element=body
                    )
        for way, name in reversed(RULE.items()):  # each to the top
            if way in self.todo:
                at = f"{RULES}/entry[@name='{name}']"
                await self.api.config("set", at, element=self.todo[way])
                await self.top(name)

    async def top(self, name):
        rows = await self.api.entries("get", RULES, "rules")
        if rows and named(rows[0]) != name:
            await self.api.config("move", f"{RULES}/entry[@name='{name}']", where="top")

    async def holds(self):
        """Read back before the commit."""
        feeds = await self.api.entries("get", LISTS, "external-list")
        rules = await self.api.entries("get", RULES, "rules")
        feed, good = find(feeds, NAME), True
        mine = [way for way in RULE if way in self.todo]
        if self.task.get("remove"):
            good = not any(find(rules, RULE[w]) for w in mine)
            good = good and not ("list" in self.todo and feed)
        else:
            if "list" in self.todo:
                at = feed.get("type", "ip", "url", limit=1000) if feed else None
                good = at == self.task["resource"]
            for way in mine:
                row = find(rules[: len(mine)], RULE[way])
                good = good and row is not None and like(row, way)
        if not good:
            raise Problem("The firewall did not keep the change.")

    async def commit(self):
        answer = await self.api.ask(
            "Commit",
            type="commit",
            cmd=f"<commit><description>Stratum Flare{' removed' if self.task.get('remove') else ''}</description></commit>",
        )
        self.job = answer.whole("result", "job", low=1, high=2**31)
        if self.job is None:
            raise Problem("The firewall did not start the commit.")

    async def back(self):
        """Set the parts with Stratum's names to what the running configuration has."""
        feeds, rules = await self.running()
        now = await self.api.entries("get", RULES, "rules")
        old = find(feeds, NAME)
        if old:  # before the rules that use it
            await self.api.config("edit", FEED, element=dump(old))
        for name in RULE.values():
            was, at = find(rules, name), f"{RULES}/entry[@name='{name}']"
            if was is None:
                if find(now, name):
                    await self.api.config("delete", at, missing=True)
                continue
            await self.api.config("edit", at, element=dump(was))
            above = rules.index(was)
            where = (
                {"where": "after", "dst": named(rules[above - 1])}
                if above
                else {"where": "top"}
            )
            rows = await self.api.entries("get", RULES, "rules")
            place = [named(r) for r in rows].index(name)
            if (named(rows[place - 1]) if place else None) != where.get("dst"):
                await self.api.config("move", at, **where)
        if old is None:
            await self.api.config("delete", FEED, missing=True)
            # The first list also made the table. Left empty, it could count as a change.
            if (
                not feeds
                and await self.api.config("show", LISTS, missing=True) is None
                and not await self.api.entries("get", LISTS, "external-list")
            ):
                await self.api.config("delete", LISTS, missing=True)


async def _undo(gate, problem):
    """Leaves nothing behind, or says what is there. Always raises."""
    if gate.job is not None:
        raise Problem(problem)
    clean = True
    try:
        async with asyncio.timeout(BACK):
            try:
                if gate.wrote:
                    await gate.back()
            finally:
                await gate.unlock()
    except Exception:  # noqa: BLE001 - said below
        clean = False
    if not clean:
        problem += (
            " Stratum could not take all of its changes back. Nothing was committed. Look "
            f"at the pending changes and locks on the firewall, and for {NAME}."
        )
    elif gate.wrote:
        problem += " Stratum took its changes back, and nothing was committed."
    raise Problem(problem)


async def _apply(gate):
    problem = ""
    try:
        async with asyncio.timeout(FORWARD):
            await gate.plan()
            if setup.digest(gate.lines) != gate.task["approve"]:
                raise Problem(
                    "The firewall was changed since you checked it. Check it again."
                )
            if not gate.todo:
                return
            await gate.lock()
            await gate.alone()
            await gate.write()
            await gate.holds()
            await gate.commit()
    except Problem as exc:
        problem = str(exc)
    except (TimeoutError, httpx.HTTPError):
        problem = "The firewall stopped answering during the change."
    except drivers.Denied:
        problem = "The firewall stopped accepting the API key during the change."
    except Exception:  # noqa: BLE001 - what was written is taken back whatever happened
        problem = "The firewall gave an answer Stratum cannot read."
    if problem:
        await _undo(gate, problem)
    with contextlib.suppress(Exception):  # the firewall also drops it after the commit
        async with asyncio.timeout(BACK):
            await gate.unlock()


async def _watch(gate):
    """Whether the commit is done. Raises Problem when it failed."""
    cmd = f"<show><jobs><id>{int(gate.task['job'])}</id></jobs></show>"
    end = asyncio.get_running_loop().time() + WATCH
    while True:
        try:
            job = (await gate.api.op(cmd)).one("job")
        except httpx.HTTPError:  # its web server can restart during a commit
            job = None
        if job is not None and job.get("status") == "FIN":
            break
        if asyncio.get_running_loop().time() > end:
            return False
        await asyncio.sleep(gate.task.get("pause", 4))
    if job.get("result") == "OK":
        return True
    try:
        async with asyncio.timeout(BACK):
            await gate.back()
        kept = "Stratum took its changes back"
    except Exception:  # noqa: BLE001 - said in the answer
        kept = "Stratum could not take all of its changes back"
    raise Problem(
        f"The firewall refused the commit, so nothing changed. {kept}. Job "
        f"{int(gate.task['job'])} under Tasks on the firewall says why."
    )


async def run(address, account, task, transport=None):
    """The shape of a connection test, and never raises. The answer to "apply" has the
    number of the commit in "job", and the one to "watch" has "job" while it runs."""
    empty = dict.fromkeys(("model", "serial", "release", "hostname"))

    def failed(reason, **more):
        return {**empty, "status": "error", "reason": reason[:500], **more}

    key, port, pin = drivers.api_login(*account)
    if not key or not drivers.permitted(address):
        return failed("This address is outside the permitted management networks.")
    try:
        async with Api(address, key, port, pin, transport) as api:
            gate = Gate(api, task)
            if task["op"] == "paloalto-watch":
                done = await _watch(gate)
                gate.job = None if done else int(task["job"])
                text = (
                    "The firewall committed the changes."
                    if done
                    else "The firewall is committing."
                )
                gate.lines = [line("commit", "done" if done else "change", text)]
            elif task["op"] == "paloalto-apply":
                await _apply(gate)
            else:
                async with asyncio.timeout(READING):
                    await gate.plan()
    except Problem as exc:
        return failed(str(exc))
    except drivers.Denied:
        return failed("The firewall refuses the API key. It is wrong or expired.")
    except TimeoutError:
        return failed("The firewall took too long to answer.")
    except (httpx.RequestError, drivers.PinMismatch) as exc:
        problem = await drivers.api_problem(exc, address, port)
        if problem["fingerprint"]:
            return failed(
                "The firewall's certificate changed. Compare it on the firewall's page."
                if problem["state"] == "changed"
                else "The firewall's certificate is not trusted yet, so the API key was "
                "not sent. Trust it on the firewall's page.",
                fingerprint=problem["fingerprint"],
            )
        return failed(
            f"Nothing answers with HTTPS at {address}, port {port}. The firewall must "
            "allow HTTPS from the address Stratum connects from."
        )
    except Exception:  # noqa: BLE001 - a fixed sentence, no device replies
        return failed("The firewall gave an answer Stratum cannot read.")
    return {**empty, "status": "online", "setup": gate.lines, "job": gate.job}
