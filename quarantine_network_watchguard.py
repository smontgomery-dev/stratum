"""The quarantine network on a WatchGuard Firebox, over its command line on SSH port 4118
(quarantine_network.py asks for it). As the account Stratum made for itself on the Firebox
(watchguard_setup.py), or as an administrator whose sign-in is used for the job and not
stored. Only after the SSH key of the Firebox was confirmed.

It adds, every name beginning with stratum-quarantine:

  vlan stratum-quarantine-vlan   in the Custom zone, which no policy of the Firebox's own
                                 names, with an address and a DHCP server
  rule stratum-quarantine-rdp, -ssh, -vnc, -ping     from the chosen networks to the VLAN
  rule stratum-quarantine-dns, -private, -internet   from the VLAN out
  rule stratum-quarantine-block, -block-in           everything else, denied and logged

What is different from a FortiGate, and the review says it:

  A Firebox carries VLANs only on an interface of the type VLAN. Making an interface that
  has an address into one takes its network away, so Stratum never does that: it adds the
  VLAN to an interface that is of that type already, and says how to make a free port one.

  The reference does not say what the "show" commands print. So Stratum only searches
  their answers for words, and asks the administrator for the number of the interface
  (TYPED). When it cannot see the word VLAN in the answer about that interface, it stops.

Source, read 2027-01-01: Fireware CLI Reference v12.12, Configuration Command Mode: vlan
(vlan-id, dhcpserver, intra-vlan-inspection), Policy Command Mode: rule (policy-type, from,
to, firewall, logging), apply. None of this has been tried on a real Firebox.
"""

import asyncio
import re

import fortigate_setup as setup
import quarantine_network_side as side
import site_vpn_side as vpn
import watchguard_setup as wg
from fortigate_setup import Problem, line
from quarantine_network_side import NAME, VLAN

TYPED = True  # the interface comes from the administrator, as a number
PORT = wg.PORT
READING, FORWARD, BACK = 30, 54, 20
TITLE = "Firebox"
WEB = "Fireware Web UI, Network › Interfaces"
PORTS = 32  # interface numbers that are offered
# The policy templates of Fireware that are used, by the name of the rule.
TEMPLATES = {"rdp": "RDP", "ssh": "SSH", "vnc": "VNC", "ping": "Ping"}
RULES = (*TEMPLATES, "dns", "private", "internet", "block", "block-in")


def number(task):
    """The interface number that was entered, or a Problem."""
    if not re.fullmatch(r"\d{1,2}", str(task["link"])) or int(task["link"]) >= PORTS:
        raise Problem("Enter the number of the Firebox interface that leads to your switches, such as 3.")  # fmt: skip
    return int(task["link"])


def fit(shown):
    """Why an interface cannot carry the VLAN, from what the Firebox says about it."""
    kind = wg.fact(shown, "(?:interface[ -])?type", "zone", "security[ -]zone") or ""
    if "vlan" in kind.lower() or re.search(r"(?im)^\s*vlan\b", shown):
        return ""
    return (
        "Stratum cannot see that this interface is of the type VLAN, and only such an "
        f"interface carries VLANs on a Firebox. In {WEB}, set a free port to the type "
        "VLAN and connect it to a switch. Do not change a port that has an address: its "
        "network would stop."
    )


async def shown(sh, what):
    """What a show command prints, or "" when the Firebox calls it an error: it does that
    for a name it does not have."""
    try:
        return await sh.run("show " + what)
    except wg.Refused:
        return ""


async def own(sh):
    """[(mode, the command that removes it)] for everything with Stratum's names."""
    rules = await shown(sh, "rule")
    out = [("policy", f"no rule {NAME}-{x}") for x in RULES if wg.has(rules, f"{NAME}-{x}")]  # fmt: skip
    if wg.has(await shown(sh, "vlan"), VLAN):
        out.append(("config", f"no vlan {VLAN}"))  # last: the policies name it
    return out


async def facts(sh, task=None):
    """What the Firebox has. The interfaces are numbers to choose from; the one that was
    chosen is looked at."""
    present = bool(await own(sh))
    dns = [x for x in wg.ADDRESS.findall(await shown(sh, "ip dns")) if not x.startswith(("0.", "127.", "255."))]  # fmt: skip
    links = [{"name": str(n), "network": "", "wan": False, "fit": "", "tagged": False, "vlan": None} for n in range(PORTS)]  # fmt: skip
    if task and task.get("link") is not None:
        n = number(task)
        links[n]["fit"] = fit(await shown(sh, f"interface {n}"))
    return {
        "links": links,
        "routes": [],
        "ways": [],
        "vlans": [],
        "dns": dns[:2],
        "present": present,
        "vlan": None,
        "subnet": None,
        "link": None,
        "typed": True,
    }


def lines(found, task):
    number(task)
    more = [("vlan", "skip", "A Firebox does not show Stratum its other VLANs and networks. Stratum chose a VLAN and a network that nothing it knows at this site uses; the Firebox refuses them if it has them already.")]  # fmt: skip
    return side.said(found, task, TITLE, more)


def sources(task):
    return " ".join(f"network-ip {n}" for n in task["access"])


def commands(found, task):
    """[(mode, command, what it is for, how it is taken back)] in the order they are sent."""
    t = task
    first, last = side.pool(t)
    dns = side.servers(found, t)
    mask = side.net(t["subnet"]).prefixlen
    served = f"dhcpserver start-addr {first} {last} {side.HOURS}" + (" dns-server " + " ".join(map(str, dns)) if dns else "")  # fmt: skip
    out = [
        ("config", f"vlan {VLAN}", "the VLAN", f"no vlan {VLAN}"),
        ("vlan", f"vlan-id {t['vlan']} security-zone custom {side.gateway(t)}/{mask} member {number(t)} tagged", "the VLAN", None),
        ("vlan", served, "its DHCP server", None),
        # Two clients that sit on ports of the Firebox itself do not reach each other.
        ("vlan", "intra-vlan-inspection enable", "the VLAN", None),
        ("vlan", "exit", "the VLAN", None),
    ]  # fmt: skip
    rules = [(name, f"policy-type {kind} from {sources(t)} to alias {VLAN}", "allowed") for name, kind in TEMPLATES.items()]  # fmt: skip
    if dns:
        rules.append(("dns", f"policy-type DNS from alias {VLAN} to " + " ".join(f"host-ip {ip}" for ip in dns), "allowed"))  # fmt: skip
    rules.append(("private", f"policy-type Any from alias {VLAN} to " + " ".join(f"network-ip {n}" for n in side.PRIVATE), "denied"))  # fmt: skip
    rules.append(("internet", f"policy-type Any from alias {VLAN} to alias Any-External", "allowed"))  # fmt: skip
    rules.append(("block", f"policy-type Any from alias {VLAN} to alias Any", "denied"))
    rules.append(("block-in", f"policy-type Any from alias Any to alias {VLAN}", "denied"))  # fmt: skip
    for name, kind, action in rules:
        what = f"the policy {NAME}-{name}"
        out += [
            ("policy", f"rule {NAME}-{name}", what, f"no rule {NAME}-{name}"),
            ("rule", kind, what, None),
            ("rule", f"firewall {action}", what, None),
            ("rule", "logging log-message enable", what, None),
            ("rule", "apply", what, None),
            ("rule", "exit", what, None),
        ]
    return out


async def enter(sh, mode):
    """To configuration mode, or to its policy mode."""
    if mode == "policy" and "policy" in sh.mode:
        return
    await sh.main()
    await sh.configure()
    if mode == "policy":
        await sh.run("policy")
        if "policy" not in sh.mode:
            raise wg.Refused("The Firebox did not open its policy mode.")


async def take_back(sh):
    """Remove everything with Stratum's names, the policies first. What is left, in words."""
    left = []
    for mode, command in await own(sh):
        try:
            await enter(sh, mode)
            await sh.run(command, "the way back")
            if mode == "policy":
                await sh.run("apply", "the way back")
        except (wg.Refused, Problem):
            left.append(command.removeprefix("no ").replace("rule ", "the policy ").replace("vlan ", "the VLAN "))  # fmt: skip
    await sh.main()
    return left


async def remove(sh):
    """Take away everything with Stratum's names that the Firebox has."""
    gone = len(await own(sh))
    left = await take_back(sh)
    if left:
        raise wg.Refused(f"The Firebox did not remove {', '.join(left)}. Something else may use it. Remove it in Fireware Web UI, then try again.")  # fmt: skip
    return gone


async def missing(sh, task):
    out = []
    if not wg.has(await shown(sh, "vlan"), VLAN):
        return [f"The VLAN {VLAN} is gone."]
    rules = await shown(sh, "rule")
    # "dns" is only there when the Firebox names DNS servers.
    wanted = [x for x in RULES if x != "dns"]
    for name in wanted:
        if not wg.has(rules, f"{NAME}-{name}"):
            out.append(f"The policy {NAME}-{name} is gone.")
    return out


async def work(where, port, task):
    op = task["op"]
    if not task.get("sign"):
        raise Problem("Sign in as an administrator of the Firebox.")

    def open_():
        return wg.session(where, port, task.get("pin"), *task["sign"])

    if op == "qnet-read":
        async with asyncio.timeout(READING), open_() as sh:
            return {"setup": [], "qnet": await facts(sh, task)}
    if op == "qnet-state":
        async with asyncio.timeout(READING), open_() as sh:
            found = await missing(sh, task)
        return {"setup": [line("vlan", "fail", x) for x in found[:8]] or [line("vlan", "ready", "Everything is in place.")]}  # fmt: skip
    if op == "qnet-remove":
        async with asyncio.timeout(FORWARD), open_() as sh:
            gone = await remove(sh)
        text = f"Removed {VLAN} with its DHCP server and policies." if gone else "Nothing of the quarantine network is on the Firebox."  # fmt: skip
        return {"setup": [line("vlan", "done", text)]}
    wrote = False
    try:
        async with asyncio.timeout(FORWARD), open_() as sh:
            found = await facts(sh, task)
            said = lines(found, task)
            if setup.digest(said) != task["approve"]:
                raise Problem("The Firebox was changed since you checked it. Check it again.")  # fmt: skip
            for mode, command, what, _ in commands(found, task):
                if mode in ("config", "policy"):
                    await enter(sh, mode)
                wrote = (
                    True  # noted first: a command without an answer may have been done
                )
                await sh.run(command, what)
            await sh.main()
            gone = await missing(sh, task)
            if gone:
                raise Problem("The Firebox did not keep all of the quarantine network: " + gone[0])  # fmt: skip
        return {"setup": side.done(said)}
    except wg.HostKey:
        raise
    except Problem as exc:
        problem = str(exc)
    except (OSError, TimeoutError, wg.asyncssh.Error):
        problem = "The Firebox stopped answering during the change."
    if not wrote:
        raise Problem(problem)
    try:
        async with asyncio.timeout(BACK), open_() as sh:
            left = await take_back(sh)
        more = f" Stratum could not remove {', '.join(left)}. Take it back on the page, or remove it in Fireware Web UI." if left else " Stratum took its changes back."  # fmt: skip
    except Exception:  # noqa: BLE001 - said below
        left, more = ["?"], " Stratum could not look at what is left. Take it back on the page when the Firebox answers again."  # fmt: skip
    failed = Problem(problem + more)
    failed.left = bool(left)  # type: ignore[attr-defined]
    raise failed


async def run(where, account, task, transport=None):
    port = task.get("port") or PORT
    shaped = {**task, "op": {"qnet-apply": "vpn-apply", "qnet-remove": "vpn-remove"}.get(task["op"], "vpn-read")}  # fmt: skip
    return await vpn.answer(TITLE, where, port, shaped, work(where, port, task))
