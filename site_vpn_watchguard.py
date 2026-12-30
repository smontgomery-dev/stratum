"""One end of a site-to-site VPN on a WatchGuard Firebox, over its command line on SSH port
4118 (site_vpn.py asks for it). With an administrator's sign-in that is used for the job and
not stored, and only after the SSH key of the Firebox was confirmed.

It adds, in policy mode, with the name of the tunnel:

  proposal p2      AES-256 and SHA2-256, one hour
  bovpn-gateway    IKEv2 with the key made by Stratum, and one phase 1 transform
  bovpn-tunnel     one for each pair of networks ("name-1", "name-2", ...), in the
                   BOVPN-Allow policies

Two things are different from the other makes, and the review says both:

  The command line reference has no command that deletes a gateway or a tunnel. It has
  "no enable" for a gateway, which stops the traffic of its tunnels. So taking an end back
  and removing it mean: disabled. The leftover is deleted in Fireware Web UI.

  The reference does not say what the "show" commands print, so Stratum does not read the
  interfaces and routes of a Firebox. The administrator names the external interface and
  its address and types the networks (TYPED).

Source, read 2026-12-29: Fireware CLI Reference v12.12, Policy Command Mode: bovpn-gateway,
bovpn-tunnel, proposal, apply, and their examples. The reference spells some keywords in
several ways; the commands here follow the example of bovpn-gateway. None of this has been
tried on a real Firebox.
"""

import asyncio
import re

import fortigate_setup as setup
import site_vpn_side as side
import watchguard_setup as wg
from fortigate_setup import Problem, line

ROUTED = False  # a tunnel route for each pair of networks
SIGN = True
TYPED = True  # the interface and the networks come from the administrator
PORT = wg.PORT
LINK = "External"  # the name Fireware gives the first external interface
READING, FORWARD, BACK = 30, 54, 20
WEB = "Fireware Web UI, VPN › Branch Office VPN"
TITLE = "Firebox"


def facts():
    """What site_vpn.py offers to choose from: one interface, to be named."""
    link = {"name": LINK, "address": "", "network": "", "wan": True, "main": True, "moves": False, "group": LINK}  # fmt: skip
    return {"links": [link], "routes": [], "tunnels": [], "place": None}


def lines(found, task):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,40}", task["link"]):
        raise Problem("Enter the name of the external interface as the Firebox shows it, such as External.")  # fmt: skip
    name, pairs = task["name"], len(task["pairs"])
    here, there = ", ".join(task["local"]), ", ".join(task["remote"])
    return [
        line("tunnel", "change", f"Add the branch office VPN gateway {name} on {task['link']} ({task['public']}) to {task['peer']}: IKEv2, {side.crypto(task, "SHA2")}, group {task['dh']}, with a key made by Stratum, and {pairs} tunnel{'s' if pairs > 1 else ''} {name}-1{f' to {name}-{pairs}' if pairs > 1 else ''}, one for each pair of networks."),
        line("policy", "change", f"Add the tunnels to the BOVPN-Allow policies of the Firebox, which allow all traffic between {here} and {there}, both ways."),
        line("limit", "skip", f"The command line of a Firebox cannot delete a gateway or a tunnel. To take this back or remove it, Stratum disables the gateway {name}, which stops its traffic. Delete what is left in {WEB}."),
    ]  # fmt: skip


def commands(task):
    """(command, what it is for) in the order they are sent, from policy mode."""
    t, name = task, task["name"]
    out = [
        (f"proposal p2 {name} esp transform {side.life(t)[1] * 60} 0 aes{side.suite(t)[0]} SHA2-{side.suite(t)[1]}", "the proposal"),
        (f"bovpn-gateway {name}", "the gateway"),
        (f"credential-method pre-shared {t['key']} local-gateway {t['public']} {t['link']} remote-gateway {t['peer']} {t['peer']}", "the gateway"),
        ("version IKEv2", "the gateway"),
        (f"phase1 transform SHA2-{side.suite(t)[1]} AES {side.life(t)[0]} encryp-key-length {side.suite(t)[0] // 8} unit hour Diffie-Hellman-Group{t['dh']}", "the gateway"),
        ("apply", "the gateway"),
        # The transform a new gateway comes with, as in the example of the reference.
        ("no phase1 transform 1", "the gateway"),
        ("apply", "the gateway"),
        ("exit", "the gateway"),
    ]  # fmt: skip
    for n, (here, there) in enumerate(t["pairs"], 1):
        out += [
            (f"bovpn-tunnel {name}-{n}", "the tunnel"),
            (f"gateway {name} subnet {here} subnet {there}", "the tunnel"),
            (f"phase2 proposals {name} replace yes", "the tunnel"),
            (f"phase2 pfs enable dh-group{t['dh']}", "the tunnel"),
            ("add-to-policy enable", "the tunnel"),
            ("apply", "the tunnel"),
            ("exit", "the tunnel"),
        ]
    return out


async def policy(sh):
    await sh.configure()
    await sh.run("policy")
    if "policy" not in sh.mode:
        raise wg.Refused("The Firebox did not open its policy mode.")


async def there(sh, name):
    """Whether the Firebox has a gateway of this name. An error counts as no."""
    try:
        return wg.has(await sh.run(f"show bovpn-gateway {name}"), name)
    except wg.Refused:
        return False


async def disable(sh, name):
    """True when a gateway of this name was there and is disabled now."""
    if not await there(sh, name):
        return False
    await policy(sh)
    await sh.run(f"bovpn-gateway {name}", "the gateway")
    await sh.run("no enable", "the gateway")
    await sh.run("apply", "the gateway")
    return True


async def work(where, port, task):
    op, name = task["op"], task.get("name", "")
    if not task.get("sign"):
        raise Problem("Sign in as an administrator of the Firebox.")

    def open_():
        return wg.session(where, port, task.get("pin"), *task["sign"])

    if op == "vpn-read":
        async with asyncio.timeout(READING), open_():
            return {"setup": [], "vpn": facts()}
    if op == "vpn-state":
        async with asyncio.timeout(READING), open_() as sh:
            # What "show vpn-status" prints is not documented. The list reads it over SNMP.
            return {"setup": [line("tunnel", "ready", "unknown" if await there(sh, name) else "gone")]}  # fmt: skip
    if op == "vpn-remove":
        async with asyncio.timeout(FORWARD), open_() as sh:
            gone = await disable(sh, name)
        text = f"Disabled the gateway {name}, so nothing goes through its tunnels. Delete the gateway and the tunnels {name}-… in {WEB}." if gone else "Nothing of this tunnel is on the Firebox."  # fmt: skip
        return {"setup": [line("tunnel", "done", text)]}
    if op != "vpn-apply":
        raise Problem("This Firebox has no commit to follow.")
    said, wrote = lines(facts(), task), False
    if setup.digest(said) != task["approve"]:
        raise Problem("The Firebox was changed since you checked it. Check it again.")
    try:
        async with asyncio.timeout(FORWARD), open_() as sh:
            if await there(sh, name):
                raise Problem(f"This Firebox already has a gateway {name}. Delete it in {WEB}.")  # fmt: skip
            await policy(sh)
            for command, what in commands(task):
                wrote = True
                await sh.run(command, what)
        return {"setup": [{**x, "state": "done"} if x["state"] == "change" else x for x in said], "vpn": facts(), "job": None}  # fmt: skip
    except wg.HostKey:
        raise
    except Problem as exc:
        problem = str(exc)
    except (OSError, TimeoutError, wg.asyncssh.Error):
        problem = "The Firebox stopped answering during the change."
    if not wrote:
        raise Problem(problem)
    left = True
    try:
        async with asyncio.timeout(BACK), open_() as sh:
            left = await disable(sh, name)
            more = f" Stratum disabled the gateway {name}. Delete what is left of it in {WEB}." if left else " Nothing of it is on the Firebox."  # fmt: skip
    except Exception:  # noqa: BLE001 - said below
        more = f" Stratum could not look at what is left. Look for {name} in {WEB}."
    failed = Problem(problem + more)
    # A disabled leftover is said, and needs no second try from Stratum.
    failed.left = "could not look" in more  # type: ignore[attr-defined]
    raise failed


async def run(where, account, task, transport=None):
    port = task.get("port") or PORT
    return await side.answer(TITLE, where, port, task, work(where, port, task))
