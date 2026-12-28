"""Ban a client's IP addresses on a FortiGate, or lift the ban (quarantine.py).

FortiOS keeps a list of banned source addresses for each VDOM, the one its own Quarantine
monitor shows. A banned address cannot send anything through a firewall policy, and its open
sessions end. Traffic to the FortiGate itself, and between devices that reach each other
without it, goes on.

- GET  monitor/user/banned              the list
- POST monitor/user/banned/add_users    {"ip_addresses": [...], "expiry": 0} (0: no end)
- POST monitor/user/banned/clear_users  {"ip_addresses": [...]}

(Fortinet's own Ansible collection, fortios_monitor; access group authgrp, "User &
Authentication" in an administrator profile; checked 2026-12-28.) The call that clears the
whole list is not used. The list is in memory: a restart empties it unless
"banned-ip-persistency" is on, so quarantine.py runs the same job again and again, and a ban
that is gone is set again.

FortiOS notes no owner on a ban. Stratum remembers which address it banned in which VDOM
("held") and lifts only those. An address that was banned already is somebody else's.
"""

import asyncio
import ipaddress
import re

import drivers

LIST = "monitor/user/banned"
WAITS = (0, 1, 2)  # seconds before each look at what became of a change
MOST = 8  # addresses of one client
VDOM = re.compile(r"[^\x00-\x1f\x7f]{1,31}")


def address(value):
    """An IPv4 address a client can have, in its usual spelling, or None."""
    try:
        ip = ipaddress.IPv4Address(str(value or "").strip())
    except ValueError:
        return None
    bad = ip.is_unspecified or ip.is_loopback or ip.is_multicast or ip.is_link_local
    return None if bad or ip == ipaddress.IPv4Address("255.255.255.255") else str(ip)


def clean(settings):
    """What a job reports, checked: {"held": {address: VDOM}, "again": bool} or None."""
    held = settings.get("held") if isinstance(settings, dict) else None
    if not isinstance(held, dict) or len(held) > 2 * MOST:
        return None
    if not all(
        address(ip) == ip and isinstance(v, str) and VDOM.fullmatch(v)
        for ip, v in held.items()
    ):
        return None
    return {"held": held, "again": settings.get("again") is True}


class _Bans:
    def __init__(self, api):
        self.api = api
        self.lists: dict[str, set] = {}
        self.arp: dict[tuple, set] = {}
        self.sent = False

    async def load(self):
        replies = await self.api.replies(LIST)
        if replies is None:
            raise drivers.PortProblem("refused" if self.api.denied else "unreadable")
        self.lists = {}
        for part in replies:
            rows = part.get("results")
            if not isinstance(rows, list):
                raise drivers.PortProblem("unreadable")
            # The name of the address field is not documented, so every value counts.
            self.lists[str(part.get("vdom") or "root")] = {
                ip
                for row in rows
                if isinstance(row, dict)
                for v in row.values()
                if isinstance(v, str) and (ip := address(v))
            }
        if not self.lists:
            raise drivers.PortProblem("unreadable")

    async def neighbors(self):
        """Which MAC addresses the FortiGate itself sees at an address, per VDOM."""
        for row in await self.api.rows("monitor/network/arp") or []:
            ip, mac = address(row.get("ip")), str(row.get("mac") or "").lower()
            if ip and drivers.CLIENT_MAC.fullmatch(mac) and mac != "00:00:00:00:00:00":
                self.arp.setdefault((row.get("_vdom") or "root", ip), set()).add(mac)

    async def vdom(self, ip, mac):
        """The VDOM an address is behind, or None. The same address can exist in two, so
        a guess could cut off somebody else."""
        if len(self.lists) == 1:
            return next(iter(self.lists))
        seen = [v for v in self.lists if mac in self.arp.get((v, ip), ())]
        if len(seen) == 1:
            return seen[0]
        best: dict[tuple, set] = {}
        for row in await self.api.rows("monitor/router/ipv4") or []:
            try:
                net = ipaddress.IPv4Network(str(row.get("ip_mask")), strict=False)
            except ValueError:
                continue
            if net.prefixlen and ipaddress.IPv4Address(ip) in net:
                direct = row.get("type") in ("connect", "connected")
                key = (direct, net.prefixlen)
                best.setdefault(key, set()).add(row.get("_vdom") or "root")
        found = best[max(best)] & set(self.lists) if best else set()
        return next(iter(found)) if len(found) == 1 else None

    async def send(self, what, pairs, **body):
        for vdom in sorted({v for _, v in pairs}):
            ips = sorted(ip for ip, v in pairs if v == vdom)
            self.sent = True
            r = await self.api.send(
                "POST", f"{LIST}/{what}", vdom, {"ip_addresses": ips, **body}
            )
            drivers._http_port_problem(r)

    async def settle(self, there, gone):
        """Read the list back. FortiOS can take a moment."""
        for wait in WAITS:
            await asyncio.sleep(wait)
            await self.load()
            if all(ip in self.lists.get(v, ()) for ip, v in there) and not any(
                ip in self.lists.get(v, ()) for ip, v in gone
            ):
                return True
        return False


async def _hold(bans, mac, ips, held, adopt):
    """Ban these addresses, and lift Stratum's bans on others. (code, held, again)

    adopt: an earlier request was not confirmed, so a ban that is there is Stratum's."""
    await bans.neighbors()
    keep, add, lift = {}, {}, {}
    taken = foreign = unknown = False
    for ip, vdom in held.items():
        if ip not in ips and ip in bans.lists.get(vdom, ()):
            lift[ip] = vdom
    for ip in ips:
        vdom = held.get(ip)
        if vdom not in bans.lists:
            vdom = await bans.vdom(ip, mac)
        if not vdom:
            unknown = True
            continue
        banned, seen = ip in bans.lists[vdom], bans.arp.get((vdom, ip))
        if seen and mac not in seen:
            # Another device has this address now. It did nothing.
            taken = True
            if banned and ip in held:
                lift[ip] = vdom
        elif not banned:
            add[ip] = vdom
        elif ip in held or adopt:
            keep[ip] = vdom
        else:
            foreign = True
    now = {**keep, **add}
    again = any(ip in held for ip in add)
    if not now:
        code = "address_taken" if taken else "already_blocked" if foreign else "vdom_unknown" if unknown else "unreadable"  # fmt: skip
    else:
        code = "applied" if add or lift else "unchanged"
    if add:
        await bans.send("add_users", add.items(), expiry=0)
    if lift:
        await bans.send("clear_users", lift.items())
    if (add or lift) and not await bans.settle(add.items(), lift.items()):
        # What is on the list is what Stratum has to lift later.
        left = {**now, **lift}
        now = {ip: v for ip, v in left.items() if ip in bans.lists.get(v, ())}
        return "partial" if now else "rejected", now, again
    return code, now, again


async def _lift(bans, mac, ips, held, _):
    left = dict(held)
    if not left:  # Nobody saw where the ban went.
        await bans.neighbors()
        for ip in ips:
            vdom = await bans.vdom(ip, mac)
            if not vdom:
                return "vdom_unknown", {}, False
            left[ip] = vdom
    if any(v not in bans.lists for v in left.values()):
        return "unreadable", held, False
    there = {ip: v for ip, v in left.items() if ip in bans.lists[v]}
    if not there:
        return "unchanged", {}, False
    await bans.send("clear_users", there.items())
    done = await bans.settle((), there.items())
    return ("applied", {}, False) if done else ("rejected", there, False)


async def run_job(platform, address_, account, job, transport=None):
    """job: {"kind": "ban", "mac", "ips", "held", "blocked", "adopt"}. Returns the shape of
    drivers.port_job with clean()'s value under "settings", and never raises."""
    mac, ips, wanted = job.get("mac"), job.get("ips"), job.get("blocked")
    held = clean({"held": job.get("held")})
    if (
        platform != "fortigate"
        or not isinstance(mac, str)
        or not drivers.CLIENT_MAC.fullmatch(mac)
        or type(wanted) is not bool
        or held is None
        or not isinstance(ips, list)
        or len(ips) > MOST
        or any(address(ip) != ip for ip in ips)
        or (wanted and not (ips or held["held"]))
    ):
        return {"code": "unsupported", "config": None}
    if not drivers.permitted(address_):
        return {"code": "outside", "config": None}
    held, bans = held["held"], None
    try:
        async with (
            asyncio.timeout(drivers.PORT_TIMEOUT),
            drivers.forti_login(address_, account, transport) as api,
        ):
            bans = _Bans(api)
            await bans.load()
            work = _hold if wanted else _lift
            code, held, again = await work(
                bans, mac, ips, held, job.get("adopt") is True
            )
            return {
                "code": code,
                "config": None,
                "settings": {"held": held, "again": again},
            }
    except drivers.PortProblem as exc:
        return {"code": exc.code, "config": None}
    except Exception as exc:  # noqa: BLE001 - outcome codes only, no device replies
        sent = bans is not None and bans.sent
        return {
            "code": "unconfirmed" if sent else drivers._port_failure(exc),
            "config": None,
        }
