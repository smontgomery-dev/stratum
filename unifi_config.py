"""Change UniFi switch ports, networks and Wi-Fi through the UniFi controller.

A UniFi device takes its configuration from its controller. What somebody types on the
device over SSH is overwritten the next time the controller provisions it and is gone
after a restart, so Stratum never configures a UniFi device over SSH. Every change here
is one HTTPS request to the controller, read back from the controller afterwards.

Two APIs are involved:

- Ubiquiti's published Network API (``/integration/v1``) restarts a device and
  power-cycles a port. No version of it, up to 11.2.51, can set up a switch port.
- The controller's own API (``/api/s/{site}/…``), which UniFi Network itself uses, holds
  the port settings (``rest/device`` "port_overrides"), networks (``rest/networkconf``)
  and Wi-Fi networks (``rest/wlanconf``). Ubiquiti does not document it. What it does is
  checked against a UniFi Network Application 10.6.111 in a lab, and everything written
  is read back, because it drops a setting it does not know without an error.

One ``Site`` serves the three ways in: an API key at a console, an API key through
Ubiquiti's cloud or at a hosted controller, and a user name at a hosted controller.
All of it runs on the server. A console on the network of a site is reached over the relay
of that site's connector (site_relay.py), which never sees the key or the password.

Answers of this API can hold secrets (passphrases, device keys), so no answer and no
error text ever leaves this module: only normalized settings and outcome codes do.
"""

import asyncio
import base64
import contextlib
import json
import re
import time

import httpx

import drivers
from drivers import PortProblem, UniFi, UniFiHosted, UniFiTarget

SETTINGS = "(UniFi)"  # The port_jobs.port of a console's networks and Wi-Fi.
PLATFORM = "unifi-device"
TOPICS = ("networks", "wifi")
IDENT = re.compile(r"[A-Za-z0-9_-]{1,64}")
# Seconds to wait for the switch to report to its controller again after a change to a
# link, and how much later than the change that report has to be. A switch reports about
# every ten seconds. The controller itself only calls it offline after three minutes.
SEEN_WAIT = 45
SEEN_AFTER = 12
SEEN_POLL = 4
# Networks a switch port can carry. The others are WANs, VPNs and the like.
LANS = ("corporate", "guest", "vlan-only")
SECURITY = ("open", "wpa2", "wpa2wpa3", "wpa3")
SSID_KEY = re.compile(r"[\x20-\x7e]{8,63}")
ROWS = 1000


# ---------------------------------------------------------------- the controller


class Site:
    """One UniFi site of a signed-in controller."""

    def __init__(self, client, base, ref, name, keyed, headers=None):
        self.client, self.base, self.ref, self.name = client, base, ref, name
        self.keyed, self.headers = keyed, headers or {}

    async def call(self, method, path, body=None):
        """The rows of one answer. Raises PortProblem with a known code."""
        r = await self.client.request(
            method,
            f"{self.base}{path}",
            json=body,
            headers=self.headers if method != "GET" else None,
            timeout=20,
        )
        if r.status_code == 429:
            raise PortProblem("limit")
        try:
            found = r.json()
        except ValueError:
            found = None
        said = found.get("meta") if isinstance(found, dict) else None
        said = said.get("msg") if isinstance(said, dict) else None
        if r.status_code in (401, 403):
            # A console that takes the key for its published API only refuses reads too.
            raise PortProblem(
                "key_refused" if self.keyed and method == "GET" else "refused"
            )
        if r.status_code == 404 and self.keyed and method == "GET" and not said:
            raise PortProblem("key_refused")
        if r.status_code in (502, 503, 504):
            raise PortProblem("unreachable")
        rows = found.get("data") if isinstance(found, dict) else found
        if r.status_code >= 400 or said or not isinstance(rows, list):
            if method == "GET":
                raise PortProblem("unreadable")
            raise PortProblem(
                {
                    "api.err.ResourceReferredBy": "in_use",
                    "api.err.VlanUsed": "vlan_exists",
                }.get(said, "rejected")
            )
        return [x for x in rows[:20000] if isinstance(x, dict)]

    async def get(self, path):
        return await self.call("GET", f"/api/s/{self.ref}/{path}")

    async def send(self, method, path, body=None):
        return await self.call(method, f"/api/s/{self.ref}/{path}", body)


def _csrf(client):
    """UniFi OS wants the token inside its session cookie repeated with every write."""
    token = next((c.value for c in client.cookies.jar if c.name == "TOKEN"), "")
    try:
        part = token.split(".")[1]
        held = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
        return {"X-CSRF-Token": str(held["csrfToken"])}
    except (IndexError, ValueError, KeyError, TypeError):
        return {}


def by_name(address, username):
    """Whether this controller is read with a user name and not an API key."""
    return (
        UniFiHosted.applies(address)
        and UniFiHosted.account(username)[0] != UniFiHosted.KEY
    )


@contextlib.asynccontextmanager
async def _session(address, account, transport):
    """A signed-in session of a hosted controller: (client, base, its sites)."""
    import unifi_hosted

    hosted = UniFiHosted(address)
    name, pin = UniFiHosted.account(account[0])
    classic = unifi_hosted.Classic(transport)
    if transport is None:
        await drivers.hosted_reachable(hosted)
    fresh = classic.cache_key(hosted, name, account[1]) not in unifi_hosted.SESSIONS
    for again in (fresh, True):
        async with contextlib.AsyncExitStack() as stack:
            try:
                client, base = await stack.enter_async_context(
                    classic.session(hosted, name, account[1], pin, fresh=again)
                )
            except drivers.UniFiProblem as exc:
                known = "user name" in exc.reason or "account" in exc.reason
                raise PortProblem("refused" if known else "unreachable") from None
            try:
                sites = await classic.rows(client, base + "/api/self/sites")
            except (unifi_hosted.SignedOut, drivers.UniFiProblem):
                if again:
                    raise PortProblem("refused") from None
                continue  # The kept session has ended. Sign in once more.
            found = [s for s in sites if s.get("name") == hosted.site]
            yield client, base, found
            return


@contextlib.asynccontextmanager
async def _keyed(address, account, transport):
    """A console or cloud that takes an API key: (reader, client, its sites)."""
    reader = UniFi(transport)
    async with reader.client(address, account[1], UniFiTarget(account[0])) as client:
        listed = await reader.page(client, "/v1/sites") or []
        for site in listed:
            # Network 9.0 lists no internalReference. Its only site is "default".
            if "internalReference" not in site and len(listed) == 1:
                site["internalReference"] = "default"
        yield reader, client, reader.pick(listed, account[0])


@contextlib.asynccontextmanager
async def sites(address, account, transport=None):
    """The UniFi sites this console entry reads, as Site objects."""
    text = lambda s, *keys: next((UniFi.text(s.get(k), 64) for k in keys if s.get(k)), "")  # fmt: skip
    if by_name(address, account[0]):
        async with _session(address, account, transport) as (client, base, found):
            yield [
                Site(client, base, s["name"], text(s, "desc", "name"), False, _csrf(client))
                for s in found
            ]  # fmt: skip
        return
    async with _keyed(address, account, transport) as (reader, client, found):
        yield [
            Site(client, reader.root(client), s["internalReference"], text(s, "name"), True)
            for s in found
            if IDENT.fullmatch(str(s.get("internalReference") or ""))
        ]  # fmt: skip


@contextlib.asynccontextmanager
async def member_site(address, account, member, transport=None):
    """(Site, MAC address) of one device a console manages."""
    if not IDENT.fullmatch(str(member or "")):
        raise PortProblem("unsupported")
    if by_name(address, account[0]):
        async with sites(address, account, transport) as found:
            for site in found:
                for row in await site.get("stat/device"):
                    if row.get("_id") == member:
                        yield site, str(row.get("mac"))
                        return
            raise PortProblem("gone")
    async with _keyed(address, account, transport) as (reader, client, found):
        for s in found:
            row = await reader.optional(client, f"/v1/sites/{s['id']}/devices/{member}")
            mac = str((row or {}).get("macAddress") or "").lower()
            ref = str(s.get("internalReference") or "")
            if re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", mac) and IDENT.fullmatch(ref):  # fmt: skip
                yield Site(client, reader.root(client), ref, "", True), mac
                return
        raise PortProblem("gone")


# ---------------------------------------------------------------- one switch port


def port_index(name):
    found = re.fullmatch(r"Port ([1-9]\d{0,2})", str(name or ""))
    return int(found[1]) if found else None


def vlan_of(row):
    """The VLAN of a network a port can carry, or None. The first LAN is untagged."""
    if row.get("purpose") not in LANS:
        return None
    if not row.get("vlan_enabled"):
        return 1 if row.get("attr_hidden_id") == "LAN" or row.get("attr_no_delete") else None  # fmt: skip
    value = str(row.get("vlan") or "")
    return int(value) if value.isdecimal() and 1 <= int(value) <= 4094 else None


def settled(config):
    """How UniFi keeps a port: the native VLAN stays out of the list of tagged ones,
    and a port that is off has no VLAN at all."""
    config = dict(config)
    if config.get("enabled") is False:
        config.update(mode="access", access_vlan=1)
    if config.get("mode") == "trunk":
        config["access_vlan"] = 1
        if config.get("allowed_vlans") not in (None, "all"):
            with contextlib.suppress(ValueError):
                tagged = drivers.vlan_members(config["allowed_vlans"])
                config["allowed_vlans"] = drivers.vlan_text(
                    tagged - {config.get("native_vlan")}
                )
    elif config.get("mode") == "access":
        config.update(native_vlan=1, allowed_vlans="all")
    rate = str(config.get("speed"))
    if rate == "auto":
        config["duplex"] = "auto"
    elif rate.isdecimal() and (
        config.get("duplex") == "auto" or int(rate) > 100 and config["duplex"] == "half"
    ):
        config["duplex"] = "full"
    return config


VLANS = ("mode", "access_vlan", "native_vlan", "allowed_vlans")


class Port(drivers._Undo):
    """One port of a UniFi switch, as its controller has it."""

    def __init__(self, site, mac, name):
        self.site, self.mac, self.index = site, mac, port_index(name)
        self.device: dict = {}
        self.nets: list[dict] = []
        self.original = None  # This port's entry before the change, {} for none.
        self.stamp = None  # The switch's last report before the change.

    def follow(self, earlier):
        self.original = getattr(earlier, "original", None)

    async def load(self):
        rows = await self.site.get(f"stat/device/{self.mac}")
        if not rows or not IDENT.fullmatch(str(rows[0].get("_id") or "")):
            raise PortProblem("unreadable")
        self.device = rows[0]
        if self.device.get("type") != "usw":
            raise PortProblem("unsupported")  # A gateway's ports carry its internet.

    def entry(self):
        held = self.device.get("port_overrides")
        return next(
            (p for p in held or [] if isinstance(p, dict) and p.get("port_idx") == self.index),
            {},
        )  # fmt: skip

    def row(self):
        table = self.device.get("port_table")
        return next(
            (p for p in table or [] if isinstance(p, dict) and p.get("port_idx") == self.index),
            None,
        )  # fmt: skip

    async def read(self):
        await self.load()
        self.nets = await self.site.get("rest/networkconf")
        row, entry = self.row(), self.entry()
        if row is None:
            raise PortProblem("unreadable")
        if self.original is None:
            self.original = dict(entry)
        p = {**row, **entry}
        c = drivers.port_defaults(PLATFORM)
        name = str(entry.get("name") or "").strip()
        c["description"] = "" if name == f"Port {self.index}" else name
        poe = p.get("poe_mode")
        c["poe"] = None if row.get("port_poe") is not True else poe if poe in ("auto", "off") else "custom"  # fmt: skip
        if entry.get("autoneg") is False:
            rate = entry.get("speed")
            c["speed"] = str(rate) if rate in drivers.PORT_SPEEDS else "custom"
            c["duplex"] = "half" if entry.get("full_duplex") is False else "full"
        if entry.get("stormctrl_bcast_enabled"):
            rate = entry.get("stormctrl_bcast_rate")
            plain = entry.get("stormctrl_type", "level") == "level"
            c["storm"] = drivers._storm(rate) if plain and type(rate) in (int, float) and rate > 0 else "custom"  # fmt: skip
        self.vlans(c, p)
        # Every member of an aggregate names the port that leads it.
        lead = row.get("aggregated_by")
        if p.get("op_mode") == "aggregate":
            c["channel"] = self.index
        elif type(lead) is int and lead > 0:
            c["channel"] = lead
        return c

    def vlans(self, c, p):
        known = {n.get("_id"): vlan_of(n) for n in self.nets}
        native = p.get("native_networkconf_id")
        if p.get("portconf_id") or p.get("op_mode") not in (None, "switch", "aggregate"):  # fmt: skip
            c["mode"] = "other"  # A port profile sets it, or it mirrors another port.
            c["enabled"] = p.get("enabled") is not False
            return
        if p.get("forward") == "disabled" or p.get("enabled") is False:
            c["enabled"] = False
            return
        # A port nobody set up carries every network, with the first one untagged.
        vlan = known.get(native) if native else 1
        kind = p.get("tagged_vlan_mgmt") or {
            "all": "auto",
            "native": "block_all",
        }.get(p.get("forward"))
        if vlan is None or native == "":
            c["mode"] = "other"
        elif kind == "block_all":
            c["access_vlan"] = vlan
        elif kind == "auto":
            c.update(mode="trunk", native_vlan=vlan, allowed_vlans="all")
        elif kind == "custom":
            out = set(p.get("excluded_networkconf_ids") or ())
            held = {v for i, v in known.items() if v and i not in out} - {vlan}
            c.update(
                mode="trunk", native_vlan=vlan, allowed_vlans=drivers.vlan_text(held)
            )
        else:
            c["mode"] = "other"

    def network(self, vlan):
        found = [n["_id"] for n in self.nets if vlan_of(n) == vlan and n.get("_id")]
        if not found:
            # UniFi would quietly use the default network for one it does not know.
            raise PortProblem("vlan_missing")
        return found[0]

    def uplink(self):
        link = self.device.get("uplink")
        index = link.get("port_idx") if isinstance(link, dict) else None
        return index == self.index or (self.row() or {}).get("is_uplink") is True

    def _guard(self, before, after, changed):
        """What must not be sent although the values are fine."""
        if self.device.get("state") != 1:
            raise PortProblem("offline")
        if not self.uplink():
            return
        widens = (
            before["mode"] == after["mode"] == "trunk"
            and before["native_vlan"] == after["native_vlan"]
            and drivers.vlan_members(before["allowed_vlans"])
            <= drivers.vlan_members(after["allowed_vlans"])
        )
        if "enabled" in changed or (changed & set(VLANS) and not widens):
            raise PortProblem("uplink")

    async def apply(self, before, after):
        changed = set(drivers.port_diff(PLATFORM, before, after))
        self._guard(before, after, changed)
        entry = {**self.entry(), "port_idx": self.index}
        if "description" in changed:
            entry.pop("name", None)
            if after["description"]:
                entry["name"] = after["description"]
        if changed & {*VLANS, "enabled"}:
            self._place(entry, after)
        if "poe" in changed:
            entry["poe_mode"] = after["poe"]
        if changed & {"speed", "duplex"}:
            for k in ("speed", "full_duplex"):
                entry.pop(k, None)
            entry["autoneg"] = after["speed"] == "auto"
            if not entry["autoneg"]:
                entry.update(
                    speed=int(after["speed"]), full_duplex=after["duplex"] != "half"
                )
        if "storm" in changed:
            on = after["storm"] != "off"
            entry["stormctrl_bcast_enabled"] = on
            if on:
                entry["stormctrl_type"] = "level"
                entry["stormctrl_bcast_rate"] = int(after["storm"])
        if changed & {"speed", "duplex", "storm"}:
            entry["setting_preference"] = "manual"
        await self._put(entry)

    def _place(self, entry, after):
        voice = entry.get("voice_networkconf_id")
        entry.pop("excluded_networkconf_ids", None)
        if not after["enabled"]:
            # The only form in which UniFi turns a port off. It drops the port's VLAN.
            entry.update(
                native_networkconf_id="",
                tagged_vlan_mgmt="block_all",
                forward="disabled",
            )
            entry.pop("voice_networkconf_id", None)
            return
        trunk = after["mode"] == "trunk"
        native = self.network(after["native_vlan" if trunk else "access_vlan"])
        entry["native_networkconf_id"] = native
        carried = set()
        if trunk and after["allowed_vlans"] == "all":
            entry.update(tagged_vlan_mgmt="auto", forward="customize")
            carried = {n.get("_id") for n in self.nets}
        elif trunk:
            wanted = drivers.vlan_members(after["allowed_vlans"])
            carried = {self.network(v) for v in wanted}
            entry.update(
                tagged_vlan_mgmt="custom",
                forward="customize",
                excluded_networkconf_ids=sorted(
                    n["_id"]
                    for n in self.nets
                    if n.get("purpose") in LANS
                    and n.get("_id")
                    and n["_id"] not in carried | {native}
                ),
            )
        else:
            entry.update(tagged_vlan_mgmt="block_all", forward="native")
        if voice and voice not in carried:
            raise PortProblem("voice")

    async def _put(self, entry):
        """The controller takes the whole list, so every other port is sent as it is."""
        rest = [
            p
            for p in self.device.get("port_overrides") or []
            if isinstance(p, dict) and p.get("port_idx") != self.index
        ]
        whole = sorted(
            rest + ([entry] if entry else []), key=lambda p: p.get("port_idx") or 0
        )
        await self.site.send(
            "PUT", f"rest/device/{self.device['_id']}", {"port_overrides": whole}
        )

    async def restore(self, before, after):
        await self._put(self.original)

    async def confirm(self):
        """The controller saved the change already."""

    async def seen(self):
        """Whether the switch reports to its controller again after the change."""
        await self.load()
        last = self.device.get("last_seen")
        if type(last) not in (int, float):
            return self.device.get("state") == 1
        if self.stamp is None:
            self.stamp = last
        return self.device.get("state") == 1 and last >= self.stamp + SEEN_AFTER


class Mirrors(Port):
    """The port mirrors of a UniFi switch. The port that gets the copy names the one it
    copies, so a mirror is an entry of that port and has its name."""

    topic = "mirrors"

    def __init__(self, site, mac, job):
        self.before, self.wanted = job.get("before") or {}, job.get("after") or {}
        super().__init__(site, mac, (self.wanted or self.before).get("target"))
        self.state: dict = {}

    async def load(self):
        await super().load()
        held = self.device.get("port_overrides")
        table = [p for p in self.device.get("port_table") or [] if isinstance(p, dict)]
        rows = []
        for p in held or []:
            if not isinstance(p, dict) or p.get("op_mode") != "mirror":
                continue
            source, target = p.get("mirror_port_idx"), p.get("port_idx")
            known = type(source) is int and source > 0
            rows.append(
                {
                    "name": f"Port {target}",
                    "sources": [f"Port {source}"] if known else [],
                    "way": "both",
                    "target": f"Port {target}",
                    "locked": not known,
                }
            )
        self.state = {
            **drivers._plain_state([], [], [], []),
            "mirrors": sorted(rows, key=lambda m: drivers._natural(m["name"])),
            "ports": [
                {
                    "name": f"Port {p['port_idx']}",
                    "mode": "",
                    "channel": None,
                    "enabled": p.get("enable") is not False,
                }
                for p in table
                if type(p.get("port_idx")) is int
            ],
        }

    async def read(self):
        await self.load()
        if self.row() is None:
            raise PortProblem("unreadable")
        if self.original is None:
            self.original = dict(self.entry())
        return drivers.switch_now(self.state, self.topic, self.before, self.wanted)

    async def apply(self, before, after):
        if self.device.get("state") != 1:
            raise PortProblem("offline")
        entry = {**self.entry(), "port_idx": self.index}
        entry.pop("mirror_port_idx", None)
        if not after:
            entry["op_mode"] = "switch"
            return await self._put(entry)
        if self.uplink():
            raise PortProblem("uplink")
        row, table = self.row() or {}, self.state["ports"]
        if entry.get("op_mode") not in (None, "switch", "mirror") or row.get(
            "aggregated_by"
        ):
            raise PortProblem("rejected")  # It is part of an aggregate.
        if after["sources"][0] not in {p["name"] for p in table}:
            raise PortProblem("changed")
        entry.update(op_mode="mirror", mirror_port_idx=port_index(after["sources"][0]))
        await self._put(entry)


@contextlib.asynccontextmanager
async def port_adapter(address, account, name, member, transport=None):
    async with member_site(address, account, member, transport) as (site, mac):
        yield Port(site, mac, name)


def stays(address, account, job, transport=None, alive=None):
    """The check after a change to a link: the site's connector still answers (alive, at a
    connector site) and the switch still reports to its controller."""

    async def check(since):
        if alive is not None and not await alive(since):
            return False
        until = time.monotonic() + SEEN_WAIT
        async with port_adapter(
            address, account, job["port"], job.get("member"), transport
        ) as port:
            while True:
                try:
                    if await port.seen():
                        return True
                except (httpx.TransportError, PortProblem):
                    pass  # The controller may be busy with the change.
                if time.monotonic() >= until:
                    return False
                await asyncio.sleep(SEEN_POLL)

    return check


# ---------------------------------------------------------------- restart and PoE


async def action(address, account, member, kind, port=None, transport=None):
    """Restart a device or power-cycle one PoE port of a controller that is read with a
    user name. With an API key, UniFi.action uses the published Network API."""
    async with member_site(address, account, member, transport) as (site, mac):
        rows = await site.get(f"stat/device/{mac}")
        if not rows or rows[0].get("state") != 1:
            raise PortProblem("offline")
        if kind == "restart":
            body = {"cmd": "restart", "mac": mac, "reboot_type": "soft"}
        else:
            row = next((p for p in rows[0].get("port_table") or [] if p.get("port_idx") == port), {})  # fmt: skip
            if row.get("port_poe") is not True or row.get("poe_mode") == "off":
                raise PortProblem("no_poe")
            body = {"cmd": "power-cycle", "mac": mac, "port_idx": port}
        await site.send("POST", "cmd/devmgr", body)


async def cycle(address, account, job, transport=None):
    """Restart what a port powers. Shutting a UniFi port would lose its VLAN, so this
    only takes the power away for a moment and never touches a setting."""
    index, sent = port_index(job.get("port")), False
    try:
        async with asyncio.timeout(drivers.PORT_TIMEOUT):
            async with port_adapter(
                address, account, job["port"], job.get("member"), transport
            ) as port:
                config = await port.read()
                if config["poe"] is None or config["poe"] == "off":
                    return {"code": "no_poe", "config": config}
                if port.device.get("state") != 1:
                    return {"code": "offline", "config": config}
            sent = True
            if by_name(address, account[0]):
                await action(address, account, job.get("member"), "poe", index, transport)  # fmt: skip
            else:
                await UniFi(transport).action(
                    address, account[0], account[1], job.get("member"), "poe", index
                )
            return {"code": "applied", "config": config}
    except (PortProblem, drivers.UniFiProblem) as exc:
        code = getattr(exc, "code", "rejected")
        return {"code": code, "config": None}
    except Exception as exc:  # noqa: BLE001 - outcome codes only, no controller text
        code = "unconfirmed" if sent else drivers._port_failure(exc)
        return {"code": code, "config": None}


class Block:
    """One client on a controller that is read with a user name (drivers.client_block)."""

    def __init__(self, found, mac):
        self.found, self.mac = found, mac

    async def read(self):
        for site in self.found:
            try:
                rows = await site.get("stat/user/" + self.mac)
            except PortProblem as exc:
                if exc.code != "unreadable":
                    raise
                continue  # The controller does not know this client here.
            if rows:
                self.found = [site]
                return rows[0].get("blocked") is True, True
        raise PortProblem("unreadable")

    async def write(self, blocked):
        cmd = "block-sta" if blocked else "unblock-sta"
        await self.found[0].send("POST", "cmd/stamgr", {"cmd": cmd, "mac": self.mac})


# ---------------------------------------------------------------- networks and Wi-Fi


def network_item(site, row):
    return {
        "id": str(row.get("_id"))[:64],
        "site": site,
        "name": str(row.get("name") or "")[:128],
        "vlan": vlan_of(row),
        # Networks with addresses, DHCP or firewall rules of their own stay UniFi's.
        "fixed": row.get("purpose") != "vlan-only",
    }


def wifi_security(row):
    kind = row.get("security")
    if kind == "open":
        return "open"
    if kind != "wpapsk" or row.get("private_preshared_keys_enabled"):
        return "other"
    if not row.get("wpa3_support"):
        return "wpa2"
    return "wpa2wpa3" if row.get("wpa3_transition") else "wpa3"


def wifi_item(site, row):
    return {
        "id": str(row.get("_id"))[:64],
        "site": site,
        "name": str(row.get("name") or "")[:64],
        "enabled": row.get("enabled") is not False,
        "hidden": row.get("hide_ssid") is True,
        "security": wifi_security(row),
        "network": str(row.get("networkconf_id") or "")[:64],
    }


ITEMS = {"networks": network_item, "wifi": wifi_item}
PATHS = {"networks": "rest/networkconf", "wifi": "rest/wlanconf"}
FIELDS = {
    "networks": ("site", "name", "vlan"),
    "wifi": ("site", "name", "enabled", "hidden", "security", "network"),
}


def compared(topic, item):
    """What a change is judged by: the item without what the controller adds to it."""
    return {k: item[k] for k in FIELDS[topic]} if item else {}


def ssid(text):
    return (
        isinstance(text, str)
        and text == text.strip()
        and 1 <= len(text.encode()) <= 32
        and text.isprintable()
    )


def valid(topic, before, after, key=""):
    """Refuse anything that is not one of the fixed, known values."""
    if topic not in TOPICS or not (before or after):
        return False
    for item in filter(None, (before, after)):
        if not isinstance(item, dict) or set(item) != set(FIELDS[topic]):
            return False
        if not IDENT.fullmatch(str(item["site"])):
            return False
    if not after:
        return True
    if topic == "networks":
        name = after["name"]
        return (
            type(after["vlan"]) is int
            and 2 <= after["vlan"] <= 4094
            and isinstance(name, str)
            and name == name.strip()
            and 1 <= len(name) <= 64
            and name.isprintable()
        )
    kept = lambda k: bool(before) and before[k] == after[k]
    same = kept("security")
    protected = bool(before) and before["security"] in SECURITY[1:]
    return (
        ssid(after["name"])
        and type(after["enabled"]) is bool
        and type(after["hidden"]) is bool
        and (same or after["security"] in SECURITY)
        and (kept("network") or bool(IDENT.fullmatch(str(after["network"]))))
        and (not key or bool(SSID_KEY.fullmatch(key)))
        # A protected network cannot start without a password.
        and (bool(key) or after["security"] == "open" or same or protected)
    )


def wifi_secure(security):
    if security == "open":
        return {"security": "open", "wpa3_support": False, "wpa3_transition": False}
    return {
        "security": "wpapsk",
        "wpa_mode": "wpa2",
        "wpa_enc": "ccmp",
        "wpa3_support": security != "wpa2",
        "wpa3_transition": security == "wpa2wpa3",
        "pmf_mode": {"wpa2": "disabled", "wpa2wpa3": "optional", "wpa3": "required"}[
            security
        ],
    }


class Settings(drivers._Undo):
    """The networks and Wi-Fi networks of a console, and a change to one of them."""

    def __init__(self, found, job):
        self.found, self.topic = found, job.get("topic")
        self.uid, self.key = str(job.get("item") or ""), job.get("key") or ""
        self.wanted = job.get("after") or {}
        self.place = (job.get("before") or self.wanted).get("site")
        self.first: dict = {}
        self.state: dict | None = None
        self.sent = False

    def follow(self, earlier):
        self.first, self.sent = earlier.first, earlier.sent

    async def load(self):
        state: dict = {"sites": [], "networks": [], "wifi": []}
        raw: dict = {}
        for site in self.found:
            state["sites"].append({"ref": site.ref, "name": site.name or site.ref})
            for topic in TOPICS:
                rows = await site.get(PATHS[topic])
                raw[site.ref, topic] = rows
                state[topic] += [
                    ITEMS[topic](site.ref, r)
                    for r in rows
                    if IDENT.fullmatch(str(r.get("_id") or ""))
                    and (topic == "wifi" or r.get("purpose") in LANS)
                ][:ROWS]
        self.state, self.raw = state, raw

    def site(self):
        found = next((s for s in self.found if s.ref == self.place), None)
        if not found:
            raise PortProblem("unreadable")
        return found

    def item(self):
        """The row the change is about. A new one is found by its name."""
        rows = self.raw.get((self.place, self.topic), [])
        if self.uid:
            return next((r for r in rows if r.get("_id") == self.uid), {})
        return next((r for r in rows if r.get("name") == self.wanted.get("name")), {})

    async def read(self):
        await self.load()
        row = self.item()
        if not row:
            return {}
        if self.sent and self.key and row.get("x_passphrase", self.key) != self.key:
            return {}  # Never equal to what was asked for.
        if not self.first:
            self.first = dict(row)
        return compared(self.topic, ITEMS[self.topic](self.place, row))

    async def apply(self, before, after):
        site, path = self.site(), PATHS[self.topic]
        changed = {k for k in after if after[k] != (before or {}).get(k)}
        if before and self.topic == "networks" and self.first["purpose"] != "vlan-only":
            raise PortProblem("unsupported")
        locked = self.topic == "wifi" and (before or {}).get("security") == "other"
        if locked and ("security" in changed or self.key):
            raise PortProblem("unsupported")
        self.sent = True
        if not after:
            await site.send("DELETE", f"{path}/{self.uid}")
            return
        if self.topic == "networks":
            body = {k: after[k] for k in ("name", "vlan") if k in changed}
            if not before:
                body |= {"purpose": "vlan-only", "vlan_enabled": True, "enabled": True}
        else:
            names = {"name": "name", "enabled": "enabled", "hidden": "hide_ssid", "network": "networkconf_id"}  # fmt: skip
            body = {to: after[k] for k, to in names.items() if k in changed}
            if "security" in changed:
                body |= wifi_secure(after["security"])
            if self.key:
                body["x_passphrase"] = self.key
            if not before:
                body |= await self._new_wifi(site)
        if before:
            await site.send("PUT", f"{path}/{self.uid}", body)
        else:
            await site.send("POST", path, body)

    async def _new_wifi(self, site):
        """A new Wi-Fi network goes out on every access point, at 2.4 and 5 GHz."""
        default = lambda rows: next((r for r in rows if r.get("attr_no_delete")), rows[0])  # fmt: skip
        groups = await site.call("GET", f"/v2/api/site/{site.ref}/apgroups")
        users = await site.get("rest/usergroup")
        if not groups or not users:
            raise PortProblem("unreadable")
        return {
            "ap_group_ids": [default(groups)["_id"]],
            "ap_group_mode": "all",
            "usergroup_id": default(users)["_id"],
            "wlan_bands": ["2g", "5g"],
        }

    async def restore(self, before, after):
        site, path = self.site(), PATHS[self.topic]
        self.sent = False
        if not before:
            row = self.item()
            if row:
                await site.send("DELETE", f"{path}/{row['_id']}")
        elif self.item():
            # Every setting this change can touch, from the controller's own answer.
            fields = ("name", "vlan", "enabled", "hide_ssid", "networkconf_id")
            secure = (*wifi_secure("wpa2"), "x_passphrase")
            body = {k: self.first[k] for k in (*fields, *secure) if k in self.first}
            await site.send("PUT", f"{path}/{self.uid}", body)

    async def confirm(self):
        """The controller saved the change already."""


async def run_job(platform, address, account, job, transport=None, alive=None):
    """Read a console's networks and Wi-Fi networks, or change one of them.

    job: {"op": "read"|"apply", "topic", "item", "before", "after", "key"}. Returns the
    shape of drivers.port_job with everything under "settings", and never raises."""
    before, after = job.get("before") or {}, job.get("after") or {}
    last: list = []

    @contextlib.asynccontextmanager
    async def connect():
        async with sites(address, account, transport) as found:
            if not found:
                raise PortProblem("gone")
            at = Settings(found, job)
            last.append(at)
            yield at

    def finish(result):
        state = next((x.state for x in reversed(last) if x.state), None)
        if result["code"] in ("unconfirmed", "refused", "key_refused", "unreachable"):
            state = None  # Read before the change, or not at all.
        return {"code": result["code"], "config": None, "settings": state}

    if platform != "unifi":
        return finish({"code": "unsupported"})
    if not UniFiHosted.applies(address) and not drivers.permitted(address):
        return finish({"code": "outside"})
    if job.get("op") == "apply":
        topic, key = job.get("topic"), job.get("key") or ""
        if not valid(topic, before, after, key):
            return finish({"code": "unsupported"})
        return finish(
            await drivers._port_guarded(
                platform,
                connect,
                {**job, "undo": "skip"},
                before,
                after,
                alive if before and after else None,
                valid=lambda p, b, a: True,
                whole=True,
            )
        )
    try:
        async with asyncio.timeout(drivers.PORT_TIMEOUT), connect() as at:
            await at.load()
            return finish({"code": "read"})
    except Exception as exc:  # noqa: BLE001 - outcome codes only, no controller text
        return finish({"code": drivers._port_failure(exc)})
