"""Hosted UniFi controllers: sign in, list the UniFi sites, map them to Stratum sites.

A UniFi console on a management network is enrolled by its IPv4 address and read
by the worker or a site connector (drivers.UniFi). A *hosted* controller is not on
any of the customer's networks: it is in Ubiquiti's cloud, at a hosting provider,
or on a server of the operator's own. The hub reads it over the internet, and one
controller usually holds the sites of many customers.

Three ways in, chosen in **Add device › Ubiquiti › Hosted or cloud controller**:

| Mode | Give Stratum | How it is read |
|---|---|---|
| ``cloud`` | A Site Manager API key from unifi.ui.com | ``api.ui.com``: ``/v1/hosts`` lists the consoles, and the connector ``/v1/connector/consoles/{id}/network/…`` forwards the console's own Network API |
| ``key`` | The controller's address and a Network API key | The Network API at ``https://<host>[:port]/proxy/network/integration`` (UniFi OS consoles and UniFi OS Server) |
| ``login`` | The controller's address and a local administrator | The controller's session API: ``/api/login`` on a UniFi Network Application (usually port 8443), ``/api/auth/login`` on UniFi OS |

Each mapped UniFi site becomes one console device (platform ``unifi``) at its
Stratum site, with the address form of ``drivers.UniFiHosted``. From there a
hosted site is a UniFi console like any other: its switches and gateways become
member devices, its access points and wireless clients appear under Wireless,
and its wired clients under Clients. Members of a hosted site keep the address
the controller reports, which is on the customer's network and is never
contacted, so it is not checked against MANAGEMENT_CIDRS.

Reads of a ``login`` controller are fixed GETs: ``self/sites``, ``stat/sites``,
and per site ``stat/sysinfo``, ``stat/device``, ``stat/sta``, ``stat/health``,
``stat/rogueap``, ``rest/networkconf`` and ``rest/wlanconf``. The rows are turned into the Network
API's shape and assembled by ``drivers.UniFi.assemble``, so both kinds of
controller produce the same sample. Passphrases are never kept: only the name and
state of a Wi-Fi network are read. The only POST is the sign-in itself. A session
is kept in memory and reused, so a controller sees one sign-in, not one a poll.

Changes (ports, networks, Wi-Fi, restart, PoE) go through unifi_config.py, which
signs in with ``Classic`` too. This module itself only reads.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import ipaddress
import json
import re
import secrets
import ssl
from typing import ClassVar
from urllib.parse import urlsplit

import httpx

import wireless
from drivers import (
    PinMismatch,
    UniFi,
    UniFiHosted,
    UniFiProblem,
    certificate_fingerprint,
    here,
    hosted_reachable,
    pin_context,
    pin_normalize,
    pinned_transport,
    unifi_version,
    untrusted,
    wlan_profiles,
)

MODES = ("cloud", "key", "login")
AGENT = UniFi.AGENT
# Tried in order when the address names no port: a console or a reverse proxy,
# a UniFi Network Application, UniFi OS Server.
PORTS = {"key": (443, 11443), "login": (443, 8443, 11443)}
MAX_SITES = 200
MAX_CONSOLES = 25
NAME = re.compile(r"^[\w.-]{1,64}$")
HOST = re.compile(r"^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$")

CREATE_KEY = {
    "cloud": "Create one at unifi.ui.com under Settings, API Keys.",
    "key": "Create one in UniFi Network under Settings, Control Plane, Integrations.",
}


# Tests and the offline demo put a simulated controller here (unifi_lab.py).
TRANSPORT = None


class Certificate(UniFiProblem):
    """The controller's certificate is not publicly trusted. Carries what to confirm."""

    def __init__(self, fingerprint, port):
        super().__init__(
            "Confirm the controller's certificate before Stratum signs in."
        )
        self.fingerprint = fingerprint
        self.port = port


def where(text):
    """The host and port in what an administrator typed or pasted.

    Accepts a bare name, ``name:8443`` or a whole address copied from the browser
    (``https://unifi.example.com:8443/manage/site/abc``). Returns (host, port or None).
    """
    text = str(text or "").strip()
    if not text:
        raise UniFiProblem("Enter the controller's address.")
    if re.match(r"^http://", text, re.IGNORECASE):
        raise UniFiProblem(
            "Stratum only signs in over HTTPS. Use the controller's https:// address."
        )
    parts = urlsplit(text if "://" in text else "https://" + text)
    host = (parts.hostname or "").lower().rstrip(".")
    try:
        port = parts.port
    except ValueError as exc:
        raise UniFiProblem("That port is not a number between 1 and 65535.") from exc
    if not HOST.fullmatch(host) or "." not in host:
        raise UniFiProblem(
            "Enter the controller's address, for example unifi.example.com or "
            "unifi.example.com:8443."
        )
    if host in ("unifi.ui.com", UniFiHosted.CLOUD, "ui.com", "account.ui.com"):
        raise UniFiProblem(
            "That is Ubiquiti's cloud. Choose UniFi cloud and paste a Site Manager API key."
        )
    return host, port


def trust(transport, pin):
    """(transport, verify, trust_env) for a hosted controller."""
    if transport is not None:
        return transport, True, False
    if pin:
        return pinned_transport(pin), pin_context(), False
    return None, ssl.create_default_context(), True


def counted(value):
    return value if type(value) is int and 0 <= value < 10**7 else None


def total(*values):
    known = [v for v in map(counted, values) if v is not None]
    return sum(known) if known else None


# ------------------------------------------------------------------ Ubiquiti cloud


class SiteManager:
    """Ubiquiti's Site Manager API at api.ui.com (developer.ui.com/site-manager).

    ``GET /v1/hosts`` lists the consoles a key sees and ``GET /v1/sites`` their
    sites with device and client counts. The key is sent as ``X-API-Key`` to
    api.ui.com only. Each console allows 100 connector requests a minute.
    """

    def __init__(self, transport=None):
        self.transport = transport

    def client(self, key):
        transport, verify, env = trust(self.transport, None)
        return httpx.AsyncClient(
            base_url=f"https://{UniFiHosted.CLOUD}",
            headers={
                "X-API-Key": key,
                "Accept": "application/json",
                "User-Agent": AGENT,
            },
            verify=verify,
            trust_env=env,
            timeout=12,
            transport=transport,
            follow_redirects=False,
        )

    @staticmethod
    def explain(status):
        return {
            401: "Ubiquiti rejected the API key. " + CREATE_KEY["cloud"],
            403: "This API key may not read these consoles. Use a key from an owner or administrator of the consoles.",
            429: "Ubiquiti's request limit was reached. Wait a minute and try again.",
        }.get(status, f"Ubiquiti's cloud returned HTTP {status}")

    async def rows(self, client, path):
        """A list read with nextToken paging. Raises UniFiProblem on a refusal."""
        out: list = []
        token = None
        for _ in range(10):
            params = {"pageSize": "200"} | ({"nextToken": token} if token else {})
            response = await client.get(path, params=params)
            if response.status_code != 200:
                raise UniFiProblem(self.explain(response.status_code))
            try:
                body = response.json()
            except ValueError as exc:
                raise UniFiProblem(
                    "Ubiquiti's cloud answered in a form Stratum does not know."
                ) from exc
            batch = body.get("data") if isinstance(body, dict) else None
            if not isinstance(batch, list):
                raise UniFiProblem(
                    "Ubiquiti's cloud answered in a form Stratum does not know."
                )
            out.extend(r for r in batch if isinstance(r, dict))
            token = body.get("nextToken")
            if not isinstance(token, str) or not token or len(out) >= 2000:
                break
        return out

    @staticmethod
    def console_name(host):
        state = (
            host.get("reportedState")
            if isinstance(host.get("reportedState"), dict)
            else {}
        )
        return (
            UniFi.text(state.get("name"), 64)
            or UniFi.text(state.get("hostname"), 64)
            or "UniFi console"
        )

    async def discover(self, key):
        loop = asyncio.get_running_loop()
        deadline = loop.time() + 40
        async with self.client(key) as client:
            hosts = await self.rows(client, "/v1/hosts")
            counts: dict = {}
            with contextlib.suppress(UniFiProblem, httpx.HTTPError):
                for row in await self.rows(client, "/v1/sites"):
                    meta = row.get("meta") if isinstance(row.get("meta"), dict) else {}
                    stats = (
                        row.get("statistics")
                        if isinstance(row.get("statistics"), dict)
                        else {}
                    )
                    counts[row.get("hostId"), str(meta.get("name") or "").lower()] = (
                        stats.get("counts")
                        if isinstance(stats.get("counts"), dict)
                        else {}
                    )
        consoles = [
            h
            for h in hosts
            if isinstance(h.get("id"), str)
            and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9:_-]{7,127}", h["id"])
        ]
        if not consoles:
            raise UniFiProblem(
                "This API key sees no UniFi consoles. Check that it was created by "
                "the account that owns them."
            )
        sites: list = []
        notes: list = []
        versions = set()
        reader = UniFi(self.transport)
        for host in consoles[:MAX_CONSOLES]:
            label = self.console_name(host)
            address = UniFiHosted.build(UniFiHosted.CLOUD, console=host["id"])
            try:
                async with asyncio.timeout_at(deadline):
                    async with reader.client(address, key) as client:
                        with contextlib.suppress(UniFiProblem, httpx.HTTPError):
                            versions.add(await reader.info(client))
                        listed = await reader.page(client, "/v1/sites")
            except httpx.HTTPStatusError as exc:
                status = exc.response.status_code
                if status in (401, 429):
                    raise UniFiProblem(self.explain(status)) from exc
                notes.append(
                    f"{label} could not be reached through Ubiquiti's cloud. It "
                    "needs UniFi OS 5.0.3 or later, UniFi Network 9.0 or later, "
                    "and to be online."
                )
                continue
            except (TimeoutError, httpx.HTTPError, UniFiProblem):
                notes.append(f"{label} did not answer through Ubiquiti's cloud.")
                continue
            for site in listed or []:
                ref = site.get("internalReference") or site.get("id")
                if not isinstance(ref, str) or not re.fullmatch(r"[\w-]{1,64}", ref):
                    continue
                count = counts.get((host["id"], ref.lower()), {})
                sites.append(
                    {
                        "ref": ref,
                        "name": UniFi.text(site.get("name"), 64) or ref,
                        "console": label,
                        "address": UniFiHosted.build(
                            UniFiHosted.CLOUD, console=host["id"], site=ref
                        ),
                        "devices": counted(count.get("totalDevice")),
                        "offline": counted(count.get("offlineDevice")),
                        "clients": total(
                            count.get("wifiClient"), count.get("wiredClient")
                        ),
                    }
                )
        if len(consoles) > MAX_CONSOLES:
            notes.append(f"Only the first {MAX_CONSOLES} consoles are listed.")
        if not sites and notes:
            raise UniFiProblem(notes[0])
        return {
            "kind": "UniFi cloud",
            "label": UniFiHosted(sites[0]["address"]).label if sites else "UniFi cloud",
            "version": next(iter(sorted(v for v in versions if v)), None)
            if len(versions) == 1
            else None,
            "consoles": len(consoles),
            "sites": sites[:MAX_SITES],
            "notes": notes[:6],
            "port": 443,
        }


# ------------------------------------------------------------------ API key at an address


class Direct:
    """A hosted UniFi OS console or UniFi OS Server that takes a Network API key."""

    def __init__(self, transport=None):
        self.transport = transport

    async def discover(self, host, port, key, pin):
        reader = UniFi(self.transport)
        address = UniFiHosted.build(host, port)
        account = UniFiHosted.KEY + (f";pin={pin}" if pin else "")
        try:
            async with reader.hosted_client(address, key, account) as client:
                version = await reader.info(client)
                listed = await reader.page(client, "/v1/sites")
                if not listed:
                    raise UniFiProblem("The controller reports no UniFi sites.")
                sites = []
                for site in listed[:MAX_SITES]:
                    ref = site.get("internalReference") or site.get("id")
                    if not isinstance(ref, str) or not re.fullmatch(
                        r"[\w-]{1,64}", ref
                    ):
                        continue
                    devices = clients = None
                    if len(listed) <= 40 and isinstance(site.get("id"), str):
                        root = f"/v1/sites/{site['id']}"
                        with contextlib.suppress(httpx.HTTPError, AttributeError):
                            devices = counted(
                                (
                                    await reader.get(
                                        client, root + "/devices", offset=0, limit=1
                                    )
                                ).get("totalCount")
                            )
                            clients = counted(
                                (
                                    await reader.get(
                                        client, root + "/clients", offset=0, limit=1
                                    )
                                ).get("totalCount")
                            )
                    sites.append(
                        {
                            "ref": ref,
                            "name": UniFi.text(site.get("name"), 64) or ref,
                            "console": None,
                            "address": UniFiHosted.build(host, port, site=ref),
                            "devices": devices,
                            "offline": None,
                            "clients": clients,
                        }
                    )
        except httpx.HTTPStatusError as exc:
            raise UniFiProblem(UniFi.explain(exc.response.status_code)) from exc
        return {
            "kind": "UniFi OS",
            "label": UniFiHosted(address).label,
            "version": version,
            "sites": sites,
            "notes": [],
            "port": port,
        }


# ------------------------------------------------------------------ user name


class SignedOut(Exception):
    """The controller no longer accepts the session."""


# Sessions by controller and account, so a poll does not sign in again. In memory
# only: a restart signs in once more.
SESSIONS: dict[str, dict] = {}


class Classic:
    """A controller read with a local administrator's name and password.

    Works with the UniFi Network Application (self-hosted, or at a hosting
    provider) and with UniFi OS. The account must be a local one without
    multi-factor authentication: a UI.com account cannot sign in here.
    """

    STATES: ClassVar[dict] = {
        0: "OFFLINE",
        1: "ONLINE",
        2: "ADOPTING",
        4: "UPDATING",
        5: "PROVISIONING",
        6: "CONNECTION_INTERRUPTED",
        7: "ADOPTING",
        9: "ADOPTING",
        10: "ISOLATED",
        11: "ISOLATED",
    }
    KINDS: ClassVar[dict] = {
        "ugw": ["gateway"],
        "uxg": ["gateway"],
        "udm": ["gateway", "switching"],
        "usw": ["switching"],
        "uap": ["accessPoint"],
    }
    MEDIA: ClassVar[dict] = {
        "GE": ("RJ45", 1000),
        "FE": ("RJ45", 100),
        "2P5GE": ("RJ45", 2500),
        "5GE": ("RJ45", 5000),
        "XG": ("RJ45", 10000),
        "SFP": ("SFP", 1000),
        "SFP+": ("SFPPLUS", 10000),
        "SFP28": ("SFP28", 25000),
        "QSFP28": ("QSFP28", 100000),
    }
    BANDS: ClassVar[dict] = {"ng": 2.4, "na": 5, "6e": 6}
    DEADLINE = 24

    def __init__(self, transport=None):
        self.transport = transport

    # -------------------------------------------------------------- session
    def http(self, hosted, pin, cookies=None):
        transport, verify, env = trust(self.transport, pin)
        return httpx.AsyncClient(
            base_url=hosted.origin,
            headers={"Accept": "application/json", "User-Agent": AGENT},
            cookies=cookies,
            verify=verify,
            trust_env=env,
            timeout=10,
            transport=transport,
            follow_redirects=False,
        )

    @staticmethod
    def cache_key(hosted, name, password):
        text = f"{here(hosted.origin)}\n{name}\n{password}".encode()
        return hashlib.sha256(text).hexdigest()

    @staticmethod
    def message(response):
        try:
            body = response.json()
        except ValueError:
            return ""
        if not isinstance(body, dict):
            return ""
        meta = body.get("meta") if isinstance(body.get("meta"), dict) else {}
        return str(meta.get("msg") or body.get("code") or "")[:80]

    async def sign_in(self, client, name, password):
        """Sign in. Returns the path the Network API starts at ("" or /proxy/network)."""
        try:
            front = await client.get("/")
        except PinMismatch as exc:
            raise UniFiProblem(
                "The controller's certificate changed. Sign in again to confirm the new one."
            ) from exc
        # UniFi OS serves its portal at /. A Network Application redirects to /manage.
        order = ("os", "app") if front.status_code == 200 else ("app", "os")
        seen = None
        for kind in order:
            if kind == "os":
                response = await client.post(
                    "/api/auth/login",
                    json={"username": name, "password": password, "rememberMe": False},
                )
            else:
                response = await client.post(
                    "/api/login",
                    json={"username": name, "password": password, "remember": False},
                )
            status, said = response.status_code, self.message(response)
            if status == 200 and client.cookies:
                return "/proxy/network" if kind == "os" else ""
            if status == 499 or "2fa" in said.lower() or "MFA" in said:
                raise UniFiProblem(
                    "This account asks for a second sign-in step, which Stratum "
                    "cannot answer. Create a local administrator for Stratum "
                    "without multi-factor authentication."
                )
            if status == 429 or "LIMIT_REACHED" in said:
                raise UniFiProblem(
                    "The controller is refusing sign-ins for a while after too "
                    "many attempts. Wait a few minutes and try again."
                )
            if status in (400, 401, 403) and said != "api.err.LoginRequired":
                seen = seen or UniFiProblem(
                    "The controller rejected that user name or password. Use a "
                    "local administrator of the controller, not a UI.com account."
                )
                if status != 400 or "Invalid" in said:
                    raise seen
        raise seen or UniFiProblem(
            "No UniFi sign-in was found at this address. Check the address and port "
            "(8443 for a UniFi Network Application, 11443 for UniFi OS Server)."
        )

    @contextlib.asynccontextmanager
    async def session(self, hosted, name, password, pin, fresh=False):
        key = self.cache_key(hosted, name, password)
        kept = None if fresh else SESSIONS.get(key)
        async with self.http(hosted, pin, (kept or {}).get("cookies")) as client:
            if kept:
                prefix = kept["prefix"]
            else:
                try:
                    prefix = await self.sign_in(client, name, password)
                except httpx.ConnectError as exc:
                    if untrusted(exc):
                        raise UniFiProblem(
                            "The controller's certificate is not trusted. Sign in again to confirm it."
                        ) from exc
                    raise
                if len(SESSIONS) > 200:
                    SESSIONS.clear()
                SESSIONS[key] = {"prefix": prefix, "cookies": dict(client.cookies)}
            try:
                yield client, prefix
            except SignedOut:
                SESSIONS.pop(key, None)
                raise

    async def rows(self, client, path, optional=False):
        """One list from the session API: ``{"meta": {"rc": "ok"}, "data": [...]}``."""
        try:
            response = await client.get(path)
        except PinMismatch as exc:
            raise UniFiProblem(
                "The controller's certificate changed. Sign in again to confirm the new one."
            ) from exc
        if response.status_code == 401:
            raise SignedOut()
        if response.status_code == 429:
            raise UniFiProblem(
                "The controller's request limit was reached. The next poll retries."
            )
        if response.status_code == 403:
            if optional:
                return None
            raise UniFiProblem(
                "This account may not read the site. Give it the Site Admin or View Only role there."
            )
        try:
            body = response.json() if response.status_code == 200 else None
        except ValueError:
            body = None
        rows = body.get("data") if isinstance(body, dict) else None
        if not isinstance(rows, list) or (body.get("meta") or {}).get("rc") not in (
            "ok",
            None,
        ):
            if optional:
                return None
            raise UniFiProblem(
                f"The controller did not answer a read (HTTP {response.status_code})."
            )
        return [r for r in rows[:20000] if isinstance(r, dict)]

    async def retried(self, hosted, name, password, pin, work):
        """Run ``work(client, prefix)``; sign in afresh once when the session ended."""
        kept = self.cache_key(hosted, name, password) in SESSIONS
        try:
            async with self.session(hosted, name, password, pin) as (client, prefix):
                return await work(client, prefix)
        except SignedOut:
            pass
        except UniFiProblem:
            # A kept session can outlive what it was for (a controller moved to
            # UniFi OS, a changed role). Judge the controller on a fresh sign-in.
            if not kept:
                raise
            SESSIONS.pop(self.cache_key(hosted, name, password), None)
        try:
            async with self.session(hosted, name, password, pin, fresh=True) as (
                client,
                prefix,
            ):
                return await work(client, prefix)
        except SignedOut as exc:
            raise UniFiProblem(
                "The controller signed Stratum out straight away. Check the account's role."
            ) from exc

    # -------------------------------------------------------------- discover
    async def discover(self, host, port, name, password, pin):
        hosted = UniFiHosted(UniFiHosted.build(host, port))

        async def work(client, prefix):
            listed = await self.rows(client, prefix + "/api/self/sites")
            health = await self.rows(client, prefix + "/api/stat/sites", optional=True)
            ref = next(
                (s.get("name") for s in listed if isinstance(s.get("name"), str)), None
            )
            info = (
                await self.rows(
                    client, f"{prefix}/api/s/{ref}/stat/sysinfo", optional=True
                )
                if ref and re.fullmatch(r"[\w-]{1,64}", ref)
                else None
            )
            return prefix, listed, health, info

        prefix, listed, health, info = await self.retried(
            hosted, name, password, pin, work
        )
        if not listed:
            raise UniFiProblem("This account sees no UniFi sites on the controller.")
        counts = {}
        for row in health or []:
            parts = {
                h.get("subsystem"): h
                for h in row.get("health") or []
                if isinstance(h, dict)
            }
            wlan, lan, wan = (parts.get(k, {}) for k in ("wlan", "lan", "wan"))
            counts[row.get("name")] = (
                total(
                    wlan.get("num_adopted", wlan.get("num_ap")),
                    lan.get("num_adopted", lan.get("num_sw")),
                    wan.get("num_adopted", wan.get("num_gw")),
                ),
                total(*(p.get("num_disconnected") for p in (wlan, lan, wan))),
                total(wlan.get("num_user"), wlan.get("num_guest"), lan.get("num_user")),
            )
        sites = []
        for site in listed[:MAX_SITES]:
            ref = site.get("name")
            if not isinstance(ref, str) or not re.fullmatch(r"[\w-]{1,64}", ref):
                continue
            devices, offline, clients = counts.get(ref, (None, None, None))
            sites.append(
                {
                    "ref": ref,
                    "name": UniFi.text(site.get("desc"), 64) or ref,
                    "console": None,
                    "address": UniFiHosted.build(host, port, site=ref),
                    "devices": devices,
                    "offline": offline,
                    "clients": clients,
                }
            )
        version = UniFi.text(((info or [{}])[0] if info else {}).get("version"), 24)
        return {
            "kind": "UniFi OS" if prefix else "UniFi Network Application",
            "label": hosted.label,
            "version": version if unifi_version(version) else None,
            "sites": sites,
            "notes": [],
            "port": port,
        }

    # -------------------------------------------------------------- poll
    async def reads(self, client, prefix, ref, deadline):
        """The classic reads of one site: (site, devices, extras). Eight requests."""
        loop = asyncio.get_running_loop()
        root = f"{prefix}/api/s/{ref}"
        listed = await self.rows(client, prefix + "/api/self/sites")
        site = next((s for s in listed if s.get("name") == ref), None)
        if site is None:
            raise UniFiProblem(
                "The controller no longer lists this UniFi site for this "
                "account. It may have been removed, or the account's access changed."
            )
        devices = await self.rows(client, root + "/stat/device")
        extra = {}
        for key, path in (
            ("sta", "/stat/sta"),
            ("health", "/stat/health"),
            ("networks", "/rest/networkconf"),
            ("wlans", "/rest/wlanconf"),
            ("info", "/stat/sysinfo"),
            ("nearby", "/stat/rogueap"),
        ):
            extra[key] = None
            if loop.time() > deadline - 2:
                continue
            with contextlib.suppress(TimeoutError, httpx.HTTPError, UniFiProblem):
                async with asyncio.timeout_at(deadline):
                    extra[key] = await self.rows(client, root + path, optional=True)
        return site, devices, extra

    async def collect(self, address, username, password):
        hosted = UniFiHosted(address)
        name, pin = UniFiHosted.account(username)
        if self.transport is None:
            await hosted_reachable(hosted)
        deadline = asyncio.get_running_loop().time() + self.DEADLINE

        async def work(client, prefix):
            return await self.reads(client, prefix, hosted.site, deadline)

        try:
            site, devices, extra = await asyncio.wait_for(
                self.retried(hosted, name, password, pin, work), self.DEADLINE + 4
            )
        except TimeoutError as exc:
            raise UniFiProblem("The controller did not answer in time.") from exc
        return self.sample(hosted, site, devices, extra)

    @staticmethod
    async def network_ids(reader, client, ref):
        """MAC address to Network API device id for one site, or None."""
        sites = await reader.page(client, "/v1/sites")
        site = next((s for s in sites or [] if s.get("internalReference") == ref), None)
        if site is None or not isinstance(site.get("id"), str):
            return None
        rows = await reader.page(client, f"/v1/sites/{site['id']}/devices")
        if rows is None:
            return None
        return {
            wireless.mac(r.get("macAddress")): r["id"]
            for r in rows
            if isinstance(r.get("id"), str)
        }

    async def with_key(self, address, username, key):
        """The same full read with an API key, where the controller takes the key there.

        Ubiquiti's cloud forwards ``/v1/connector/consoles/{id}/network/api/...`` to
        the console's own ``/proxy/network/api/...``, and a UniFi OS console takes an
        API key on those paths on current releases. That is every detail of a sign-in
        with a user name (the port and VLAN of each client, port names and traffic,
        LLDP, serial numbers) in ten requests, with no port open at the controller.
        Returns None when the controller refuses, so the caller reads the Network
        API alone, as before.
        """
        hosted = UniFiHosted(address)
        if not re.fullmatch(r"[a-z0-9]{1,32}", hosted.site):
            return None  # a Network API site id, not the classic short name
        if self.transport is None:
            await hosted_reachable(hosted)
        reader = UniFi(self.transport)
        deadline = asyncio.get_running_loop().time() + self.DEADLINE
        try:
            async with reader.hosted_client(address, key, username) as client:
                site, devices, extra = await asyncio.wait_for(
                    self.reads(client, UniFi.root(client), hosted.site, deadline),
                    self.DEADLINE + 4,
                )
                # A device keeps the id the Network API gives it, so it is the same
                # device to Stratum when a later poll reads the Network API alone,
                # and to everything that finds it there by that id (unifi_config.py).
                ids = await asyncio.wait_for(
                    self.network_ids(reader, client, hosted.site), 12
                )
        except (SignedOut, UniFiProblem, TimeoutError, httpx.HTTPError, ValueError):
            return None
        if ids is None:
            return None
        for row in devices:
            known = ids.get(wireless.mac(row.get("mac")))
            if known is None:
                return None  # the two lists disagree: read the Network API alone
            row["_id"] = known
        return self.sample(
            hosted, site, devices, extra, sign_in="cloud" if hosted.cloud else "key"
        )

    @staticmethod
    def subnet(value):
        """``192.168.30.1/24`` as the network ``192.168.30.0/24``."""
        try:
            return (
                str(ipaddress.ip_interface(value).network)
                if isinstance(value, str)
                else None
            )
        except ValueError:
            return None

    def networks(self, rows):
        out = []
        for row in rows or []:
            purpose = row.get("purpose")
            if purpose not in ("corporate", "guest", "vlan-only"):
                continue
            vlan = row.get("vlan")
            if isinstance(vlan, str) and vlan.isdigit():
                vlan = int(vlan)
            if not row.get("vlan_enabled") and purpose != "vlan-only":
                vlan = vlan if isinstance(vlan, int) else 1
            out.append(
                {
                    "_id": row.get("_id"),
                    "name": row.get("name"),
                    "vlanId": vlan,
                    "enabled": row.get("enabled", True),
                    "_subnet": self.subnet(row.get("ip_subnet")),
                    "_purpose": purpose,
                }
            )
        return out

    def ports(self, row, vlans):
        table = row.get("port_table")
        if not isinstance(table, list):
            return None
        out = []
        for p in table:
            if not isinstance(p, dict):
                continue
            connector, top = self.MEDIA.get(p.get("media"), (None, None))
            poe = None
            if p.get("port_poe") is True:
                poe = {
                    "enabled": p.get("poe_enable") is True
                    or p.get("poe_mode") not in (None, "off"),
                    "state": "UP"
                    if p.get("poe_good") is True or p.get("poe_enable") is True
                    else "DOWN",
                    "standard": {
                        "1": "802.3af",
                        "2": "802.3af",
                        "3": "802.3af",
                        "4": "802.3at",
                    }.get(str(p.get("poe_class") or "").removeprefix("Class ")),
                }
                if p.get("poe_mode") == "off":
                    poe["enabled"] = False
            rx, tx = p.get("rx_bytes-r"), p.get("tx_bytes-r")
            out.append(
                {
                    "idx": p.get("port_idx"),
                    "state": "UP" if p.get("up") is True else "DOWN",
                    "connector": connector,
                    "speedMbps": p.get("speed") if p.get("up") is True else None,
                    "maxSpeedMbps": top,
                    "poe": poe,
                    "_name": p.get("name") if isinstance(p.get("name"), str) else None,
                    "_vlan": vlans.get(p.get("native_networkconf_id")),
                    "_rxBps": rx * 8
                    if isinstance(rx, (int, float)) and p.get("up")
                    else None,
                    "_txBps": tx * 8
                    if isinstance(tx, (int, float)) and p.get("up")
                    else None,
                }
            )
        return out

    def radios(self, row):
        table = row.get("radio_table")
        if not isinstance(table, list):
            return None, None
        live = {
            r.get("radio"): r
            for r in row.get("radio_table_stats") or []
            if isinstance(r, dict)
        }
        radios, stats = [], []
        for r in table:
            if not isinstance(r, dict) or r.get("radio") not in self.BANDS:
                continue
            band = self.BANDS[r["radio"]]
            now = live.get(r["radio"], {})
            channel = now.get("channel", r.get("channel"))
            width = r.get("ht")
            radios.append(
                {
                    "frequencyGHz": band,
                    "channel": channel if isinstance(channel, int) else None,
                    "channelWidthMHz": int(width) if str(width).isdigit() else None,
                    "wlanStandard": None,
                }
            )
            retries = now.get("tx_retries_pct")
            if isinstance(retries, (int, float)):
                stats.append({"frequencyGHz": band, "txRetriesPct": retries})
        return radios, stats

    @staticmethod
    def percent(value):
        try:
            return float(value)
        except (TypeError, ValueError):
            return None

    def sample(self, hosted, site, devices, extra, sign_in="user"):
        """The Network API's shape from session API rows, then the shared assembly."""
        nets = self.networks(extra.get("networks"))
        vlans = {n["_id"]: n["vlanId"] for n in nets if isinstance(n["vlanId"], int)}
        by_mac = {}
        for row in devices:
            address = wireless.mac(row.get("mac"))
            if address and isinstance(row.get("_id"), str):
                by_mac[address] = row["_id"]
        overview, details, stats = [], {}, {}
        for row in devices[:500]:
            uid = row.get("_id")
            if not isinstance(uid, str):
                continue
            overview.append(
                {
                    "id": uid,
                    "name": row.get("name") or row.get("hostname"),
                    "model": row.get("model"),
                    "macAddress": row.get("mac"),
                    "ipAddress": row.get("ip"),
                    "state": self.STATES.get(row.get("state"), "UNKNOWN"),
                    "features": self.KINDS.get(row.get("type"), []),
                    "firmwareVersion": row.get("version"),
                    "firmwareUpdatable": row.get("upgradable"),
                }
            )
            uplink = row.get("uplink") if isinstance(row.get("uplink"), dict) else {}
            radios, radio_stats = self.radios(row)
            ports = self.ports(row, vlans)
            interfaces = {}
            if ports is not None:
                interfaces["ports"] = ports
            if radios is not None:
                interfaces["radios"] = radios
            details[uid] = {
                "uplink": {
                    "deviceId": by_mac.get(wireless.mac(uplink.get("uplink_mac")))
                },
                "interfaces": interfaces,
            }
            system = (
                row.get("system-stats")
                if isinstance(row.get("system-stats"), dict)
                else {}
            )
            rx, tx = uplink.get("rx_bytes-r"), uplink.get("tx_bytes-r")
            stats[uid] = {
                "uptimeSec": row.get("uptime"),
                "cpuUtilizationPct": self.percent(system.get("cpu")),
                "memoryUtilizationPct": self.percent(system.get("mem")),
                "uplink": {
                    "rxRateBps": rx * 8 if isinstance(rx, (int, float)) else None,
                    "txRateBps": tx * 8 if isinstance(tx, (int, float)) else None,
                },
                "interfaces": {"radios": radio_stats or []},
            }
        stations = extra.get("sta")
        clients = None
        if stations is not None:
            clients = []
            for row in stations:
                wired = row.get("is_wired") is True
                owner = wireless.mac(row.get("sw_mac") if wired else row.get("ap_mac"))
                clients.append(
                    {
                        "id": row.get("_id"),
                        "type": "WIRED" if wired else "WIRELESS",
                        "uplinkDeviceId": by_mac.get(owner),
                        "macAddress": row.get("mac"),
                        "ipAddress": row.get("ip"),
                        "name": row.get("name") or row.get("hostname"),
                    }
                )
        label = UniFi.text(site.get("desc"), 64) or hosted.site
        reader = UniFi(self.transport)
        reader.hosted = hosted
        reader.sign_in = sign_in
        reader.macs = {}
        info = extra.get("info") or [{}]
        version = UniFi.text(info[0].get("version"), 24)
        notes = [
            text
            for key, text in (
                ("sta", None),  # reported as "client list" by assemble
                ("health", "internet connection"),
                ("networks", "networks"),
                ("wlans", "Wi-Fi networks"),
            )
            if text and extra.get(key) is None
        ]
        return reader.assemble(
            version if unifi_version(version) else None,
            [({"name": label}, overview, clients, None, extra.get("health"), stations)],
            details,
            stats,
            broadcasts=wlan_profiles(extra.get("wlans"), "unifi", label),
            clients_failed=clients is None,
            legacy_seen=extra.get("health") is not None,
            busy=reader.airtime(devices),
            vlans=reader.networks(nets) if extra.get("networks") is not None else None,
            notes=notes,
            legacy=reader.legacy_devices(devices),
            listed=len(overview) == len(devices),
            air=devices,
            nearby=extra.get("nearby"),
        )


# ------------------------------------------------------------------ setup


async def preflight(host, port):
    """Check the controller's certificate before any key or password is sent."""
    async with httpx.AsyncClient(
        verify=ssl.create_default_context(),
        trust_env=True,
        timeout=6,
        follow_redirects=False,
        headers={"User-Agent": AGENT},
    ) as client:
        try:
            await client.get(f"https://{host}:{port}/")
        except httpx.ConnectError as exc:
            if untrusted(exc):
                raise Certificate(
                    await certificate_fingerprint(host, port), port
                ) from exc
            raise


async def _attempt(mode, host, port, name, secret, pin, transport):
    if transport is None:
        await hosted_reachable(UniFiHosted(UniFiHosted.build(host, port)))
        if not pin:
            await preflight(host, port)
    try:
        if mode == "key":
            return await Direct(transport).discover(host, port, secret, pin)
        return await Classic(transport).discover(host, port, name, secret, pin)
    except PinMismatch as exc:
        raise Certificate(await certificate_fingerprint(host, port), port) from exc
    except httpx.ConnectError as exc:
        if untrusted(exc) and transport is None:
            raise Certificate(await certificate_fingerprint(host, port), port) from exc
        raise


async def discover(mode, address="", username="", secret="", pin=None, transport=None):
    """Sign in and list the controller's sites. Fixed, safe text on every failure.

    Returns ``{"status": "online", "controller": {...}, "sites": [...]}``, or
    ``{"status": "error", "reason": ...}`` with ``fingerprint`` and ``port`` when
    the controller's certificate has to be confirmed first.
    """
    transport = transport or TRANSPORT
    try:
        if mode not in MODES:
            raise UniFiProblem("Choose how Stratum signs in.")
        if not secret:
            raise UniFiProblem(
                "Enter the API key." if mode != "login" else "Enter the password."
            )
        if mode == "cloud":
            found = await asyncio.wait_for(SiteManager(transport).discover(secret), 55)
        else:
            if mode == "login" and (
                not username or ";pin=" in username or username == UniFiHosted.KEY
            ):
                raise UniFiProblem("Enter the user name of a local administrator.")
            host, port = where(address)
            pin = pin_normalize(pin) if pin else None
            ports = (port,) if port else PORTS[mode]
            found, first = None, None
            for candidate in ports:
                try:
                    found = await asyncio.wait_for(
                        _attempt(
                            mode, host, candidate, username, secret, pin, transport
                        ),
                        20,
                    )
                    break
                except Certificate:
                    raise
                except UniFiProblem as exc:
                    # A wrong password is final. "Nothing here" moves on to the next port.
                    final = not any(
                        mark in exc.reason
                        for mark in (
                            "not found",
                            "No UniFi sign-in",
                            "standalone",
                            "did not answer a read",
                        )
                    )
                    first = first or exc
                    if (
                        final
                        or "private address" in exc.reason
                        or "name was not found" in exc.reason
                    ):
                        raise
                except (httpx.HTTPError, OSError, TimeoutError, ssl.SSLError):
                    first = first or UniFiProblem(
                        "The controller could not be reached. Check the address, "
                        "and that the Stratum server may open HTTPS connections to it."
                    )
            if found is None:
                raise first or UniFiProblem("The controller could not be reached.")
    except Certificate as exc:
        return {
            "status": "error",
            "reason": exc.reason,
            "fingerprint": exc.fingerprint,
            "port": exc.port,
        }
    except UniFiProblem as exc:
        return {"status": "error", "reason": exc.reason}
    except (TimeoutError, httpx.TimeoutException):
        return {"status": "error", "reason": "The controller did not answer in time."}
    except (httpx.HTTPError, OSError, ssl.SSLError):
        return {
            "status": "error",
            "reason": "The controller could not be reached. Check the address, and "
            "that the Stratum server may open HTTPS connections to it.",
        }
    sites = found.pop("sites")
    return {"status": "online", "mode": mode, "controller": found, "sites": sites}


def stored_user(mode, username, pin):
    """What devices.secret keeps as the user name (see drivers.UniFiHosted.account)."""
    name = username.strip() if mode == "login" else UniFiHosted.KEY
    pin = pin_normalize(pin) if pin and mode != "cloud" else None
    return name + (f";pin={pin}" if pin else "")


def controller_of(address):
    """The part of an address every site of one controller shares."""
    hosted = UniFiHosted(address)
    return str(hosted).rsplit("/", 1)[0] if not hosted.cloud else UniFiHosted.CLOUD


def mapped(c, tenant):
    """Hosted UniFi sites this organization already reads, by address."""
    from db import run

    return {
        row.address: {"id": row.id, "name": row.name, "site": row.site}
        for row in run(
            c,
            """SELECT id,name,address,site FROM devices WHERE tenant=:t
            AND platform='unifi' AND address LIKE '%/%'""",
            t=tenant,
        )
    }


def device_name(c, tenant, wanted, taken):
    from db import run

    base = re.sub(r"[^\w.-]+", "-", str(wanted or "")).strip("-.")[:52] or "site"
    if not base.lower().startswith("unifi"):
        base = "unifi-" + base
    for name in (base, *(f"{base}-{n}" for n in range(2, 30))):
        if name in taken:
            continue
        if (
            run(
                c, "SELECT 1 FROM devices WHERE tenant=:t AND name=:n", t=tenant, n=name
            ).first()
            is None
        ):
            return name
    return f"{base[:40]}-{secrets.token_hex(3)}"


def enroll(c, user, mode, username, secret, pin, choices, enrollment_target, audit):
    """Create one console device per chosen UniFi site. Returns what was added.

    ``choices`` is a list of ``{"address", "site", "name", "label"}``: the address
    is one ``discover`` returned, the site a Stratum site (created when new).
    """
    from fastapi import HTTPException

    from db import run, vault

    if mode not in MODES:
        raise HTTPException(422, "Choose how Stratum signs in")
    if not choices:
        raise HTTPException(422, "Choose at least one UniFi site")
    account = stored_user(mode, username, pin)
    sealed = vault().encrypt(json.dumps([account, secret]).encode()).decode()
    have = mapped(c, user["tenant"])
    added, names = [], set()
    controllers = set()
    for choice in choices:
        try:
            hosted = UniFiHosted(choice["address"])
        except UniFiProblem as exc:
            raise HTTPException(422, exc.reason) from exc
        if hosted.cloud != (mode == "cloud"):
            raise HTTPException(422, "That site belongs to a different sign-in")
        controllers.add(controller_of(str(hosted)))
        address = str(hosted)
        if address in have:
            raise HTTPException(
                409, f"{have[address]['name']} already reads this UniFi site"
            )
        site = str(choice["site"]).strip()
        pool = enrollment_target(c, user, site, address, cloud=True)
        if run(
            c,
            "SELECT 1 FROM devices WHERE collector=:p AND address=:a",
            p=pool,
            a=address,
        ).first():
            raise HTTPException(
                409, "Another organization already reads this UniFi site"
            )
        name = choice.get("name") or device_name(
            c, user["tenant"], choice.get("label") or hosted.site, names
        )
        if not NAME.fullmatch(name) or name in names:
            raise HTTPException(422, "Use letters, digits, dots and dashes in names")
        if run(
            c,
            "SELECT 1 FROM devices WHERE tenant=:t AND name=:n",
            t=user["tenant"],
            n=name,
        ).first():
            raise HTTPException(409, f"The name {name} is already in use")
        names.add(name)
        uid = secrets.token_hex(12)
        run(
            c,
            """INSERT INTO devices(id,name,address,site,secret,tenant,platform,collector)
            VALUES(:i,:n,:a,:s,:k,:t,'unifi',:p)""",
            i=uid,
            n=name,
            a=address,
            s=site,
            k=sealed,
            t=user["tenant"],
            p=pool,
        )
        audit(c, user, "enroll", uid, site)
        added.append({"id": uid, "name": name, "site": site, "address": address})
    if len(controllers) > 1 and mode != "cloud":
        raise HTTPException(422, "Choose sites of one controller at a time")
    return added


def resign(c, user, uid, mode, username, secret, pin, audit):
    """A new key or password for every site of the same controller. Returns the count."""
    from fastapi import HTTPException

    from db import run, vault

    row = run(
        c,
        """SELECT address,secret FROM devices WHERE id=:i AND tenant=:t
        AND platform='unifi' AND address LIKE '%/%'""",
        i=uid,
        t=user["tenant"],
    ).first()
    if row is None:
        raise HTTPException(404, "Unknown hosted UniFi site")
    hosted = UniFiHosted(row.address)
    if hosted.cloud != (mode == "cloud"):
        raise HTTPException(422, "Choose the way this controller is reached")
    if pin is None and mode != "cloud":
        # Keep the certificate that was confirmed before.
        with contextlib.suppress(Exception):
            pin = UniFiHosted.account(
                json.loads(vault().decrypt(row.secret.encode()))[0]
            )[1]
    sealed = (
        vault()
        .encrypt(json.dumps([stored_user(mode, username, pin), secret]).encode())
        .decode()
    )
    shared = controller_of(row.address)
    count = 0
    for other in run(
        c,
        """SELECT id,name,address,site FROM devices WHERE tenant=:t AND platform='unifi'
        AND address LIKE '%/%'""",
        t=user["tenant"],
    ).fetchall():
        if controller_of(other.address) != shared:
            continue
        run(c, "UPDATE devices SET secret=:k,due=0 WHERE id=:i", k=sealed, i=other.id)
        audit(c, user, "edit device", other.id, other.site, "sign-in")
        count += 1
    return count
