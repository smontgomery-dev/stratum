import asyncio
import base64
import contextlib
import contextvars
import errno
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
import socket
import ssl
import time
from datetime import datetime, timedelta
from pathlib import Path
from typing import ClassVar, NamedTuple, Protocol
from urllib.parse import quote, unquote

import asyncssh
import httpcore
import httpx

import routing
import wireless


class Monitor(Protocol):
    async def collect(self, address: str, username: str, password: str) -> dict: ...


# Set only while a real device test runs (device_capture.Recorder). Polls never set it,
# so nothing a device sends is kept outside a test an administrator started.
RECORDER: contextvars.ContextVar = contextvars.ContextVar("recorder", default=None)


def recorded(client):
    """The HTTP client, reporting its exchanges to a running device test."""
    recorder = RECORDER.get()
    if recorder is not None:
        client.event_hooks = {
            "request": [recorder.request],
            "response": [recorder.response],
        }
    return client


def noted(command, text, failed=False):
    """Command output, passed through, reported to a running device test."""
    recorder = RECORDER.get()
    if recorder is not None:
        recorder.command(command, text, failed)
    return text


def networks_file() -> Path:
    """Management networks a platform administrator allowed in the console.

    Central services share this file in the state volume. Site connectors never
    have it and keep using their own MANAGEMENT_CIDRS.
    """
    return Path(os.getenv("STATE", "state")) / "management-networks"


_added = {"key": None, "value": ""}


def added_networks() -> str:
    path = networks_file()
    try:
        info = path.stat()
    except OSError:
        return ""
    key = (str(path), info.st_mtime_ns, info.st_size)
    if _added["key"] != key:
        try:
            text = path.read_text(encoding="ascii")
        except (OSError, UnicodeDecodeError):
            return ""
        _added.update(key=key, value=",".join(text.split()))
    return _added["value"]


def server_networks() -> str:
    """MANAGEMENT_CIDRS from the environment plus networks added in the console."""
    return ",".join(
        n for n in (os.getenv("MANAGEMENT_CIDRS", "").strip(), added_networks()) if n
    )


class Place(NamedTuple):
    """Where a job runs when its device is at a site with a connector.

    The server signs in to the device itself and the connector passes the traffic
    (site_relay.py). The site has its own networks, all of which must hold an
    address, and its own trusted certificates and SSH host keys."""

    networks: tuple[str, ...]
    ca: str | None = None
    hosts: str | None = None
    site: str = ""  # which site: another one can use the same networks


PLACE: contextvars.ContextVar[Place | None] = contextvars.ContextVar(
    "place", default=None
)


def here(address):
    """What to remember a device by. Two sites, or two organizations, often use the
    same private addresses for different devices."""
    place = PLACE.get()
    return (place.site, address) if place else address


def device_ca():
    """The CA file for device certificates here, or None for the system's CAs."""
    place = PLACE.get()
    return (place and place.ca) or os.getenv("DEVICE_CA") or os.getenv("NX_CA")


def device_hosts():
    """The known_hosts file for devices here, or None. Another site can use the same
    addresses for other devices, so a site never falls back to the server's file."""
    place = PLACE.get()
    return place.hosts if place else os.getenv("DEVICE_KNOWN_HOSTS")


def known_hosts_file():
    """device_hosts() where a connection cannot be made without it."""
    hosts = device_hosts()
    if not hosts:
        raise KeyError("DEVICE_KNOWN_HOSTS")
    return hosts


def permitted(address, networks=None):
    if networks is None and (place := PLACE.get()):
        return all(permitted(address, listed) for listed in place.networks)
    ip = ipaddress.IPv4Address(address)
    return not (
        ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified
    ) and any(
        ip in ipaddress.ip_network(s.strip())
        for s in (server_networks() if networks is None else networks).split(",")
        if s.strip()
    )


def body(data):
    output = data["ins_api"]["outputs"]["output"]
    if isinstance(output, list):
        output = output[0]
    if str(output["code"]) != "200" or not isinstance(output["body"], dict):
        raise ValueError("Command unavailable")
    return output["body"]


# SSH to devices: modern key exchange, MACs and host-key signatures only. SHA-1
# (diffie-hellman-group14-sha1, hmac-sha1, ssh-rsa) is refused unless
# STRATUM_SSH_LEGACY=1 for switch software that offers nothing newer.
MODERN_SSH = {
    "kex_algs": [
        "mlkem768x25519-sha256",
        "curve25519-sha256",
        "curve25519-sha256@libssh.org",
        "ecdh-sha2-nistp521",
        "ecdh-sha2-nistp384",
        "ecdh-sha2-nistp256",
        "diffie-hellman-group-exchange-sha256",
        "diffie-hellman-group18-sha512",
        "diffie-hellman-group16-sha512",
        "diffie-hellman-group14-sha256",
    ],
    "encryption_algs": [
        "chacha20-poly1305@openssh.com",
        "aes256-gcm@openssh.com",
        "aes128-gcm@openssh.com",
        "aes256-ctr",
        "aes192-ctr",
        "aes128-ctr",
    ],
    "mac_algs": [
        "hmac-sha2-256-etm@openssh.com",
        "hmac-sha2-512-etm@openssh.com",
        "umac-128-etm@openssh.com",
        "hmac-sha2-256",
        "hmac-sha2-512",
        "umac-128@openssh.com",
    ],
    "server_host_key_algs": [
        "ssh-ed25519",
        "ecdsa-sha2-nistp521",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp256",
        "rsa-sha2-512",
        "rsa-sha2-256",
    ],
}


# What older switch software still needs (Cisco IOS 12 and 15, early NX-OS): SHA-1
# key exchange and MACs, CBC ciphers and ssh-rsa signatures. Polling never uses
# these. Only the remote console falls back to them, after the modern set found
# nothing in common, with the host key still pinned (console_shell below).
LEGACY_SSH = {
    "kex_algs": [
        "diffie-hellman-group-exchange-sha1",
        "diffie-hellman-group14-sha1",
        "diffie-hellman-group1-sha1",
    ],
    "encryption_algs": ["aes256-cbc", "aes192-cbc", "aes128-cbc", "3des-cbc"],
    "mac_algs": ["hmac-sha1"],
    "server_host_key_algs": ["ssh-rsa"],
}


def ssh_algorithms(legacy=False) -> dict:
    if os.getenv("STRATUM_SSH_LEGACY") == "1":
        return {}
    # asyncssh refuses a whole connection (ValueError) when a named algorithm is
    # not built into this host: UMAC needs libnettle, ML-KEM needs liboqs or a new
    # OpenSSL. A Windows connector service has neither on its PATH, so name only
    # what this process can run. What is left is still the modern set.
    from asyncssh.encryption import get_encryption_algs
    from asyncssh.kex import get_kex_algs
    from asyncssh.mac import get_mac_algs

    built = {
        "kex_algs": get_kex_algs(),
        "encryption_algs": get_encryption_algs(),
        "mac_algs": get_mac_algs(),
    }
    return {
        key: [
            name
            for name in value + (LEGACY_SSH[key] if legacy else [])
            if key not in built or name.encode("ascii") in built[key]
        ]
        for key, value in MODERN_SSH.items()
    }


def ssh_connect(*args, legacy=False, **kwargs):
    """asyncssh.connect with the algorithm policy above. A certificate pin stays local."""
    import asyncssh

    if "username" in kwargs:
        kwargs["username"] = account(kwargs["username"])[0]
    # Stratum logs in with the stored password only. Without this, asyncssh on a
    # Windows connector also prepares Kerberos (SSPI) for the service account.
    kwargs.setdefault("gss_host", None)
    return asyncssh.connect(*args, **ssh_algorithms(legacy), **kwargs)


def console_legacy() -> bool:
    """Whether the remote console may fall back to LEGACY_SSH for an old switch."""
    return os.getenv("STRATUM_CONSOLE_LEGACY", "on") != "off"


class _ShellLogin:
    """Answers a login the switch asks for inside the shell, once, at its start.

    A Cisco Business switch without ``ip ssh password-auth`` (the factory setting)
    lets every SSH client in and asks "User Name:" and "Password:" in the shell, so
    the console would open on a login prompt. The questions count only as the first
    thing the switch says, in that order; anything else hands the shell over as it is,
    and so does a refused login, which then shows on the screen.
    """

    USER = re.compile(r"(?i)^\s*user ?name: ?$")
    PASSWORD = re.compile(r"(?i)^\s*password: ?$")
    ESCAPES = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")

    def __init__(self, proc, username, password):
        self._proc = proc
        self._username = username
        self._steps = [(self.USER, username), (self.PASSWORD, password)]
        self._heard = ""

    def __getattr__(self, name):
        return getattr(self._proc, name)

    @property
    def stdout(self):
        return self

    async def read(self, n=-1):
        block = await self._proc.stdout.read(n)
        if not self._steps or not block:
            return block
        self._heard += block
        text = self.ESCAPES.sub("", self._heard).replace("\r", "").strip("\n")
        if len(self._steps) == 1:
            # The switch echoes the name before it asks for the password.
            text = text.removeprefix(self._username)
        pattern, answer = self._steps[0]
        if pattern.match(text):
            self._steps.pop(0)
            self._heard = ""
            self._proc.stdin.write(answer + "\n")
        elif len(text) > 40 or text.count("\n") > 1:
            self._steps = []
        return block


@contextlib.asynccontextmanager
async def console_shell(address, username, password, known_hosts, legacy=True):
    """One interactive shell on a switch for the remote console: (process, old).

    The same call for every platform, from the server and from a site connector.
    The host key is pinned by the caller. The login answers a password prompt or
    a keyboard-interactive one (TACACS+ and RADIUS logins, Arista, Junos), and one
    the shell asks itself (Cisco Business). When
    the switch shares no modern algorithm, one more attempt adds LEGACY_SSH and
    old is True, so the caller can say so.
    """
    import asyncssh

    entered = False
    for old in (False, True):
        try:
            async with (
                ssh_connect(
                    address,
                    legacy=old,
                    port=22,
                    username=username,
                    password=password,
                    known_hosts=known_hosts,
                    config=None,
                    agent_path=None,
                    client_keys=None,
                    preferred_auth="password,keyboard-interactive",
                    connect_timeout=8,
                    login_timeout=8,
                    # Notice a switch that stopped answering within a minute, and
                    # keep firewalls between here and the switch from dropping a
                    # quiet session.
                    keepalive_interval=15,
                    keepalive_count_max=4,
                ) as session,
                session.create_process(
                    term_type="xterm-256color",
                    term_size=(100, 28),
                    stderr=asyncssh.STDOUT,
                    encoding="utf-8",
                    errors="replace",
                ) as proc,
            ):
                entered = True
                yield _ShellLogin(proc, username, password), old
            return
        except asyncssh.KeyExchangeFailed:
            if entered or old or not legacy:
                raise


async def console_key(address, legacy=True, read=None):
    """The host key for the console to pin, read with LEGACY_SSH when needed."""
    import asyncssh

    read = read or host_key
    try:
        return await read(address)
    except asyncssh.KeyExchangeFailed:
        if not legacy:
            raise
        return await read(address, legacy=True)


async def host_key(address, port=22, legacy=False):
    """The SSH host key a device offers, read without logging in, under the same
    algorithm policy as ssh_connect. The remote console pins it (gateway.py)."""
    import asyncssh

    policy = ssh_algorithms(legacy)
    options = {
        k: policy[k] for k in ("kex_algs", "server_host_key_algs") if k in policy
    }
    if legacy and policy:
        # The key arrives only after ciphers and MACs are agreed as well.
        options["options"] = asyncssh.SSHClientConnectionOptions(
            encryption_algs=policy["encryption_algs"], mac_algs=policy["mac_algs"]
        )
    key = await asyncio.wait_for(
        asyncssh.get_server_host_key(address, port, config=None, **options), 15
    )
    if key is None:
        raise asyncssh.Error(0, "no host key")
    return key


def known_hosts_line(address, key):
    kind, blob = key.export_public_key("openssh").decode().split()[:2]
    return f"{address} {kind} {blob}"


# Why a console session did not open, as fixed text for the administrator. A
# site connector reports only the code; device and library text never travels.
SSH_FAILURES = {
    "login": "The switch refused the SSH login. Check the console login under Change SSH login or key.",
    "host_key": "The switch presented a different SSH key than the one confirmed. Read and confirm the key again.",
    "algorithms": "The switch offers no SSH algorithm Stratum accepts. Enable current SSH algorithms on the switch.",
    "unreachable": "No SSH answer from the switch. Check that SSH is enabled and reachable on port 22.",
    "shell": "The switch accepted the login but did not open a terminal.",
    "site": "The Stratum Relay could not open the SSH session. Check that it is connected and up to date.",
    "failed": "The SSH session could not be opened.",
}


def ssh_failure(exc) -> str:
    """The SSH_FAILURES code for an exception from opening a console session."""
    import asyncssh

    if isinstance(exc, asyncssh.PermissionDenied):
        return "login"
    if isinstance(exc, (asyncssh.HostKeyNotVerifiable, asyncssh.KeyImportError)):
        return "host_key"
    if isinstance(exc, asyncssh.KeyExchangeFailed):
        return "algorithms"
    if isinstance(exc, (asyncssh.ChannelOpenError, asyncssh.ProcessError)):
        return "shell"
    if isinstance(exc, (OSError, TimeoutError, asyncssh.DisconnectError)):
        return "unreachable"
    if isinstance(exc, asyncssh.Error):
        return "shell"
    return "failed"


def failure_kind(exc) -> str:
    """The exception's class name for the log: an identifier, never device text."""
    name = type(exc).__name__
    return name[:60] if name.isidentifier() else "Exception"


# A switch whose HTTPS certificate no CA bundle verifies, such as the self-signed
# certificate every Catalyst ships with, is trusted by its SHA-256 fingerprint. The
# administrator confirms the fingerprint once and it is stored after the login as
# ``<login>;pin=<sha256>``, the form UniFi already uses. The stored account travels
# unchanged to site connectors. Only the login reaches the device; the pin selects
# the pinned transport below (see "Certificate pinning").
ACCOUNT_PIN = re.compile(r";pin=([0-9a-f]{64})$")
# HTTPS platforms that accept a pin, and Cisco Business, where the pin is the SHA-256
# of the SSH host key. Classic IOS uses a known_hosts file; UniFi keeps its own
# site;pin=;port= field.
PINNABLE = frozenset(
    (
        "nxos",
        "eos",
        "iosxe",
        "sonic",
        "junos",
        "os10",
        "aoscx",
        "aoss",
        "c9800",
        "aos8",
        "esxi",
        "proxmox",
        "hyperv",
        "cbs",
    )
)
# Virtualization hosts. Keep in step with the role "host" in platforms.py.
HOSTS = ("esxi", "proxmox", "hyperv")
PORTS = {
    "junos": 3443,
    "aos8": 4343,
    "ios": 22,
    "cbs": 22,
    "proxmox": 8006,
    "hyperv": 5986,
}


def account(username):
    """The device login and the confirmed certificate pin, or None."""
    text = str(username or "")
    found = ACCOUNT_PIN.search(text)
    return (text[: found.start()], found.group(1)) if found else (text, None)


def with_pin(username, pin):
    """The stored account with a newly confirmed pin in place of any earlier one."""
    return f"{account(username)[0]};pin={pin}"


def device_trust(transport, pin):
    """The transport and TLS settings for one device connection."""
    if pin and transport is None:
        return pinned_transport(pin), pin_context()
    return transport, ssl.create_default_context(cafile=device_ca())


class HttpsMonitor:
    async def identity(self, client) -> dict:
        raise NotImplementedError

    def __init__(self, transport=None):
        self.transport = transport

    def client(self, address, username, password):
        if not permitted(address):
            raise PermissionError()
        login, pin = account(username)
        transport, verify = device_trust(self.transport, pin)
        return recorded(
            httpx.AsyncClient(
                base_url=f"https://{address}",
                verify=verify,
                auth=(login, password),
                trust_env=False,
                timeout=8,
                transport=transport,
            )
        )


# Twenty years. Anything longer is a counter or clock problem, not an uptime.
UPTIME_MAX = 20 * 365 * 86400


def uptime_seconds(value):
    """Whole seconds since the device last started, or None when not plausible."""
    if isinstance(value, bool):
        return None
    try:
        seconds = int(float(value))
    except (TypeError, ValueError, OverflowError):
        return None
    return seconds if 0 <= seconds <= UPTIME_MAX else None


def uptime_since(booted, current=None):
    """Uptime from a boot moment in Unix seconds, against the device or poller clock."""
    try:
        booted = float(booted)
        current = time.time() if current is None else float(current)
    except (TypeError, ValueError, OverflowError):
        return None
    return uptime_seconds(current - booted) if booted > 0 else None


def yang_moment(value):
    """A YANG date-and-time string as Unix seconds."""
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        return datetime.fromisoformat(value.strip()).timestamp()
    except ValueError:
        return None


UPTIME_TEXT = re.compile(
    r"(\d+)\s+(year|week|day|hour|minute|second)s?\b", re.IGNORECASE
)
UPTIME_UNITS = {
    "year": 365 * 86400,
    "week": 7 * 86400,
    "day": 86400,
    "hour": 3600,
    "minute": 60,
    "second": 1,
}


def uptime_text(value):
    """'1 year, 2 weeks, 3 days, 4 hours, 5 minutes' as seconds."""
    parts = UPTIME_TEXT.findall(value or "")
    if not parts:
        return None
    return uptime_seconds(sum(int(n) * UPTIME_UNITS[unit.lower()] for n, unit in parts))


def nxos_uptime(v):
    """NX-API show version: kern_uptm_days/hrs/mins/secs (kernel uptime)."""
    keys = ("kern_uptm_days", "kern_uptm_hrs", "kern_uptm_mins", "kern_uptm_secs")
    values = [uptime_seconds(v.get(k)) for k in keys]
    if any(x is None for x in values):
        return None
    days, hours, minutes, seconds = values
    return uptime_seconds(days * 86400 + hours * 3600 + minutes * 60 + seconds)


def nxos_release(value):
    if not isinstance(value, str):
        return None
    return value.split(" [build", 1)[0].strip() or None


class Nexus(HttpsMonitor):
    async def _show(self, client, command):
        payload = {
            "version": "1.0",
            "type": "cli_show",
            "chunk": "0",
            "sid": "1",
            "input": command,
            "output_format": "json",
        }
        response = await client.post("/ins", json={"ins_api": payload})
        response.raise_for_status()
        return body(response.json())

    async def identity(self, client):
        v = await self._show(client, "show version")
        return {
            "model": v.get("chassis_id") or v.get("chassis_id_str"),
            # 9.x and later report nxos_ver_str; older trains only the
            # kickstart / system strings, sometimes with a "[build ...]" suffix.
            "release": nxos_release(
                v.get("nxos_ver_str")
                or v.get("kickstart_ver_str")
                or v.get("sys_ver_str")
            ),
            "serial": v.get("proc_board_id"),
            "hostname": v.get("host_name"),
            "uptime_seconds": nxos_uptime(v),
        }

    async def collect(self, address: str, username: str, password: str) -> dict:
        async with self.client(address, username, password) as client:
            result: dict = dict(
                await self.identity(client), status="online", ports=None
            )
            try:
                rows = (await self._show(client, "show interface status"))[
                    "TABLE_interface"
                ]["ROW_interface"]
                if isinstance(rows, dict):
                    rows = [rows]
                result["ports"] = [
                    {
                        "port": r["interface"],
                        "state": r["state"],
                        "speed": r.get("speed"),
                        "vlan": r.get("vlan"),
                        "description": r.get("name"),
                    }
                    for r in rows
                ]
            except (ValueError, KeyError, TypeError, IndexError, httpx.HTTPError):
                result["status"] = "partial"
            return result


def speed(value):
    if value is None:
        return None
    if str(value).isdigit():
        for scale, unit in ((10**9, "G"), (10**6, "M"), (10**3, "K")):
            if int(value) >= scale:
                return f"{int(value) / scale:g}{unit}"
        return str(value)
    return (
        str(value)
        .split(":")[-1]
        .removeprefix("SPEED_")
        .replace("GB", "G")
        .replace("MB", "M")
    )


def port(name, state, rate=None, description=None, vlan=None):
    if not name or not isinstance(state, str) or not state:
        raise ValueError("Missing interface identity or link state")
    state = state.lower().removeprefix("if-oper-state-")
    state = {"ready": "connected", "up": "connected", "no-pass": "down"}.get(
        state, state
    )
    return {
        "port": name,
        "state": state,
        "speed": speed(rate),
        "description": description,
        "vlan": vlan,
    }


class StructuredMonitor(HttpsMonitor):
    async def supplement(self, client, result, deadline):
        pass

    async def interfaces(self, client) -> list:
        raise NotImplementedError

    async def collect(self, address: str, username: str, password: str) -> dict:
        async with self.client(address, username, password) as client:
            deadline = asyncio.get_running_loop().time() + 23
            result: dict = {
                "model": None,
                "release": None,
                "serial": None,
                "hostname": None,
                "uptime_seconds": None,
                "ports": None,
                "status": "online",
            }
            for method in (self.identity, self.interfaces):
                try:
                    if method == self.identity:
                        result.update(await self.identity(client))
                    else:
                        rows = await self.interfaces(client)
                        if rows:
                            result["ports"] = rows
                except httpx.HTTPStatusError as exc:
                    if exc.response.status_code not in (403, 404, 405, 501):
                        raise
                except (KeyError, IndexError, ValueError, TypeError, AttributeError):
                    continue
            if not any(result[k] for k in ("hostname", "release", "serial", "model")):
                result.update(status="partial", reason="Device identity unavailable")
            if result["ports"] is None:
                if result["status"] == "partial":
                    raise ValueError("No supported responses")
                result.update(status="partial", reason="Interface data unavailable")
            if result["ports"]:
                await self.supplement(client, result, deadline)
            return result


class Arista(StructuredMonitor):
    async def _show(self, client, command):
        response = await client.post(
            "/command-api",
            json={
                "jsonrpc": "2.0",
                "method": "runCmds",
                "id": 1,
                "params": {"version": 1, "cmds": [command], "format": "json"},
            },
        )
        response.raise_for_status()
        rpc = response.json()
        if "error" in rpc or rpc.get("id") != 1:
            raise ValueError("Command unavailable")
        return rpc["result"][0]

    async def identity(self, client):
        v = await self._show(client, "show version")
        return {
            "model": v.get("modelName"),
            "release": v.get("version"),
            # vEOS and cEOS report an empty serial number.
            "serial": v.get("serialNumber") or None,
            # Seconds since boot (float), EOS show version.
            "uptime_seconds": uptime_seconds(v.get("uptime")),
        }

    async def interfaces(self, client):
        rows = (await self._show(client, "show interfaces status"))["interfaceStatuses"]
        return [
            port(
                name,
                r["linkStatus"],
                r.get("bandwidth"),
                r.get("description"),
                (r.get("vlanInformation") or {}).get("vlanId"),
            )
            for name, r in rows.items()
        ]


async def yang(client, path, field):
    response = await client.get(
        "/restconf/data/" + path, headers={"Accept": "application/yang-data+json"}
    )
    response.raise_for_status()
    payload = response.json()
    return payload[field]


async def optional(client, path, field):
    try:
        return await yang(client, path, field)
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code in (401, 429):
            raise
    except (KeyError, ValueError, TypeError):
        return None
    return None


async def ios_xe_identity(client):
    native = "Cisco-IOS-XE-native:"
    name = await optional(client, native + "native/hostname", native + "hostname")
    release = await optional(client, native + "native/version", native + "version")
    hardware = "Cisco-IOS-XE-device-hardware-oper:"
    parts = await optional(
        client,
        hardware + "device-hardware-data/device-hardware/device-inventory",
        hardware + "device-inventory",
    )
    chassis = [
        p
        for p in (parts if isinstance(parts, list) else [])
        if isinstance(p, dict) and p.get("hw-type") == "hw-type-chassis"
    ]
    # Multiple chassis may indicate a stack. Don't attribute a member serial to the stack.
    unit = chassis[0] if len(chassis) == 1 else {}
    # boot-time and current-time both come from the device clock, so the
    # difference is right even when the device and poller clocks disagree.
    system = await optional(
        client,
        hardware + "device-hardware-data/device-hardware/device-system-data",
        hardware + "device-system-data",
    )
    system = system if isinstance(system, dict) else {}
    # native/version is the configuration's "version 17.18" line: the train only. The
    # running image ("..., Version 17.09.04a, ...") gives the full release that CVE
    # matching needs. IOS XE pads with zeros; 17.09.04a is reported as 17.9.4a.
    full = re.search(
        r"\bVersion\s+(\d+\.\d+\.\d+[A-Za-z0-9]*)",
        str(system.get("software-version") or ""),
    )
    if full:
        release = re.sub(r"(?<![\d])0+(?=\d)", "", full[1])
    booted = yang_moment(system.get("boot-time"))
    current = yang_moment(system.get("current-time"))
    return {
        "hostname": name,
        "release": release,
        "model": unit.get("part-number"),
        "serial": unit.get("serial-number"),
        "uptime_seconds": uptime_since(booted, current) if booted and current else None,
    }


def xe_port(name):
    """Normalize IOS XE short and long interface IDs before joining tables."""
    aliases = {
        "gigabitethernet": "gi",
        "tengigabitethernet": "te",
        "twentyfivegige": "twe",
        "fortygigabitethernet": "fo",
        "hundredgige": "hu",
        "port-channel": "po",
        "fastethernet": "fa",
        "twogigabitethernet": "tw",
        "fivegigabitethernet": "fi",
    }
    return re.sub(
        r"^[a-z-]+", lambda m: aliases.get(m[0], m[0]), str(name or "").strip().lower()
    )


def xe_mac(value):
    digits = re.sub(r"[.:-]", "", str(value)).lower()
    if (
        re.fullmatch("[0-9a-f]{12}", digits)
        and int(digits, 16)
        and not int(digits[:2], 16) & 1
    ):
        return ":".join(digits[i : i + 2] for i in range(0, 12, 2))
    return None


def xe_rate(value):
    # Cisco-IOS-XE-interfaces-oper intf-statistics reports decimal kilobits/s.
    return int(value) * 1000 if re.fullmatch(r"[0-9]{1,10}", str(value)) else None


def arp_addresses(ips):
    """The address of a learned client. One MAC with several addresses in a VLAN is
    ambiguous for a client list, but it is what ARP spoofing looks like, so all of them
    are reported beside it (lan_threats.py)."""
    if len(ips) == 1:
        return {"ip": next(iter(ips))}
    return {"ip": None, "ips": sorted(ips)[:32]} if ips else {"ip": None}


def xe_label(value):
    return (
        value.strip()
        if isinstance(value, str)
        and value.strip()
        and value.isprintable()
        and len(value) <= 160
        else None
    )


def xe_ip(value):
    try:
        ip = ipaddress.ip_address(str(value))
        return str(ip) if not (ip.is_unspecified or ip.is_multicast) else None
    except ValueError:
        return None


def secure_entries(table, ports, *, nexus=False):
    """Only the switch's secure-address table establishes membership, never the FDB."""
    if not isinstance(table, dict):
        return None
    names = {xe_port(p["port"]).replace("ethernet", "eth"): p["port"] for p in ports}
    records: dict = {}

    def add(name, entry, address, vlan, kind):
        port_name = names.get(xe_port(name).replace("ethernet", "eth"))
        mac = xe_mac(entry.get(address))
        vid = entry.get(vlan)
        if not port_name:
            return
        if (
            not mac
            or not re.fullmatch(r"[0-9]{1,4}", str(vid))
            or not 1 <= int(vid) <= 4094
        ):
            raise ValueError()
        source = {
            "configured": "static",
            "static": "static",
            "sticky": "sticky",
            "dynamic": "dynamic",
        }.get(kind)
        if not source:
            raise ValueError()
        records[port_name, mac, int(vid)] = {
            "port": port_name,
            "mac": mac,
            "vlan": int(vid),
            "type": source,
        }
        if len(records) > 30000:
            raise ValueError()

    try:
        if nexus:
            rows = table["TABLE_eth_port_sec_mac_addrs"]["ROW_eth_port_sec_mac_addrs"]
            if isinstance(rows, dict):
                rows = [rows]
            for row in rows:
                add(
                    row["if_index"],
                    row,
                    "mac_addr",
                    "vlan_id",
                    row["type"].lower().removesuffix("_mac"),
                )
        else:
            for group in table["psecure-state"]:
                for entry in group.get("psecure-entry", group.get("psecure-param", [])):
                    add(
                        group["if-name"],
                        entry,
                        "mac",
                        "vlan",
                        entry["type"].removeprefix("psecure-"),
                    )
        return list(records.values())
    except (KeyError, TypeError, AttributeError, ValueError):
        return None


def poe_unit(unit, used, budget):
    """Power over Ethernet of one switch or stack member, in watts. A unit without a
    budget delivers no power and is left out."""
    try:
        used, budget = float(used), float(budget)
    except (TypeError, ValueError):
        return None
    if not (0 < budget <= 100000 and 0 <= used <= 100000):
        return None
    return {
        "unit": str(unit)[:20],
        "used": round(used, 1),
        "budget": round(budget, 1),
    }


def poe_units(rows):
    """What a poll reports as "poe": every unit that delivers power, or nothing."""
    found = [r for r in rows if r][:32]
    return {"poe": found} if found else {}


def xe_security_error(row):
    ext = row.get("intf-ext-state")
    if not isinstance(ext, dict) or ext.get("error-type") != "port-error-disable":
        return {}
    if row.get("oper-status") == "if-oper-state-ready":
        return {}
    return {
        "state": "err-disabled",
        "security_locked": ext.get("port-error-reason") == "port-err-psecure-violation",
    }


# Releases whose published YANG (YangModels/yang vendor/cisco/xe) carries every
# path and leaf Catalyst.normalize reads: interfaces, matm, lldp, cdp and arp
# oper data from 16.12, psecure-oper from 17.6. The 26.1.1 and 26.2.1 trees (the
# release after 17.18) only add leaves to these models. See docs/compatibility-matrix.md.
XE_TABLES = r"^(?:16\.12|17\.(?:[3-9]|1[0-8])|26\.[12])(?:\.|$)"
# The subset that publishes Cisco-IOS-XE-psecure-oper.
XE_SECURE = r"^(?:17\.(?:[6-9]|1[0-8])|26\.[12])(?:\.|$)"


def switchports(config, ports):
    """Mark IOS XE trunks and access VLANs from the native interface configuration.

    Only `switchport mode` and `switchport access vlan` are read, from
    switchport-config/switchport (16.12 and later) or switchport (older trees).
    A port without an explicit mode is left as the port poll reported it.
    """
    if not isinstance(config, dict):
        return
    names = {xe_port(p["port"]): p for p in ports}
    for kind, rows in config.items():
        if not isinstance(rows, list) or not re.fullmatch(r"[A-Za-z-]+", str(kind)):
            continue
        for row in rows:
            if not isinstance(row, dict):
                continue
            target = names.get(xe_port(f"{kind}{row.get('name')}"))
            if target is None:
                continue
            sw = (row.get("switchport-config") or {}).get("switchport") or row.get(
                "switchport"
            )
            if not isinstance(sw, dict):
                continue
            mode = sw.get("Cisco-IOS-XE-switch:mode") or {}
            if not isinstance(mode, dict):
                continue
            if "trunk" in mode:
                target["vlan"] = "trunk"
            elif "access" in mode:
                vid = (
                    (sw.get("Cisco-IOS-XE-switch:access") or {}).get("vlan") or {}
                ).get("vlan")
                vid = str(vid) if str(vid).isdecimal() else "1"
                target["vlan"] = vid if 1 <= int(vid) <= 4094 else None


class Catalyst(StructuredMonitor):
    """IOS XE operational YANG. Optional tables never replace a good port poll."""

    SECURE = "Cisco-IOS-XE-psecure-oper:psecure-oper-data"
    MAC = "Cisco-IOS-XE-matm-oper:matm-oper-data"
    LLDP = "Cisco-IOS-XE-lldp-oper:lldp-entries"
    CDP = "Cisco-IOS-XE-cdp-oper:cdp-neighbor-details"
    ARP = "Cisco-IOS-XE-arp-oper:arp-data"
    # The switch's own power budget per stack member or module, as `show power inline`
    # has it. A switch without PoE answers 404.
    POE = "Cisco-IOS-XE-poe-oper:poe-oper-data/poe-module"
    # Interface configuration, of which only the switchport mode and access VLAN are kept.
    SWITCHPORT = "Cisco-IOS-XE-native:native/interface"

    async def table(self, client, path):
        async with client.stream(
            "GET",
            "/restconf/data/" + path,
            headers={"Accept": "application/yang-data+json"},
        ) as response:
            response.raise_for_status()
            data = bytearray()
            async for chunk in response.aiter_bytes(65536):
                if len(data) + len(chunk) > 8 * 1024 * 1024:
                    return None
                data.extend(chunk)
        return json.loads(data)[path]

    @staticmethod
    def normalize(tables, ports):
        names = {xe_port(p["port"]): p["port"] for p in ports}
        peers: dict = {}
        labels: dict = {}
        addresses: dict = {}

        def peer(
            local,
            remote,
            name,
            ip,
            mac=None,
            *,
            cdp=False,
            platform=None,
            capabilities=None,
        ):
            interface = names.get(xe_port(local))
            name = xe_label(name)
            ip = xe_ip(ip)
            if not interface:
                return
            # A neighbor can use a MAC as its port ID or system name. Never
            # copy such identifiers into the public topology record.
            if xe_mac(name):
                name = None
            if xe_mac(remote):
                remote = None
            if not (name or ip):
                return
            if name and mac:
                labels.setdefault((interface, mac), set()).add(name)
            # Do not collapse distinct peers on shared media just because
            # both advertise the same remote port (e.g. "eth0").
            key = (interface, xe_port(remote), (name or ip).casefold())
            entry = peers.setdefault(
                key,
                {
                    "port": interface,
                    "remote_port": xe_label(remote),
                    "remote_name": name,
                    "remote_address": ip,
                    "protocol": "CDP" if cdp else "LLDP",
                    "platform": None,
                    "capabilities": [],
                },
            )
            if cdp:
                if entry["protocol"] == "LLDP":
                    entry["protocol"] = "LLDP + CDP"
                entry["remote_address"] = entry["remote_address"] or ip
                if not xe_mac(platform):
                    entry["platform"] = xe_label(platform)
            elif isinstance(capabilities, dict):
                # These YANG empty leaves are encoded as [null] in JSON.
                roles = (
                    "telephone",
                    "access-point",
                    "router",
                    "bridge",
                    "station",
                    "repeater",
                    "docsis",
                )
                entry["capabilities"] = [
                    role for role in roles if capabilities.get(role) == [None]
                ]

        neighbors = False
        try:
            lldp = tables["lldp"]
            for row in lldp.get("lldp-intf-details", []):
                for n in row.get("lldp-neighbor-details", []):
                    ip = next(
                        (
                            a.get("mgmt-addr")
                            for a in n.get("mgmt-addrs", [])
                            if xe_ip(a.get("mgmt-addr"))
                        ),
                        None,
                    )
                    peer(
                        row["if-name"],
                        n.get("port-id"),
                        n.get("system-name"),
                        ip,
                        xe_mac(n.get("peer-src-mac")),
                        capabilities=n.get("enabled-capabilities"),
                    )
            if not lldp.get("lldp-intf-details"):
                for n in lldp.get("lldp-entry", []):
                    peer(
                        n["local-interface"],
                        n.get("connecting-interface"),
                        n.get("device-id"),
                        None,
                        capabilities=n.get("capabilities"),
                    )
            neighbors = True
        except (KeyError, TypeError, AttributeError):
            pass
        try:
            for n in tables["cdp"].get("cdp-neighbor-detail", []):
                peer(
                    n["local-intf-name"],
                    n.get("port-id"),
                    n.get("device-name") or n.get("device-id"),
                    xe_ip(n.get("mgmt-address")) or n.get("ip-address"),
                    xe_mac(n.get("neighbor-port-mac")),
                    cdp=True,
                    platform=n.get("platform-name"),
                )
            neighbors = True
        except (KeyError, TypeError, AttributeError):
            pass
        try:
            for vrf in tables["arp"].get("arp-vrf", []):
                for row in vrf.get("arp-entry", vrf.get("arp-oper", [])):
                    svi = re.fullmatch(
                        r"vlan(\d+)", str(row.get("interface")), re.IGNORECASE
                    )
                    ip = xe_ip(row.get("address"))
                    if svi and ip:
                        addresses.setdefault(
                            (xe_mac(row.get("hardware")), int(svi[1])), set()
                        ).add(ip)
        except (KeyError, TypeError, AttributeError):
            addresses.clear()
        result = {
            "neighbors": list(peers.values()) if neighbors else None,
            "_learned": None,
        }
        records = {}
        try:
            for table in tables["mac"].get("matm-table", []):
                for row in table.get("matm-mac-entry", []):
                    if row["mat-addr-type"].split(":")[-1] != "dynamic":
                        continue
                    mac = xe_mac(row["mac"])
                    vlan = int(row.get("vlan-id-number", table.get("vlan-id-number")))
                    if not mac or not 1 <= vlan <= 4094:
                        continue
                    interface = names.get(xe_port(row["port"])) or xe_label(row["port"])
                    if not interface:
                        continue
                    ips = addresses.get((mac, vlan), set())
                    advertised = labels.get((interface, mac), set())
                    records[interface, mac, vlan] = {
                        "port": interface,
                        "mac": mac,
                        "vlan": vlan,
                        **arp_addresses(ips),
                        "name": next(iter(advertised))
                        if len(advertised) == 1
                        else None,
                    }
                    if len(records) > 30000:
                        return result
            result["_learned"] = list(records.values())
        except (TypeError, ValueError, KeyError, AttributeError):
            pass
        return result

    async def supplement(self, client, result, deadline):
        if not re.match(XE_TABLES, str(result.get("release"))):
            return
        tables = {}
        for key, path in (
            ("mac", self.MAC),
            ("lldp", self.LLDP),
            ("cdp", self.CDP),
            ("arp", self.ARP),
            ("secure", self.SECURE),
        ):
            try:
                async with asyncio.timeout_at(
                    min(deadline, asyncio.get_running_loop().time() + 4)
                ):
                    tables[key] = await self.table(client, path)
            except httpx.HTTPStatusError as exc:
                if exc.response.status_code in (401, 429):
                    break
                if (
                    key == "secure"
                    and exc.response.status_code == 404
                    and re.match(XE_SECURE, str(result.get("release")))
                ):
                    # RESTCONF answers 404 for an empty operational container. On releases
                    # that publish psecure-oper this means no port has a secure address.
                    tables[key] = {"psecure-state": []}
            except (TimeoutError, httpx.HTTPError, ValueError, KeyError, TypeError):
                continue
        result.update(self.normalize(tables, result["ports"]))
        result["_secure"] = secure_entries(tables.get("secure"), result["ports"])
        try:
            async with asyncio.timeout_at(
                min(deadline, asyncio.get_running_loop().time() + 4)
            ):
                config = await self.config_table(client)
        except (TimeoutError, httpx.HTTPError, ValueError, KeyError, TypeError):
            config = None
        switchports(config, result["ports"])
        try:
            async with asyncio.timeout_at(
                min(deadline, asyncio.get_running_loop().time() + 4)
            ):
                rows = await yang(client, self.POE, "Cisco-IOS-XE-poe-oper:poe-module")
            result.update(
                poe_units(
                    poe_unit(
                        r.get("module"), r.get("used-power"), r.get("available-power")
                    )
                    for r in rows
                )
            )
        except (
            TimeoutError,
            httpx.HTTPError,
            ValueError,
            KeyError,
            TypeError,
            AttributeError,
        ):
            pass

    async def config_table(self, client):
        async with client.stream(
            "GET",
            "/restconf/data/" + self.SWITCHPORT,
            headers={"Accept": "application/yang-data+json"},
        ) as response:
            response.raise_for_status()
            data = bytearray()
            async for chunk in response.aiter_bytes(65536):
                if len(data) + len(chunk) > 8 * 1024 * 1024:
                    return None
                data.extend(chunk)
        return json.loads(data)["Cisco-IOS-XE-native:interface"]

    async def identity(self, client):
        return await ios_xe_identity(client)

    async def interfaces(self, client):
        path = "Cisco-IOS-XE-interfaces-oper:interfaces"
        rows = (await yang(client, path, path))["interface"]
        return [
            {
                **port(
                    r["name"], r["oper-status"], r.get("speed"), r.get("description")
                ),
                **xe_security_error(r),
                "rx_bps": xe_rate(stats.get("rx-kbps")),
                "tx_bps": xe_rate(stats.get("tx-kbps")),
            }
            for r in rows
            for stats in [
                r["statistics"] if isinstance(r.get("statistics"), dict) else {}
            ]
        ]


def wireless_count(value):
    # These IOS XE 17.12.1 leaves are uint32. A missing counter is not a zero.
    if type(value) is int and 0 <= value <= 0xFFFFFFFF:
        return value
    return None


def wireless_text(value):
    if isinstance(value, str) and value.strip() and len(value) <= 255:
        return value.strip()
    return None


def wireless_ip(value):
    # A disconnected AP keeps 0.0.0.0 in ap-join-info. That is not an address.
    try:
        ip = ipaddress.ip_address(wireless_text(value))
    except ValueError:
        return None
    return None if ip.is_unspecified or ip.is_multicast else str(ip)


def wlan_profiles(rows, platform, site=None):
    """Keep configured profiles distinct even when SSIDs match. Never carry security settings."""
    if not isinstance(rows, list) or len(rows) > 4096:
        return None
    profiles = []
    for row in rows:
        if not isinstance(row, dict):
            return None
        if platform == "c9800":
            vap = wireless.child(row, "apf-vap-id-data")
            name, enabled = vap.get("ssid"), vap.get("wlan-status")
        elif platform == "aos8":
            essid = wireless.child(row, "essid")
            name = essid.get("essid", essid.get("value"))
            enabled = wireless.child(row, "ssid_enable").get("_present")
        else:
            name, enabled = row.get("name"), row.get("enabled")
        ssid = wireless.ssid(name)
        if not ssid or not ssid.isprintable():
            continue
        profiles.append(
            {
                "ssid": ssid,
                "enabled": enabled if type(enabled) is bool else None,
                "profile": wireless.label(row.get("profile-name"))
                if platform != "unifi"
                else None,
                "site": wireless.label(site),
            }
        )
    return profiles if profiles or not rows else None


class ArubaMobility(HttpsMonitor):
    """ArubaOS 8.10 local Mobility Controller node, HTTPS with session cookie and CSRF."""

    async def collect(self, address: str, username: str, password: str) -> dict:
        if not permitted(address):
            raise PermissionError()
        username, pin = account(username)
        transport, verify = device_trust(self.transport, pin)
        async with recorded(
            httpx.AsyncClient(
                base_url=f"https://{address}:4343/v1/",
                verify=verify,
                trust_env=False,
                timeout=6,
                transport=transport,
            )
        ) as client:
            login = await client.post(
                "api/login", data={"username": username, "password": password}
            )
            login.raise_for_status()
            auth = login.json()["_global_result"]
            if str(auth.get("status")) != "0":
                raise ValueError("Controller login failed")
            try:
                # Older 8.x releases may omit the CSRF token. These GET reads do not need one.
                if auth.get("X-CSRF-Token"):
                    client.headers["X-CSRF-Token"] = auth["X-CSRF-Token"]
                if "SESSION" not in client.cookies:
                    client.cookies.set("SESSION", auth["UIDARUBA"])
                response = await client.get(
                    "configuration/object/ssid_prof",
                    params={"config_path": "/mm/mynode"},
                )
                response.raise_for_status()
                payload = response.json()
                if str(payload.get("_global_result", {}).get("status", "0")) != "0":
                    raise ValueError("Profiles unavailable")
                rows = payload["_data"]["ssid_prof"]
                profiles = wlan_profiles(
                    [rows] if isinstance(rows, dict) else rows, "aos8"
                )
                if profiles is None:
                    raise ValueError("Profiles unavailable")
            finally:
                with contextlib.suppress(httpx.HTTPError):
                    await client.get("api/logout")
        return {
            "status": "partial",
            "reason": "SSID profiles only. AP and client telemetry unavailable.",
            "model": None,
            "hostname": None,
            "release": None,
            "serial": None,
            "ports": None,
            "joined_aps": None,
            "clients": None,
            "access_points": None,
            "_wlans": profiles,
        }


class Catalyst9800(HttpsMonitor):
    """Read fixed IOS XE inventory, summary and AP operational data."""

    AP = "Cisco-IOS-XE-wireless-ap-global-oper:"
    CLIENT = "Cisco-IOS-XE-wireless-client-global-oper:"

    async def operational_rows(self, client, path):
        # Bound each decoded list. Do not retain the original JSON.
        field = path.split(":")[0] + ":" + path.split("/")[-1]
        try:
            async with client.stream(
                "GET",
                "/restconf/data/" + path,
                headers={"Accept": "application/yang-data+json"},
            ) as response:
                response.raise_for_status()
                data = bytearray()
                async for chunk in response.aiter_bytes(chunk_size=65536):
                    if len(data) + len(chunk) > 16 * 1024 * 1024:
                        return None
                    data.extend(chunk)
            rows = json.loads(data)[field]
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code in (401, 429):
                raise
            return None
        except (KeyError, ValueError, TypeError):
            return None
        if isinstance(rows, list) and all(isinstance(row, dict) for row in rows):
            return rows
        return None

    CAPWAP = (
        "Cisco-IOS-XE-wireless-access-point-oper:access-point-oper-data/capwap-data"
    )
    COMMON = "Cisco-IOS-XE-wireless-client-oper:client-oper-data/common-oper-data"

    async def joined_points(self, client):
        """IOS XE 17.3 has no ap-global-oper model. capwap-data lists joined APs only."""
        rows = await self.operational_rows(client, self.CAPWAP)
        if rows is None:
            return None
        aps = []
        for row in rows:
            address = wireless_ip(row.get("ip-addr"))
            aps.append(
                {
                    "id": wireless.ap_id(row.get("wtp-mac")),
                    "name": wireless_text(row.get("name")),
                    "address": address,
                    "joined": True,
                }
            )
        return aps

    async def access_points(self, client):
        # Ethernet MAC to radio MAC, as AP ids: 17.15 and later key clients by the first.
        self.wired = {}
        rows = await self.operational_rows(
            client, self.AP + "ap-global-oper-data/ap-join-stats"
        )
        if rows is None:
            return await self.joined_points(client)
        aps = []
        for row in rows:
            if not isinstance(row.get("ap-join-info"), dict):
                return None
            info = row["ap-join-info"]
            wired = wireless.ap_id(info.get("ap-ethernet-mac"))
            if wired and wireless.ap_id(row.get("wtp-mac")):
                self.wired[wired] = wireless.ap_id(row.get("wtp-mac"))
            joined = info.get("is-joined")
            address = wireless_ip(info.get("ap-ip-addr"))
            aps.append(
                {
                    "id": wireless.ap_id(row.get("wtp-mac")),
                    "name": wireless_text(info.get("ap-name")),
                    "address": address,
                    "joined": joined if isinstance(joined, bool) else None,
                }
            )
        return aps

    async def ap_reports(self, client, points, deadline, taps=None):
        # taps: tables the RF insight also reads, so each is fetched once.
        taps = {} if taps is None else taps
        reports = wireless.Reports(points, getattr(self, "wired", None))
        if not reports.reports:
            return {}, None
        stations = "Cisco-IOS-XE-wireless-client-oper:client-oper-data/"
        resources = (
            (stations + "dot11-oper-data", reports.associations),
            (
                "Cisco-IOS-XE-wireless-access-point-oper:access-point-oper-data/radio-oper-data",
                reports.radio_data,
            ),
            (
                "Cisco-IOS-XE-wireless-rrm-oper:rrm-oper-data/rrm-measurement",
                reports.measurements,
            ),
            (stations + "traffic-stats", reports.signals),
            (stations + "client-wsa-info", reports.hostnames),
            (stations + "sisf-db-mac", reports.bindings),
            (stations + "mm-if-client-history", reports.mobility),
        )
        # Fetch each table once per controller, even for a site with many APs.
        # Optional tables must not exhaust the worker's 25 second deadline.
        try:
            async with asyncio.timeout_at(deadline):
                for path, normalize in resources:
                    if (
                        path.startswith(stations)
                        and normalize != reports.associations
                        and not reports.clients
                    ):
                        continue
                    rows = await self.operational_rows(client, path)
                    if rows is not None and normalize == reports.associations:
                        # 17.3 to 17.6 rows carry no dot11-state. Read co-state instead.
                        states = None
                        if any("dot11-state" not in row for row in rows):
                            common = await self.operational_rows(client, self.COMMON)
                            states = wireless.Reports.states(common or [])
                        reports.associations(rows, states)
                    elif rows is not None:
                        normalize(rows)
                    if path in taps:
                        also = taps.pop(path)
                        if rows is not None:
                            also(rows)
                    del rows
        except (TimeoutError, httpx.HTTPError):
            # Preserve the controller and any completed tables.
            pass
        return reports.reports, reports.associated

    async def operational_object(self, client, path):
        """One container, bounded like operational_rows. Not retained."""
        field = path.split(":")[0] + ":" + path.split("/")[-1].split(":")[-1]
        try:
            async with client.stream(
                "GET",
                "/restconf/data/" + path,
                headers={"Accept": "application/yang-data+json"},
            ) as response:
                response.raise_for_status()
                data = bytearray()
                async for chunk in response.aiter_bytes(chunk_size=65536):
                    if len(data) + len(chunk) > 4 * 1024 * 1024:
                        return None
                    data.extend(chunk)
            found = json.loads(data)[field]
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code in (401, 429):
                raise
            return None
        except (KeyError, ValueError, TypeError):
            return None
        return found if isinstance(found, dict) else None

    RADIOS = (
        "Cisco-IOS-XE-wireless-access-point-oper:access-point-oper-data/radio-oper-data"
    )
    RRM = "Cisco-IOS-XE-wireless-rrm-oper:rrm-oper-data/rrm-measurement"

    async def insight(self, client, view, deadline, taps):
        """AP health, radios, channel scans, rogues and sign-in counters.

        Every table is optional and read once. What the deadline cuts off stays None.
        """
        if not view.names:
            return None
        ap = "Cisco-IOS-XE-wireless-access-point-oper:access-point-oper-data/"
        rrm = "Cisco-IOS-XE-wireless-rrm-oper:rrm-oper-data/"
        rogue = "Cisco-IOS-XE-wireless-rogue-oper:rogue-oper-data/"
        tables = (
            # Whatever the AP reports did not already read.
            *taps.items(),
            (ap + "capwap-data", view.capwap),
            (rrm + "radio-slot", view.slots),
            (ap + "radio-oper-stats", view.radio_stats),
            (ap + "ethernet-if-stats", view.uplinks),
            (self.AP + "ap-global-oper-data/wlan-client-stats", view.wlan_stats),
            (rogue + "rogue-data", view.rogue_data),
        )
        objects = (
            (self.CLIENT + "client-global-oper-data", view.client_stats),
            (rogue + "rogue-stats", view.rogue_stats),
        )
        try:
            async with asyncio.timeout_at(deadline):
                for path, normalize in objects:
                    data = await self.operational_object(client, path)
                    if data is not None:
                        normalize(data)
                    del data
                for path, normalize in tables:
                    rows = await self.operational_rows(client, path)
                    if rows is not None:
                        normalize(rows)
                    del rows
        except (TimeoutError, httpx.HTTPError):
            pass
        return view.result()

    async def collect(self, address: str, username: str, password: str) -> dict:
        deadline = asyncio.get_running_loop().time() + 23
        async with self.client(address, username, password) as client:
            identity = await ios_xe_identity(client)
            uptime = identity.pop("uptime_seconds", None)
            result = {k: wireless_text(v) for k, v in identity.items()}
            result["uptime_seconds"] = uptime
            joined = wireless_count(
                await optional(
                    client,
                    self.AP
                    + "ap-global-oper-data/emltd-join-count-stat/joined-aps-count",
                    self.AP + "joined-aps-count",
                )
            )
            clients = wireless_count(
                await optional(
                    client,
                    self.CLIENT
                    + "client-global-oper-data/client-global-stats-data/session-stats/cur-ms-entries",
                    self.CLIENT + "cur-ms-entries",
                )
            )
            wlans = None
            with contextlib.suppress(TimeoutError, httpx.HTTPError):
                async with asyncio.timeout(4):
                    wlans = wlan_profiles(
                        await self.operational_rows(
                            client,
                            "Cisco-IOS-XE-wireless-wlan-cfg:wlan-cfg-data/wlan-cfg-entries/wlan-cfg-entry",
                        ),
                        "c9800",
                    )
            points = await self.access_points(client)
            view = wireless.Insight(points)
            taps = {self.RADIOS: view.radio_data, self.RRM: view.measurements}
            reports, associated = await self.ap_reports(client, points, deadline, taps)
            insight = await self.insight(client, view, deadline, taps)

        # 17.3 to 17.9 lack the global joined count, 17.3 and 17.6 the client count.
        # Derive them only from tables that were read in full.
        if (
            joined is None
            and points is not None
            and all(isinstance(p["joined"], bool) for p in points)
        ):
            joined = sum(p["joined"] for p in points)
        if clients is None and (associated is not None or points == []):
            clients = associated or 0

        has_identity = any(v for k, v in result.items() if k != "uptime_seconds")
        if not has_identity and joined is None and clients is None and not points:
            raise ValueError("No supported controller responses")
        missing = []
        if not has_identity:
            missing.append("identity")
        if joined is None:
            missing.append("joined AP count")
        if clients is None:
            missing.append("client count")
        if (not points and joined != 0) or any(
            p["joined"] is None for p in points or []
        ):
            missing.append("AP join data")
        sample: dict = {
            **result,
            "ports": None,
            "joined_aps": joined,
            "clients": clients,
            "access_points": points,
            "_ap_reports": reports,
            "_wlans": wlans,
            "status": "partial" if missing else "online",
        }
        if insight:
            sample["_rf"] = insight
        if missing:
            sample["reason"] = "Unavailable: " + ", ".join(missing)
        return sample


class Sonic(StructuredMonitor):
    async def identity(self, client):
        system = "openconfig-system:"
        name = await optional(
            client, system + "system/config/hostname", system + "hostname"
        )
        version = await optional(
            client,
            system + "system/state/software-version",
            system + "software-version",
        )
        components = await optional(
            client,
            "openconfig-platform:components/component",
            "openconfig-platform:component",
        )
        chassis = [
            row["state"]
            for row in (components if isinstance(components, list) else [])
            if isinstance(row, dict)
            and isinstance(row.get("state"), dict)
            and str(row["state"].get("type")).split(":")[-1] == "CHASSIS"
        ]
        unit = chassis[0] if len(chassis) == 1 else {}
        # OpenConfig boot-time is nanoseconds since the epoch (timeticks64).
        booted = await optional(
            client, system + "system/state/boot-time", system + "boot-time"
        )
        return {
            "hostname": name,
            "model": unit.get("model-name") or unit.get("part-no"),
            "serial": unit.get("serial-no"),
            "release": version or unit.get("software-version"),
            "uptime_seconds": uptime_since(openconfig_seconds(booted)),
        }

    async def interfaces(self, client):
        path = "openconfig-interfaces:interfaces"
        rows = (await yang(client, path, path))["interface"]
        ports = []
        for row in rows:
            state = row["state"]
            ethernet = row.get("openconfig-if-ethernet:ethernet", {})
            rate = ethernet.get("state", {}).get("port-speed") or ethernet.get(
                "config", {}
            ).get("port-speed")
            ports.append(
                port(
                    row["name"],
                    state["oper-status"],
                    rate,
                    state.get("description")
                    or row.get("config", {}).get("description"),
                )
            )
        return ports


def openconfig_seconds(value):
    """timeticks64 boot-time in Unix seconds. Older models sent seconds, not nanoseconds."""
    if isinstance(value, bool):
        return None
    try:
        seconds = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    # Unix seconds stay below 1e11 until the year 5138; scale ns, us or ms down.
    while seconds > 1e11:
        seconds /= 1e3
    return seconds


def junos_uptime(reply):
    """get-system-uptime-information: system-booted-time/time-length junos:seconds.

    Dual routing engines and Virtual Chassis answer per member. Report one value
    only when there is one member, as for model and serial.
    """
    try:
        if "system-uptime-information" in reply:
            members = reply["system-uptime-information"]
        else:
            items = reply["multi-routing-engine-results"][0][
                "multi-routing-engine-item"
            ]
            members = [i["system-uptime-information"][0] for i in items]
        if len(members) != 1:
            return None
        booted = members[0]["system-booted-time"][0]
        length = booted["time-length"][0]
        return uptime_seconds((length.get("attributes") or {}).get("junos:seconds"))
    except (KeyError, IndexError, TypeError, AttributeError):
        return None


def junos_value(node, key):
    # Junos JSON wraps each leaf as [{"data": value, "attributes": {...}}].
    item = node.get(key) if isinstance(node, dict) else None
    if isinstance(item, list) and item and isinstance(item[0], dict):
        value = item[0].get("data")
        if isinstance(value, str) and value.strip() and len(value) <= 255:
            return value.strip()
    return None


def junos_speed(value):
    match = re.fullmatch(
        r"(\d+(?:\.\d+)?)\s*([mg])bps", str(value or "").strip(), re.IGNORECASE
    )
    if not match:
        return None
    rate, unit = float(match[1]), match[2].upper()
    if unit == "M" and rate >= 1000:
        rate, unit = rate / 1000, "G"
    return f"{rate:g}{unit}"


class Junos(StructuredMonitor):
    """Read-only Junos REST API RPCs. Junos serves the API on TCP 3443 by default."""

    PORT = 3443
    # Front-panel media and aggregate interfaces. Internal and logical units stay out of samples.
    PHYSICAL = re.compile(r"^(?:ge|xe|et|mge|fe|ae)-?\d+(?:/\d+){0,3}(?::\d+)?$")

    def client(self, address, username, password):
        session = super().client(address, username, password)
        session.base_url = httpx.URL(f"https://{address}:{self.PORT}")
        return session

    async def _rpc(self, client, name, body=None):
        # Bound the decoded reply. A large chassis returns several megabytes.
        data = bytearray()
        headers = {"Accept": "application/json"}
        if body:
            headers["Content-Type"] = "application/xml"
        async with client.stream(
            "POST" if body else "GET",
            "/rpc/" + name if name else "/rpc",
            headers=headers,
            content=body,
        ) as response:
            response.raise_for_status()
            async for chunk in response.aiter_bytes(chunk_size=65536):
                if len(data) + len(chunk) > 8 * 1024 * 1024:
                    raise ValueError("Reply too large")
                data.extend(chunk)
        return json.loads(data)

    async def identity(self, client):
        reply = await self._rpc(client, "get-software-information")
        if "software-information" in reply:
            members = reply["software-information"]
        else:
            # Dual routing engines and Virtual Chassis return one item per member.
            items = reply["multi-routing-engine-results"][0][
                "multi-routing-engine-item"
            ]
            members = [i["software-information"][0] for i in items]
        names = {junos_value(m, "host-name") for m in members} - {None}
        versions = {junos_value(m, "junos-version") for m in members} - {None}
        models = {junos_value(m, "product-model") for m in members} - {None}
        result = {
            "hostname": next(iter(names)) if len(names) == 1 else None,
            "release": next(iter(versions)) if len(versions) == 1 else None,
            # Don't attribute one member's model to a multi-member system.
            "model": next(iter(models)).upper()
            if len(models) == 1 and len(members) == 1
            else None,
            "serial": None,
            "uptime_seconds": None,
        }
        try:
            result["uptime_seconds"] = junos_uptime(
                await self._rpc(client, "get-system-uptime-information")
            )
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code in (401, 429):
                raise
        except (ValueError, TypeError):
            pass
        try:
            inventory = await self._rpc(client, "get-chassis-inventory")
            chassis = inventory["chassis-inventory"][0]["chassis"]
            if len(chassis) == 1:
                result["serial"] = junos_value(chassis[0], "serial-number")
                result["model"] = result["model"] or junos_value(
                    chassis[0], "description"
                )
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code in (401, 429):
                raise
        except (KeyError, IndexError, TypeError, ValueError):
            pass
        return result

    async def interfaces(self, client):
        reply = await self._rpc(client, "get-interface-information")
        rows = reply["interface-information"][0]["physical-interface"]
        ports = []
        for row in rows:
            name = junos_value(row, "name")
            if not name or not self.PHYSICAL.match(name):
                continue
            admin = (junos_value(row, "admin-status") or "").lower()
            oper = junos_value(row, "oper-status")
            ports.append(
                port(
                    name,
                    "disabled" if admin == "down" else oper,
                    None,
                    junos_value(row, "description"),
                )
                | {"speed": junos_speed(junos_value(row, "speed"))}
            )
        if not ports:
            raise ValueError("No physical interfaces reported")
        return ports


def os10_text(value):
    if isinstance(value, str) and value.strip() and len(value) <= 255:
        return value.strip()
    return None


class DellOS10(StructuredMonitor):
    """Dell SmartFabric OS10 RESTCONF on HTTPS 443 (enable with `rest api restconf`).

    The paths are the ones OS10's own `cli mode rest-translate` gives for `show version`
    in the 10.5.1 user guide. Interfaces use the standard ietf-interfaces model.
    """

    SOFTWARE = "dell-system-software:system-sw-state/sw-version"
    HOSTNAME = "dell-system:system/hostname"
    # Front-panel ports (ethernet1/1/1, breakouts ethernet1/1/1:1) and port channels.
    PHYSICAL = re.compile(r"^(?:ethernet\d+/\d+/\d+(?::\d+)?|port-channel\d+)$")

    async def _get(self, client, path):
        # Dell's examples send Accept: application/json.
        response = await client.get(
            "/restconf/data/" + path, headers={"Accept": "application/json"}
        )
        response.raise_for_status()
        if len(response.content) > 8 * 1024 * 1024:
            raise ValueError("Reply too large")
        return response.json()

    async def _optional(self, client, path):
        try:
            return await self._get(client, path)
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code in (401, 429):
                raise
        except (ValueError, TypeError):
            pass
        return None

    async def identity(self, client):
        reply = await self._get(client, self.SOFTWARE)
        software = reply.get("dell-system-software:sw-version") or reply.get(
            "sw-version"
        )
        if not isinstance(software, dict):
            raise TypeError("Software version unavailable")
        named = await self._optional(client, self.HOSTNAME) or {}
        hostname = named.get("dell-system:hostname") or named.get("hostname")
        return {
            "hostname": os10_text(hostname),
            "release": os10_text(software.get("sw-version")),
            "model": os10_text(software.get("sw-platform")),
            # The service tag is not part of this response. Leave it unavailable.
            "serial": None,
            # No documented OS10 REST uptime leaf has been verified yet.
            "uptime_seconds": None,
        }

    async def interfaces(self, client):
        rows = None
        # NMDA servers report oper-status in interfaces; older ones in interfaces-state.
        for path in ("ietf-interfaces:interfaces-state", "ietf-interfaces:interfaces"):
            reply = await self._optional(client, path)
            if isinstance(reply, dict):
                found = reply.get(path) or reply.get(path.split(":")[1])
                listed = found.get("interface") if isinstance(found, dict) else None
                if isinstance(listed, list) and any("oper-status" in r for r in listed):
                    rows = listed
                    break
        if rows is None:
            raise ValueError("Interface status unavailable")
        ports = []
        for row in rows:
            name = os10_text(row.get("name"))
            if not name or not self.PHYSICAL.match(name):
                continue
            admin = str(row.get("admin-status") or "").lower()
            disabled = admin == "down" or row.get("enabled") is False
            ports.append(
                port(
                    name,
                    "disabled" if disabled else row.get("oper-status"),
                    row.get("speed"),
                    os10_text(row.get("description")),
                )
            )
        if not ports:
            raise ValueError("No physical interfaces reported")
        return ports


def aruba_text(value, limit=255):
    if isinstance(value, (str, int)) and not isinstance(value, bool):
        value = str(value).strip()
        if value and len(value) <= limit and value.isprintable():
            return value
    return None


def aruba_ref(value):
    """AOS-CX references are URIs (or {key: URI}); the last segment names the row."""
    if isinstance(value, dict) and len(value) == 1:
        # {name: URI}: the key is already the row name.
        return aruba_text(unquote(str(next(iter(value)))))
    if not isinstance(value, str) or not value:
        return None
    return aruba_text(unquote(value.rstrip("/").rsplit("/", 1)[-1]))


def aruba_capabilities(value):
    names = {
        "bridge": "bridge",
        "router": "router",
        "wlan": "access-point",
        "wlanaccesspoint": "access-point",
        "accesspoint": "access-point",
        "telephone": "telephone",
        "station": "station",
        "stationonly": "station",
        "repeater": "repeater",
        "docsis": "docsis",
        "docsiscabledevice": "docsis",
    }
    if isinstance(value, dict):
        items = [k for k, v in value.items() if v is True]
    elif isinstance(value, list):
        items = value
    else:
        items = re.split(r"[,|]", str(value or ""))
    found = []
    for item in items:
        key = re.sub(r"[^a-z]", "", str(item).lower().removeprefix("cap_"))
        if key in names and names[key] not in found:
            found.append(names[key])
    return found


def aruba_vlan(value):
    hit = re.fullmatch(r"(?:vlan)?\s*(\d{1,4})", str(value).strip(), re.IGNORECASE)
    return int(hit[1]) if hit and 1 <= int(hit[1]) <= 4094 else None


def aruba_tables(ports, lldp, macs, arps):
    """Normalize Aruba LLDP, MAC and ARP rows into the shared wired contract.

    lldp: [(local, name, remote_port, address, chassis, description, caps)]
    macs: [(local, mac, vlan)] dynamic entries only
    arps: [(mac, ip, vlan or None)]
    A table that could not be read is None and stays unknown.
    """
    known = {p["port"] for p in ports or []}
    neighbors: dict = {}
    names: dict = {}
    for local, name, remote, address, chassis, description, caps in lldp or []:
        label, ip = xe_label(name), xe_ip(address)
        if local not in known or not (label or ip):
            continue
        neighbors[local, label, xe_label(remote)] = {
            "port": local,
            "remote_name": label,
            "remote_port": xe_label(remote),
            "remote_address": ip,
            "protocol": "LLDP",
            "platform": xe_label(description),
            "capabilities": caps,
        }
        mac = xe_mac(chassis)
        if label and mac:
            names.setdefault((local, mac), set()).add(label)
    by_vlan: dict = {}
    by_mac: dict = {}
    for mac, ip, vlan in arps or []:
        mac, ip = xe_mac(mac), xe_ip(ip)
        if mac and ip:
            by_mac.setdefault(mac, set()).add(ip)
            if vlan:
                by_vlan.setdefault((mac, vlan), set()).add(ip)
    learned: dict = {}
    for local, raw, vlan in macs or []:
        mac, vid = xe_mac(raw), aruba_vlan(vlan)
        if local in known and mac and vid:
            ips = by_vlan.get((mac, vid)) or by_mac.get(mac, set())
            labels = names.get((local, mac), set())
            learned[local, mac, vid] = {
                "port": local,
                "mac": mac,
                "vlan": vid,
                "name": next(iter(labels)) if len(labels) == 1 else None,
                **arp_addresses(ips),
            }
    return {
        "neighbors": list(neighbors.values()) if lldp is not None else None,
        "_learned": list(learned.values())
        if macs is not None and len(learned) <= 30000
        else None,
    }


class ArubaSession(StructuredMonitor):
    """Shared session handling. Aruba switches cap concurrent REST sessions per user,
    so every read logs in once and always logs out."""

    API = ""
    RELEASE = re.compile(r"$^")

    async def login(self, client, username, password):
        raise NotImplementedError

    async def logout(self, client):
        raise NotImplementedError

    @contextlib.asynccontextmanager
    async def client(self, address, username, password):
        async with super().client(address, username, password) as session:
            session.auth = None
            await self.login(session, account(username)[0], password)
            try:
                yield session
            finally:
                with contextlib.suppress(httpx.HTTPError, OSError):
                    await self.logout(session)

    async def _read(self, client, method, path, **options):
        data = bytearray()
        async with client.stream(method, self.API + path, **options) as response:
            response.raise_for_status()
            async for chunk in response.aiter_bytes(chunk_size=65536):
                if len(data) + len(chunk) > 8 * 1024 * 1024:
                    raise ValueError("Reply too large")
                data.extend(chunk)
        return bytes(data)

    async def _get(self, client, path, **params):
        return json.loads(
            await self._read(
                client,
                "GET",
                path,
                params=params,
                headers={"Accept": "application/json"},
            )
        )

    async def _optional(self, client, path, **params):
        try:
            return await self._get(client, path, **params)
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code in (401, 429):
                raise
        except (ValueError, TypeError):
            pass
        return None

    async def tables(self, client, result, deadline) -> dict:
        raise NotImplementedError

    async def supplement(self, client, result, deadline):
        if not self.RELEASE.match(str(result.get("release"))):
            result.update(neighbors=None, _learned=None)
            return
        try:
            result.update(await self.tables(client, result, deadline))
        except (httpx.HTTPError, ValueError, TypeError, KeyError, AttributeError):
            result.update(neighbors=None, _learned=None)


class ArubaCX(ArubaSession):
    """HPE Aruba Networking AOS-CX REST API v10.08 on HTTPS 443.

    The REST API is read-only by default (`https-server rest access-mode read-only`).
    Releases 10.08 and later serve v10.08. Each user may hold six sessions.
    """

    API = "/rest/v10.08"
    RELEASE = re.compile(r"^(?:[A-Z]{2}\.)?10\.(?:0[89]|1[0-6])\.")
    # Front-panel ports (member/slot/port, breakouts 1/1/49:1) and LAGs.
    PHYSICAL = re.compile(r"^(?:\d+/\d+/\d+(?::\d+)?|lag\d+)$")

    async def login(self, client, username, password):
        # Form body, never the query string, so the password stays out of URLs and logs.
        response = await client.post(
            self.API + "/login", data={"username": username, "password": password}
        )
        response.raise_for_status()

    async def logout(self, client):
        await client.post(self.API + "/logout")

    async def identity(self, client):
        system = await self._get(
            client,
            "/system",
            attributes="hostname,platform_name,software_version,boot_time",
        )
        if not isinstance(system, dict):
            raise TypeError("System unavailable")
        chassis = await self._optional(
            client, "/system/subsystems/chassis,1", attributes="product_info"
        )
        info = chassis.get("product_info") if isinstance(chassis, dict) else None
        info = info if isinstance(info, dict) else {}
        return {
            "hostname": aruba_text(system.get("hostname")),
            "release": aruba_text(system.get("software_version")),
            "model": aruba_text(info.get("product_name"))
            or aruba_text(system.get("platform_name")),
            "serial": aruba_text(info.get("serial_number")),
            # boot_time is Unix seconds on the switch clock.
            "uptime_seconds": uptime_since(system.get("boot_time")),
        }

    @staticmethod
    def rows(data, keys, parent=None, depth=0):
        """Yield (row, parent key) for dicts holding all `keys`, at any nesting."""
        if depth > 6 or not isinstance(data, dict):
            return
        if keys <= data.keys():
            yield data, parent
            return
        for key, value in data.items():
            yield from ArubaCX.rows(value, keys, unquote(str(key)), depth + 1)

    @staticmethod
    def vlan(row):
        mode = str(row.get("vlan_mode") or "")
        if mode == "trunk" or mode.startswith("native"):
            return "trunk"
        tag = row.get("vlan_tag")
        if isinstance(tag, dict) and isinstance(tag.get("id"), int):
            return str(tag["id"])
        vid = aruba_vlan(aruba_ref(tag) or "")
        return str(vid) if vid else None

    async def interfaces(self, client):
        reply = await self._get(
            client,
            "/system/interfaces",
            depth="2",
            attributes="name,description,admin_state,link_state,link_speed,vlan_mode,vlan_tag",
        )
        listed = reply.values() if isinstance(reply, dict) else reply
        ports = []
        for row in listed:
            if not isinstance(row, dict):
                continue
            name = aruba_text(row.get("name"))
            if not name or not self.PHYSICAL.match(name):
                continue
            up = str(row.get("link_state")).lower() == "up"
            ports.append(
                port(
                    name,
                    "disabled"
                    if str(row.get("admin_state")).lower() == "down"
                    else str(row.get("link_state") or "unknown"),
                    row.get("link_speed") if up else None,
                    aruba_text(row.get("description")),
                    self.vlan(row),
                )
            )
        if not ports:
            raise ValueError("No physical interfaces reported")
        return ports

    async def tables(self, client, result, deadline):
        loop = asyncio.get_running_loop()
        found: dict = {"lldp": None, "mac": None, "arp": None}
        reads = {
            "lldp": ("/system/interfaces/*/lldp_neighbors", "2"),
            "mac": ("/system/vlans/*/macs", "2"),
            "arp": ("/system/vrfs/*/neighbors", "2"),
        }
        for key, (path, depth) in reads.items():
            if loop.time() > deadline:
                break
            reply = await self._optional(client, path, depth=depth)
            if not isinstance(reply, dict):
                continue
            if key == "lldp":
                found[key] = [
                    (
                        aruba_ref(row.get("interface")) or parent,
                        info.get("chassis_name"),
                        info.get("port_description") or row.get("port_id"),
                        next(iter(info.get("mgmt_ip_list") or []), None)
                        if isinstance(info.get("mgmt_ip_list"), list)
                        else str(info.get("mgmt_ip_list") or "").split(",")[0],
                        row.get("chassis_id") or info.get("chassis_id"),
                        info.get("chassis_description"),
                        aruba_capabilities(info.get("chassis_capability_enabled")),
                    )
                    for row, parent in self.rows(reply, {"neighbor_info"})
                    for info in [row["neighbor_info"]]
                    if isinstance(info, dict)
                ]
            elif key == "mac":
                found[key] = [
                    (
                        aruba_ref(row.get("port")),
                        row["mac_addr"],
                        aruba_ref(row.get("vlan")) or parent,
                    )
                    for row, parent in self.rows(reply, {"mac_addr", "from"})
                    if row["from"] == "dynamic"
                ]
            else:
                found[key] = [
                    (
                        row["mac"],
                        row["ip_address"],
                        aruba_vlan(aruba_ref(row.get("port")) or ""),
                    )
                    for row, _ in self.rows(reply, {"mac", "ip_address"})
                    if str(row.get("state", "")).lower() not in ("failed", "incomplete")
                ]
        power = {}
        if loop.time() <= deadline:
            # An extra: whatever goes wrong with it must not cost the tables above.
            with contextlib.suppress(httpx.HTTPError, ValueError, TypeError):
                power = await self.power(client)
        return {
            **aruba_tables(result["ports"], found["lldp"], found["mac"], found["arp"]),
            **power,
        }

    async def power(self, client):
        """PoE drawn and available per chassis, which is a stack member."""
        reply = await self._optional(
            client, "/system/subsystems", depth="2", attributes="poe_power"
        )
        if not isinstance(reply, dict):
            return {}
        return poe_units(
            poe_unit(
                name.split(",", 1)[1],
                poe.get("drawn_power"),
                poe.get("available_power"),
            )
            for key, row in sorted(reply.items())
            for name in [unquote(str(key))]
            for poe in [row.get("poe_power") if isinstance(row, dict) else None]
            if name.startswith("chassis,") and isinstance(poe, dict)
        )

    async def configuration(self, client):
        raw = await self._read(
            client,
            "GET",
            "/configs/running-config",
            headers={"Accept": "text/plain"},
        )
        return raw.decode("utf-8")


class ArubaOS(ArubaSession):
    """HPE Aruba Networking AOS-S (ProVision / ProCurve) REST API v7 on HTTPS 443.

    Enable with `web-management ssl` and `rest-interface`. An operator account reads
    status, ports, LLDP and MAC tables. `show arp` and `show running-config` go through
    the fixed /cli resource and need a manager account; without it they stay unknown.
    """

    API = "/rest/v7"
    RELEASE = re.compile(r"^[A-Z]{2}\.16\.(?:0[89]|1[01])\.")
    # Ports 1-52, module ports A1, stack members 2/A1, trunks Trk1.
    PHYSICAL = re.compile(r"^(?:(?:\d+/)?[A-Z]?\d+|Trk\d+)$")
    ARP = re.compile(
        # The Port cell is blank for entries learned on a routed VLAN.
        r"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{6}-[0-9a-fA-F]{6})\s+(\w+)(?:\s+(\S+))?"
    )

    async def login(self, client, username, password):
        response = await client.post(
            self.API + "/login-sessions",
            json={"userName": username, "password": password},
        )
        response.raise_for_status()
        cookie = str(response.json().get("cookie") or "")
        if not re.fullmatch(r"sessionId=[\w-]{8,200}", cookie):
            raise ValueError("No session")
        client.headers["Cookie"] = cookie

    async def logout(self, client):
        await client.delete(self.API + "/login-sessions")

    async def cli(self, client, command):
        # Only the fixed commands in this class reach this resource.
        raw = await self._read(
            client,
            "POST",
            "/cli",
            json={"cmd": command},
            headers={"Accept": "application/json"},
        )
        reply = json.loads(raw)
        if reply.get("status") != "CCS_SUCCESS":
            raise ValueError("Command unavailable")
        return base64.b64decode(reply["result_base64_encoded"]).decode("utf-8")

    async def identity(self, client):
        status = await self._get(client, "/system/status")
        if not isinstance(status, dict):
            raise TypeError("System status unavailable")
        return {
            "hostname": aruba_text(status.get("name")),
            "release": aruba_text(status.get("firmware_version")),
            "model": aruba_text(status.get("product_model")),
            "serial": aruba_text(status.get("serial_number")),
            # REST v7 /system/status has no uptime. "show uptime" needs a manager
            # account through /cli, so it stays unavailable.
            "uptime_seconds": None,
        }

    async def interfaces(self, client):
        rows = (await self._get(client, "/ports"))["port_element"]
        stats = await self._optional(client, "/port-statistics") or {}
        speeds = {
            str(s.get("id")): s.get("port_speed_mbps")
            for s in stats.get("port_statistics_element") or []
            if isinstance(s, dict)
        }
        members = await self._optional(client, "/vlans-ports") or {}
        vlans: dict = {}
        for m in members.get("vlan_port_element") or []:
            if isinstance(m, dict) and aruba_vlan(m.get("vlan_id")):
                vlans.setdefault(str(m.get("port_id")), []).append(m)
        ports = []
        for row in rows:
            name = aruba_text(row.get("id"))
            if not name or not self.PHYSICAL.match(name):
                continue
            up = row.get("is_port_up") is True
            listed = vlans.get(name, [])
            tagged = any(
                "TAGGED" in str(m.get("port_mode"))
                and "UNTAGGED" not in str(m.get("port_mode"))
                for m in listed
            )
            untagged = [
                m["vlan_id"] for m in listed if m.get("port_mode") == "POM_UNTAGGED"
            ]
            rate = speeds.get(name)
            ports.append(
                port(
                    name,
                    "disabled"
                    if row.get("is_port_enabled") is False
                    else "up"
                    if up
                    else "down",
                    rate * 10**6 if up and isinstance(rate, int) and rate > 0 else None,
                    aruba_text(row.get("name")),
                    "trunk"
                    if tagged
                    else str(untagged[0])
                    if len(untagged) == 1
                    else None,
                )
            )
        if not ports:
            raise ValueError("No physical interfaces reported")
        return ports

    async def tables(self, client, result, deadline):
        loop = asyncio.get_running_loop()
        lldp = macs = arps = None
        reply = await self._optional(client, "/lldp/remote-device")
        if isinstance(reply, dict) and "lldp_remote_device_element" in reply:
            lldp = []
            for r in reply["lldp_remote_device_element"] or []:
                if not isinstance(r, dict):
                    continue
                addresses = [
                    a.get("address")
                    for a in r.get("remote_management_address") or []
                    if isinstance(a, dict) and str(a.get("type")).endswith("IP4")
                ]
                lldp.append(
                    (
                        str(r.get("local_port")),
                        r.get("system_name"),
                        r.get("port_description") or r.get("port_id"),
                        addresses[0] if addresses else None,
                        r.get("chassis_id"),
                        r.get("system_description"),
                        aruba_capabilities(r.get("capabilities_enabled")),
                    )
                )
        if loop.time() < deadline:
            reply = await self._optional(client, "/mac-table")
            if isinstance(reply, dict) and "mac_table_entry_element" in reply:
                macs = [
                    (str(r.get("port_id")), r.get("mac_address"), r.get("vlan_id"))
                    for r in reply["mac_table_entry_element"] or []
                    if isinstance(r, dict)
                ]
        if macs and loop.time() < deadline:
            try:
                text = await self.cli(client, "show arp")
                arps = [
                    (hit[2], hit[1], None)
                    for line in text.splitlines()
                    if (hit := self.ARP.match(line)) and hit[3].lower() == "dynamic"
                ]
            except httpx.HTTPStatusError as exc:
                # Operator accounts are refused here. Only a rate limit ends the poll.
                if exc.response.status_code == 429:
                    raise
            except (ValueError, KeyError, TypeError, UnicodeDecodeError):
                pass
        return aruba_tables(result["ports"], lldp, macs, arps)

    async def configuration(self, client):
        return await self.cli(client, "show running-config")


class ClassicCatalyst:
    """IOS SSH exec only. Do not open an interactive terminal or enter enable mode."""

    # When to stop reading cables (loop time). 0: not with this poll (observe).
    links_until = 0.0

    @staticmethod
    def identity(output):
        # Several patterns per field, first match wins. IOS XE 16+ adds a train name
        # ("Cisco IOS Software [Fuji],"); fixed chassis without a "Model number"
        # line name the model in the processor line and the serial as the board ID.
        fields = {
            "model": (
                r"^\s*Model number\s*:\s*(\S+)",
                r"^cisco (\S+) \(.*\) (?:processor|with \d)",
            ),
            "serial": (
                r"^\s*System serial number\s*:\s*(\S+)",
                r"^Processor board ID (\w+)",
            ),
            "release": (
                r"^Cisco IOS Software(?: \[[^\]]*\])?,.*? Version ([^\s,]+)",
                r"^Cisco IOS XE Software, Version ([^\s,]+)",
                r"^IOS \(tm\) .*? Version ([^\s,]+)",
            ),
            "hostname": (r"^(\S+) uptime is ",),
        }
        result: dict[str, str | None] = {}
        for field, patterns in fields.items():
            result[field] = None
            for pattern in patterns:
                hits = set(re.findall(pattern, output, re.MULTILINE | re.IGNORECASE))
                if hits:
                    # A stack lists one model and serial per member. Never attribute
                    # one member's value to the whole switch.
                    result[field] = next(iter(hits)) if len(hits) == 1 else None
                    break
        if not any(result.values()):
            raise ValueError("Unrecognized IOS version output")
        # "<hostname> uptime is 1 year, 2 weeks, 3 days, 4 hours, 5 minutes".
        # A stack prints this once for the system, then per-member lines.
        lines = set(re.findall(r"^\S+ uptime is (.+)$", output, re.MULTILINE))
        result["uptime_seconds"] = (
            uptime_text(next(iter(lines))) if len(lines) == 1 else None
        )
        return result

    @staticmethod
    def interfaces(output):
        if "--More--" in output:
            raise ValueError("Truncated interface output")
        rows = []
        header = None
        for line in output.splitlines():
            if line.split()[:6] == [
                "Port",
                "Name",
                "Status",
                "Vlan",
                "Duplex",
                "Speed",
            ]:
                header = (line.index("Name"), line.index("Status"), line.index("Vlan"))
                continue
            if not line.strip() or header is None or set(line.strip()) == {"-"}:
                continue
            if re.match(r"^\S+ is (?:up|down)\b", line.strip()):
                # Fibre Channel summary lines on unified-port switches.
                continue
            _, last, vcol = header
            tokens = [(m.start(), m[0]) for m in re.finditer(r"\S+", line)]
            name = tokens[0][1] if tokens and tokens[0][0] == 0 else None
            # The status cell normally starts under "Status". Tolerate a row
            # that is shifted by a few characters, but prefer an exact match
            # so a description word near the column is never read as status.
            near = [i for i, (at, _) in enumerate(tokens[1:], 1) if abs(at - last) <= 3]
            exact = [i for i in near if tokens[i][0] == last]
            index = next(iter(exact or near), None)
            if not name or index is None:
                raise ValueError("Unsupported IOS port table")
            status = tokens[index][1].rstrip(":")
            # After the status come the VLAN cell, duplex, speed and type. The VLAN
            # cell can hold words ("pvlan prom", "unassigned"), extra status text
            # ("TDR") ends before the Vlan column and long cells push the rest
            # right, so find the first duplex/speed pair instead of using columns.
            rest = tokens[index + 1 :]
            pair = next(
                (
                    i
                    for i in range(len(rest) - 1)
                    if re.fullmatch(r"(?:a-)?(?:full|half|auto)", rest[i][1])
                    and re.fullmatch(
                        r"(?:a-)?(?:auto|\d+(?:\.\d+)?[MG]?)", rest[i + 1][1]
                    )
                ),
                None,
            )
            # Shift the Vlan column by however far this row's status moved.
            shift = tokens[index][0] - last
            # "notconnect: TD" style status notes end before the Vlan column.
            slack = 0 if tokens[index][1].endswith(":") else 1
            vlans = [t for at, t in rest[: pair or 0] if at >= vcol + shift - slack]
            if pair is None or not vlans:
                raise ValueError("Unsupported IOS port table")
            vlan, rate = " ".join(vlans), rest[pair + 1][1]
            description = line[len(name) : tokens[index][0]].strip()
            reported = rate.removeprefix("a-")
            if reported.isdigit():
                reported += "M"
            rows.append(port(name, status, reported, description, vlan))
        if not rows:
            raise ValueError("No interface table")
        return rows

    async def links(self, session, ports):
        """Damaged frames and light levels, in the time the poll leaves for them."""
        tables = {}
        for command in (
            "show interfaces counters errors",
            "show interfaces transceiver detail",
        ):
            left = self.links_until - asyncio.get_running_loop().time()
            if left < 1:
                break
            try:
                reply = await session.run(
                    command, check=True, timeout=min(left, 6), encoding="utf-8"
                )
            except (asyncssh.Error, OSError, TimeoutError):
                break
            noted(command, reply.stdout)
            tables[command.split()[2]] = str(reply.stdout)
        names = {xe_port(p["port"]): p["port"] for p in ports}
        found = {}
        for name, crc in self.damaged(tables.get("counters", "")).items():
            if xe_port(name) in names:
                found[xe_port(name)] = link_row(names[xe_port(name)], crc=crc)
        for name, optic in self.optics(tables.get("transceiver", "")).items():
            if xe_port(name) in names:
                row = found.setdefault(xe_port(name), link_row(names[xe_port(name)]))
                row["optic"] = optic
        return list(found.values())

    @staticmethod
    def damaged(output):
        """{port: Align-Err + FCS-Err}. Xmit-Err and OutDiscards mean full buffers."""
        found: dict = {}
        header: list = []
        for line in output.splitlines():
            cells = line.split()
            if cells[:1] == ["Port"]:
                header = cells
            elif len(header) == len(cells) and "FCS-Err" in header:
                row = dict(zip(header, cells, strict=True))
                total = link_total(row.get("Align-Err"), row["FCS-Err"])
                if total is not None:
                    found[row["Port"]] = total
        return found

    @staticmethod
    def optics(output):
        """Light levels and limits from show interfaces transceiver detail: a table each
        for temperature, transmit and receive power, with the limits in the order high
        alarm, high warning, low warning, low alarm. Newer releases add a Lane column."""
        kinds = (
            ("temp", r"Temperature"),
            ("volts", r"Voltage"),
            ("amps", r"Current"),
            ("tx", r"Transmit Power|Tx Power"),
            ("rx", r"Receive Power|Rx Power"),
        )
        tables: dict = {}
        kind = None
        for line in output.splitlines():
            named = [k for k, words in kinds if re.search(words, line)]
            if named:
                # The short summary has every reading in one line and no limits.
                kind = named[0] if len(named) == 1 else None
                continue
            cells = line.split()
            if kind is None or not cells or not re.match(r"[A-Za-z]+\d", cells[0]):
                continue
            # A flag (++, +, -, --) can stand between the reading and its limits.
            values = [x for x in cells[1:] if x not in ("++", "+", "-", "--")]
            if len(values) == 6:
                values = values[1:]
            if len(values) == 5:
                tables.setdefault(cells[0], {}).setdefault(kind, []).append(values)
        found = {}
        for name, table in tables.items():
            rx, tx = table.get("rx") or [], table.get("tx") or []
            heat = (table.get("temp") or [[None] * 5])[0]
            limits = rx[0] if rx else [None] * 5
            optic = link_optic(
                [
                    (
                        rx[n][0] if n < len(rx) else None,
                        tx[n][0] if n < len(tx) else None,
                    )
                    for n in range(max(len(rx), len(tx)))
                ],
                temp=heat[0],
                temp_high=heat[1],
                rx_high_alarm=limits[1],
                rx_low_warn=limits[3],
                rx_low_alarm=limits[4],
                tx_low_alarm=tx[0][4] if tx else None,
            )
            if optic:
                found[name] = optic
        return found

    async def collect(
        self, address: str, username: str, password: str, *, identity_only=False
    ) -> dict:
        if not permitted(address):
            raise PermissionError()
        hosts = device_hosts()
        if not hosts or not Path(hosts).is_file():
            return {
                "status": "error",
                "reason": "Configure DEVICE_KNOWN_HOSTS on the polling worker",
            }
        try:
            async with ssh_connect(
                address,
                port=22,
                username=username,
                password=password,
                known_hosts=hosts,
                config=None,
                agent_path=None,
                client_keys=None,
                preferred_auth="password",
                login_timeout=8,
            ) as session:
                version = await session.run(
                    "show version", check=True, timeout=8, encoding="utf-8"
                )
                noted("show version", version.stdout)
                result = self.identity(str(version.stdout))
                if identity_only:
                    return result
                try:
                    report = await session.run(
                        "show interfaces status",
                        check=True,
                        timeout=8,
                        encoding="utf-8",
                    )
                    noted("show interfaces status", report.stdout)
                    result.update(
                        status="online", ports=self.interfaces(str(report.stdout))
                    )
                except (ValueError, asyncssh.ProcessError):
                    result.update(
                        status="partial",
                        ports=None,
                        reason="IOS port table unavailable",
                    )
                if result.get("ports"):
                    # Whatever goes wrong here must not cost the port table.
                    with contextlib.suppress(Exception):
                        links = await self.links(session, result["ports"])
                        if links:
                            result["_links"] = links
                return result
        except asyncssh.PermissionDenied:
            return {
                "status": "error",
                "reason": "SSH authentication failed. Check the monitoring account.",
            }
        except asyncssh.HostKeyNotVerifiable:
            return {"status": "error", "reason": "SSH host key verification failed"}
        except (asyncssh.Error, OSError):
            return {"status": "error", "reason": "SSH connection or command failed"}


class HostKeyUnconfirmed(asyncssh.HostKeyNotVerifiable):
    """A switch whose SSH host key nobody confirmed yet, or that changed."""

    def __init__(self, fingerprint, changed):
        super().__init__("Host key not confirmed")
        self.fingerprint, self.changed = fingerprint, changed


class _KeyCheck(asyncssh.SSHClient):
    """Accepts one confirmed host key, before any login is sent."""

    def __init__(self, pin):
        self.pin, self.seen = pin, None

    def validate_host_public_key(self, host, addr, port, key):
        self.seen = hashlib.sha256(key.public_data).hexdigest()
        return bool(self.pin) and hmac.compare_digest(self.seen, self.pin)


class BusinessShell:
    """An interactive shell on a Cisco Business 250 or 350 switch.

    These switches take no SSH exec requests, so commands are typed in a shell and
    read up to the next prompt. With ``ip ssh password-auth`` the login happens in
    SSH. Without it (the factory setting) SSH lets the client in and the shell asks
    for the user name and password; both are answered once.
    """

    # The prompt is the only thing on the last, unfinished line.
    PROMPT = re.compile(r"(?:^|\n)[^\s#>()]{1,64}(?:\([\w-]+\))*([#>]) ?$")
    USER = re.compile(r"(?i)(?:^|\n)\s*user ?name: ?$")
    PASSWORD = re.compile(r"(?i)(?:^|\n)\s*password: ?$")
    OVERWRITE = re.compile(r"(?i)overwrite file[^\n]*(?:\(y/n\)|\[yes/)[^\n]*$")
    ESCAPES = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
    # "% Unrecognized command", "% bad parameter value"; not "%LINK-W-Down: gi1".
    REFUSED = re.compile(r"(?m)^\s*%\s*(?![A-Z0-9_]+-[A-Z]-)\S")
    LIMIT = 2 * 1024 * 1024

    def __init__(self, proc):
        self.proc = proc
        self.privileged = False

    async def until(self, *patterns, seconds=8):
        """Output up to the first pattern that ends it: (text, pattern)."""
        text = ""
        async with asyncio.timeout(seconds):
            while True:
                block = await self.proc.stdout.read(65536)
                if not block:
                    raise ConnectionError()
                text = self.ESCAPES.sub("", text + block).replace("\r", "")
                if len(text) > self.LIMIT:
                    raise ValueError("Output too long")
                # Prompts are short: only the end of the text can hold one.
                tail = text[-400:]
                for pattern in patterns:
                    if pattern.search(tail):
                        return text, pattern

    async def login(self, username, password):
        asked = []
        while True:
            text, found = await self.until(
                self.PROMPT, self.USER, self.PASSWORD, seconds=10
            )
            if found is self.PROMPT:
                break
            if found in asked:
                # Asked again: the switch refused. Never try twice.
                raise asyncssh.PermissionDenied("Login refused")
            asked.append(found)
            self.proc.stdin.write((username if found is self.USER else password) + "\n")
        self.privileged = text.rstrip().endswith("#")
        await self.run("terminal datadump")
        await self.run("terminal width 0")

    async def run(self, command, seconds=8):
        """The output of one command, without its echo and the prompt after it."""
        self.proc.stdin.write(command + "\n")
        text, _ = await self.until(self.PROMPT, seconds=seconds)
        body = text.split("\n")
        if command in body[0]:
            body = body[1:]
        return noted(command, "\n".join(body[:-1]))

    async def show(self, command, seconds=8):
        """run(), or ValueError when the switch does not accept the command."""
        text = await self.run(command, seconds)
        if self.REFUSED.match(text.lstrip("\n")):
            raise ValueError("Command not accepted")
        return text

    async def save(self):
        self.proc.stdin.write("write memory\n")
        text, found = await self.until(self.OVERWRITE, self.PROMPT, seconds=15)
        if found is self.OVERWRITE:
            self.proc.stdin.write("Y\n")
            text, _ = await self.until(self.PROMPT, seconds=15)
        if not re.search(r"(?i)copy succeeded|completed successfully", text):
            if not self.privileged:
                raise PermissionError()
            raise ValueError("Not saved")


@contextlib.asynccontextmanager
async def business_shell(address, username, password):
    """A logged-in BusinessShell. The host key must be the confirmed one."""
    login, pin = account(username)
    check = _KeyCheck(pin)
    try:
        async with (
            ssh_connect(
                address,
                port=22,
                username=username,
                password=password,
                client_factory=lambda: check,
                # Trust nothing by file: _KeyCheck decides.
                known_hosts=([], [], []),
                config=None,
                agent_path=None,
                client_keys=None,
                preferred_auth="password,keyboard-interactive",
                connect_timeout=8,
                login_timeout=8,
            ) as session,
            session.create_process(
                term_type="vt100",
                term_size=(250, 48),
                encoding="utf-8",
                errors="replace",
            ) as proc,
        ):
            shell = BusinessShell(proc)
            await shell.login(login, password)
            yield shell
    except asyncssh.HostKeyNotVerifiable:
        if check.seen is None:
            raise
        raise HostKeyUnconfirmed(check.seen, bool(pin)) from None


class CiscoBusiness:
    """Cisco Business 250 and 350 series over SSH. Fixed show commands only.

    Commands and output follow the Cisco Business 350 CLI Guide and output recorded
    on CBS350, C1300 and SG500 switches by the community.ciscosmb project. The 220
    series runs other software and is read over SNMP instead.
    """

    UNCONFIRMED = "Confirm this switch's SSH key before Stratum sends the password."
    CHANGED = "The switch's SSH key changed. Compare the new fingerprint before Stratum sends the password."
    # "gi1/0/5  1G-Copper  Full  1000  Enabled  Off  Up", and "Po1 -- … Not Present".
    PORT = re.compile(
        r"^((?:fa|gi|tw|fi|te|twe|fo|hu|po)\d[\d/]*)\s+\S+\s+(\S+)\s+(\d+|--)\s+\S+\s+\S+"
        r"\s+(Up|Down|Not Present|Suspended)\b",
        re.IGNORECASE | re.MULTILINE,
    )
    CAPABILITIES: ClassVar[dict[str, str]] = {
        "B": "bridge",
        "R": "router",
        "W": "access-point",
        "T": "telephone",
        "D": "docsis",
        "H": "station",
        "r": "repeater",
    }
    # Leave room for the reply in the 25 seconds a poll may take.
    BUDGET = 17

    @staticmethod
    def one(values):
        """The value when there is exactly one: a stack never lends a member's."""
        values = {v.strip() for v in values if v.strip()}
        return next(iter(values)) if len(values) == 1 else None

    @classmethod
    def identity(cls, system, version, inventory):
        def field(name):
            hit = re.search(rf"(?m)^{name}:[ \t]*(\S.*?)[ \t]*$", system)
            return hit[1] if hit else None

        # The unit table: " 1       CBS350-24P-4G".
        table = re.search(r"(?m)^Unit +Type *\n[- ]+\n((?: *\d+ +\S+ *\n?)+)", system)
        units = re.findall(r"(?m)^ *\d+ +(\S+)", table[1]) if table else []
        # A chassis is named by its unit number; other entries are transceivers.
        chassis = re.findall(
            r'(?m)^NAME: *"?\d+"? .*\n+PID: *(\S+).*?\bSN: *(\S+)', inventory
        )
        described = (field("System Description") or "").split(" ")[0]
        release = re.search(r"(?m)^Active-image:.*\n\s*Version: *(\S+)", version)
        up = re.fullmatch(
            r"(\d+),(\d+):(\d+):(\d+)",
            field(r"System Up Time \(days,hour:min:sec\)") or "",
        )
        result = {
            "hostname": field("System Name"),
            "model": cls.one(units)
            if units
            else cls.one(p for p, _ in chassis)
            or (described if re.match(r"[A-Z]+\d", described) else None),
            "serial": chassis[0][1] if len(chassis) == 1 else None,
            "release": release[1] if release else None,
        }
        if not any(result.values()):
            raise ValueError("Unrecognized switch identity")
        days, hours, minutes, seconds = map(int, up.groups()) if up else (0, 0, 0, 0)
        result["uptime_seconds"] = (
            uptime_seconds(days * 86400 + hours * 3600 + minutes * 60 + seconds)
            if up
            else None
        )
        return result

    @staticmethod
    def sections(config):
        """{short interface name: its configuration} from a running configuration."""
        found: dict[str, str] = {}
        for block in re.findall(r"(?m)^interface \S+[ \t]*\n(?:[ \t].*\n?)*", config):
            found[xe_port(block.split(None, 2)[1])] = block
        return found

    @classmethod
    def ports(cls, status, config):
        """The port table. ``config`` is None when the account may not read it."""
        sections = cls.sections(config) if config is not None else {}
        default = re.search(r"(?m)^\s*default-vlan vlan (\d+)", config or "")
        rows = []
        for name, _, rate, state in cls.PORT.findall(status):
            if state.lower() == "not present":
                continue
            row = port(
                name,
                {"up": "connected", "suspended": "suspended"}.get(
                    state.lower(), "notconnect"
                ),
                int(rate) * 10**6 if rate.isdecimal() else None,
            )
            if config is not None:
                c = port_defaults("cbs")
                section = sections.get(xe_port(name))
                if section:
                    c = port_parse("cbs", name, section)
                row["description"] = c["description"]
                if not c["enabled"]:
                    row["state"] = "disabled"
                access = c["access_vlan"]
                if default and "switchport access vlan" not in (section or ""):
                    access = int(default[1])
                row["vlan"] = {"trunk": "trunk", "access": str(access)}.get(c["mode"])
            rows.append(row)
        if not rows:
            raise ValueError("No interface table")
        return rows

    @staticmethod
    def learned(output):
        rows = []
        if not re.search(r"(?i)mac address\s+port\s+type", output):
            raise ValueError("No MAC table")
        for vlan, mac, name in re.findall(
            r"(?mi)^\s*(\d+)\s+((?:[0-9a-f]{2}:){5}[0-9a-f]{2})\s+([a-z]+\d[\d/]*)\s+dynamic\b",
            output,
        ):
            mac = xe_mac(mac)
            if mac and 1 <= int(vlan) <= 4094:
                rows.append(
                    {
                        "port": name,
                        "mac": mac,
                        "vlan": int(vlan),
                        "ip": None,
                        "name": None,
                    }
                )
        return rows[:8192]

    @classmethod
    def neighbors(cls, output):
        """LLDP neighbors. Long cells wrap onto the next line of the same column."""
        lines = output.splitlines()
        rule = next(
            (i for i, x in enumerate(lines) if re.fullmatch(r"(?:-+ +){5}-+ *", x)),
            None,
        )
        if rule is None:
            raise ValueError("No neighbor table")
        spans = [m.span() for m in re.finditer(r"-+", lines[rule])]
        rows: list[list[str]] = []
        for line in lines[rule + 1 :]:
            if not line.strip():
                continue
            cells = [line[a:b].strip() for a, b in spans]
            if cells[0]:
                rows.append(cells)
            elif rows:
                rows[-1] = [x + y for x, y in zip(rows[-1], cells, strict=True)]
        return [
            {
                "port": name,
                "remote_name": system or device or None,
                "remote_address": None,
                "remote_port": remote or None,
                "protocol": "LLDP",
                "platform": None,
                "capabilities": [
                    cls.CAPABILITIES[c]
                    for c in re.split(r"[,\s]+", caps)
                    if c in cls.CAPABILITIES
                ],
            }
            for name, device, remote, system, caps, _ in rows[:512]
        ]

    async def collect(
        self, address: str, username: str, password: str, *, identity_only=False
    ) -> dict:
        if not permitted(address):
            raise PermissionError()
        started = time.monotonic()
        try:
            async with business_shell(address, username, password) as shell:
                result = self.identity(
                    await shell.show("show system"),
                    await shell.run("show version"),
                    await shell.run("show inventory"),
                )
                if identity_only:
                    return result
                config = None
                with contextlib.suppress(ValueError):
                    config = await shell.show("show running-config")
                    if not re.search(r"(?m)^(?:interface|hostname|vlan) ", config):
                        config = None
                result.update(status="online", neighbors=None, _learned=None)
                try:
                    result["ports"] = self.ports(
                        await shell.show("show interfaces status"), config
                    )
                except ValueError:
                    result.update(
                        status="partial", ports=None, reason="Port table unavailable"
                    )
                else:
                    if config is None:
                        result.update(
                            status="partial",
                            reason="VLANs and descriptions need an account with privilege level 15",
                        )
                for key, command, parse in (
                    ("neighbors", "show lldp neighbors", self.neighbors),
                    ("_learned", "show mac address-table", self.learned),
                ):
                    left = self.BUDGET - (time.monotonic() - started)
                    if left < 1:
                        break
                    try:
                        result[key] = parse(await shell.show(command, min(left, 8)))
                    except ValueError:
                        continue
                    except TimeoutError:
                        # The rest of the reply is still arriving: stop reading.
                        break
                return result
        except HostKeyUnconfirmed as exc:
            return {
                "status": "error",
                "reason": self.CHANGED if exc.changed else self.UNCONFIRMED,
                "fingerprint": exc.fingerprint,
            }
        except asyncssh.PermissionDenied:
            reason = "SSH login refused. Check the username and password."
        except asyncssh.KeyExchangeFailed:
            reason = "The switch offers only outdated SSH algorithms. Update its firmware, or add it over SNMP."
        except asyncssh.ChannelOpenError:
            reason = "The switch accepted the SSH login but opened no session. It may have too many open."
        except TimeoutError:
            reason = "The switch did not answer over SSH in time"
        except (asyncssh.Error, OSError):
            reason = "No SSH answer. Enable it on the switch with: ip ssh server"
        return {"status": "error", "reason": reason}


class ConnectionMonitor(HttpsMonitor):
    """One identity read with the same scope, transport and trust as inventory."""

    def __init__(self, platform, transport=None):
        super().__init__(transport)
        self.platform = platform

    async def collect(self, address: str, username: str, password: str) -> dict:
        empty = dict.fromkeys(("model", "serial", "release", "hostname"))

        def failure(reason):
            if self.platform in HOSTS:
                reason = reason.replace("The switch", "The host")
            return {**empty, "status": "error", "reason": reason}

        try:
            kind = DRIVERS.get(self.platform)
            if isinstance(kind, type) and issubclass(kind, SnmpFirewall):
                return await SnmpSteps(self.platform, self.transport).collect(
                    address, username, password
                )
            if self.platform == "unifi":
                # The API key, the UniFi site and the console certificate.
                result = await UniFi(self.transport).identify(
                    address, username, password
                )
                if result.get("status") == "error":
                    pin = pin_normalize(result.get("fingerprint"))
                    return {
                        **empty,
                        "status": "error",
                        "reason": result["reason"],
                        "fingerprint": pin,
                    }
            elif self.platform == "ios":
                result = await ClassicCatalyst().collect(
                    address, username, password, identity_only=True
                )
                if result.get("status") == "error":
                    return failure(result["reason"])
            elif self.platform == "cbs":
                result = await CiscoBusiness().collect(
                    address, username, password, identity_only=True
                )
                if result.get("status") == "error":
                    # A key to confirm comes with its fingerprint.
                    return {**empty, **result}
            else:
                driver = {
                    "nxos": Nexus,
                    "eos": Arista,
                    "iosxe": Catalyst,
                    "sonic": Sonic,
                    "junos": Junos,
                    "os10": DellOS10,
                    "aoscx": ArubaCX,
                    "aoss": ArubaOS,
                    "esxi": EsxiHost,
                    "proxmox": ProxmoxHost,
                    "hyperv": HypervHost,
                }[self.platform](self.transport)
                async with driver.client(address, username, password) as client:
                    result = await driver.identity(client)
        except UniFiProblem as exc:
            return failure(exc.reason)
        except httpx.HTTPStatusError as exc:
            if self.platform == "unifi":
                return failure(UniFi.explain(exc.response.status_code))
            return failure(
                {
                    401: "Authentication failed. Check the monitoring username and password.",
                    403: "Access denied. Check the account's read permissions.",
                    404: "Management endpoint unavailable. Check the selected platform and API.",
                    429: "Device request limit reached. Wait before testing again.",
                }.get(
                    exc.response.status_code,
                    "The management API did not accept the request.",
                )
            )
        except (httpx.TimeoutException, TimeoutError):
            return failure(
                "The switch did not respond in time. Check the address and management path."
            )
        except PermissionError:
            return failure(
                "Address outside the collector's permitted management networks."
            )
        except (httpx.RequestError, OSError) as exc:
            problem = await certificate_problem(self.platform, address, exc)
            if problem.get("fingerprint"):
                # The handshake failed, so the password was never sent.
                reason = (
                    "The switch certificate changed. Compare the new fingerprint before Stratum sends the password."
                    if problem["reason"] == CHANGED
                    else "The switch uses a certificate Stratum cannot verify, such as a self-signed one. Compare its fingerprint before Stratum sends the password."
                )
                return {**empty, **problem, "reason": failure(reason)["reason"]}
            if problem["reason"].startswith("Connection refused"):
                return failure(problem["reason"])
            return failure(
                "Connection failed. Check reachability and the collector's trust settings."
            )
        except (ValueError, KeyError, TypeError, IndexError, AttributeError):
            return failure(
                "Identity unavailable. Check the platform, API and read permissions."
            )

        fields: dict = {}
        for key in empty:
            raw = result.get(key)
            value = (
                str(raw).strip()
                if isinstance(raw, (str, int)) and not isinstance(raw, bool)
                else ""
            )
            fields[key] = (
                value
                if (
                    value
                    and len(value) <= 160
                    and value.isprintable()
                    and password not in value
                )
                else None
            )
        if not any(fields.values()):
            return failure(
                "No readable device identity. Check the platform and account permissions."
            )
        # Proxmox VE does not tell the server's serial number.
        told = (
            ("model", "release")
            if self.platform == "proxmox"
            else empty.keys() - {"hostname"}
        )
        complete = all(fields[k] for k in told)
        if self.platform == "unifi":
            # A console has no chassis serial. Its site, version and certificate pin identify it.
            pin = pin_normalize(result.get("fingerprint"))
            return {**fields, "fingerprint": pin, "status": "online"}
        return {**fields, "status": "online" if complete else "partial"}


# Routing over SSH trusts the switch's host key the way HTTPS trusts a certificate
# pin: an administrator confirms the key once (Routing page or Terminal setup) and
# the server stores it with the device. The key travels to site connectors in the
# poll job, so no known_hosts file is needed on either side. A device with no
# confirmed key, or a changed one, is offered back as ``ssh_key`` to confirm.
SSH_KEY = re.compile(
    r"^(?:ssh-ed25519|ecdsa-sha2-nistp(?:256|384|521)|ssh-rsa|rsa-sha2-(?:256|512))"
    r" [A-Za-z0-9+/]{16,4096}={0,3}$"
)


def ssh_key_line(value):
    """The ``<kind> <base64>`` part of a public key or known_hosts line, or None."""
    parts = str(value or "").split()
    for i in range(len(parts) - 1):
        line = f"{parts[i]} {parts[i + 1]}"
        if SSH_KEY.match(line):
            return line
    return None


def ssh_fingerprint(line):
    """The SHA256:… fingerprint OpenSSH and the Terminal setup show for a key line."""
    return asyncssh.import_public_key(line).get_fingerprint("sha256")


def ssh_trust(line):
    """asyncssh trust for exactly one confirmed host key, or None."""
    line = ssh_key_line(line)
    if not line:
        return None
    try:
        return ([asyncssh.import_public_key(line)], [], [])
    except (asyncssh.KeyImportError, ValueError):
        return None


async def ssh_offer(address, port=22, timeout=6):
    """The host key a device presents, read without logging in, as ``kind base64``."""
    policy = ssh_algorithms()
    options = {
        k: policy[k] for k in ("kex_algs", "server_host_key_algs") if k in policy
    }
    try:
        key = await asyncio.wait_for(
            asyncssh.get_server_host_key(address, port, config=None, **options),
            timeout,
        )
    except (OSError, TimeoutError, asyncssh.Error):
        return None
    return ssh_key_line(key.export_public_key("openssh").decode()) if key else None


class RoutingMonitor(HttpsMonitor):
    """Supplemental read-only monitor. Only the release profile chooses commands."""

    def __init__(self, platform, release, transport=None, host_key=None):
        super().__init__(transport)
        self.platform = platform
        self.commands = routing.profile(platform, release)
        self.host_key = host_key
        # The host key to confirm when SSH reads could not verify the device.
        self.offer = None

    async def read(self, client, command):
        if self.platform == "nxos":
            payload = {
                "version": "1.0",
                "type": "cli_show_ascii",
                "chunk": "0",
                "sid": "1",
                "input": command,
                "output_format": "json",
            }
            path = "/ins"
            payload = {"ins_api": payload}
        else:
            payload = {
                "jsonrpc": "2.0",
                "method": "runCmds",
                "id": 1,
                "params": {"version": 1, "cmds": [command], "format": "text"},
            }
            path = "/command-api"
        data = bytearray()
        async with client.stream("POST", path, json=payload) as response:
            response.raise_for_status()
            async for block in response.aiter_bytes():
                if len(data) + len(block) > 5 * 1024 * 1024:
                    return None
                data.extend(block)
        result = json.loads(data)
        if self.platform == "nxos":
            output = result["ins_api"]["outputs"]["output"]
            if isinstance(output, list):
                output = output[0]
            return output["body"] if str(output["code"]) == "200" else None
        return result["result"][0]["output"]

    async def collect(self, address: str, username: str, password: str) -> dict:
        if not permitted(address):
            raise PermissionError()
        report = dict.fromkeys(self.commands)
        if not self.commands:
            return report
        try:
            async with asyncio.timeout(18):
                if self.platform in ("nxos", "eos"):
                    async with self.client(address, username, password) as client:
                        for key, command in self.commands.items():
                            try:
                                report[key] = routing.normalize(
                                    key, await self.read(client, command)
                                )
                            except httpx.HTTPStatusError as exc:
                                if exc.response.status_code in (401, 403, 429):
                                    break
                            except (KeyError, ValueError, IndexError, TypeError):
                                continue
                else:
                    trusted = ssh_trust(self.host_key)
                    if trusted is None:
                        hosts = device_hosts()
                        trusted = hosts if hosts and Path(hosts).is_file() else None
                    if trusted is None:
                        self.offer = await ssh_offer(address)
                        return report
                    try:
                        async with ssh_connect(
                            address,
                            port=22,
                            username=username,
                            password=password,
                            known_hosts=trusted,
                            config=None,
                            agent_path=None,
                            client_keys=None,
                            preferred_auth="password",
                            login_timeout=6,
                        ) as session:
                            for key, command in self.commands.items():
                                async with (
                                    asyncio.timeout(5),
                                    session.create_process(
                                        command,
                                        encoding="utf-8",
                                        stderr=asyncssh.DEVNULL,
                                    ) as proc,
                                ):
                                    blocks = []
                                    length = 0
                                    while block := await proc.stdout.read(65536):
                                        length += len(block)
                                        if length > 4194304:
                                            break
                                        blocks.append(block)
                                    else:
                                        await proc.wait_closed()
                                        noted(
                                            command,
                                            "".join(blocks),
                                            proc.exit_status != 0,
                                        )
                                        if proc.exit_status == 0:
                                            report[key] = routing.normalize(
                                                key, "".join(blocks)
                                            )
                    except asyncssh.HostKeyNotVerifiable:
                        # Refused before login. Offer the presented key to confirm.
                        self.offer = await ssh_offer(address)
        except (TimeoutError, asyncssh.Error, httpx.HTTPError, OSError):
            pass
        return report


# Release gates for the supplemental tables. Each pattern lists only trains
# whose command output shape was checked (docs/compatibility-matrix.md):
# NX-OS 9.3(x) NX-API CLI reference and 10.x, EOS eAPI JSON from 4.2x
# recordings, OS10 10.4-10.6 CLI tables and SONiC community releases 2023-2025.
NXOS_TABLES = r"(?:9\.3|10\.[1-5])\("
EOS_TABLES = r"4\.(?:2[0-9]|3[0-5])\."
OS10_TABLES = r"10\.[4-6]\."
SONIC_TABLES = r"(?:SONiC[.-])?20(?:23|24|25)(?:05|11)"


def junos_mac_rows(body):
    """Flatten ELS (L2NG) and legacy EX MAC tables into one row per address.

    `extensive` output puts each address directly in l2ng-l2ald-mac-entry-vlan.
    Brief output nests l2ng-mac-entry rows inside it and may name only the VLAN
    on the parent, so a nested row inherits the parent's VLAN ID. Legacy
    (non-ELS) EX switches answer ethernet-switching-table / mac-table-entry.
    """
    for row in DiscoveryMonitor.rows(
        body, {"l2ng-l2ald-mac-entry-vlan", "mac-table-entry"}
    ):
        nested = DiscoveryMonitor.rows(row, {"l2ng-mac-entry"})
        children = list(nested)
        if not children:
            yield row
            continue
        for child in children:
            merged = dict(child)
            for leaf in ("l2ng-l2-vlan-id", "l2ng-l2-mac-vlan-name"):
                if leaf not in merged and leaf in row:
                    merged[leaf] = row[leaf]
            yield merged


def junos_mac_kind(flags):
    """L2NG flags are "D" / "S" (brief) or a comma list (extensive); legacy EX
    reports Learn / Static. Only an explicit static marker is not learned."""
    if flags is None:
        return None
    tokens = {t.strip().lower() for t in re.split(r"[,\s]+", str(flags)) if t.strip()}
    if tokens & {"s", "static", "persistent", "sticky"}:
        return "static"
    return "dynamic"


class DiscoveryMonitor(HttpsMonitor):
    """Supplemental tables. Unknown releases and unavailable tables remain unknown."""

    PROFILES: ClassVar[dict[str, tuple[str, dict[str, str]]]] = {
        "nxos": (
            NXOS_TABLES,
            {
                "lldp": "show lldp neighbors detail",
                "cdp": "show cdp neighbors detail",
                "mac": "show mac address-table",
                "arp": "show ip arp",
                "secure": "show port-security address",
                "disabled": "show interface status err-disabled",
            },
        ),
        "eos": (
            EOS_TABLES,
            {
                "lldp": "show lldp neighbors",
                "mac": "show mac address-table",
                "arp": "show ip arp",
            },
        ),
        "junos": (
            r"2[1-4]\.[1-4]R",
            {
                "lldp": "get-lldp-neighbors-information",
                "mac": "get-ethernet-switching-table-information",
                "arp": "get-arp-table-information",
            },
        ),
        "os10": (
            OS10_TABLES,
            {
                "lldp": "show lldp neighbors",
                "mac": "show mac address-table",
                "arp": "show ip arp",
            },
        ),
        "sonic": (
            SONIC_TABLES,
            {"lldp": "show lldp table", "mac": "show mac", "arp": "show arp"},
        ),
    }

    def __init__(self, platform, result, transport=None):
        super().__init__(transport)
        self.platform = platform
        self.ports = result.get("ports") or []
        pattern, commands = self.PROFILES[platform]
        self.commands = (
            commands if re.match(pattern, str(result.get("release"))) else {}
        )
        self.names = {
            self.alias(p["port"]): p["port"] for p in result.get("ports") or []
        }

    @staticmethod
    def alias(name):
        name = re.sub(r"\.\d+$", "", str(name).strip().lower())
        return re.sub(
            r"^(ethernet|port-channel)",
            lambda m: "eth" if m[1] == "ethernet" else "po",
            name,
        )

    async def collect(self, address: str, username: str, password: str) -> dict:
        tables: dict = {}
        if not self.commands or not permitted(address):
            return self.normalize(tables)
        try:
            async with asyncio.timeout(5):
                if self.platform in ("sonic", "os10"):
                    hosts = device_hosts()
                    if not hosts or not Path(hosts).is_file():
                        return self.normalize(tables)
                    async with ssh_connect(
                        address,
                        username=username,
                        password=password,
                        known_hosts=hosts,
                        config=None,
                        agent_path=None,
                        client_keys=None,
                        preferred_auth="password",
                        login_timeout=4,
                    ) as session:
                        for key, cmd in self.commands.items():
                            async with session.create_process(
                                cmd, encoding="utf-8"
                            ) as proc:
                                parts = []
                                length = 0
                                while block := await proc.stdout.read(65536):
                                    length += len(block)
                                    if length > 4194304:
                                        break
                                    parts.append(block)
                                else:
                                    await proc.wait_closed()
                                    noted(cmd, "".join(parts), proc.exit_status != 0)
                                    if proc.exit_status == 0:
                                        tables[key] = "".join(parts)
                else:
                    driver: Junos | Nexus | Arista
                    if self.platform == "junos":
                        driver = Junos(self.transport)
                    elif self.platform == "nxos":
                        driver = Nexus(self.transport)
                    else:
                        driver = Arista(self.transport)
                    async with driver.client(address, username, password) as client:
                        for key, cmd in self.commands.items():
                            try:
                                payload = await (
                                    driver._rpc(client, cmd)
                                    if isinstance(driver, Junos)
                                    else driver._show(client, cmd)
                                )
                                if (
                                    isinstance(payload, dict)
                                    and "rpc-error" not in payload
                                ):
                                    tables[key] = payload
                            except httpx.HTTPStatusError as exc:
                                if exc.response.status_code in (401, 429):
                                    break
                            except (KeyError, IndexError, TypeError, ValueError):
                                continue
        except (TimeoutError, asyncssh.Error, OSError, httpx.HTTPError, ValueError):
            pass
        result = self.normalize(tables)
        if self.platform == "nxos":
            result["_secure"] = secure_entries(
                tables.get("secure"), self.ports, nexus=True
            )
            # Require both an error-disabled link and an explicit security cause.
            locks = set()
            for row in self.rows(tables.get("disabled"), {"ROW_interface", "ROW_intf"}):
                reason = row.get("reason") or row.get("eth_reason")
                if re.sub("[ _-]", "", str(reason).lower()) in {
                    "psecureviolation",
                    "portsecurityviolation",
                    "portsecviolation",
                    "portsecurity",
                }:
                    locks.add(self.alias(row.get("interface") or row.get("intf-name")))
            if locks:
                result["ports"] = [
                    dict(p, security_locked=True)
                    if self.alias(p["port"]) in locks
                    and str(p.get("state")).lower() in {"err-disabled", "err-disable"}
                    else p
                    for p in self.ports
                ]
        return result

    @staticmethod
    def rows(data, keys, depth=0):
        if depth > 12:
            return
        if isinstance(data, list):
            for item in data:
                yield from DiscoveryMonitor.rows(item, keys, depth + 1)
        elif isinstance(data, dict):
            for key, value in data.items():
                if key in keys:
                    for row in value if isinstance(value, list) else [value]:
                        if isinstance(row, dict):
                            yield row
                else:
                    yield from DiscoveryMonitor.rows(value, keys, depth + 1)

    def normalize(self, tables):
        peers: dict = {}
        learned: dict = {}
        addresses: dict = {}
        names: dict = {}
        available = set()

        def port_id(value):
            return self.names.get(self.alias(value))

        def peer(local, name, remote, ip=None, proto="LLDP", chassis=None, model=None):
            port = port_id(local)
            label = xe_label(name)
            remote = xe_label(remote)
            if not port or not (label or xe_ip(ip)):
                return
            key = (port, label, remote)
            old = peers.get(key, {})
            peers[key] = {
                "port": port,
                "remote_name": label,
                "remote_port": remote,
                "remote_address": xe_ip(ip) or old.get("remote_address"),
                "protocol": "LLDP + CDP" if old and old["protocol"] != proto else proto,
                "platform": xe_label(model) or old.get("platform"),
                "capabilities": [],
            }
            mac = xe_mac(chassis)
            if label and mac:
                names.setdefault((port, mac), set()).add(label)

        def vlan_id(value):
            # EOS names an SVI ARP entry "Vlan101, Ethernet33" (VLAN, then port).
            hit = re.fullmatch(
                r"(?:vlan|irb\.)?([0-9]{1,4})",
                str(value).split(",")[0].strip(),
                re.IGNORECASE,
            )
            if hit and 1 <= int(hit[1]) <= 4094:
                return int(hit[1])
            return None

        def mac_entry(local, raw, vlan, kind):
            port = port_id(local)
            addr = xe_mac(raw)
            vid = vlan_id(vlan)
            if (
                port
                and addr
                and vid
                and str(kind).lower() in ("dynamic", "learn", "learned", "d", "learnt")
            ):
                learned[port, addr, vid] = {
                    "port": port,
                    "mac": addr,
                    "vlan": vid,
                    "name": None,
                    "ip": None,
                }

        def arp(mac, vlan, ip):
            if xe_mac(mac) and xe_ip(ip) and vlan_id(vlan):
                addresses.setdefault((xe_mac(mac), vlan_id(vlan)), set()).add(xe_ip(ip))

        def field(row, *keys):
            for k in keys:
                v = row.get(k)
                if isinstance(v, list):
                    v = junos_value(row, k)
                if isinstance(v, (int, str)):
                    return str(v)
            return None

        def parse_cli(key, body):
            if not isinstance(body, str) or "--More--" in body:
                return
            if not re.search(
                {
                    # OS10 heads the table "VlanId  Mac Address", SONiC "Vlan  MacAddress"
                    # and Enterprise SONiC "VLAN  MAC-ADDRESS".
                    "mac": r"(?i)vlan(?:\s*id)?\s+mac",
                    "arp": r"(?i)(address|macaddress|hardware)",
                    "lldp": r"(?i)loc(?:al)?\s*port",
                }[key],
                body,
            ):
                return
            available.add(key)
            for line in body.splitlines():
                cols = line.split()
                if len(cols) < 3:
                    continue
                if key == "lldp":
                    peer(*cols[:3])
                elif key == "arp":
                    arp(
                        cols[1],
                        cols[3]
                        if self.platform == "sonic" and len(cols) > 3
                        else cols[2],
                        cols[0],
                    )
                elif self.platform == "sonic" and len(cols) >= 5:
                    mac_entry(cols[3], cols[2], cols[1], cols[4])
                elif len(cols) >= 4:
                    mac_entry(cols[3], cols[1], cols[0], cols[2])

        for key, body in tables.items():
            if key in ("secure", "disabled"):
                continue
            if self.platform in ("os10", "sonic"):
                parse_cli(key, body)
                continue
            if not isinstance(body, dict):
                continue
            if key == "mac" and self.platform == "junos":
                body = {"l2ng-l2ald-mac-entry-vlan": list(junos_mac_rows(body))}
            if key == "mac" and isinstance(body.get("unicastTable"), dict):
                # EOS: {"unicastTable": {"tableEntries": [...]}, "multicastTable": ...}.
                # Only unicast entries are learned endpoints.
                body = {"unicastTable": body["unicastTable"]}
            keys = {
                # NX-OS `show lldp neighbors detail` answers TABLE_nbor_detail /
                # ROW_nbor_detail (NX-API CLI reference 9.3(x)); the brief form
                # answers TABLE_nbor / ROW_nbor.
                "lldp": {
                    "ROW_nbor",
                    "ROW_nbor_detail",
                    "lldpNeighbors",
                    "lldp-neighbor-information",
                },
                "cdp": {"ROW_cdp_neighbor_detail_info", "ROW_cdp_neighbor_brief_info"},
                "mac": {
                    "ROW_mac_address",
                    "tableEntries",
                    "unicastTableEntries",
                    "l2ng-l2ald-mac-entry-vlan",
                    "l2ng-mac-entry",
                    "mac-table-entry",
                    "ethernet-switching-table-entry",
                },
                "arp": {"ROW_adj", "ipV4Neighbors", "arp-table-entry"},
            }[key]
            roots = {
                "lldp": {
                    "TABLE_nbor",
                    "TABLE_nbor_detail",
                    "lldpNeighbors",
                    "lldp-neighbors-information",
                },
                "cdp": {
                    "TABLE_cdp_neighbor_detail_info",
                    "TABLE_cdp_neighbor_brief_info",
                },
                "mac": {
                    "TABLE_mac_address",
                    "unicastTable",
                    "ethernet-switching-table-information",
                    "l2ng-l2ald-rtb-macdb",
                },
            }
            if roots.get(key, set()).intersection(body):
                available.add(key)
            for r in self.rows(body, keys):
                available.add(key)
                if key in ("lldp", "cdp"):
                    peer(
                        field(
                            r,
                            "l_port_id",
                            "intf_id",
                            "port",
                            "lldp-local-port-id",
                            "lldp-local-interface",
                        ),
                        # NX-OS CDP: sysname is the plain name; device_id
                        # appends the serial, "spine-1(FDO2233)".
                        re.sub(
                            r"\([A-Za-z0-9]{6,}\)$",
                            "",
                            field(
                                r,
                                "sys_name",
                                "sysname",
                                "device_id",
                                "neighborDevice",
                                "lldp-remote-system-name",
                            )
                            or "",
                        )
                        or None,
                        field(
                            r,
                            "port_id",
                            "port_id_v2",
                            "neighborPort",
                            "lldp-remote-port-id",
                        ),
                        field(
                            r,
                            "mgmt_addr",
                            "v4addr",
                            "ipv4addr",
                            "lldp-remote-management-address",
                        ),
                        key.upper(),
                        field(r, "chassis_id", "lldp-remote-chassis-id"),
                        field(r, "platform_id", "sys_desc"),
                    )
                elif key == "mac":
                    kind = field(
                        r,
                        "disp_type",
                        "entryType",
                        "l2ng-l2-mac-entry-flags",
                        "l2ng-l2-mac-flags",
                        "mac-type",
                        "mac-entry-type",
                    )
                    if self.platform == "junos":
                        kind = junos_mac_kind(kind)
                    if "disp_is_static" in r:
                        # NX-OS puts the primary/gateway flag (*, +, G, ~) in
                        # disp_type. Learned entries are disp_is_static
                        # "disabled"; gateway MACs (G) are the switch's own.
                        learned_entry = str(r.get("disp_is_static")).lower() in (
                            "disabled",
                            "0",
                            "false",
                        )
                        kind = (
                            "dynamic"
                            if learned_entry and str(kind).strip() not in ("G",)
                            else "static"
                        )
                    mac_entry(
                        field(
                            r,
                            "disp_port",
                            "interface",
                            "l2ng-l2-mac-logical-interface",
                            "mac-interfaces",
                            "mac-interface",
                        ),
                        field(
                            r,
                            "disp_mac_addr",
                            "macAddress",
                            "l2ng-l2-mac-address",
                            "mac-address",
                        ),
                        field(
                            r,
                            "disp_vlan",
                            "vlanId",
                            "l2ng-l2-vlan-id",
                            "vlan-id",
                            "mac-vlan",
                        ),
                        kind,
                    )
                else:
                    arp(
                        field(r, "mac", "hwAddress", "mac-address"),
                        field(r, "intf-out", "interface", "interface-name"),
                        field(r, "ip-addr-out", "address", "ip-address"),
                    )
        for (port, addr, vid), entry in learned.items():
            ips = addresses.get((addr, vid), set())
            labels = names.get((port, addr), set())
            entry.update(arp_addresses(ips))
            entry["name"] = next(iter(labels)) if len(labels) == 1 else None
        return {
            "neighbors": list(peers.values())
            if available.intersection({"lldp", "cdp"})
            else None,
            "_learned": list(learned.values())
            if "mac" in available and len(learned) <= 30000
            else None,
        }


# ---------------------------------------------------------------------------
# Certificate pinning for devices with self-signed certificates (UniFi consoles).
#
# UniFi consoles present a self-signed certificate that names the console, not
# its management IP, so a CA bundle with hostname checks cannot verify them. The
# administrator confirms the console's SHA-256 fingerprint once in Test
# connection. Every later connection compares the certificate the console
# presents with that pin right after the TLS handshake, before a single HTTP
# byte (and so before the API key) is written. A mismatch closes the connection.
# Kept in this module: connector code updates replace a fixed set of files.
PIN = re.compile(r"^[0-9a-f]{64}$")


class PinMismatch(ssl.SSLError):
    """The device presented a certificate other than the pinned one."""


def pin_normalize(value):
    """A pin as 64 lowercase hex digits. Accepts colons, spaces and upper case."""
    text = re.sub(r"[\s:]", "", str(value or "")).lower()
    text = text.removeprefix("sha256=")
    return text if PIN.match(text) else None


def pin_display(pin):
    """The colon form browsers show for a SHA-256 certificate fingerprint."""
    return ":".join(pin[i : i + 2] for i in range(0, 64, 2)).upper()


def pin_context():
    """No chain or hostname checks: the pin replaces both.

    Security level 1 also accepts the 1024-bit RSA keys of older built-in switch
    certificates. The pin compares the exact certificate, so the key cannot be swapped.
    """
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.set_ciphers("DEFAULT:@SECLEVEL=1")
    return ctx


def pin_matches(der, pin):
    return bool(der) and hmac.compare_digest(hashlib.sha256(der).hexdigest(), pin)


class _PinnedStream(httpcore.AsyncNetworkStream):
    def __init__(self, stream, pin):
        self.stream = stream
        self.pin = pin

    async def read(self, max_bytes, timeout=None):
        return await self.stream.read(max_bytes, timeout)

    async def write(self, buffer, timeout=None):
        await self.stream.write(buffer, timeout)

    async def aclose(self):
        await self.stream.aclose()

    def get_extra_info(self, info):
        return self.stream.get_extra_info(info)

    async def start_tls(self, ssl_context, server_hostname=None, timeout=None):
        tls = await self.stream.start_tls(ssl_context, server_hostname, timeout)
        peer = tls.get_extra_info("ssl_object")
        der = peer.getpeercert(binary_form=True) if peer else None
        if not pin_matches(der, self.pin):
            await tls.aclose()
            raise PinMismatch("certificate fingerprint does not match the pin")
        return _PinnedStream(tls, self.pin)


class _PinnedBackend(httpcore.AsyncNetworkBackend):
    def __init__(self, pin):
        self.inner = httpcore.AnyIOBackend()
        self.pin = pin

    async def connect_tcp(
        self, host, port, timeout=None, local_address=None, socket_options=None
    ):
        stream = await self.inner.connect_tcp(
            host, port, timeout, local_address, socket_options
        )
        return _PinnedStream(stream, self.pin)

    async def connect_unix_socket(self, path, timeout=None, socket_options=None):
        raise httpcore.ConnectError("Unix sockets are not used for devices")

    async def sleep(self, seconds):
        await self.inner.sleep(seconds)


def pinned_transport(pin):
    """An httpx transport that only talks to the device holding the pinned certificate."""
    ctx = pin_context()
    pinned = httpx.AsyncHTTPTransport(verify=ctx, trust_env=False)
    # httpx builds its pool without a backend hook. Swap in one whose TLS step checks the pin.
    pinned._pool = httpcore.AsyncConnectionPool(
        ssl_context=ctx, network_backend=_PinnedBackend(pin)
    )
    return pinned


async def certificate_fingerprint(address, port, timeout=5.0):
    """Read the certificate a device presents. Sends nothing after the handshake."""
    _, writer = await asyncio.wait_for(
        asyncio.open_connection(address, port, ssl=pin_context(), server_hostname=None),
        timeout,
    )
    try:
        peer = writer.get_extra_info("ssl_object")
        der = peer.getpeercert(binary_form=True) if peer else None
    finally:
        writer.close()
        try:
            await asyncio.wait_for(writer.wait_closed(), 2)
        except (OSError, TimeoutError, ssl.SSLError):
            pass
    if not der:
        raise ssl.SSLError("no certificate presented")
    return hashlib.sha256(der).hexdigest()


class UniFiProblem(ValueError):
    """A UniFi failure with a fixed, safe explanation. It never carries console text."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


class UniFiTarget:
    """What the UniFi "site" field holds: the site, then optional settings.

    ``default``, ``all`` or a site name, optionally followed by ``;pin=<sha256>``
    (the console certificate fingerprint confirmed in Test connection) and
    ``;port=<n>`` (11443 for UniFi OS Server). Existing entries hold a site only.
    """

    def __init__(self, text):
        parts = str(text or "").split(";")
        self.site = parts[0].strip()
        self.pin = None
        self.port = 443
        for part in parts[1:]:
            key, _, value = part.partition("=")
            key, value = key.strip().lower(), value.strip()
            if key == "pin" and pin_normalize(value):
                self.pin = pin_normalize(value)
            elif key == "port" and value.isdigit() and 0 < int(value) < 65536:
                self.port = int(value)
            elif key or value:
                raise UniFiProblem(
                    "UniFi site settings not recognized. Use site;pin=…;port=…"
                )

    def __str__(self):
        text = self.site
        if self.pin:
            text += f";pin={self.pin}"
        if self.port != 443:
            text += f";port={self.port}"
        return text


class UniFiHosted:
    """A controller reached over the internet, not a console on a management network.

    ``devices.address`` of such a console holds where it is and which UniFi site it
    reads, so two sites of one controller are two entries:

    - ``api.ui.com/<console id>/<site>``: a console behind Ubiquiti's cloud. Requests
      go through the Site Manager connector, which forwards
      ``/v1/connector/consoles/{id}/network/…`` to the console's Network API.
    - ``<host>[:port]/<site>``: a hosted controller with its own public name.

    ``<site>`` is the site's internal reference (``default``, or eight letters and
    digits). The stored user name is ``@key`` when the secret is an API key, or the
    name of a local controller account (see unifi_hosted.py), optionally followed by
    ``;pin=<sha256>``. Hosted controllers are read by the hub, never by a connector.
    """

    CLOUD = "api.ui.com"
    KEY = "@key"
    FORM = re.compile(
        r"^(?P<host>[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?)(?::(?P<port>\d{1,5}))?"
        r"(?:/(?P<console>[A-Za-z0-9][A-Za-z0-9:_-]{7,127}))?/(?P<site>[\w-]{1,64})$"
    )

    def __init__(self, address):
        found = self.FORM.fullmatch(str(address or ""))
        if not found:
            raise UniFiProblem("Hosted UniFi controller address not recognized.")
        self.host = found["host"]
        self.port = int(found["port"] or 443)
        self.console = found["console"]
        self.site = found["site"]
        self.cloud = self.host == self.CLOUD
        if self.cloud != bool(self.console) or not 0 < self.port < 65536:
            raise UniFiProblem("Hosted UniFi controller address not recognized.")
        if self.cloud and self.port != 443:
            raise UniFiProblem("Hosted UniFi controller address not recognized.")

    @staticmethod
    def applies(address):
        return "/" in str(address or "")

    @classmethod
    def build(cls, host, port=443, console=None, site="default"):
        text = host if port == 443 else f"{host}:{port}"
        if console:
            text += f"/{console}"
        return str(cls(f"{text}/{site}"))

    def __str__(self):
        text = self.host if self.port == 443 else f"{self.host}:{self.port}"
        if self.console:
            text += f"/{self.console}"
        return f"{text}/{self.site}"

    @property
    def origin(self):
        return f"https://{self.host}" + ("" if self.port == 443 else f":{self.port}")

    @property
    def network(self):
        """Where the controller's Network API starts."""
        if self.cloud:
            return f"{self.origin}/v1/connector/consoles/{self.console}/network"
        return f"{self.origin}/proxy/network"

    @property
    def label(self):
        """Where the controller is, for people: never the console id."""
        if self.cloud:
            return "UniFi cloud (unifi.ui.com)"
        return self.host if self.port == 443 else f"{self.host}:{self.port}"

    @staticmethod
    def account(username):
        """The stored user name as (name, pin). ``@key`` means an API key."""
        name, mark, pin = str(username or "").rpartition(";pin=")
        if mark and pin_normalize(pin):
            return name, pin_normalize(pin)
        return str(username or ""), None


def public_address(value):
    """An address on the internet: not private, loopback, link-local or reserved."""
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip.is_global and not ip.is_multicast


async def hosted_reachable(hosted):
    """Refuse a hosted controller name that leads into a private network.

    The hub reads hosted controllers itself, so the name an administrator typed
    must not be a way to reach the hub's own network. An address inside
    MANAGEMENT_CIDRS stays allowed: that is a controller the operator listed.
    """
    if os.getenv("HTTPS_PROXY") or os.getenv("https_proxy"):
        return  # The proxy resolves the name. It is the operator's egress control.
    try:
        found = await asyncio.wait_for(
            asyncio.get_running_loop().getaddrinfo(
                hosted.host, hosted.port, type=socket.SOCK_STREAM
            ),
            6,
        )
    except (OSError, TimeoutError) as exc:
        raise UniFiProblem(
            "The controller's name was not found. Check the address."
        ) from exc
    for entry in found:
        address = entry[4][0]
        if public_address(address):
            continue
        with contextlib.suppress(ValueError):
            if permitted(address):
                continue
        raise UniFiProblem(
            "That name leads to a private address. Add a controller on your own "
            "network as a UniFi console instead."
        )


def unifi_version(text):
    """UniFi Network "10.1.84" as (10, 1, 84). Unknown versions sort last."""
    found = re.match(r"^\s*(\d+)\.(\d+)(?:\.(\d+))?", str(text or ""))
    return tuple(int(n or 0) for n in found.groups()) if found else None


def untrusted(exc):
    """httpx reports a failed certificate check as a ConnectError."""
    seen = exc
    for _ in range(4):
        if isinstance(seen, ssl.SSLCertVerificationError):
            return True
        seen = seen.__cause__ or seen.__context__
        if seen is None:
            break
    return "certificate verify failed" in str(exc).lower()


def _refused(exc):
    seen = exc
    for _ in range(6):
        if isinstance(seen, ConnectionRefusedError):
            return True
        seen = seen.__cause__ or seen.__context__
        if seen is None:
            return False
    return False


UNTRUSTED = "Certificate not trusted. Compare its SHA-256 fingerprint and trust it on the device page."
# IOS XE answers HTTPS (the web UI) but returns no RESTCONF data when restconf is
# off or the account is below privilege 15.
RESTCONF_EMPTY = "RESTCONF returned no data. Enable restconf on the device and use a privilege 15 account."
CHANGED = "Certificate changed since it was trusted. Compare the new fingerprint and trust it again."
RESTCONF_OFF = (
    "RESTCONF is not enabled on this device: its web server answered HTTP 404 for /restconf. "
    "In configuration mode enter restconf (with ip http secure-server), wait a minute, then Poll now."
)
RESTCONF_DENIED = (
    "The device refused this account for RESTCONF (HTTP 403). Use a privilege 15 account, "
    "and with AAA set aaa authorization exec default local and ip http authentication local."
)
RESTCONF_LOGIN = "The device refused the username or password (HTTP 401)."


async def restconf_problem(driver, address, credentials):
    """Why IOS XE returned no data, from the status of one fixed read.

    Only the status code is used. Nothing from the response is kept.
    """
    try:
        async with driver.client(address, *credentials) as client:
            response = await asyncio.wait_for(
                client.get(
                    "/restconf/data/Cisco-IOS-XE-native:native/hostname",
                    headers={"Accept": "application/yang-data+json"},
                ),
                6,
            )
    except Exception:  # noqa: BLE001 - the diagnosis is optional; keep the general text
        return RESTCONF_EMPTY
    code = response.status_code
    if code == 404:
        return RESTCONF_OFF
    if code == 403:
        return RESTCONF_DENIED
    if code == 401:
        return RESTCONF_LOGIN
    if code >= 400:
        return f"RESTCONF answered HTTP {code}. " + RESTCONF_EMPTY
    return RESTCONF_EMPTY


async def certificate_problem(platform, address, exc):
    """Why an HTTPS connection failed, in fixed text.

    An untrusted or changed certificate is read once more, without sending
    anything, so the administrator can compare and confirm its fingerprint.
    """
    port = PORTS.get(platform, 443)
    changed = isinstance(exc, PinMismatch)
    if platform in PINNABLE and (changed or untrusted(exc)):
        try:
            found = await certificate_fingerprint(address, port)
        except (OSError, TimeoutError, ssl.SSLError):
            found = None
        return {
            "status": "error",
            "reason": CHANGED if changed else UNTRUSTED,
            "fingerprint": found,
        }
    if _refused(exc):
        return {
            "status": "error",
            "reason": f"Connection refused on port {port}. Check that "
            + ("SSH is" if port == 22 else "HTTPS and the device API are")
            + " enabled.",
        }
    return {"status": "error", "reason": "Connection or TLS failure"}


class UniFi:
    """Read UniFi Network sites through a UniFi OS console's local Network API.

    The address is the console's management IPv4 inside MANAGEMENT_CIDRS, polled
    centrally or by the site connector. The password is a UniFi API key sent as
    X-API-KEY. The username picks the UniFi site (see UniFiTarget). Reads are
    fixed GETs under /proxy/network/integration/v1, checked against Ubiquiti's
    published Network API 9.0.120 through 11.1.61. Three read-only legacy reads,
    stat/health, stat/sta and stat/device, add WAN health and client ports, SSIDs and signal
    where the console accepts the API key for them. Writes are limited to the
    documented RESTART and POWER_CYCLE actions (see ``action``), and to blocking a
    client an administrator quarantined (see ``client_block``). unifi_config.py changes
    networks, Wi-Fi and ports, and flare_unifi.py keeps one address list and its block
    policies, both only where an administrator allowed it.
    """

    ROLES = (("gateway", "gateway"), ("switching", "switch"), ("accessPoint", "ap"))
    # UniFi gateways when a console predates the "gateway" feature flag.
    GATEWAYS = re.compile(
        r"^(UDM|UDR|UCG|UXG|USG|UX|UDW|EFG|UDMA|UDMPRO|UDR7)", re.IGNORECASE
    )
    STATES: ClassVar[dict[str, str]] = {
        "ONLINE": "online",
        "OFFLINE": "offline",
        "CONNECTION_INTERRUPTED": "offline",
        "ISOLATED": "offline",
        "UPDATING": "updating",
        "GETTING_READY": "updating",
        "ADOPTING": "updating",
        "PROVISIONING": "updating",
    }
    # The local Network API publishes no request limit. Ubiquiti's cloud proxy allows
    # 100 a minute per console, so stay below that whichever path a key takes.
    DETAILED = 30
    PAGES = 10
    BASE = "/proxy/network/integration"
    BANDS: ClassVar[dict[str, float]] = {"ng": 2.4, "na": 5, "6e": 6, "ad": 60}

    def __init__(self, transport=None):
        self.transport = transport

    AGENT = "Stratum UniFi reader"
    hosted = None
    sign_in = "key"  # or "user", for a hosted controller (unifi_hosted.py)

    def client(self, target, key, settings=None):
        if UniFiHosted.applies(target):
            return self.hosted_client(target, key, settings)
        settings = settings or UniFiTarget("")
        if not permitted(target):
            raise PermissionError()
        verify: bool | ssl.SSLContext
        if self.transport is not None:
            transport, verify = self.transport, True
        elif settings.pin:
            transport, verify = pinned_transport(settings.pin), pin_context()
        else:
            transport = None
            verify = ssl.create_default_context(cafile=device_ca())
        port = "" if settings.port == 443 else f":{settings.port}"
        return recorded(
            httpx.AsyncClient(
                base_url=f"https://{target}{port}{self.BASE}",
                headers={
                    "X-API-KEY": key,
                    "Accept": "application/json",
                    "User-Agent": self.AGENT,
                },
                verify=verify,
                trust_env=False,
                timeout=8,
                transport=transport,
                follow_redirects=False,
            )
        )

    def hosted_client(self, target, key, settings=None):
        """A hosted controller that takes an API key: the same Network API, elsewhere.

        The user name field holds ``@key`` and an optional pin, not a UniFi site:
        the site is part of the address (see UniFiHosted).
        """
        hosted = UniFiHosted(target)
        name, pin = UniFiHosted.account(
            str(settings) if settings is not None else UniFiHosted.KEY
        )
        if name != UniFiHosted.KEY:
            raise UniFiProblem(
                "This controller is read with a user name. That is not available "
                "for it. Give Stratum an API key to use this."
            )
        self.hosted = hosted
        verify: bool | ssl.SSLContext
        if self.transport is not None:
            transport, verify = self.transport, True
        elif pin and not hosted.cloud:
            transport, verify = pinned_transport(pin), pin_context()
        else:
            # A public name: the system's certificate authorities, and the server's proxy.
            transport, verify = None, ssl.create_default_context()
        return recorded(
            httpx.AsyncClient(
                base_url=hosted.network + "/integration",
                headers={
                    "X-API-KEY": key,
                    "Accept": "application/json",
                    "User-Agent": self.AGENT,
                },
                verify=verify,
                trust_env=transport is None,
                timeout=12 if hosted.cloud else 8,
                transport=transport,
                follow_redirects=False,
            )
        )

    @staticmethod
    def origin(client):
        url = client.base_url
        return f"{url.scheme}://{url.netloc.decode()}"

    @staticmethod
    def root(client):
        """Where the Network API starts: /proxy/network on a console, the connector in the cloud."""
        return str(client.base_url).rstrip("/").removesuffix("/integration")

    @staticmethod
    def text(value, limit=80):
        return (
            value.strip()[:limit] if isinstance(value, str) and value.strip() else None
        )

    @staticmethod
    def number(value, low=0, high=10**12):
        return (
            value
            if isinstance(value, (int, float))
            and not isinstance(value, bool)
            and low <= value <= high
            else None
        )

    @classmethod
    def band(cls, value):
        """frequencyGHz is a string ("2.4") before Network 10.1 and a number after."""
        if isinstance(value, str):
            try:
                value = float(value)
            except ValueError:
                return None
        value = cls.number(value, 0, 100)
        return int(value) if isinstance(value, float) and value.is_integer() else value

    @staticmethod
    def explain(status):
        return {
            401: "UniFi rejected the API key. Create a new key in UniFi Network under Settings, Control Plane, Integrations.",
            403: "UniFi refused the API key. A standalone UniFi Network Application has no API keys: use a UniFi OS console or UniFi OS Server.",
            404: "UniFi Network API not found. Update UniFi Network to 9.0 or later and check the port.",
            429: "UniFi request limit reached. The next poll retries.",
        }.get(status, f"UniFi Network API returned HTTP {status}")

    async def get(self, client, path, **params):
        try:
            response = await client.get(path, params=params or None)
        except PinMismatch as exc:
            raise UniFiProblem(
                "The console certificate changed. Confirm the new fingerprint in Test connection."
            ) from exc
        except httpx.ConnectError as exc:
            if untrusted(exc):
                raise UniFiProblem(
                    "The console certificate is not trusted. Confirm its fingerprint in Test connection."
                ) from exc
            raise
        response.raise_for_status()
        try:
            return response.json()
        except ValueError:
            return None

    async def page(self, client, path):
        """Read a paged list. Return None when the shape is not the documented envelope."""
        return (await self.listing(client, path))[0]

    async def listing(self, client, path):
        """A paged list, and whether it is the whole list by the console's own count."""
        rows: list = []
        for _ in range(self.PAGES):
            data = await self.get(client, path, offset=len(rows), limit=200)
            batch = data.get("data") if isinstance(data, dict) else None
            if not isinstance(batch, list) or not all(
                isinstance(r, dict) for r in batch
            ):
                return None, False
            rows.extend(batch)
            total = data.get("totalCount")
            if not batch or not isinstance(total, int) or len(rows) >= total:
                return rows, isinstance(total, int) and len(rows) >= total
        return rows, False

    async def optional(self, client, path):
        try:
            data = await self.get(client, path)
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code in (401, 429):
                raise
            return None
        return data if isinstance(data, dict) else None

    async def optional_page(self, client, path):
        try:
            return await self.page(client, path)
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code in (401, 429):
                raise
            return None

    async def legacy(self, client, reference, name):
        """A read-only legacy Network API list, where the console takes the key for it.

        UniFi OS accepts an API key on these paths on current releases. Older ones
        answer 401 (api.err.LoginRequired); then the extras stay unavailable.
        """
        if not isinstance(reference, str) or not re.fullmatch(
            r"[\w-]{1,64}", reference
        ):
            return None
        try:
            response = await client.get(
                f"{self.root(client)}/api/s/{reference}/stat/{name}"
            )
            data = response.json() if response.status_code == 200 else None
        except (httpx.HTTPError, ValueError):
            return None
        if not isinstance(data, dict) or (data.get("meta") or {}).get("rc") != "ok":
            return None
        rows = data.get("data")
        if not isinstance(rows, list) or len(rows) > 20000:
            return None
        return [r for r in rows if isinstance(r, dict)]

    def role(self, row):
        features = row.get("features") if isinstance(row.get("features"), list) else []
        if "gateway" in features or self.GATEWAYS.match(str(row.get("model") or "")):
            return "gateway"
        return next((name for key, name in self.ROLES if key in features), "other")

    def ports(self, detail):
        rows = (detail.get("interfaces") or {}).get("ports") if detail else None
        if not isinstance(rows, list):
            return None
        ports = []
        for row in rows[:96]:
            if not isinstance(row, dict) or self.number(row.get("idx"), 1, 512) is None:
                continue
            poe = row.get("poe") if isinstance(row.get("poe"), dict) else None
            ports.append(
                {
                    "port": f"Port {row['idx']}",
                    "state": {"UP": "up", "DOWN": "down"}.get(
                        str(row.get("state")), "unknown"
                    ),
                    "connector": self.text(row.get("connector"), 12),
                    "speed_mbps": self.number(row.get("speedMbps"), 0, 400000),
                    "max_mbps": self.number(row.get("maxSpeedMbps"), 0, 400000),
                    # Only a controller read with a user name reports these.
                    **(
                        {
                            "name": self.text(row.get("_name"), 64),
                            "vlan": self.number(row.get("_vlan"), 1, 4094),
                            "rx_bps": self.number(row.get("_rxBps"), 0, 10**12),
                            "tx_bps": self.number(row.get("_txBps"), 0, 10**12),
                        }
                        if "_name" in row
                        else {}
                    ),
                    "poe": None
                    if poe is None
                    else {
                        "enabled": poe.get("enabled") is True,
                        "state": {"UP": "up", "DOWN": "down", "LIMITED": "limited"}.get(
                            poe.get("state"), "unknown"
                        ),
                        "standard": self.text(poe.get("standard"), 12),
                    },
                }
            )
        return ports

    def radios(self, detail, stats):
        rows = (detail.get("interfaces") or {}).get("radios") if detail else None
        if not isinstance(rows, list):
            return None
        retries = {}
        for r in ((stats or {}).get("interfaces") or {}).get("radios") or []:
            if isinstance(r, dict):
                retries[self.band(r.get("frequencyGHz"))] = self.number(
                    r.get("txRetriesPct"), 0, 100
                )
        out = []
        for r in rows[:8]:
            if not isinstance(r, dict):
                continue
            band = self.band(r.get("frequencyGHz"))
            out.append(
                {
                    "band_ghz": band,
                    "channel": self.number(r.get("channel"), 0, 500),
                    "width_mhz": self.number(r.get("channelWidthMHz"), 0, 1000),
                    "standard": self.text(r.get("wlanStandard"), 12),
                    "retries_pct": retries.get(band),
                }
            )
        return out

    @staticmethod
    def address(value):
        try:
            return str(ipaddress.ip_address(value)) if isinstance(value, str) else None
        except ValueError:
            return None

    def legacy_devices(self, rows):
        """Per device MAC, what only legacy stat/device reports: the serial number, port
        names and traffic, LLDP neighbors with both ports, the MAC table of each port,
        which ports are uplinks, PoE power, and how full a gateway's DHCP ranges are."""
        out: dict = {}
        for row in rows or []:
            address = wireless.mac(row.get("mac"))
            if not address:
                continue
            ports: dict = {}
            learned: list = []
            uplinks = set()
            drawn: list = []
            gateway = row.get("type") in ("ugw", "uxg", "udm")
            link = row.get("uplink") if isinstance(row.get("uplink"), dict) else {}
            table = row.get("port_table")
            for p in table[:128] if isinstance(table, list) else []:
                idx = (
                    self.number(p.get("port_idx"), 1, 512)
                    if isinstance(p, dict)
                    else None
                )
                if not isinstance(idx, int):
                    continue
                rx = self.number(p.get("rx_bytes-r"), 0, 10**11)
                tx = self.number(p.get("tx_bytes-r"), 0, 10**11)
                ports[idx] = {
                    "name": self.text(p.get("name"), 64),
                    "rx_bps": None if rx is None else round(rx * 8),
                    "tx_bps": None if tx is None else round(tx * 8),
                }
                if (
                    p.get("is_uplink") is True
                    or link.get("port_idx") == idx
                    # A gateway marks the internet port in use. The other one counts too.
                    or (
                        gateway
                        and re.fullmatch(r"(?i)wan\d?", str(p.get("network_name")))
                    )
                ):
                    uplinks.add(f"Port {idx}")
                if p.get("port_poe") is True:
                    with contextlib.suppress(TypeError, ValueError):
                        drawn.append(float(p.get("poe_power")))
                macs = p.get("mac_table")
                for m in macs[:512] if isinstance(macs, list) else []:
                    mac = wireless.mac(m.get("mac")) if isinstance(m, dict) else None
                    if mac and len(learned) < 4000:
                        learned.append(
                            {
                                "port": f"Port {idx}",
                                "mac": mac,
                                "vlan": wireless.number(m.get("vlan"), 1, 4094),
                                "ip": self.address(m.get("ip")),
                                "name": self.text(m.get("hostname"), 64),
                            }
                        )
            neighbors = []
            lldp = row.get("lldp_table")
            for n in lldp[:128] if isinstance(lldp, list) else []:
                idx = (
                    self.number(n.get("local_port_idx"), 1, 512)
                    if isinstance(n, dict)
                    else None
                )
                if not isinstance(idx, int):
                    continue
                neighbors.append(
                    {
                        "port": f"Port {idx}",
                        "mac": wireless.mac(n.get("chassis_id")),
                        "name": self.text(n.get("chassis_name"), 64)
                        or self.text(n.get("chassis_id"), 64),
                        "remote_port": self.text(n.get("port_id"), 64),
                    }
                )
            out[address] = {
                "serial": self.text(row.get("serial"), 40),
                "ports": ports,
                "neighbors": neighbors,
                "learned": learned,
                "uplinks": uplinks,
                "uplink_mbps": self.number(link.get("speed"), 1, 400000),
                "poe": poe_unit("1", sum(drawn), row.get("total_max_power"))
                if drawn
                else None,
                "dhcp": self.ranges(row.get("network_table")) if gateway else [],
            }
        return out

    def ranges(self, rows):
        """The DHCP ranges a gateway serves, and how many addresses of each are leased."""
        out: list = []
        for n in rows[:256] if isinstance(rows, list) else []:
            if not isinstance(n, dict) or n.get("dhcpd_enabled") is not True:
                continue
            try:
                first = ipaddress.IPv4Address(n.get("dhcpd_start"))
                last = ipaddress.IPv4Address(n.get("dhcpd_stop"))
                net = ipaddress.IPv4Interface(n.get("ip_subnet")).network
            except ValueError:
                continue
            size = int(last) - int(first) + 1
            used = wireless.whole(n.get("active_dhcp_lease_count"), 0, 10**6)
            if used is None or size < 1 or first not in net or last not in net:
                continue
            out.append(
                {
                    "scope": str(net.network_address),
                    "name": self.text(n.get("name"), 64),
                    # Fixed addresses outside the range can be among the leases.
                    "used": min(used, size),
                    "size": size,
                }
            )
        return out[:64]

    def neighbors(self, extra, by_mac):
        """LLDP neighbors of one device in the shape every switch reports them."""
        kinds = {"ap": ["access-point"], "switch": ["bridge"], "gateway": ["router"]}
        out = []
        for n in extra["neighbors"]:
            peer = by_mac.get(n["mac"])
            out.append(
                {
                    "port": n["port"],
                    "remote_name": peer["name"] if peer else n["name"],
                    "remote_address": peer["address"] if peer else None,
                    "remote_port": n["remote_port"],
                    "protocol": "LLDP",
                    "platform": "UniFi" if peer else None,
                    "capabilities": kinds.get(peer["role"], []) if peer else [],
                }
            )
        return out

    def stations(self, rows):
        """Per-MAC extras from legacy stat/sta: switch port, VLAN, SSID, channel, signal."""
        out: dict = {}
        for r in rows or []:
            address = wireless.mac(r.get("mac"))
            if not address:
                continue
            port = self.number(r.get("sw_port"), 1, 512)
            signal = r.get("signal")
            signal = signal if type(signal) is int and -120 <= signal <= 0 else None
            noise = wireless.number(r.get("noise"), -127, -1)
            out[address] = {
                "switch": wireless.mac(r.get("sw_mac")),
                "port": f"Port {port}" if isinstance(port, int) else None,
                "vlan": wireless.number(r.get("vlan"), 1, 4094),
                "ssid": wireless.ssid(r.get("essid")),
                "channel": wireless.number(r.get("channel"), 1, 233),
                "rssi": signal,
                "quality": wireless.quality(
                    snr=wireless.number(signal - noise, 1, 100)
                    if signal and noise
                    else None,
                    retries_pct=wireless.share(
                        wireless.counter(r.get("tx_retries")),
                        wireless.counter(r.get("wifi_tx_attempts")),
                    ),
                    # Reported in kbps.
                    rate_mbps=wireless.megabits(r.get("tx_rate"), 1000),
                    streams=wireless.number(r.get("nss"), 1, 16),
                    since=wireless.number(r.get("latest_assoc_time"), 1, 2**33),
                ),
                "band": self.BANDS.get(r.get("radio")),
            }
        return out

    def airtime(self, rows):
        """Share of airtime in use per radio, (AP, band) to percent, from legacy stat/device."""
        out: dict = {}
        for row in rows or []:
            key = wireless.ap_id(row.get("mac"))
            radios = row.get("radio_table_stats")
            for r in radios if key and isinstance(radios, list) else []:
                if not isinstance(r, dict):
                    continue
                band = self.BANDS.get(r.get("radio"))
                used = wireless.whole(r.get("cu_total"), 0, 100)
                if band and used is not None:
                    out[key, band] = used
        return out

    RADIOS: ClassVar[dict[str, str]] = {
        "ng": "2.4 GHz",
        "na": "5 GHz",
        "6e": "6 GHz",
        "2g": "2.4 GHz",
        "5g": "5 GHz",
        "6g": "6 GHz",
    }

    @staticmethod
    def integer(value, low, high):
        """A whole number that some releases send as text or with a fraction."""
        if isinstance(value, bool) or not isinstance(value, (int, float, str)):
            return None
        try:
            found = round(float(value))
        except (ValueError, OverflowError):
            return None
        return found if low <= found <= high else None

    def air_band(self, row):
        """The band of a heard network: a radio name, or its frequency in MHz."""
        for key in ("radio", "band"):
            found = self.RADIOS.get(str(row.get(key) or "").lower())
            if found:
                return found
        freq = self.integer(row.get("freq"), 2400, 7125)
        if freq is None:
            return None
        return "2.4 GHz" if freq < 2500 else "5 GHz" if freq < 5945 else "6 GHz"

    @staticmethod
    def air_security(value):
        """WPA3, WPA2, WPA, WEP or Open, as the other controllers name it."""
        text = value.upper() if isinstance(value, str) else ""
        kind = next((k for k in ("WPA3", "WPA2", "WPA", "WEP") if k in text), None)
        if kind and kind != "WEP" and re.search(r"EAP|ENTERPRISE|802\.1X", text):
            return kind + " Enterprise"
        return kind or ("Open" if text.strip("[] ") in ("OPEN", "NONE") else None)

    def heard(self, rows, own, names):
        """Nearby networks from legacy stat/rogueap, and per radio what it heard.

        A network heard by several access points has a row for each: the strongest
        one is kept. UniFi does not say whether a network is on the wired side, who
        uses it or when it was first heard, so those stay None.
        """
        best: dict = {}
        scans: dict = {}
        for row in rows:
            address = wireless.mac(row.get("bssid"))
            if not address or address in own:
                continue
            signal = self.integer(row.get("signal"), -120, -1)
            noise = self.integer(row.get("noise"), -127, -1)
            channel = self.integer(row.get("channel"), 1, 233)
            band = self.air_band(row)
            by = wireless.ap_id(row.get("ap_mac"))
            if by and band and channel:
                channels = scans.setdefault((by, band), {})
                item = channels.setdefault(channel, {"macs": set(), "strongest": None})
                item["macs"].add(address)
                if signal is not None:
                    item["strongest"] = max(item["strongest"] or -200, signal)
            last = self.integer(row.get("last_seen"), 946684800, 4102444800)
            held = best.get(address)
            seen = max(filter(None, (last, held and held["last"])), default=None)
            flagged = row.get("is_rogue") is True or bool(
                held and held["kind"] == "rogue"
            )
            named = wireless.ssid(row.get("essid")) or (held and held["ssid"])
            if held is None or (signal or -200) > (held["rssi"] or -200):
                held = best[address] = {
                    "mac": address,
                    "ssid": None,
                    "kind": None,
                    "channel": channel,
                    "band": band,
                    "rssi": signal,
                    "snr": self.integer(signal - noise, 0, 100)
                    if signal is not None and noise is not None
                    else None,
                    "heard_by": names.get(by),
                    "first": None,
                    "last": None,
                    "clients": None,
                    "wired": None,
                    "contained": None,
                    "security": self.air_security(row.get("security")),
                }
            held["ssid"] = named
            held["last"] = seen
            held["kind"] = "rogue" if flagged else "neighbor"
        found = sorted(best.values(), key=lambda r: (-(r["rssi"] or -200), r["mac"]))
        return found, scans

    def insight(self, devices, rows, nearby, reports):
        """The controller's RF picture, in the shape the Catalyst 9800 reports it.

        ``rows`` is legacy stat/device and ``nearby`` legacy stat/rogueap, None when
        the controller did not answer that read. UniFi counts no sign-in failures
        there, so those stay absent and the page says so.
        """
        if rows is None:
            return None
        by_mac = {self.macs.get(d["id"]): d for d in devices}
        names = {wireless.ap_id(mac): d["name"] for mac, d in by_mac.items() if mac}
        own = {wireless.mac(r.get("mac")) for r in rows}
        for row in rows:
            for vap in row.get("vap_table") or []:
                if isinstance(vap, dict):
                    own.add(wireless.mac(vap.get("bssid")))
        found, scans = ([], {}) if nearby is None else self.heard(nearby, own, names)
        aps, radios, seen = [], [], set()
        clients: dict = {}
        for row in rows:
            mac = wireless.mac(row.get("mac"))
            device, key = by_mac.get(mac), wireless.ap_id(mac)
            table = row.get("radio_table")
            table = [r for r in table or [] if isinstance(r, dict)]
            if not device or device["state"] == "offline" or not table or key in seen:
                continue
            seen.add(key)
            uplink = row.get("uplink") if isinstance(row.get("uplink"), dict) else {}
            cabled = uplink.get("type") != "wireless"
            errors = [
                self.integer(uplink.get(k), 0, 10**18)
                for k in ("rx_errors", "tx_errors")
            ]
            # The uptime is as old as the device's last report, not as this poll.
            last = self.integer(row.get("last_seen"), 946684800, 4102444800)
            uptime = self.integer(row.get("uptime"), 1, 10**9)
            aps.append(
                {
                    "id": key,
                    "name": device["name"],
                    "model": device["model"],
                    "software": device["firmware"],
                    "booted": last - uptime if last and uptime else None,
                    "joined_at": None,
                    "reboot": None,
                    "site_tag": None,
                    "rf_tag": None,
                    "policy_tag": None,
                    "country": None,
                    "uplink_mbps": self.integer(uplink.get("speed"), 1, 400000)
                    if cabled
                    else None,
                    "uplink_errors": sum(errors)
                    if cabled and None not in errors
                    else None,
                }
            )
            # The slot is the radio's place in the access point report, so that a
            # client's radio (wifi_health.py) is found here too.
            order = {
                f"{r['band_ghz']:g} GHz": i
                for i, r in enumerate(device["radios"] or [])
                if r["band_ghz"]
            }
            stats = row.get("radio_table_stats")
            live = {r.get("radio"): r for r in stats or [] if isinstance(r, dict)}
            for r in table[:8]:
                band = self.RADIOS.get(r.get("radio"))
                if band is None:
                    continue
                now = live.get(r["radio"], {})
                slot = order.get(band)
                if slot is None:
                    slot = order[band] = max(order.values(), default=-1) + 1
                off = r.get("tx_power_mode") == "disabled"
                channel = self.integer(now.get("channel", r.get("channel")), 1, 233)
                stations = self.integer(now.get("num_sta"), 0, 5000)
                used = self.integer(now.get("cu_total"), 0, 100)
                if stations is not None:
                    clients[band] = clients.get(band, 0) + stations
                scan = None
                if nearby is not None:
                    channels = scans.get((key, band), {})
                    if channel:
                        channels.setdefault(channel, {"macs": (), "strongest": None})
                    scan = [
                        {
                            "channel": c,
                            "noise": None,
                            "strongest": x["strongest"],
                            "networks": len(x["macs"]),
                            "busy": used if c == channel else None,
                        }
                        for c, x in sorted(channels.items())
                    ][:64]
                width = self.integer(r.get("ht"), 20, 320)
                radios.append(
                    {
                        "ap": key,
                        "slot": slot,
                        "band": band,
                        "channel": channel,
                        "width": width if width in wireless.WIDTHS else None,
                        "up": False
                        if off
                        else True
                        if now.get("state") == "RUN"
                        else None,
                        "enabled": not off,
                        "power_dbm": self.integer(now.get("tx_power"), -10, 40),
                        "power_level": None,
                        "utilization": used,
                        "rx_util": self.integer(now.get("cu_self_rx"), 0, 100),
                        "tx_util": self.integer(now.get("cu_self_tx"), 0, 100),
                        "interference": None,
                        "stations": stations,
                        "noise": None,
                        "changes": None,
                        "changed": None,
                        "tx_frames": self.integer(now.get("tx_packets"), 0, 10**18),
                        "retries": self.integer(now.get("tx_retries"), 0, 10**18),
                        "failed": None,
                        "flags": [],
                        "scan": scan or None,
                    }
                )
        counters = {
            name: clients[band]
            for name, band in (
                ("clients_24", "2.4 GHz"),
                ("clients_5", "5 GHz"),
                ("clients_6", "6 GHz"),
            )
            if band in clients
        }
        use: dict = {}
        for report in reports.values():
            for c in report["clients"] or []:
                if c["ssid"]:
                    use[c["ssid"]] = use.get(c["ssid"], 0) + 1
        return {
            "aps": aps[:6000],
            "radios": radios[:24000],
            "rogues": None if nearby is None else found[: wireless.ROGUE_LIMIT],
            "rogue_counts": None
            if nearby is None
            else {
                "total": len(found),
                "flagged": sum(r["kind"] == "rogue" for r in found),
            },
            "counters": counters or None,
            "failures": None,
            "wlans": [
                {
                    "id": None,
                    "profile": name,
                    "connected": n,
                    "signing_in": None,
                    "bytes": None,
                }
                for name, n in sorted(use.items(), key=lambda x: (-x[1], x[0]))
            ][:512]
            or None,
        }

    def wan(self, wans, health):
        """WAN names from the Network API (10.0+) and health from legacy stat/health."""
        links = []
        for row in health or []:
            name = str(row.get("subsystem") or "")
            if not re.fullmatch(r"wan\d?", name):
                continue
            uptime = (row.get("uptime_stats") or {}).get(name.upper()) or {}
            links.append(
                {
                    "name": "WAN" if name == "wan" else f"WAN{name[3:]}",
                    "status": {"ok": "up", "error": "down", "warning": "degraded"}.get(
                        row.get("status"), "unknown"
                    ),
                    "ip": self.address(row.get("wan_ip")),
                    "isp": self.text(
                        row.get("isp_name") or row.get("isp_organization"), 64
                    ),
                    "availability_pct": self.number(uptime.get("availability"), 0, 100),
                    "latency_ms": self.number(uptime.get("latency_average"), 0, 60000),
                    "rx_bps": self.number(row.get("rx_bytes-r"), 0, 10**12) * 8
                    if self.number(row.get("rx_bytes-r"), 0, 10**12) is not None
                    else None,
                    "tx_bps": self.number(row.get("tx_bytes-r"), 0, 10**12) * 8
                    if self.number(row.get("tx_bytes-r"), 0, 10**12) is not None
                    else None,
                }
            )
        www = next((r for r in health or [] if r.get("subsystem") == "www"), None)
        if links and www:
            links[0]["internet"] = {"ok": "up", "error": "down"}.get(
                www.get("status"), "unknown"
            )
            links[0]["down_mbps"] = self.number(www.get("xput_down"), 0, 100000)
            links[0]["up_mbps"] = self.number(www.get("xput_up"), 0, 100000)
            if links[0]["latency_ms"] is None:
                links[0]["latency_ms"] = self.number(www.get("latency"), 0, 60000)
        known = {link["name"] for link in links}
        for row in wans or []:
            label = self.text(row.get("name"), 40)
            if label and label not in known and len(links) < 8:
                known.add(label)
                links.append({"name": label, "status": "unknown"})
        return links[:8] or None

    def wired(self, devices, clients, extras, legacy=None):
        """Wired clients per UniFi switch or gateway, with the port when known.

        The client list comes first. The MAC table of each edge port (legacy
        stat/device) fills in a missing port or VLAN and adds addresses that the
        controller does not list as clients, as a switch's own MAC table would.
        """
        if clients is None:
            return None
        owners = {d["id"] for d in devices if d["role"] in ("switch", "gateway")}
        legacy = legacy or {}
        known = {wireless.mac(c.get("macAddress")) for c in clients}
        wireless_clients = {
            wireless.mac(c.get("macAddress"))
            for c in clients
            if c.get("type") == "WIRELESS"
        }
        tables: dict = {}  # MAC to (device, entry), from ports with no switch behind them
        for uid in owners:
            extra = legacy.get(self.macs.get(uid))
            if not extra:
                continue
            trunks = extra["uplinks"] | {n["port"] for n in extra["neighbors"]}
            for entry in extra["learned"]:
                if entry["port"] in trunks or entry["mac"] in legacy:
                    continue
                if entry["mac"] in wireless_clients:
                    continue
                # A MAC seen on two edge ports is behind an unmanaged switch somewhere.
                tables[entry["mac"]] = None if entry["mac"] in tables else (uid, entry)
        out: dict = {}
        seen = set()
        for c in clients:
            owner = c.get("uplinkDeviceId")
            address = wireless.mac(c.get("macAddress"))
            if c.get("type") != "WIRED" or owner not in owners or not address:
                continue
            if address in seen or len(out.get(owner, ())) >= 2000:
                continue
            seen.add(address)
            extra = extras.get(address) or {}
            if extra.get("switch") not in (None, self.macs.get(owner)):
                extra = {}
            table = tables.get(address)
            table = table[1] if table and table[0] == owner else {}
            out.setdefault(owner, []).append(
                {
                    "mac": address,
                    "name": self.text(c.get("name"), 64) or table.get("name"),
                    "ip": self.address(c.get("ipAddress")) or table.get("ip"),
                    "port": extra.get("port") or table.get("port"),
                    "vlan": extra.get("vlan") or table.get("vlan"),
                }
            )
        for address, found in tables.items():
            if found is None or address in known or address in seen:
                continue
            owner, entry = found
            if len(out.get(owner, ())) < 2000:
                seen.add(address)
                out.setdefault(owner, []).append(dict(entry))
        return out

    def reports(self, overview, devices, clients, extras, busy=None):
        """Per-AP wireless clients and radios, in the shape the Catalyst 9800 uses.

        The Network API reports a client's AP, name and address. SSID, channel, signal
        and link quality come from legacy stat/sta, and how busy a channel is from
        legacy stat/device, when the console allows it.
        """
        busy = busy or {}
        keys = {}
        reports: dict = {}
        slots: dict = {}
        for row, d in zip(overview, devices, strict=False):
            key = wireless.ap_id(row.get("macAddress"))
            if d["role"] != "ap" or not key:
                continue
            keys[d["id"]] = key
            slots[key] = {r["band_ghz"]: i for i, r in enumerate(d["radios"] or [])}
            reports[key] = {
                "clients": [] if clients is not None else None,
                "radios": None
                if d["radios"] is None
                else [
                    {
                        "slot": i,
                        "band": f"{r['band_ghz']:g} GHz" if r["band_ghz"] else None,
                        "channel": r["channel"]
                        if isinstance(r["channel"], int)
                        else None,
                        "utilization": busy.get((key, r["band_ghz"])),
                        **(
                            {"retries_pct": round(r["retries_pct"])}
                            if r["retries_pct"] is not None
                            else {}
                        ),
                    }
                    for i, r in enumerate(d["radios"])
                ],
                "ssids": None,
            }
        seen = set()
        for c in clients or []:
            key = keys.get(c.get("uplinkDeviceId"))
            address = wireless.mac(c.get("macAddress"))
            if c.get("type") != "WIRELESS" or not key or not address:
                continue
            if address in seen:
                continue
            seen.add(address)
            extra = extras.get(address) or {}
            reports[key]["clients"].append(
                {
                    "mac": address,
                    "ssid": extra.get("ssid"),
                    "slot": slots[key].get(extra.get("band")),
                    "channel": extra.get("channel"),
                    "rssi": extra.get("rssi"),
                    "hostname": self.text(c.get("name"), 64),
                    "ip": self.address(c.get("ipAddress")),
                    "mobility": None,
                    **(extra.get("quality") or {}),
                }
            )
        for report in reports.values():
            names = sorted({c["ssid"] for c in report["clients"] or [] if c["ssid"]})
            report["ssids"] = names[:64] or None
        return reports

    def pick(self, sites, username):
        """Choose UniFi sites by name or internal reference. "all" or "*" reads every site."""
        if self.hosted is not None:
            # A hosted controller's site is in its address, by internal reference.
            wanted = self.hosted.site.lower()
            site = next(
                (
                    s
                    for s in sites
                    if wanted
                    in (
                        str(s.get("internalReference", "")).lower(),
                        str(s.get("id", "")).lower(),
                    )
                ),
                None,
            )
            if site is None or not isinstance(site.get("id"), str):
                raise UniFiProblem(
                    "The controller no longer lists this UniFi site. It may have "
                    "been renamed or removed."
                )
            return [site]
        wanted = UniFiTarget(username).site.lower()
        if wanted in ("all", "*"):
            return [s for s in sites if isinstance(s.get("id"), str)][:10]
        site = next(
            (
                s
                for s in sites
                if wanted
                and wanted
                in (
                    str(s.get("name", "")).lower(),
                    str(s.get("internalReference", "")).lower(),
                )
            ),
            sites[0] if len(sites) == 1 and wanted in ("", "-", "default") else None,
        )
        if site is None or not isinstance(site.get("id"), str):
            raise UniFiProblem(
                "UniFi site not found. Check the site name, or use default or all."
            )
        return [site]

    async def info(self, client):
        """GET /v1/info. Also tells a standalone Network Application apart."""
        try:
            data = await self.get(client, "/v1/info")
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code == 404:
                raise UniFiProblem(await self.standalone(client)) from exc
            if exc.response.status_code in (401, 403, 429):
                raise UniFiProblem(self.explain(exc.response.status_code)) from exc
            raise
        version = self.text((data or {}).get("applicationVersion"), 24)
        return version if unifi_version(version) else None

    async def standalone(self, client):
        """A standalone UniFi Network Application serves /integration without UniFi OS."""
        try:
            response = await client.get(f"{self.origin(client)}/integration/v1/info")
            code = (response.json() or {}).get("code")
        except (httpx.HTTPError, ValueError, AttributeError):
            code = None
        if code == "api.forbidden":
            return "This is a standalone UniFi Network Application, which has no API keys. Use a UniFi OS console or UniFi OS Server."
        return self.explain(404)

    async def collect(self, address: str, username: str, password: str) -> dict:
        if (
            UniFiHosted.applies(address)
            and UniFiHosted.account(username)[0] != UniFiHosted.KEY
        ):
            # A hosted controller read with a user name (unifi_hosted.py). Hub only:
            # site connectors carry no such module and never poll a hosted controller.
            import unifi_hosted

            return await unifi_hosted.Classic(self.transport).collect(
                address, username, password
            )
        if UniFiHosted.applies(address):
            # With a key, through Ubiquiti's cloud or at the controller: the full
            # classic read first, where the controller takes the key for it.
            import unifi_hosted

            full = await unifi_hosted.Classic(self.transport).with_key(
                address, username, password
            )
            if full is not None:
                return full
        try:
            return await self.read(address, username, password)
        except httpx.HTTPStatusError as exc:
            raise UniFiProblem(self.explain(exc.response.status_code)) from exc

    async def read(self, address, username, password):
        settings = UniFiTarget(username)
        loop = asyncio.get_running_loop()
        deadline = loop.time() + 22
        reads = []
        details: dict = {}
        stats: dict = {}
        budget = self.DETAILED
        skipped = 0
        limited = False
        broadcasts: list[dict] = []
        complete = True
        clients_failed = False
        legacy_seen = False
        legacy_rows: dict = {}
        classic: set = set()
        busy: dict = {}
        air_rows: list | None = None
        nearby: list | None = None
        vlans: list | None = []
        self.macs: dict = {}
        if UniFiHosted.applies(address) and self.transport is None:
            await hosted_reachable(UniFiHosted(address))
        async with self.client(address, password, settings) as client:
            version = await self.info(client)
            modern = unifi_version(version) is None or unifi_version(version) >= (10, 0)
            sites, listed_all = await self.listing(client, "/v1/sites")
            if not sites:
                raise UniFiProblem("The console reports no UniFi sites.")
            chosen = self.pick(sites, username)
            if len(chosen) > 1 and len(chosen) < len(sites):
                listed_all = False  # "all" stops at ten sites
            for site in chosen:
                root = f"/v1/sites/{site['id']}"
                overview, whole = await self.listing(client, root + "/devices")
                if overview is None:
                    raise UniFiProblem(
                        "The console's device list was not in the documented form."
                    )
                listed_all = listed_all and whole and self.whole(overview)
                # The classic reads come first and each stands alone: one list holds
                # what two requests per device below cannot (port names and traffic,
                # LLDP, MAC tables, serial numbers), so it must not be the one that
                # runs out of time. 9.0 lists no internalReference: a console's only
                # site is "default".
                reference = site.get("internalReference") or (
                    "default" if len(sites) == 1 else None
                )
                health = stations = air = None
                try:
                    async with asyncio.timeout_at(min(deadline, loop.time() + 6)):
                        air = await self.legacy(client, reference, "device")
                    if air is None:
                        classic.add("refused")
                except TimeoutError:
                    classic.add("timeout")
                with contextlib.suppress(TimeoutError):
                    async with asyncio.timeout_at(min(deadline, loop.time() + 4)):
                        stations = await self.legacy(client, reference, "sta")
                with contextlib.suppress(TimeoutError):
                    async with asyncio.timeout_at(min(deadline, loop.time() + 3)):
                        health = await self.legacy(client, reference, "health")
                if air is not None:
                    # Nearby networks. A console that refused the first classic read
                    # refuses this one too, so it is not asked.
                    air_rows = (air_rows or []) + air
                    with contextlib.suppress(TimeoutError):
                        async with asyncio.timeout_at(min(deadline, loop.time() + 4)):
                            heard = await self.legacy(client, reference, "rogueap")
                            if heard is not None:
                                nearby = (nearby or []) + heard
                networks = wans = None
                if modern:
                    with contextlib.suppress(TimeoutError, httpx.HTTPError, ValueError):
                        async with asyncio.timeout_at(min(deadline, loop.time() + 4)):
                            networks = wlan_profiles(
                                await self.page(client, root + "/wifi/broadcasts"),
                                "unifi",
                                site.get("name"),
                            )
                    with contextlib.suppress(TimeoutError, httpx.HTTPError, ValueError):
                        async with asyncio.timeout_at(min(deadline, loop.time() + 3)):
                            wans = await self.optional_page(client, root + "/wans")
                if networks is None:
                    complete = False
                else:
                    broadcasts.extend(networks)
                if modern and self.hosted is not None and vlans is not None:
                    # The site's networks, for the VLAN list of a hosted site.
                    listed = None
                    with contextlib.suppress(TimeoutError, httpx.HTTPError, ValueError):
                        async with asyncio.timeout_at(min(deadline, loop.time() + 3)):
                            listed = await self.optional_page(
                                client, root + "/networks"
                            )
                    vlans = None if listed is None else vlans + self.networks(listed)
                try:
                    async with asyncio.timeout_at(deadline):
                        for row in overview:
                            uid = row.get("id")
                            if not isinstance(uid, str):
                                continue
                            if budget <= 0:
                                skipped += 1
                                continue
                            budget -= 1
                            details[uid] = await self.optional(
                                client, f"{root}/devices/{uid}"
                            )
                            stats[uid] = await self.optional(
                                client, f"{root}/devices/{uid}/statistics/latest"
                            )
                except httpx.HTTPStatusError as exc:
                    if exc.response.status_code != 429:
                        raise
                    limited = True
                    skipped += sum(
                        isinstance(r.get("id"), str) and r.get("id") not in stats
                        for r in overview
                    )
                    budget = 0
                except (TimeoutError, httpx.TransportError):
                    skipped += sum(
                        isinstance(r.get("id"), str) and r.get("id") not in stats
                        for r in overview
                    )
                    budget = 0
                try:
                    clients = await self.page(client, root + "/clients")
                except httpx.HTTPStatusError as exc:
                    if exc.response.status_code == 401:
                        raise
                    limited = limited or exc.response.status_code == 429
                    clients = None
                except UniFiProblem:
                    clients = None
                if clients is None:
                    clients_failed = True
                legacy_seen = legacy_seen or health is not None
                busy.update(self.airtime(air))
                legacy_rows.update(self.legacy_devices(air))
                reads.append((site, overview, clients, wans, health, stations))
        return self.assemble(
            version,
            reads,
            details,
            stats,
            skipped=skipped,
            limited=limited,
            broadcasts=broadcasts if complete else None,
            clients_failed=clients_failed,
            legacy_seen=legacy_seen,
            busy=busy,
            vlans=vlans if self.hosted is not None and modern else None,
            legacy=legacy_rows,
            classic="timeout"
            if "timeout" in classic
            else "refused"
            if classic
            else "full",
            listed=listed_all,
            air=air_rows,
            nearby=nearby,
        )

    @staticmethod
    def whole(rows):
        """Whether assemble() keeps every row of a device list."""
        return len(rows) <= 500 and all(isinstance(r.get("id"), str) for r in rows)

    def networks(self, rows):
        """Networks of a site as VLANs: name, VLAN ID and, where reported, the subnet."""
        out = []
        for row in rows or []:
            if not isinstance(row, dict) or row.get("enabled") is False:
                continue
            name = self.text(row.get("name"), 64)
            vlan = self.number(row.get("vlanId"), 1, 4094)
            if not name or not isinstance(vlan, int):
                continue
            subnet = row.get("_subnet")
            out.append(
                {
                    "name": name,
                    "vlan": vlan,
                    "subnet": subnet if isinstance(subnet, str) else None,
                    "purpose": self.text(row.get("_purpose"), 24),
                }
            )
        return out[:256]

    def assemble(
        self,
        version,
        reads,
        details,
        stats,
        *,
        skipped=0,
        limited=False,
        broadcasts=None,
        clients_failed=False,
        legacy_seen=False,
        busy=None,
        vlans=None,
        notes=(),
        legacy=None,
        classic="full",
        listed=False,
        air=None,
        nearby=None,
    ):
        """One console sample from what was read: Network API rows, whoever fetched them.

        ``legacy`` is legacy_devices(): what the Network API leaves out of a device.
        ``air`` and ``nearby`` are the rows of stat/device and stat/rogueap, see insight().
        """
        legacy = legacy or {}
        complete = broadcasts is not None
        broadcasts = broadcasts or []
        busy = busy or {}
        all_rows: list = []
        devices: list = []
        all_clients: list | None = [] if not clients_failed else None
        extras: dict = {}
        links: list = []
        wired = wireless_count_ = 0
        for site, overview, clients, wans, health, stations in reads:
            extras.update(self.stations(stations))
            for link in self.wan(wans, health) or []:
                if len(reads) > 1:
                    link["site"] = self.text(site.get("name"))
                links.append(link)
            per_device: dict = {}
            for c in clients or []:
                kind = c.get("type")
                if kind == "WIRED":
                    wired += 1
                elif kind == "WIRELESS":
                    wireless_count_ += 1
                uplink = c.get("uplinkDeviceId")
                if kind in ("WIRED", "WIRELESS") and isinstance(uplink, str):
                    per_device[uplink] = per_device.get(uplink, 0) + 1
            if all_clients is not None:
                all_clients.extend(clients or [])
            for row in overview[:500]:
                uid = row.get("id") if isinstance(row.get("id"), str) else None
                detail, latest = details.get(uid), stats.get(uid)
                uplink = (latest or {}).get("uplink") or {}
                self.macs[uid] = wireless.mac(row.get("macAddress"))
                all_rows.append(row)
                firmware = row.get("firmwareVersion") or (detail or {}).get(
                    "firmwareVersion"
                )
                updatable = row.get(
                    "firmwareUpdatable", (detail or {}).get("firmwareUpdatable")
                )
                devices.append(
                    {
                        "id": uid,
                        "site": self.text(site.get("name")),
                        "name": self.text(row.get("name"))
                        or self.text(row.get("model")),
                        "model": self.text(row.get("model"), 40),
                        "address": self.text(row.get("ipAddress"), 45),
                        "role": self.role(row),
                        "state": self.STATES.get(row.get("state"), "other"),
                        "firmware": self.text(firmware, 40),
                        "updatable": updatable if isinstance(updatable, bool) else None,
                        "uplink": self.text(
                            ((detail or {}).get("uplink") or {}).get("deviceId"), 40
                        ),
                        "uptime": self.number((latest or {}).get("uptimeSec")),
                        "cpu_pct": self.number(
                            (latest or {}).get("cpuUtilizationPct"), 0, 100
                        ),
                        "memory_pct": self.number(
                            (latest or {}).get("memoryUtilizationPct"), 0, 100
                        ),
                        "rx_bps": self.number(uplink.get("rxRateBps")),
                        "tx_bps": self.number(uplink.get("txRateBps")),
                        "ports": self.ports(detail),
                        "radios": self.radios(detail, latest),
                        "clients": per_device.get(uid, 0)
                        if clients is not None
                        else None,
                    }
                )
        by_mac = {self.macs.get(d["id"]): d for d in devices}
        ranges: dict = {}
        for d in devices:
            mac = self.macs.get(d["id"])
            extra = legacy.get(mac)
            # A UniFi serial number is the device's MAC address, which every read gives.
            d["serial"] = (extra or {}).get("serial") or (
                mac.replace(":", "").upper() if mac else None
            )
            if not extra:
                continue
            d["neighbors"] = self.neighbors(extra, by_mac)
            if extra["poe"]:
                d["poe"] = [extra["poe"]]
            if extra["uplink_mbps"]:
                d["uplink_mbps"] = extra["uplink_mbps"]
            if d["state"] == "online":
                for r in extra["dhcp"]:
                    if len(reads) > 1:
                        r = dict(r, scope=f"{r['scope']} · {d['site']}"[:80])
                    ranges.setdefault(r["scope"], r)
            for port in d["ports"] or []:
                if port["port"] in extra["uplinks"]:
                    port["uplink"] = True
                more = extra["ports"].get(int(port["port"].split()[-1]))
                if more:
                    port.setdefault("vlan", None)
                    for key, value in more.items():
                        if port.get(key) is None:
                            port[key] = value
        aps = [d for d in devices if d["role"] == "ap"]
        reports = self.reports(all_rows, devices, all_clients, extras, busy)
        wired_by_device = self.wired(devices, all_clients, extras, legacy)
        missing = []
        if skipped:
            missing.append(f"details for {skipped} devices")
        if clients_failed:
            missing.append("client list")
        if any(uid not in stats or stats[uid] is None for uid in details):
            missing.append("some device statistics")
        if limited:
            missing.append("console request limit reached")
        missing.extend(notes)
        names = [self.text(s.get("name")) for s, *_ in reads]
        label = names[0] if len(names) == 1 else "All sites"
        known = not clients_failed
        sample = {
            "hostname": label,
            "model": "UniFi Network",
            "release": version,
            "ports": None,
            "joined_aps": sum(d["state"] == "online" for d in aps),
            "clients": wireless_count_ if known else None,
            "access_points": [
                {
                    "id": wireless.ap_id(row.get("macAddress")),
                    "name": d["name"],
                    "address": d["address"],
                    "joined": d["state"] == "online",
                }
                for row, d in zip(all_rows, devices, strict=False)
                if d["role"] == "ap"
            ],
            "_ap_reports": reports,
            "_rf": self.insight(devices, air, nearby, reports),
            "_wired": wired_by_device,
            "_wlans": broadcasts if complete and len(broadcasts) <= 4096 else None,
            "unifi": {
                "site": label,
                "sites": [n for n in names if n][:10],
                "devices": devices,
                "wired_clients": wired if known else None,
                "wireless_clients": wireless_count_ if known else None,
                "version": version,
                "wan": links[:16] or None,
                "legacy": legacy_seen,
                # Whether the classic device read answered: "full", "refused" or
                # "timeout". Without it a switch shows link, speed and PoE only.
                "classic": classic,
                # Whether "devices" is every device the console has. Only then does a
                # missing one mean that it was removed (unifi_members.release).
                "listed": listed and len(devices) <= 500,
                # DHCP ranges of the site's gateways, for Overview › Capacity.
                **({"dhcp": list(ranges.values())[:256]} if ranges else {}),
                **(
                    {
                        "hosted": self.hosted.label,
                        "sign_in": self.sign_in,
                        "networks": sorted(vlans, key=lambda n: n["vlan"])
                        if vlans is not None
                        else None,
                    }
                    if self.hosted is not None
                    else {}
                ),
            },
            "status": "partial" if missing else "online",
        }
        if missing:
            sample["reason"] = "Unavailable: " + ", ".join(missing)
        return sample

    async def identify(self, address, username, password):
        """Test connection: the key, the site and the console certificate.

        Without a pin, a certificate the worker's CA bundle cannot verify is read
        once, without sending the key, and its fingerprint is returned to confirm.
        """
        settings = UniFiTarget(username)
        if not settings.pin and self.transport is None:
            if not permitted(address):
                raise PermissionError()
            try:
                async with self.client(address, password, settings) as client:
                    response = await client.get("/v1/info")
                    response.raise_for_status()
            except httpx.ConnectError as exc:
                if not untrusted(exc):
                    raise
                found = await certificate_fingerprint(address, settings.port)
                return {
                    "status": "error",
                    "reason": "Confirm the console certificate before Stratum sends the API key.",
                    "fingerprint": found,
                }
            except httpx.HTTPStatusError:
                pass
        async with self.client(address, password, settings) as client:
            version = await self.info(client)
            sites = await self.page(client, "/v1/sites") or []
            chosen = self.pick(sites, username)
        return {
            "model": "UniFi Network",
            "release": version,
            "hostname": ", ".join(
                filter(None, (self.text(s.get("name")) for s in chosen))
            ),
            "fingerprint": settings.pin,
        }

    ACTIONS: ClassVar[dict[str, str]] = {"restart": "RESTART", "poe": "POWER_CYCLE"}

    async def action(self, address, username, password, device_id, kind, port=None):
        """One documented write: restart a device, or power-cycle one PoE port.

        POST /v1/sites/{siteId}/devices/{deviceId}/actions {"action":"RESTART"} or
        .../interfaces/ports/{portIdx}/actions {"action":"POWER_CYCLE"}. Nothing else
        is ever sent. The device's UniFi site is found with GETs first.
        """
        uuid = r"[0-9a-fA-F-]{36}"
        if kind not in self.ACTIONS or not re.fullmatch(uuid, str(device_id)):
            raise UniFiProblem("Unsupported UniFi action.")
        if kind == "poe" and (not isinstance(port, int) or not 1 <= port <= 512):
            raise UniFiProblem("Choose a PoE port to power-cycle.")
        settings = UniFiTarget(username)
        try:
            async with self.client(address, password, settings) as client:
                path = None
                for site in self.pick(
                    await self.page(client, "/v1/sites") or [], username
                ):
                    candidate = f"/v1/sites/{site['id']}/devices/{device_id}"
                    if await self.optional(client, candidate):
                        path = candidate
                        break
                if path is None:
                    raise UniFiProblem("The console no longer reports this device.")
                if kind == "poe":
                    path += f"/interfaces/ports/{port}"
                try:
                    response = await client.post(
                        path + "/actions", json={"action": self.ACTIONS[kind]}
                    )
                except PinMismatch as exc:
                    raise UniFiProblem(
                        "The console certificate changed. Confirm it in Test connection."
                    ) from exc
        except httpx.HTTPStatusError as exc:
            raise UniFiProblem(self.explain(exc.response.status_code)) from exc
        if response.status_code == 400 and kind == "poe":
            raise UniFiProblem(
                "The console refused the power-cycle. Check that the port delivers PoE."
            )
        if response.status_code >= 400:
            raise UniFiProblem(self.explain(response.status_code))
        return True


UNIFI_ACTION_PROBLEMS = {
    "refused": "The controller refused. The account stored for it needs the Site Admin role.",
    "offline": "The device is not connected to its controller now.",
    "gone": "The console no longer reports this device.",
    "no_poe": "This port does not deliver PoE.",
    "rejected": "The controller did not accept the action.",
}


async def run_unifi_action(job, transport=None):
    """Send one approved UniFi action job. Returns {"ok", "reason"} with fixed text only."""
    account = (job["username"], job["password"])
    if (
        UniFiHosted.applies(job["address"])
        and UniFiHosted.account(job["username"])[0] != UniFiHosted.KEY
    ):
        import unifi_config

        try:
            async with asyncio.timeout(25):
                await unifi_config.action(
                    job["address"],
                    account,
                    job["device"],
                    job["kind"],
                    job.get("port"),
                    transport,
                )
            return {"ok": True, "reason": None}
        except PortProblem as exc:
            return {
                "ok": False,
                "reason": UNIFI_ACTION_PROBLEMS.get(
                    exc.code, "The controller could not be reached."
                ),
            }
        except Exception:  # noqa: BLE001 - never return controller text
            return {"ok": False, "reason": "The controller could not be reached."}
    try:
        await asyncio.wait_for(
            UniFi(transport).action(
                job["address"],
                job["username"],
                job["password"],
                job["device"],
                job["kind"],
                job.get("port"),
            ),
            20,
        )
        return {"ok": True, "reason": None}
    except UniFiProblem as exc:
        return {"ok": False, "reason": exc.reason}
    except PermissionError:
        return {"ok": False, "reason": "Outside permitted ranges"}
    except Exception:  # noqa: BLE001 - never return console text
        return {"ok": False, "reason": "The console could not be reached."}


class UniFiMember:
    """A UniFi switch or gateway. Its console's poll writes its samples."""

    def __init__(self, transport=None):
        self.transport = transport

    async def collect(self, address: str, username: str, password: str) -> dict:
        raise ValueError("Polled through its UniFi console")


# ------------------------------------------------------------------ read-only queries
#
# This lives with the drivers, not in snmp_trap.py, because every site connector takes
# drivers.py from a release while older launchers keep the snmp_trap.py they were built
# with. Only the encoding helpers that file has always had are borrowed from it.
#
# A small SNMP manager for monitoring devices that offer nothing better (firewalls).
# It sends GET and GETBULK only: there is no SET in this file. SNMPv3 authPriv uses
# the same protocols the trap receiver accepts. v2c is offered because some devices
# have nothing else; its community string crosses the network in plain text.

REPORTS = {
    "1.3.6.1.6.3.15.1.1.1.0": "The device does not accept this security level",
    "1.3.6.1.6.3.15.1.1.2.0": "clock",
    "1.3.6.1.6.3.15.1.1.3.0": "Unknown SNMPv3 user",
    "1.3.6.1.6.3.15.1.1.4.0": "Unknown SNMP engine",
    "1.3.6.1.6.3.15.1.1.5.0": "Wrong authentication password or protocol",
    "1.3.6.1.6.3.15.1.1.6.0": "Wrong privacy password or protocol (it must be AES-128, or DES on a WatchGuard)",
}


class QueryError(Exception):
    """A query the device refused. str() is safe to show."""


class SilentError(QueryError):
    """Nothing came back at all."""


def _pdu(tag: int, request: int, a: int, b: int, oids) -> bytes:
    binds = b"".join(_st._enc(0x30, _st._enc_oid(o) + b"\x05\x00") for o in oids)
    return _st._enc(
        tag,
        _st._enc_int(request)
        + _st._enc_int(a)
        + _st._enc_int(b)
        + _st._enc(0x30, binds),
    )


def _read_pdu(data: bytes, start: int, end: int):
    fields = _st._children(data, start, end)
    if len(fields) != 4:
        raise QueryError("Malformed SNMP answer")
    binds = []
    for _, bs, be in _st._children(data, fields[3][1], fields[3][2])[:256]:
        pair = _st._children(data, bs, be)
        if len(pair) != 2 or pair[0][0] != 0x06:
            raise QueryError("Malformed SNMP answer")
        tag = pair[1][0]
        raw = data[pair[1][1] : pair[1][2]]
        kind, value = _st._value(tag, raw)
        if tag == 0x04:
            value = raw[:512]  # the caller decides: text, MAC or bytes
        binds.append((_st._oid(data[pair[0][1] : pair[0][2]]), kind, value))
    return (
        _st._int(data[fields[0][1] : fields[0][2]]),
        _st._int(data[fields[1][1] : fields[1][2]]),
        binds,
    )


def _privacy(creds, engine, boots, engine_time, salt):
    """The SNMPv3 privacy cipher of one message: AES-128 (RFC 3826), or DES (RFC 3414)
    for a device that has nothing else, which is a WatchGuard Firebox. DES hides little
    from somebody who records the traffic, so it is used only where it was asked for."""
    key = _st.localized_key(creds.priv_password, creds.auth, engine)
    if creds.priv == "des":
        from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
        from cryptography.hazmat.primitives.ciphers.modes import CBC

        iv = bytes(a ^ b for a, b in zip(key[8:16], salt, strict=True))
        return _st.Cipher(TripleDES(key[:8] * 3), CBC(iv))  # three equal keys are DES
    iv = boots.to_bytes(4, "big") + engine_time.to_bytes(4, "big") + salt
    return _st.Cipher(_st.algorithms.AES(key[:16]), _st.CFB(iv))


class Query:
    """One device, one UDP socket. `await Query.open(...)`, then get() and walk()."""

    def __init__(self, community=None, credentials=None):
        if (community is None) == (credentials is None):
            raise ValueError("Give a community or SNMPv3 credentials")
        self.community = community
        self.credentials = credentials
        self.engine = b""
        self.boots = 0
        self.engine_time = 0
        self.clock = 0.0
        self.request = int.from_bytes(
            hashlib.sha256(str(time.time_ns()).encode()).digest()[:3], "big"
        )
        self.salt = int.from_bytes(
            hashlib.sha256(str(id(self)).encode()).digest()[:8], "big"
        )
        self.transport = None
        self.waiting = None
        self.answered = False  # whether a signed request was ever answered
        self.heard = False  # whether anything came back at all
        self.timeout = 3.0

    @classmethod
    async def open(cls, address, port=161, *, community=None, credentials=None):

        self = cls(community, credentials)
        loop = asyncio.get_running_loop()

        class Link(asyncio.DatagramProtocol):
            def datagram_received(link, data, addr):
                if self.waiting and not self.waiting.done():
                    self.waiting.set_result(data)

            def error_received(link, exc):
                if self.waiting and not self.waiting.done():
                    self.waiting.set_exception(
                        QueryError("SNMP port closed or unreachable")
                    )

        self.transport, _ = await loop.create_datagram_endpoint(
            Link, remote_addr=(str(address), int(port))
        )
        return self

    def close(self):
        if self.transport:
            self.transport.close()

    async def _exchange(self, message: bytes) -> bytes:

        for _ in range(2):
            self.waiting = asyncio.get_running_loop().create_future()
            self.transport.sendto(message)
            try:
                data = await asyncio.wait_for(self.waiting, self.timeout)
            except TimeoutError:
                continue
            self.heard = True
            return data
        if self.heard:
            raise SilentError(
                "The device stopped answering SNMP during the poll. It may limit "
                "requests, or the path loses packets"
            )
        raise SilentError(
            "No SNMP answer. Check that SNMP is enabled and allowed from the Stratum Relay"
            # A device keeps quiet about a wrong community, so that looks the same.
            + (", and the community" if self.community is not None else "")
        )

    # -- v3 ---------------------------------------------------------------

    def _v3(self, pdu: bytes, secure: bool) -> bytes:
        creds = self.credentials
        scoped = _st._enc(0x30, _st._enc(0x04, self.engine) + _st._enc(0x04, b"") + pdu)
        self.request += 1
        header = _st._enc(
            0x30,
            _st._enc_int(self.request & 0x7FFFFFFF)
            + _st._enc_int(65507)
            + _st._enc(0x04, b"\x07" if secure else b"\x04")
            + _st._enc_int(3),
        )
        if not secure:
            usm = _st._enc(
                0x30,
                _st._enc(0x04, self.engine)
                + _st._enc_int(self.boots)
                + _st._enc_int(self.engine_time)
                + _st._enc(0x04, b"")
                + _st._enc(0x04, b"")
                + _st._enc(0x04, b""),
            )
            return _st._enc(
                0x30, _st._enc_int(3) + header + _st._enc(0x04, usm) + scoped
            )
        hash_fn, mac_len = _st.AUTH[creds.auth]
        engine_time = self.engine_time + int(time.monotonic() - self.clock)
        self.salt = (self.salt + 1) % 2**64
        salt = self.salt.to_bytes(8, "big")
        if creds.priv == "des":
            salt = self.boots.to_bytes(4, "big") + salt[4:]  # RFC 3414 8.1.1.1
            scoped += bytes(-len(scoped) % 8)
        cipher = _privacy(creds, self.engine, self.boots, engine_time, salt)
        enc = cipher.encryptor()
        encrypted = enc.update(scoped) + enc.finalize()

        def build(mac: bytes) -> bytes:
            usm = _st._enc(
                0x30,
                _st._enc(0x04, self.engine)
                + _st._enc_int(self.boots)
                + _st._enc_int(engine_time)
                + _st._enc(0x04, creds.username.encode())
                + _st._enc(0x04, mac)
                + _st._enc(0x04, salt),
            )
            return _st._enc(
                0x30,
                _st._enc_int(3)
                + header
                + _st._enc(0x04, usm)
                + _st._enc(0x04, encrypted),
            )

        key = _st.localized_key(creds.auth_password, creds.auth, self.engine)
        return build(
            hmac.new(key, build(b"\x00" * mac_len), hash_fn).digest()[:mac_len]
        )

    def _open_v3(self, data: bytes):
        """(pdu tag, error status, binds) of a v3 answer; learns the engine clock."""
        try:
            return self._read_v3(data)
        except _st.Refused:
            raise QueryError("Malformed SNMP answer") from None

    def _read_v3(self, data: bytes):
        creds = self.credentials
        tag, s, e = _st._tlv(data, 0)
        parts = _st._children(data, s, e)
        if (
            tag != 0x30
            or len(parts) != 4
            or _st._int(data[parts[0][1] : parts[0][2]]) != 3
        ):
            raise QueryError("Malformed SNMP answer")
        header = _st._children(data, parts[1][1], parts[1][2])
        flags = _st._uint(data[header[2][1] : header[2][2]]) if len(header) == 4 else 0
        tag, ss, se = _st._tlv(data, parts[2][1])
        usm = _st._children(data, ss, se)
        if tag != 0x30 or len(usm) != 6:
            raise QueryError("Malformed SNMP answer")
        engine = data[usm[0][1] : usm[0][2]]
        boots = _st._uint(data[usm[1][1] : usm[1][2]])
        engine_time = _st._uint(data[usm[2][1] : usm[2][2]])
        if not 5 <= len(engine) <= 32:
            raise QueryError("Malformed SNMP answer")
        if flags & 0x01:
            hash_fn, mac_len = _st.AUTH[creds.auth]
            a, b = usm[4][1], usm[4][2]
            key = _st.localized_key(creds.auth_password, creds.auth, engine)
            whole = data[:a] + b"\x00" * (b - a) + data[b:]
            if b - a != mac_len or not hmac.compare_digest(
                hmac.new(key, whole, hash_fn).digest()[:mac_len], data[a:b]
            ):
                raise QueryError("The device's answer failed authentication")
        self.engine, self.boots, self.engine_time = engine, boots, engine_time
        self.clock = time.monotonic()
        body = data[parts[3][1] : parts[3][2]]
        if flags & 0x02:
            if parts[3][0] != 0x04 or not flags & 0x01:
                raise QueryError("Malformed SNMP answer")
            salt = data[usm[5][1] : usm[5][2]]
            if len(salt) != 8 or (creds.priv == "des" and len(body) % 8):
                raise QueryError("Malformed SNMP answer")
            dec = _privacy(creds, engine, boots, engine_time, salt).decryptor()
            body = dec.update(body) + dec.finalize()
            try:
                tag, s, e = _st._tlv(body, 0)
            except _st.Refused:
                raise QueryError(REPORTS["1.3.6.1.6.3.15.1.1.6.0"]) from None
        else:
            body = data
            tag, s, e = parts[3]
        if tag != 0x30:
            raise QueryError(REPORTS["1.3.6.1.6.3.15.1.1.6.0"])
        scoped = _st._children(body, s, e)
        if len(scoped) != 3:
            raise QueryError("Malformed SNMP answer")
        pdu_tag, ps, pe = scoped[2]
        _, status, binds = _read_pdu(body, ps, pe)
        if pdu_tag == 0xA2 and not flags & 0x02:
            raise QueryError("The device answered without encryption")
        return pdu_tag, status, binds

    async def _ask(self, tag: int, a: int, b: int, oids):
        if self.community is not None:
            self.request += 1
            message = _st._enc(
                0x30,
                _st._enc_int(1)
                + _st._enc(0x04, self.community.encode())
                + _pdu(tag, self.request & 0x7FFFFFFF, a, b, oids),
            )
            data = await self._exchange(message)
            t, s, e = _st._tlv(data, 0)
            parts = _st._children(data, s, e)
            if t != 0x30 or len(parts) != 3 or parts[2][0] != 0xA2:
                raise QueryError("Malformed SNMP answer")
            _, status, binds = _read_pdu(data, parts[2][1], parts[2][2])
            return binds if status == 0 else []
        if not self.engine:
            # Discovery: an empty request makes the device report its engine and clock.
            tag0, _, _ = self._open_v3(
                await self._exchange(self._v3(_pdu(0xA0, 0, 0, 0, []), False))
            )
            if tag0 != 0xA8:
                raise QueryError("The device did not answer SNMPv3 discovery")
        for _ in range(2):
            self.request += 1
            pdu = _pdu(tag, self.request & 0x7FFFFFFF, a, b, oids)
            try:
                answer = await self._exchange(self._v3(pdu, True))
            except SilentError:
                if self.answered:
                    raise
                raise QueryError(
                    "SNMP answers, but the device ignores this sign-in. Check the "
                    "user name, both passwords, the authentication protocol and "
                    "that privacy is "
                    + ("DES" if self.credentials.priv == "des" else "AES-128")
                ) from None
            self.answered = True
            pdu_tag, status, binds = self._open_v3(answer)
            if pdu_tag == 0xA8:
                reason = REPORTS.get(
                    binds[0][0] if binds else "", "The device refused the query"
                )
                if reason == "clock":
                    continue  # _open_v3 took the device's clock: ask once more
                raise QueryError(reason)
            return binds if status == 0 else []
        raise QueryError("The device keeps refusing the clock in the query")

    async def get(self, oids) -> dict:
        """{oid: value} for scalars. Missing ones are left out."""
        out = {}
        oids = list(oids)
        for i in range(0, len(oids), 20):
            for oid, kind, value in await self._ask(0xA0, 0, 0, oids[i : i + 20]):
                if kind != "missing":
                    out[oid] = value
        self._note("get", " ".join(oids), out)
        return out

    @staticmethod
    def _note(operation, oid, values):
        recorder = RECORDER.get()
        if recorder is not None:
            recorder.snmp(operation, oid, values)

    async def walk(self, prefix: str, limit=2048) -> dict:
        """{index: value} for one table column, by GETBULK."""
        out: dict = {}
        cursor = prefix
        while len(out) < limit:
            binds = await self._ask(0xA5, 0, 25, [cursor])
            if not binds:
                break
            for oid, kind, value in binds:
                if not oid.startswith(prefix + ".") or kind == "missing":
                    self._note("walk", prefix, out)
                    return out
                out[oid[len(prefix) + 1 :]] = value
            if binds[-1][0] == cursor:
                break
            cursor = binds[-1][0]
        self._note("walk", prefix, out)
        return out


class _SnmpHelpers:
    """snmp_trap's BER and USM helpers, imported on first use."""

    def __getattr__(self, name):
        import snmp_trap

        return getattr(snmp_trap, name)


_st = _SnmpHelpers()


def snmp_login(username, password):
    """(port, Query arguments) from a device's stored credentials.

    SNMPv3: username "user", optionally ";auth=sha|sha224|sha256|sha384|sha512",
    ";priv=des" (with ;auth=sha, a WatchGuard) and ";port=n"; the password holds the authentication and privacy passwords on two
    lines (one line serves as both). SNMPv2c: username "v2c" and the community as
    the password. An optional third line is a read-only vendor API token (see
    api_login); it never reaches SNMP.
    """
    user, *extra = str(username).split(";")
    options = dict(item.split("=", 1) for item in extra if "=" in item)
    port = int(options.get("port", 161))
    if not 1 <= port <= 65535:
        raise ValueError("port")
    lines = str(password).split("\n")
    if user == "v2c":
        return port, {"community": lines[0]}
    auth_password = lines[0]
    priv_password = lines[1] if len(lines) > 1 else ""
    if options.get("priv") == "des":
        if options.get("auth") != "sha":
            raise ValueError("auth")
        return port, {
            "credentials": _st.Credentials(
                user, "sha", auth_password, "des", priv_password or auth_password
            )
        }
    return port, {
        "credentials": _st.Credentials.load(
            {
                "username": user,
                "auth": options.get("auth", "sha256"),
                "auth_password": auth_password,
                "priv": "aes",
                "priv_password": priv_password or auth_password,
            }
        )
    }


def api_login(username, password):
    """(token, HTTPS port, certificate pin) for a firewall's optional REST API.

    The token is the third line of the stored password; ";https=n" in the username
    sets a non-default HTTPS port and ";pin=" the confirmed certificate.
    """
    lines = str(password or "").split("\n")
    token = lines[2].strip() if len(lines) > 2 else ""
    _, pin = account(username)
    options = dict(
        item.split("=", 1) for item in str(username or "").split(";")[1:] if "=" in item
    )
    try:
        port = int(options.get("https", 443))
    except ValueError:
        port = 443
    if not 1 <= port <= 65535:
        port = 443
    return (token or None), port, pin


async def api_problem(exc, address, port):
    """Why the REST API could not be read, with the certificate to confirm if it was that."""
    changed = isinstance(exc, PinMismatch)
    if not changed and not untrusted(exc):
        return {"state": "unreachable", "fingerprint": None}
    try:
        found = await certificate_fingerprint(address, port)
    except (OSError, TimeoutError, ssl.SSLError):
        found = None
    return {"state": "changed" if changed else "untrusted", "fingerprint": found}


class FortiOSRouting:
    """Routes and BGP and OSPF neighbors from the FortiOS REST API, read-only.

    GET only, with a REST API administrator token whose profile grants read access
    to routing (Network, Router in the GUI). Used when the firewall has a token;
    SNMP stays the fallback, since FortiOS publishes no OSPF-MIB and BGP4-MIB only
    for some releases.
    """

    PATHS: ClassVar[dict] = {
        "IPv4": "/api/v2/monitor/router/ipv4",
        "IPv6": "/api/v2/monitor/router/ipv6",
        "BGP": "/api/v2/monitor/router/bgp/neighbors",
        "OSPF": "/api/v2/monitor/router/ospf/neighbors",
    }
    TYPES: ClassVar[dict] = {
        "connect": "Connected",
        "connected": "Connected",
        "static": "Static",
        "bgp": "BGP",
        "ospf": "OSPF",
        "ospf6": "OSPF",
        "rip": "RIP",
        "ripng": "RIP",
        "isis": "IS-IS",
        "kernel": "Local",
        "local": "Local",
    }

    def __init__(self, transport=None):
        self.transport = transport

    async def collect(self, address, token, port, pin):
        """(tables, api status). Tables is None when the API could not be read."""
        if not permitted(address):
            raise PermissionError()
        transport, verify = device_trust(self.transport, pin)
        host = address if port == 443 else f"{address}:{port}"
        try:
            async with recorded(
                httpx.AsyncClient(
                    base_url=f"https://{host}",
                    verify=verify,
                    headers={
                        "Authorization": f"Bearer {token}",
                        "Accept": "application/json",
                    },
                    trust_env=False,
                    timeout=8,
                    transport=transport,
                )
            ) as client:
                tables = {}
                for key, path in self.PATHS.items():
                    tables[key] = await self.table(client, key, path)
        except (httpx.RequestError, PinMismatch) as e:
            return None, await api_problem(e, address, port)
        except Denied:
            return None, {"state": "denied", "fingerprint": None}
        if all(v is None for v in tables.values()):
            return None, {"state": "unavailable", "fingerprint": None}
        return tables, {"state": "ok", "fingerprint": None}

    async def table(self, client, key, path):
        response = await client.get(path)
        if response.status_code in (401, 403):
            raise Denied()
        if response.status_code != 200:
            return None  # 404: this release or VDOM has no such monitor
        try:
            body = response.json()
        except ValueError:
            return None
        rows = body.get("results") if isinstance(body, dict) else None
        if not isinstance(rows, list):
            return None
        out = []
        for row in rows[: routing.MAX_ROWS]:
            if not isinstance(row, dict):
                continue
            parsed = self.route(row) if key in ("IPv4", "IPv6") else self.peer(key, row)
            if parsed:
                out.append(parsed)
        return out

    @staticmethod
    def vrf(row):
        value = row.get("vrf")
        return "default" if value in (None, "", 0, "0") else str(value)[:40]

    @staticmethod
    def number(value):
        return value if isinstance(value, int) and 0 <= value < 2**31 else None

    @staticmethod
    def ip(value):
        try:
            return str(ipaddress.ip_address(str(value).split("%")[0]))
        except ValueError:
            return None

    def route(self, row):
        try:
            prefix = str(ipaddress.ip_network(str(row.get("ip_mask")), strict=False))
        except ValueError:
            return None
        hop = self.ip(row.get("gateway"))
        if hop in ("0.0.0.0", "::"):
            hop = None
        name = str(row.get("type") or "").lower()
        interface = row.get("interface")
        return {
            "vrf": self.vrf(row),
            "prefix": prefix,
            "next_hop": hop,
            "interface": str(interface)[:64] if interface else None,
            "protocol": self.TYPES.get(name, name.upper()[:20] or "Other"),
            "distance": self.number(row.get("distance")),
            "metric": self.number(row.get("metric")),
        }

    def peer(self, key, row):
        peer = self.ip(row.get("neighbor_ip") or row.get("neighbor") or row.get("ip"))
        if not peer:
            return None
        state = str(row.get("state") or "Unknown")[:30]
        if key == "OSPF":
            # FortiOS reports "Full", "2-Way", ...; issues.UP_NEIGHBOR compares lower case.
            state = state.split("/")[0]
        remote = row.get("remote_as")
        return {
            "vrf": self.vrf(row),
            "protocol": key,
            "peer": peer,
            "state": state,
            "interface": str(row["interface"])[:64] if row.get("interface") else None,
            "asn": str(remote)[:20] if remote not in (None, "", 0) else None,
            "prefixes": None,
        }


class Denied(Exception):
    """The REST API refused the token (HTTP 401 or 403)."""


# The managed-device tables of one FortiGate, inside the 25 second poll.
FORTI_TIMEOUT = 18


class FortiApi:
    """GET, PUT and POST on the FortiOS REST API with an administrator token.

    Every VDOM the token may read is asked for at once ("vdom=*"); a token limited to
    one VDOM is refused that and asked again for its own. Rows carry their VDOM under
    "_vdom" so a change goes back to the same place."""

    def __init__(self, address, token, port=443, pin=None, transport=None, timeout=8):
        transport, verify = device_trust(transport, pin)
        host = address if port == 443 else f"{address}:{port}"
        self.every = True
        self.denied = False
        self.client = recorded(
            httpx.AsyncClient(
                base_url=f"https://{host}",
                verify=verify,
                headers={
                    "Authorization": f"Bearer {token}",
                    "Accept": "application/json",
                },
                trust_env=False,
                timeout=timeout,
                transport=transport,
            )
        )

    async def __aenter__(self):
        await self.client.__aenter__()
        return self

    async def __aexit__(self, *exc):
        await self.client.__aexit__(*exc)

    async def replies(self, path, **params):
        """The reply of each VDOM, or None when this release, token or model has none."""
        tries = ({"vdom": "*"}, {}) if self.every else ({},)
        r = None
        for scope in tries:
            r = await self.client.get("/api/v2/" + path, params={**params, **scope})
            if r.status_code == 401:
                raise Denied()
            if r.status_code != 403:
                if not scope:
                    self.every = False
                break
        assert r is not None
        if r.status_code == 403:
            self.denied = True
            return None
        if r.status_code != 200:
            return None
        try:
            body = r.json()
        except ValueError:
            return None
        return [
            part
            for part in (body if isinstance(body, list) else [body])
            if isinstance(part, dict)
        ]

    async def rows(self, path, **params):
        """The result rows, or None when this release, token or model has no answer."""
        replies = await self.replies(path, **params)
        if replies is None:
            return None
        out = []
        found = False
        for part in replies:
            results = part.get("results")
            if not isinstance(results, list):
                continue
            found = True
            vdom = part.get("vdom")
            for row in results:
                if isinstance(row, dict):
                    own = row.get("vdom")
                    out.append(
                        dict(row, _vdom=own if isinstance(own, str) and own else vdom)
                    )
        return out if found else None

    async def send(self, method, path, vdom, body):
        return await self.client.request(
            method,
            "/api/v2/" + path,
            params={"vdom": vdom} if vdom else None,
            json=body,
            timeout=30,
        )


def forti_hidden(name):
    """The quarantine VLAN FortiOS puts on every FortiSwitch port on its own."""
    return name == "quarantine" or str(name).startswith(("qtn.", "quarantine."))


def forti_names(row, key):
    value = row.get(key)
    return [
        str(v["vlan-name"])
        for v in (value if isinstance(value, list) else [])
        if isinstance(v, dict) and v.get("vlan-name")
    ]


def forti_vlans(row, ids):
    """(mode, native VLAN, tagged VLANs) of a managed-switch port.

    FortiOS names VLANs by their FortiGate interface; ids maps those to numbers. A port
    with nothing tagged is an access port. "other" is a port whose VLANs are decided
    elsewhere: an inter-switch or FortiLink port, NAC, a dynamic port policy, QinQ, or a
    VLAN list Stratum cannot express."""
    allowed = [n for n in forti_names(row, "allowed-vlans") if not forti_hidden(n)]
    untagged = [n for n in forti_names(row, "untagged-vlans") if not forti_hidden(n)]
    native_name = str(row.get("vlan") or "")
    native = ids.get(native_name)
    tagged = {ids.get(n) for n in allowed if n != native_name}
    known = tagged - {None}
    whole = row.get("allowed-vlans-all") == "enable"
    if (
        native is None
        or None in tagged
        or [n for n in untagged if n != native_name]
        or row.get("access-mode") in ("nac", "dynamic")
        or row.get("qnq")
        or forti_uplink(row)
    ):
        return "other", native, known
    if whole:
        return "trunk", native, set(range(1, 4095))
    return ("trunk" if known else "access"), native, known - {native}


def forti_uplink(row):
    """True for a port FortiLink itself uses: to the FortiGate or another FortiSwitch."""
    return any(
        row.get(k) not in (None, "", 0, "0", False, "disable")
        for k in (
            "fortilink-port",
            "fortilink_port",
            "isl-local-trunk-name",
            "isl-peer-device-name",
            "isl_peer_device_name",
            "fgt-peer-device-name",
            "fgt_peer_device_name",
            "mclag-icl-port",
            "mclag_icl",
        )
    )


def forti_model(prefix):
    """S124EF is a FortiSwitch 124E-FPOE, FP231F a FortiAP 231F."""
    prefix = str(prefix or "").upper()
    found = re.fullmatch(r"S(\d{3,4})([A-Z])([FPN]?)", prefix)
    if found:
        poe = {"F": "-FPOE", "P": "-POE"}.get(found[3], "")
        return f"FortiSwitch {found[1]}{found[2]}{poe}"
    found = re.fullmatch(r"(FP|PU|PS)(\d{2,4}[A-Z]+)", prefix)
    if found:
        return "FortiAP" + {"PU": "-U", "PS": "-S"}.get(found[1], "") + " " + found[2]
    return prefix[:40] or None


def forti_version(value):
    """(model, release) from "S124EF-v7.4.3-build830,240703 (GA)"."""
    found = re.match(
        r"([A-Za-z0-9]+)-v(\d+(?:\.\d+)+)(?:[.,-]*build(\d+))?", str(value or "")
    )
    if not found:
        return None, None
    release = found[2]
    if release.count(".") < 2 and found[3]:
        release += f" build {int(found[3])}"
    return forti_model(found[1]), release


class FortiFabric:
    """The FortiSwitches and FortiAPs a FortiGate manages, from the FortiOS REST API.

    Read-only: the token's administrator profile needs read access to WiFi & Switch
    (and Network for VLAN numbers). Returns ({"switches", "wireless"}, state); either is
    None when the FortiGate gave no answer for it, so an unread table is never an empty
    one. References (checked 2026-12-22): FortiOS monitor API switch-controller/
    managed-switch (status, port-stats, health-status), switch-controller/detected-device,
    wifi/managed_ap and wifi/client, and cmdb switch-controller/managed-switch,
    system/interface and wireless-controller/vap, releases 6.4 to 7.6."""

    SWITCHES = 300
    PORTS = 128
    MACS = 30000
    APS = 2000

    def __init__(self, transport=None):
        self.transport = transport

    async def collect(self, address, token, port, pin, hostname=None):
        if not permitted(address):
            raise PermissionError()
        self.address, self.hostname = address, hostname
        try:
            async with FortiApi(address, token, port, pin, self.transport) as api:
                switches = await self.first(
                    api,
                    ("monitor/switch-controller/managed-switch/status", {}),
                    # FortiOS 6.x
                    (
                        "monitor/switch-controller/managed-switch",
                        {"poe": "true", "port_stats": "true"},
                    ),
                )
                points = await self.optional(api, "monitor/wifi/managed_ap")
                if switches is None and points is None:
                    state = "denied" if api.denied else "unavailable"
                    return None, {"state": state, "fingerprint": None}
                asks = {
                    "interfaces": (
                        "cmdb/system/interface",
                        {"format": "name|vlanid|interface|type|status"},
                    )
                }
                if switches:
                    asks |= {
                        "config": ("cmdb/switch-controller/managed-switch", {}),
                        "macs": ("monitor/switch-controller/detected-device", {}),
                        "health": (
                            "monitor/switch-controller/managed-switch/health-status",
                            {},
                        ),
                        "arp": ("monitor/network/arp", {}),
                    }
                    if not any("port_stats" in s for s in switches):
                        asks["stats"] = (
                            "monitor/switch-controller/managed-switch/port-stats",
                            {},
                        )
                if points:
                    asks |= {
                        "stations": ("monitor/wifi/client", {}),
                        "vaps": (
                            "cmdb/wireless-controller/vap",
                            {"format": "name|ssid"},
                        ),
                    }
                if switches or points:
                    asks["seen"] = (
                        "monitor/user/device/query",
                        {"format": "mac|hostname|ipv4_address"},
                    )
                answers = await asyncio.gather(
                    *(self.optional(api, path, **q) for path, q in asks.values())
                )
                self.tables = dict(zip(asks, answers, strict=True))
        except Denied:
            return None, {"state": "denied", "fingerprint": None}
        except (httpx.RequestError, PinMismatch) as e:
            return None, await api_problem(e, address, port)
        self.index(switches, points)
        return {
            "switches": None
            if switches is None
            else [
                s for s in map(self.switch, switches[: self.SWITCHES]) if s is not None
            ],
            "wireless": self.controller(points) if points else None,
        }, {"state": "ok", "fingerprint": None}

    async def first(self, api, *asks):
        for path, params in asks:
            rows = await self.optional(api, path, **params)
            if rows is not None:
                return rows
        return None

    @staticmethod
    async def optional(api, path, **params):
        """One slow or odd table must not cost the others."""
        try:
            return await api.rows(path, **params)
        except httpx.ReadTimeout:
            return None

    @staticmethod
    def text(value, limit=64):
        value = "".join(ch for ch in str(value or "") if ch.isprintable()).strip()
        return value[:limit] or None

    @staticmethod
    def ip(value):
        try:
            found = ipaddress.IPv4Address(str(value))
        except ValueError:
            return None
        return None if found.is_unspecified else str(found)

    @staticmethod
    def whole(value, low=0, high=10**15):
        if isinstance(value, float) and abs(value) < 10**15:
            value = round(value)
        return value if type(value) is int and low <= value <= high else None

    def index(self, switches, points):
        """Lookups shared by the switches: VLAN numbers, MAC details, AP addresses."""
        self.vlans, self.parents, self.up = {}, {}, {}
        for row in self.tables.get("interfaces") or []:
            name = row.get("name")
            vlan = self.whole(row.get("vlanid"), 1, 4094)
            if not isinstance(name, str):
                continue
            self.up[name] = row.get("status") != "down"
            if vlan:
                self.vlans[name] = vlan
                self.parents[name] = row.get("interface")
        self.hosts: dict = {}
        self.claimed: dict = {}  # MAC address -> every address it answers for
        for row in self.tables.get("arp") or []:
            address = wireless.mac(row.get("mac"))
            if address:
                self.hosts[address] = [self.ip(row.get("ip")), None]
                if self.hosts[address][0]:
                    self.claimed.setdefault(address, set()).add(self.hosts[address][0])
        for row in self.tables.get("seen") or []:
            address = wireless.mac(row.get("mac"))
            if address:
                held = self.hosts.setdefault(address, [None, None])
                held[0] = held[0] or self.ip(row.get("ipv4_address"))
                held[1] = self.text(row.get("hostname"))
        self.ap_macs = {}
        for row in points or []:
            address = wireless.mac(row.get("board_mac"))
            if address and address != "00:00:00:00:00:00":
                self.ap_macs[address] = self.text(row.get("name")) or self.text(
                    row.get("serial")
                )
        # FortiLink names a neighbouring switch by its ID; people know its name.
        self.names = {
            str(row[k]): self.text(row.get("name")) or str(row[k])
            for row in switches or []
            for k in ("serial", "switch_id")
            if row.get(k)
        }

    @staticmethod
    def serial(row):
        """The serial number. Before 7.4 the configuration's switch-id is the serial."""
        value = row.get("serial") or row.get("sn") or row.get("switch-id")
        value = str(value or "").strip()
        return value if re.fullmatch(r"[A-Za-z0-9_-]{4,35}", value) else None

    def match(self, table, row):
        """This switch's row in another table, by serial or switch ID."""
        wanted = {
            str(row.get(k)) for k in ("serial", "switch_id", "switch-id") if row.get(k)
        }
        for other in self.tables.get(table) or []:
            for k in ("serial", "sn", "switch_id", "switch-id"):
                if other.get(k) and str(other[k]) in wanted:
                    return other
        return {}

    def switch(self, row):
        serial = self.serial(row)
        state = str(row.get("state") or "Authorized").lower()
        if not serial or state != "authorized":
            return None
        config = self.match("config", row)
        online = str(row.get("status") or "").lower().startswith("connected")
        model, release = forti_version(row.get("os_version"))
        ids = {
            str(v) for k in ("serial", "switch_id", "name") for v in [row.get(k)] if v
        } | {str(config[k]) for k in ("switch-id", "sn") if config.get(k)}
        name = (
            self.text(row.get("name"))
            or self.text(config.get("name"))
            or self.text(row.get("switch_id"))
            or serial
        )
        link = row.get("fgt_peer_intf_name") or config.get("fsw-wan1-peer")
        settings = {
            str(p.get("port-name")): p
            for p in config.get("ports") or []
            if isinstance(p, dict) and p.get("port-name")
        }
        stats = row.get("port_stats") or self.match("stats", row).get("ports")
        ports = (
            self.ports(row.get("ports"), settings, stats if online else None)
            if online
            else None
        )
        uplinks = {p["port"] for p in ports or [] if p["uplink"]}
        learned, neighbors = None, None
        if online and self.tables.get("macs") is not None:
            learned, points = self.learned(ids, {p["port"] for p in ports or []})
            neighbors = [n for n in points if n["port"] not in uplinks]
        if online:
            neighbors = self.links(row.get("ports")) + (neighbors or [])
        return {
            "serial": serial,
            "name": name,
            "address": self.ip(row.get("connecting_from")),
            "online": online,
            "model": model,
            "release": release,
            "fortilink": self.text(link),
            "ports": ports,
            **self.power(row if online else {}),
            "neighbors": neighbors,
            "learned": learned,
            "vlans": None
            if self.tables.get("interfaces") is None
            else [
                {"id": self.vlans[n], "name": n[:64]}
                for n in sorted(self.vlans, key=lambda n: (self.vlans[n], n))
                if self.parents[n] == link
            ][:1000],
            **self.health(self.match("health", row) if online else {}),
        }

    @staticmethod
    def power(row):
        """What all ports deliver together, against the switch's PoE budget."""
        ports = row.get("ports")
        drawn = [
            p["port_power"]
            for p in (ports if isinstance(ports, list) else [])
            if isinstance(p, dict)
            and isinstance(p.get("port_power"), (int, float))
            and p["port_power"] >= 0
        ]
        budget = row.get("max_poe_budget")
        return poe_units([poe_unit("1", sum(drawn), budget)]) if drawn else {}

    def health(self, row):
        """CPU, memory and temperature. FortiSwitchOS reports them per performance group."""
        load = row.get("performance") if isinstance(row, dict) else None
        load = load if isinstance(load, dict) else {}

        def percent(*names):
            for name in names:
                value = load.get(name)
                if isinstance(value, dict):
                    value = value.get("value", value.get("used"))
                    if isinstance(value, dict):
                        value = value.get("value")
                if isinstance(value, str):
                    value = value.strip().removesuffix("%")
                    value = int(value) if value.isdecimal() else None
                value = self.whole(value, 0, 100)
                if value is not None:
                    return value
            return None

        return {
            "cpu": percent("cpu", "cpu_usage"),
            "memory": percent("memory", "mem", "memory_usage"),
        }

    def ports(self, rows, settings, stats):
        if not isinstance(rows, list):
            return None
        stats = stats if isinstance(stats, dict) else {}
        out: list = []
        seen = set()
        for row in rows[: self.PORTS]:
            name = self.text(row.get("interface")) if isinstance(row, dict) else None
            if not name or name in seen:
                continue
            seen.add(name)
            out.append(
                self.port(name, row, settings.get(name) or {}, stats.get(name) or {})
            )
        by_name = {p["port"]: p for p in out}
        for name, config in settings.items():
            # Trunks (link aggregates) exist only in the configuration.
            if config.get("type") != "trunk" or name in seen or len(out) >= 256:
                continue
            members = [
                by_name[m["member-name"]]
                for m in config.get("members") or []
                if isinstance(m, dict) and m.get("member-name") in by_name
            ]
            if not members or all(p["uplink"] for p in members):
                continue  # FortiLink builds its own trunks between switches.
            live = any(p["state"] == "connected" for p in members)
            out.append(
                self.port(name, {"status": "up" if live else "down"}, config, {})
            )
        return out

    def port(self, name, row, config, stats):
        speed_mbps = self.whole(row.get("speed"), 1, 400000)
        up = row.get("status") == "up"
        merged = {**row, **config}
        if not config.get("vlan"):
            merged["vlan"] = row.get("vlan")
        mode, native, tagged = forti_vlans(merged, self.vlans)
        listed = sorted(tagged) if 0 < len(tagged) <= 64 else None
        capable = row.get("poe_capable") is True
        enabled = str(row.get("poe_status") or "").startswith("enable")
        power = row.get("port_power")
        trunk = mode == "trunk" or (mode == "other" and (tagged or forti_uplink(row)))
        return {
            "port": name,
            "state": "disabled"
            if config.get("status") == "down"
            else "connected"
            if up
            else "notconnect",
            "speed": speed(speed_mbps * 10**6) if up and speed_mbps else None,
            "vlan": "trunk" if trunk else str(native) if native else None,
            "native_vlan": native if trunk else None,
            "tagged": listed if trunk else None,
            "description": self.text(config.get("description"), 240),
            "uplink": forti_uplink({**config, **row}),
            "aggregate": config.get("type") == "trunk",
            "rx_bytes": self.whole(stats.get("rx-bytes"), 0, 10**18),
            "tx_bytes": self.whole(stats.get("tx-bytes"), 0, 10**18),
            "poe": {
                "enabled": enabled,
                "state": "up"
                if isinstance(power, (int, float)) and power > 0
                else "down",
                "standard": None,
            }
            if capable
            else None,
        }

    def learned(self, ids, ports):
        """MAC addresses on this switch's ports, and the FortiAPs among them."""
        out: list = []
        points: list = []
        seen = set()
        for row in self.tables["macs"][: self.MACS]:
            address = wireless.mac(row.get("mac"))
            port_name = self.text(row.get("port_name"))
            vlan = row.get("vlan_id")
            vlan = int(vlan) if isinstance(vlan, str) and vlan.isdecimal() else vlan
            vlan = self.whole(vlan, 1, 4094)
            if (
                str(row.get("switch_id")) not in ids
                or not address
                or not vlan
                or port_name not in ports
                or (address, port_name, vlan) in seen
            ):
                continue
            seen.add((address, port_name, vlan))
            ip, host = self.hosts.get(address) or (None, None)
            out.append(
                {
                    "port": port_name,
                    "mac": address,
                    "vlan": vlan,
                    "ip": ip,
                    "name": host,
                }
            )
            if len(several := self.claimed.get(address, ())) > 1:
                out[-1]["ips"] = sorted(several)[:32]
            if address in self.ap_macs and not any(
                p["port"] == port_name and p["remote_name"] == self.ap_macs[address]
                for p in points
            ):
                points.append(
                    self.neighbor(
                        port_name, self.ap_macs[address], ip, "FortiAP", "access-point"
                    )
                )
        return out, points

    @staticmethod
    def neighbor(port_name, name, address, platform, kind, remote_port=None):
        return {
            "port": port_name,
            "remote_name": name,
            "remote_address": address,
            "remote_port": remote_port,
            "protocol": None,
            "platform": platform,
            "capabilities": [kind],
        }

    def links(self, rows):
        """FortiLink's own view of how the switches and the FortiGate are cabled."""
        out = []
        for row in rows or []:
            name = self.text(row.get("interface")) if isinstance(row, dict) else None
            if not name or row.get("status") != "up":
                continue
            peer = self.text(row.get("isl_peer_device_name"))
            if peer:
                out.append(
                    self.neighbor(
                        name,
                        self.names.get(peer, peer),
                        None,
                        "FortiSwitch",
                        "bridge",
                        self.text(row.get("isl_peer_port_name")),
                    )
                )
            elif row.get("fgt_peer_device_name") or row.get("fortilink_port") is True:
                out.append(
                    self.neighbor(
                        name,
                        self.hostname or self.text(row.get("fgt_peer_device_name")),
                        self.address,
                        "FortiGate",
                        "router",
                        self.text(row.get("fgt_peer_port_name")),
                    )
                )
        return out

    # ------------------------------------------------------------- FortiAP

    @staticmethod
    def band(radio):
        channel = radio.get("oper_chan")
        if "6G" in str(radio.get("radio_type") or "").upper():
            return "6 GHz"
        if type(channel) is not int or channel < 1:
            return None
        return "2.4 GHz" if channel <= 14 else "5 GHz"

    def controller(self, rows):
        """The FortiGate's wireless controller in the shape every controller uses."""
        points: list = []
        reports: dict = {}
        keys: dict = {}
        insight: dict = {"aps": [], "radios": []}
        for row in rows[: self.APS]:
            serial = self.text(row.get("serial") or row.get("wtp_id"), 35)
            if not serial or str(row.get("state") or "authorized") != "authorized":
                continue
            address = wireless.mac(row.get("board_mac"))
            if not address or address == "00:00:00:00:00:00":
                key = hashlib.sha256(serial.encode()).hexdigest()[:24]
            else:
                key = wireless.ap_id(address)
            if key in reports or any(p["id"] == key for p in points):
                continue
            joined = str(row.get("status") or "").lower() == "connected"
            name = self.text(row.get("name")) or serial
            points.append(
                {
                    "id": key,
                    "name": name,
                    "address": self.ip(row.get("local_ipv4_addr"))
                    or self.ip(row.get("connecting_from")),
                    "joined": joined,
                }
            )
            if not joined:
                continue
            for value in (row.get("wtp_id"), row.get("serial")):
                if value:
                    keys[str(value)] = key
            radios = [
                r
                for r in row.get("radio") or []
                if isinstance(r, dict)
                and self.whole(r.get("radio_id"), 0, 254) is not None
                and str(r.get("mode") or "").lower()
                not in ("not exist", "disabled", "")
            ]
            reports[key] = {
                "clients": None if self.tables.get("stations") is None else [],
                "radios": [
                    {
                        "slot": r["radio_id"],
                        "band": self.band(r),
                        "channel": self.whole(r.get("oper_chan"), 1, 233),
                        "utilization": self.whole(
                            r.get("channel_utilization_percent"), 0, 100
                        ),
                    }
                    for r in radios
                ],
                "ssids": None,
            }
            model, release = forti_version(row.get("os_version"))
            insight["aps"].append(
                {
                    "id": key,
                    "name": name,
                    "model": model,
                    "software": release,
                    "booted": self.whole(row.get("last_reboot_time_raw"), 1, 2**33),
                    "joined_at": self.whole(row.get("join_time_raw"), 1, 2**33),
                    "reboot": None,
                    "site_tag": None,
                    "rf_tag": None,
                    "policy_tag": self.text(row.get("ap_profile")),
                    "country": None,
                    "uplink_mbps": self.whole(
                        row.get("mesh_uplink_intf_speed"), 1, 400000
                    ),
                    "uplink_errors": None,
                }
            )
            insight["radios"] += [self.radio(key, r) for r in radios]
        total = self.stations(reports, keys)
        for report in reports.values():
            names = sorted({c["ssid"] for c in report["clients"] or [] if c["ssid"]})
            report["ssids"] = names[:64] or None
        vaps = self.tables.get("vaps")
        result: dict = {
            "status": "online",
            "model": "FortiGate wireless controller",
            "hostname": self.hostname,
            "joined_aps": sum(p["joined"] for p in points),
            "clients": total,
            "access_points": points,
            "_ap_reports": reports,
            "_rf": {
                **insight,
                "rogues": None,
                "rogue_counts": None,
                "counters": None,
                "failures": None,
                "wlans": None,
            },
        }
        if vaps is not None:
            result["_wlans"] = [
                {
                    "ssid": wireless.ssid(v.get("ssid")),
                    "profile": self.text(v.get("name")),
                    # Each SSID is a FortiGate interface, enabled or down.
                    "enabled": self.up.get(v.get("name")),
                    "site": None,
                }
                for v in vaps[:4096]
                if wireless.ssid(v.get("ssid"))
            ]
        if total is None:
            result.update(status="partial", reason="Unavailable: wireless clients")
        return result

    def radio(self, key, r):
        blank = dict.fromkeys(
            (
                "width",
                "power_level",
                "rx_util",
                "tx_util",
                "interference",
                "changes",
                "changed",
                "tx_frames",
                "retries",
                "failed",
                "scan",
            )
        )
        return {
            **blank,
            "ap": key,
            "slot": r["radio_id"],
            "band": self.band(r),
            "channel": self.whole(r.get("oper_chan"), 1, 233),
            "up": True,
            "enabled": True,
            "power_dbm": self.whole(r.get("oper_txpower"), 0, 60),
            "utilization": self.whole(r.get("channel_utilization_percent"), 0, 100),
            "stations": self.whole(r.get("client_count"), 0, 10000),
            "noise": self.whole(r.get("noise_floor"), -127, -1),
            "flags": [],
        }

    def stations(self, reports, keys):
        """Put each wireless client under its AP. The count, or None when unread."""
        rows = self.tables.get("stations")
        if rows is None:
            return None
        seen = set()
        for row in rows:
            address = wireless.mac(row.get("mac"))
            if not address or address in seen:
                continue
            seen.add(address)
            key = keys.get(str(row.get("wtp_id")))
            if key is None:
                continue
            known = self.hosts.get(address) or (None, None)
            signal = row.get("signal")
            reports[key]["clients"].append(
                {
                    "mac": address,
                    "ssid": wireless.ssid(row.get("ssid")),
                    "slot": self.whole(row.get("wtp_radio"), 0, 254),
                    "channel": self.whole(row.get("channel"), 1, 233),
                    "rssi": signal
                    if type(signal) is int and -127 <= signal <= -1
                    else None,
                    "hostname": self.text(row.get("hostname") or row.get("host"))
                    or known[1],
                    "ip": self.ip(row.get("ip")) or known[0],
                    "mobility": None,
                    "bytes_rx": self.whole(row.get("bytes_rx"), 0, 10**18),
                    "bytes_tx": self.whole(row.get("bytes_tx"), 0, 10**18),
                    **wireless.quality(
                        snr=wireless.whole(row.get("snr"), 1, 100),
                        retries_pct=wireless.whole(
                            row.get("tx_retry_percentage"), 0, 100
                        ),
                        rate_mbps=wireless.megabits(row.get("data_rate_bps"), 10**6),
                        since=self.whole(row.get("association_time"), 1, 2**33),
                    ),
                }
            )
        return len(seen)


# Who is connected to a firewall's client VPN (vpn_clients.py keeps them on the hub).
CLIENT_ROWS = 2000


def vpn_client(username=None, ip=None, **more):
    """One connected user in the shape remote_results.VpnClient expects."""
    row = dict.fromkeys(
        (
            "username",
            "ip",
            "public_ip",
            "computer",
            "os",
            "client",
            "group",
            "kind",
            "seconds",
            "in_bytes",
            "out_bytes",
        )
    )
    row.update(username=username, ip=ip, **more)
    return row


def client_address(value):
    """An address as text, or None for nothing, 0.0.0.0 and ::."""
    found = SnmpFirewall.address(value)
    return None if found in (None, "0.0.0.0", "::") else found


class PanosClients:
    """GlobalProtect users from the PAN-OS XML API, read-only.

    One fixed operational command, "show global-protect-gateway current-user", which
    lists the users of every gateway. SNMP only gives their number. The API key goes
    in the X-PAN-KEY header, never in the URL.
    """

    COMMAND = (
        "<show><global-protect-gateway><current-user/></global-protect-gateway></show>"
    )
    BODY_LIMIT = 8 * 1024 * 1024

    def __init__(self, transport=None):
        self.transport = transport

    async def collect(self, address, key, port, pin):
        """(clients, api status). Clients is None when they could not be read."""
        if not permitted(address):
            raise PermissionError()
        transport, verify = device_trust(self.transport, pin)
        host = address if port == 443 else f"{address}:{port}"
        try:
            async with recorded(
                httpx.AsyncClient(
                    base_url=f"https://{host}",
                    verify=verify,
                    headers={"X-PAN-KEY": key},
                    trust_env=False,
                    timeout=8,
                    transport=transport,
                )
            ) as client:
                reply = await client.post(
                    "/api/", data={"type": "op", "cmd": self.COMMAND}
                )
        except (httpx.RequestError, PinMismatch) as e:
            return None, await api_problem(e, address, port)
        if reply.status_code in (401, 403):
            return None, {"state": "denied", "fingerprint": None}
        if reply.status_code != 200 or len(reply.content) > self.BODY_LIMIT:
            return None, {"state": "unavailable", "fingerprint": None}
        try:
            answer = Xml.read(reply.content).one("response")
        except ValueError:
            answer = None
        result = answer.one("result") if answer else None
        if result is None:
            # PAN-OS answers some refusals with HTTP 200 and a message.
            return None, {"state": "unavailable", "fingerprint": None}
        rows = [self.row(e) for e in result.all("entry")]
        return [r for r in rows if r], {"state": "ok", "fingerprint": None}

    @staticmethod
    def row(entry):
        user = entry.get("username") or entry.get("primary-username")
        domain = entry.get("domain", limit=60)
        if user and domain and domain[0] not in "(<" and not re.search(r"[\\@]", user):
            user = f"{domain}\\{user}"
        ip = client_address(entry.get("virtual-ip")) or client_address(
            entry.get("virtual-ipv6")
        )
        if not user and not ip:
            return None
        began = entry.whole("login-time-utc", low=1, high=2**40)
        tunnel = (entry.get("tunnel-type") or "").upper()
        return vpn_client(
            user,
            ip,
            public_ip=client_address(entry.get("public-ip"))
            or client_address(entry.get("public-ipv6")),
            computer=entry.get("computer", limit=80),
            os=entry.get("client", limit=80),
            client=entry.get("app-version", limit=80),
            group=entry.get("gateway", limit=80),
            kind="GlobalProtect"
            + (f" ({'IPsec' if tunnel == 'IPSEC' else tunnel[:12]})" if tunnel else ""),
            seconds=uptime_seconds(max(0, int(time.time()) - began)) if began else None,
        )


class FortiSystem:
    """A FortiGate's own status, load and interfaces from the FortiOS REST API.

    Read when SNMP gives no answer. The token's profile needs Read on System and
    Network. monitor/system/status, web-ui/state, system/resource/usage and
    system/interface, and cmdb/system/interface, releases 6.2 to 7.6."""

    PORTS = 256
    GAP = 2  # seconds between the two readings of the byte counters

    def __init__(self, transport=None):
        self.transport = transport

    async def collect(self, address, token, port, pin):
        """(what was read, state). The first is None when nothing may be asked."""
        if not permitted(address):
            raise PermissionError()
        try:
            async with FortiApi(address, token, port, pin, self.transport) as api:
                # Alone and first: it shows whether the certificate and token are good.
                about = await self.ask(api, "monitor/system/status")
                state, usage, config, first = await asyncio.gather(
                    self.ask(api, "monitor/web-ui/state"),
                    self.ask(api, "monitor/system/resource/usage", scope="global"),
                    FortiFabric.optional(
                        api,
                        "cmdb/system/interface",
                        format="name|status|alias|description|type",
                    ),
                    self.counters(api),
                )
                began, last = time.monotonic(), None
                if first is not None:
                    await asyncio.sleep(self.GAP)
                    last = await self.counters(api)
                elapsed = max(time.monotonic() - began, 0.5)
                refused = api.denied
        except Denied:
            return None, {"state": "denied", "fingerprint": None}
        except (httpx.RequestError, PinMismatch) as e:
            return None, await api_problem(e, address, port)
        if about is None and first is None:
            state = "denied" if refused else "unavailable"
            return {}, {"state": state, "fingerprint": None}
        return {
            **self.identity(about, state),
            "health": self.load(usage),
            "ports": self.ports(config, first, last, elapsed),
        }, {"state": "ok", "fingerprint": None}

    @staticmethod
    async def ask(api, path, **params):
        try:
            replies = await api.replies(path, **params)
        except httpx.ReadTimeout:
            return None
        return next(
            (r for r in replies or [] if isinstance(r.get("results"), dict)), None
        )

    @staticmethod
    async def counters(api):
        """{interface: row} of every VDOM, or None."""
        try:
            replies = await api.replies(
                "monitor/system/interface",
                include_vlan="true",
                include_aggregate="true",
            )
        except httpx.ReadTimeout:
            return None
        parts = [
            r["results"] for r in replies or [] if isinstance(r.get("results"), dict)
        ]
        return (
            {
                str(name): row
                for part in parts
                for name, row in part.items()
                if isinstance(row, dict)
            }
            if parts
            else None
        )

    @staticmethod
    def identity(about, state):
        text, whole = FortiFabric.text, FortiFabric.whole
        about = about or {}
        found = about.get("results") or {}
        model = " ".join(
            filter(
                None, (text(found.get("model_name")), text(found.get("model_number")))
            )
        )
        release = re.match(r"v?(\d+\.\d+(?:\.\d+)?)", str(about.get("version") or ""))
        # Milliseconds, both by the firewall's own clock.
        web = (state or {}).get("results") or {}
        clock, booted = (
            whole(web.get(k), 1, 10**14)
            for k in ("snapshot_utc_time", "utc_last_reboot")
        )
        return {
            "hostname": text(found.get("hostname")),
            "model": model[:80] or None,
            "serial": text(about.get("serial"), 40),
            "release": release.group(1) if release else None,
            "uptime_seconds": uptime_seconds((clock - booted) // 1000)
            if clock and booted and clock >= booted
            else None,
        }

    @staticmethod
    def load(usage):
        found = (usage or {}).get("results") or {}

        def current(key, high):
            rows = found.get(key)
            row = rows[0] if isinstance(rows, list) and rows else None
            value = row.get("current") if isinstance(row, dict) else None
            return FortiFabric.whole(value, 0, high)

        return {
            "cpu": current("cpu", 100),
            "memory": current("mem", 100),
            "disk": current("disk", 100),
            "sessions": current("session", 10**9),
            "session_rate": current("setuprate", 10**9),
            "tunnels": None,
            "ha": None,
        }

    def ports(self, config, first, last, elapsed):
        """Interfaces by the names SNMP gives them. One without a link state is left out:
        guessing it down would raise an alarm."""
        if first is None:
            return None
        text, whole = FortiFabric.text, FortiFabric.whole
        settings = {str(r.get("name")): r for r in config or []}

        def bps(name, key):
            a = whole(first[name].get(key), 0, 2**64)
            b = whole(((last or {}).get(name) or {}).get(key), 0, 2**64)
            if a is None or b is None or b < a:
                return None
            return min(int((b - a) * 8 / elapsed), 10**13)

        out, seen = [], set()
        for key, row in first.items():
            name = text(row.get("name") or key)
            if not name or name in seen or not isinstance(row.get("link"), bool):
                continue
            seen.add(name)
            chosen = settings.get(name) or {}
            address, mask = FortiFabric.ip(row.get("ip")), whole(row.get("mask"), 0, 32)
            out.append(
                {
                    "port": name,
                    "state": "disabled"
                    if chosen.get("status") == "down"
                    else "connected"
                    if row["link"]
                    else "notconnect",
                    "speed": whole(row.get("speed"), 1, 10**6) if row["link"] else None,
                    "vlan": None,
                    "description": text(row.get("alias") or chosen.get("alias"), 120),
                    "rx_bps": bps(key, "rx_bytes"),
                    "tx_bps": bps(key, "tx_bytes"),
                    "address": f"{address}/{mask}" if address and mask else None,
                }
            )
            if len(out) >= self.PORTS:
                break
        return out


class SnmpSteps:
    """A connection test of a device read over SNMP, one step at a time.

    Every step says "ok", "warn", "fail" or "skip" and why, so an administrator sees
    where it stops: the address, SNMP, the sign-in, the HTTPS API, its token and what
    the token may read. Read-only, and it asks nothing a poll does not ask."""

    PORTS = (22, 80, 443)
    REACH = 2  # seconds
    API = 10
    NAMES: ClassVar[dict] = {"fortigate": "REST API token", "panos": "API key"}

    def __init__(self, platform, transport=None, opener=None):
        self.platform = platform
        self.transport = transport
        self.opener = opener or Query.open
        self.fingerprint = None

    async def collect(self, address, username, password):
        if not permitted(address):
            raise PermissionError(address)
        (snmp, about), api, open_ports = await asyncio.gather(
            self.snmp(address, username, password),
            self.api(address, username, password),
            self.reach(address, api_login(username, password)[1]),
        )
        answered = snmp[0]["state"] == "ok"
        steps = [self.path(address, open_ports, answered), *snmp, *api]
        failed = [s for s in steps if s["state"] == "fail"]
        signed_in = snmp[-1]["state"] in ("ok", "warn")
        over_api = self.platform == "fortigate" and any(
            s["step"] == "token" and s["state"] in ("ok", "warn") for s in api
        )
        result = {
            **dict.fromkeys(("hostname", "model", "serial", "release")),
            **about,
            "status": "error"
            if not signed_in and not over_api
            else "partial"
            if failed
            else "online",
            "steps": steps,
        }
        if failed:
            result["reason"] = failed[0]["detail"]
        if self.fingerprint:
            result["fingerprint"] = self.fingerprint
        return result

    @staticmethod
    def step(name, state, detail):
        return {"step": name, "state": state, "detail": detail[:500]}

    async def reach(self, address, api_port):
        """The TCP ports that answered (a refusal is an answer), or None: no route."""

        async def knock(port):
            try:
                _, writer = await asyncio.wait_for(
                    asyncio.open_connection(address, port), self.REACH
                )
            except ConnectionRefusedError:
                return port
            except TimeoutError:
                return None
            except OSError as problem:
                return (
                    "no route"
                    if problem.errno in (errno.EHOSTUNREACH, errno.ENETUNREACH)
                    else None
                )
            writer.close()
            return port

        found = await asyncio.gather(
            *(knock(p) for p in sorted({*self.PORTS, api_port}))
        )
        ports = [p for p in found if isinstance(p, int)]
        return None if not ports and "no route" in found else ports

    def path(self, address, ports, answered):
        if answered or ports:
            how = "SNMP" if answered else "TCP " + ", ".join(map(str, ports))
            return self.step("reach", "ok", f"{address} answers ({how}).")
        if ports is None:
            return self.step(
                "reach",
                "fail",
                f"There is no path to {address}. Check the address, that the device is "
                "on, and the network, VLAN and gateway between them.",
            )
        return self.step(
            "reach",
            "warn",
            f"{address} did not answer on any port tried. It may be off, at another "
            "address, or closed to this computer.",
        )

    async def snmp(self, address, username, password):
        """([SNMP step, sign-in step], what the device says it is)."""

        def outcome(snmp, detail, sign, why):
            return [self.step("snmp", snmp, detail), self.step("signin", sign, why)], {}

        waits = "Not tried: SNMP has to answer first."
        try:
            port, login = snmp_login(username, password)
        except (ValueError, KeyError):
            return outcome(
                "skip",
                "Not tried.",
                "fail",
                "The SNMP settings are not complete. Save them again under Edit.",
            )
        try:
            session = await self.opener(address, port, **login)
        except OSError:
            return outcome(
                "fail", "No SNMP request could be sent to this address.", "skip", waits
            )
        session.timeout = 2
        system = SnmpFirewall.SYSTEM
        try:
            found = await session.get(system + n for n in ("1.0", "2.0", "5.0"))
            model = await session.get([SnmpFirewall.MODEL]) if found else {}
        except (QueryError, _st.Refused, IndexError, ValueError) as problem:
            detail = (
                str(problem)
                if isinstance(problem, QueryError)
                else "The device's SNMP answer is malformed"
            )
            if getattr(session, "heard", False):
                return outcome(
                    "ok", f"SNMP answers on UDP {port}.", "fail", detail + "."
                )
            if isinstance(problem, SilentError):
                detail = (
                    f"No answer on UDP {port}. SNMP must be on, the interface must "
                    "allow it, and the device must accept requests from the address "
                    "this test ran from."
                )
                if "community" in login:
                    detail += " A wrong community also gives no answer."
                if self.platform == "fortigate":
                    detail += (
                        " If every FortiGate administrator has trusted hosts, one of "
                        "them must include that address."
                    )
            else:
                detail = f"{detail} (UDP {port})."
            return outcome("fail", detail, "skip", waits)
        finally:
            session.close()
        answers = f"SNMP answers on UDP {port}."
        if not found:
            return outcome(
                "ok",
                answers,
                "fail",
                "The device accepts the sign-in but lets it read nothing. Give the "
                "user or community a view of the whole tree.",
            )
        text = SnmpFirewall.text
        described = text(found.get(system + "1.0"), 80)
        about = {
            "hostname": text(found.get(system + "5.0")),
            "model": text(model.get(SnmpFirewall.MODEL), 80) or described,
        }
        named = SnmpFirewall().vendor(found.get(system + "2.0"))
        chosen = self.EXPECTED.get(self.platform)
        state, detail = "ok", "The device accepts the sign-in."
        if named and chosen and named != chosen:
            state = "warn"
            detail += (
                " It does not identify itself as the platform chosen in Stratum. Check "
                "the address, or add it as the right platform."
            )
        return [
            self.step("snmp", "ok", answers),
            self.step("signin", state, detail),
        ], about

    # What sysObjectID says (SnmpFirewall.VENDORS), for platforms with one answer.
    EXPECTED: ClassVar[dict] = {
        "fortigate": "fortinet",
        "asa": "cisco",
        "ftd": "cisco",
        "panos": "paloalto",
        "watchguard": "watchguard",
        "sonicwall": "sonicwall",
        "sophos": "sophos",
        "checkpoint": "checkpoint",
        "srx": "juniper",
        "mikrotik": "mikrotik",
    }

    async def api(self, address, username, password):
        """The steps of the optional HTTPS API: API, token and what it may read."""
        name = self.NAMES.get(self.platform)
        if not name:
            return []
        token, port, pin = api_login(username, password)
        if not token:
            gives = (
                "FortiAPs and FortiSwitches"
                if self.platform == "fortigate"
                else "GlobalProtect users"
            )
            return [
                self.step(
                    "api", "skip", f"No {name} is stored. {gives} need one (Edit)."
                )
            ]
        read = self.fortinet if self.platform == "fortigate" else self.paloalto
        try:
            return await asyncio.wait_for(read(address, token, port, pin), self.API)
        except (TimeoutError, httpx.HTTPError):
            return self.no_api({"state": "unreachable"}, port)

    def no_api(self, problem, port):
        name = self.NAMES[self.platform]
        self.fingerprint = problem.get("fingerprint")
        detail = {
            "untrusted": f"HTTPS answers on TCP {port}, but its certificate is not "
            f"trusted yet, so the {name} was not sent. Trust it on the device page.",
            "changed": f"The certificate on TCP {port} is not the one that was "
            f"trusted, so the {name} was not sent. Compare it on the device page.",
        }.get(
            problem["state"],
            f"No HTTPS answer on TCP {port}. The interface must allow HTTPS from the "
            "address this test ran from, on this port.",
        )
        return [
            self.step("api", "fail", detail),
            self.step("token", "skip", "Not tried: the HTTPS API has to answer first."),
        ]

    async def fortinet(self, address, token, port, pin):
        up = self.step("api", "ok", f"HTTPS answers on TCP {port}.")
        try:
            async with FortiApi(address, token, port, pin, self.transport, 5) as api:
                about = await api.replies("monitor/system/status")
                refused, api.denied = api.denied, False
                points, no_points = await self.count(api, "monitor/wifi/managed_ap")
                switches, no_switches = await self.count(
                    api, "monitor/switch-controller/managed-switch/status"
                )
        except Denied:
            return [
                up,
                self.step(
                    "token",
                    "fail",
                    "The FortiGate refuses the REST API token. It is wrong or expired, "
                    "or the trusted hosts of its REST API administrator do not include "
                    "the address this test ran from.",
                ),
            ]
        except (httpx.RequestError, PinMismatch) as problem:
            return self.no_api(await api_problem(problem, address, port), port)
        if about is None and points is None and switches is None and not refused:
            return [
                up,
                self.step(
                    "token",
                    "fail",
                    "This HTTPS port does not answer like a FortiGate's REST API. "
                    "Check the port.",
                ),
            ]
        steps = [
            up,
            self.step(
                "token",
                "warn",
                "The token is accepted, but its profile has no Read on System.",
            )
            if refused
            else self.step("token", "ok", "The FortiGate accepts the token."),
        ]
        if no_points or no_switches:
            missing = " and ".join(
                label
                for label, no in (
                    ("FortiAPs", no_points),
                    ("FortiSwitches", no_switches),
                )
                if no
            )
            detail = (
                f"The token may not list {missing}. Its profile needs Read on WiFi & "
                "Switch."
            )
            return [*steps, self.step("members", "warn", detail)]
        found = [
            f"{n} {label}{'' if n == 1 else 's' if label == 'FortiAP' else 'es'}"
            for n, label in ((points, "FortiAP"), (switches, "FortiSwitch"))
            if n is not None
        ]
        detail = (
            "Found " + " and ".join(found) + "."
            if found
            else "This FortiGate lists no FortiAPs or FortiSwitches."
        )
        return [*steps, self.step("members", "ok" if found else "warn", detail)]

    @staticmethod
    async def count(api, path):
        """(how many, whether the token was refused)."""
        api.denied = False
        try:
            rows = await api.rows(path)
        except httpx.ReadTimeout:
            return None, False
        return None if rows is None else len(rows), api.denied

    async def paloalto(self, address, key, port, pin):
        users, problem = await PanosClients(self.transport).collect(
            address, key, port, pin
        )
        up = self.step("api", "ok", f"HTTPS answers on TCP {port}.")
        if users is not None:
            detail = f"The key is accepted. GlobalProtect users now: {len(users)}."
            return [up, self.step("token", "ok", detail)]
        if problem["state"] == "denied":
            detail = (
                "The firewall refuses the API key. It is wrong or expired, or its "
                "administrator's role does not allow Operational Requests in the XML API."
            )
        elif problem["state"] == "unavailable":
            detail = (
                "The firewall answers but does not list GlobalProtect users for this "
                "key. Check the HTTPS port and that GlobalProtect is set up."
            )
        else:
            return self.no_api(problem, port)
        return [up, self.step("token", "fail", detail)]


class SilentSnmp:
    """Stands in for the SNMP session of a firewall read over REST: every table is empty."""

    async def get(self, _oids):
        return {}

    async def walk(self, _prefix, _limit=0):
        return {}


class FortiClients:
    """SSL VPN users and dial-up IPsec users from the FortiOS REST API, read-only.

    The token's profile needs Read on VPN. FortiOS 7.6 dropped SSL VPN tunnel mode on
    most models, so there the dial-up IPsec tunnels (FortiClient) are what is left.
    """

    def __init__(self, transport=None):
        self.transport = transport

    async def collect(self, address, token, port, pin):
        """(clients, state). Clients is None when neither list could be read."""
        if not permitted(address):
            raise PermissionError()
        try:
            async with FortiApi(address, token, port, pin, self.transport) as api:
                ssl_rows = await api.rows("monitor/vpn/ssl")
                ipsec = await api.rows("monitor/vpn/ipsec")
        except Denied:
            return None, "denied"
        except (httpx.RequestError, PinMismatch) as e:
            return None, (await api_problem(e, address, port))["state"]
        if ssl_rows is None and ipsec is None:
            return None, "denied" if api.denied else "unavailable"
        found = [c for r in ssl_rows or [] for c in self.ssl(r)]
        found += [c for c in map(self.dialup, ipsec or []) if c]
        return found, "ok"

    text = staticmethod(lambda v, n=80: FortiFabric.text(v, n))
    whole = staticmethod(lambda v: FortiFabric.whole(v, 0, 2**62))

    def ssl(self, row):
        user = self.text(row.get("user_name"), 128)
        began = self.whole(row.get("last_login_timestamp"))
        base = {
            "public_ip": client_address(row.get("remote_host")),
            "seconds": uptime_seconds(max(0, int(time.time()) - began))
            if began
            else None,
        }
        tunnels = [
            s
            for s in row.get("subsessions") or []
            if isinstance(s, dict) and client_address(s.get("aip"))
        ]
        if not tunnels:
            return (
                [vpn_client(user, None, kind="SSL VPN (web)", **base)] if user else []
            )
        return [
            vpn_client(
                user,
                client_address(s.get("aip")),
                kind="SSL VPN",
                in_bytes=self.whole(s.get("in_bytes")),
                out_bytes=self.whole(s.get("out_bytes")),
                **base,
            )
            for s in tunnels
        ]

    def dialup(self, row):
        """A dial-up tunnel of a person, or None for a site-to-site one."""
        if row.get("type") != "dialup":
            return None
        user = next(
            (
                self.text(row[k], 128)
                for k in ("username", "xauth_user", "user", "eap_user")
                if isinstance(row.get(k), str) and row[k] not in ("", "N/A")
            ),
            None,
        )
        ip = None
        for proxy in row.get("proxyid") or []:
            for target in (isinstance(proxy, dict) and proxy.get("proxy_dst")) or []:
                net = str(target.get("subnet") if isinstance(target, dict) else "")
                address, _, mask = net.partition("/")
                if "-" in address:  # "10.9.0.5-10.9.0.5"
                    first, last = address.split("-", 1)
                    address, mask = first, "32" if first == last else ""
                if mask in ("32", "255.255.255.255", "128"):
                    ip = ip or client_address(address)
        if not user and not ip:
            return None  # A branch that dials in with whole networks behind it.
        return vpn_client(
            user,
            ip,
            public_ip=client_address(row.get("rgwy")),
            group=self.text(row.get("parent") or row.get("name")),
            kind="IPsec",
            seconds=uptime_seconds(self.whole(row.get("creation_time"))),
            in_bytes=self.whole(row.get("incoming_bytes")),
            out_bytes=self.whole(row.get("outgoing_bytes")),
        )


# The firewall policies of a FortiGate (firewall_rules.py looks for the ones to clean up).
# Read beside a poll every RULES_EVERY seconds: the rule set changes rarely, and the
# counters add up by themselves.
RULES_EVERY = 1800
RULES_TIMEOUT = 15
RULE_ROWS = 5000
RULE_OBJECTS = 20000
RULE_MEMBERS = 1000
_rules_read: dict = {}


def rules_due(address):
    """Whether to read the policies with this poll. Never in a real device test: its
    capture must not hold somebody's rule set."""
    if RECORDER.get() is not None:
        return False
    t = time.monotonic()
    last = _rules_read.get(here(address))
    if last is not None and t - last < RULES_EVERY - 30:
        return False
    if len(_rules_read) > 20000:
        _rules_read.clear()
    _rules_read[here(address)] = t
    return True


class FortiRules:
    """Firewall policies, their usage counters and the objects they name, read-only.

    GET only. The token's profile needs Read on Firewall (Policy, Address, Service).
    Reads and never judges: names stay names, and an object Stratum cannot express as
    addresses or ports is reported as "other", so the hub never guesses what it holds.

    References (checked 2026-12-24): FortiOS cmdb firewall/policy, address, address6,
    addrgrp, addrgrp6, vip, vip6, vipgrp, vipgrp6 and firewall.service/custom and group,
    system/interface, zone and sdwan; monitor firewall/policy (hit_count, last_used,
    first_used, bytes, active_sessions), releases 6.4 to 7.6.
    """

    TABLES: ClassVar[dict] = {
        "stats": "monitor/firewall/policy",
        "address": "cmdb/firewall/address",
        "address6": "cmdb/firewall/address6",
        "addrgrp": "cmdb/firewall/addrgrp",
        "addrgrp6": "cmdb/firewall/addrgrp6",
        "vip": "cmdb/firewall/vip",
        "vip6": "cmdb/firewall/vip6",
        "vipgrp": "cmdb/firewall/vipgrp",
        "vipgrp6": "cmdb/firewall/vipgrp6",
        "service": "cmdb/firewall.service/custom",
        "servicegrp": "cmdb/firewall.service/group",
        "interface": "cmdb/system/interface",
        "zone": "cmdb/system/zone",
        "sdwan_zone": "cmdb/system/sdwan/zone",
        "sdwan_member": "cmdb/system/sdwan/members",
        "policy_mode": "cmdb/firewall/security-policy",
    }
    # Settings that narrow what a policy matches, beyond addresses, ports and users.
    # Absent, empty, "disable" and these defaults mean that the setting is not used.
    EXTRAS = (
        "app-category",
        "app-group",
        "application",
        "devices",
        "dscp-match",
        "dscp-negate",
        "dscp-value",
        "geoip-match",
        "match-vip-only",
        "nat46",
        "nat64",
        "policy-expiry",
        "policy-expiry-date",
        "policy-expiry-date-utc",
        "reputation-direction",
        "reputation-direction6",
        "reputation-minimum",
        "reputation-minimum6",
        "rsso",
        "rtp-nat",
        "scim",
        "sgt",
        "sgt-check",
        "src-vendor-mac",
        "tos",
        "tos-mask",
        "tos-negate",
        "url-category",
        "vlan-filter",
        "ztna-device-ownership",
        "ztna-ems-tag",
        "ztna-ems-tag-negate",
        "ztna-ems-tag-secondary",
        "ztna-ems-tag6",
        "ztna-geo-tag",
        "ztna-status",
    )
    # Defaults of the settings above, and settings that say nothing without another one.
    IDLE: ClassVar[dict] = {
        "geoip-match": ("physical-location",),
        "reputation-direction": ("destination",),
        "reputation-direction6": ("destination",),
        "tos": ("0x00",),
        "tos-mask": ("0x00",),
        "dscp-value": ("000000",),
    }
    LEANS: ClassVar[dict] = {
        "policy-expiry-date": "policy-expiry",
        "policy-expiry-date-utc": "policy-expiry",
        "dscp-negate": "dscp-match",
        "dscp-value": "dscp-match",
        "geoip-match": None,
        "reputation-direction": "reputation-minimum",
        "reputation-direction6": "reputation-minimum6",
    }
    WHO = ("groups", "users", "fsso-groups", "scim-users", "scim-groups")
    ISDB = ("name", "id", "group", "custom", "custom-group", "fortiguard")

    def __init__(self, transport=None):
        self.transport = transport

    text = staticmethod(lambda v, n=128: FortiFabric.text(v, n))
    whole = staticmethod(lambda v, low=0, high=2**62: FortiFabric.whole(v, low, high))

    async def collect(self, address, token, port, pin):
        """What the hub gets as "_rules". Rules is None when they could not be read."""
        if not permitted(address):
            raise PermissionError()
        try:
            async with FortiApi(address, token, port, pin, self.transport) as api:
                policies = await api.rows("cmdb/firewall/policy")
                if policies is None:
                    return self.nothing("denied" if api.denied else "unavailable")
                found = await asyncio.gather(
                    *(FortiFabric.optional(api, p) for p in self.TABLES.values())
                )
        except Denied:
            return self.nothing("denied")
        except (httpx.RequestError, PinMismatch) as e:
            return self.nothing((await api_problem(e, address, port))["state"])
        self.tables = dict(zip(self.TABLES, found, strict=True))
        stats = {
            (self.vdom(r), self.whole(r.get("policyid"))): r
            for r in self.tables["stats"] or []
        }
        rules = [self.rule(r, stats) for r in policies[:RULE_ROWS]]
        rules = [r for r in rules if r]
        objects, services = self.objects(rules), self.services(rules)
        return {
            "state": "ok",
            "counted": self.tables["stats"] is not None,
            "complete": len(policies) <= RULE_ROWS,
            "rules": rules,
            "objects": objects,
            "services": services,
            "wan": self.wan(),
            "zones": self.zones(),
            "policy_mode": sorted(
                {self.vdom(r) for r in self.tables["policy_mode"] or []}
            )[:500],
        }

    @staticmethod
    def nothing(state):
        return {
            "state": state,
            "counted": False,
            "complete": False,
            "rules": None,
            "objects": [],
            "services": [],
            "wan": [],
            "zones": None,
            "policy_mode": [],
        }

    def vdom(self, row):
        return self.text(row.get("_vdom"), 64) or "root"

    def names(self, value):
        """The names in a table of references such as [{"name": "all"}]."""
        out = []
        for item in value if isinstance(value, list) else []:
            if isinstance(item, dict):
                item = next(
                    (
                        item[k]
                        for k in ("name", "interface-name", "id", "vendor-mac-id")
                        if item.get(k) not in (None, "")
                    ),
                    None,
                )
            name = self.text(item)
            if name and name not in out:
                out.append(name)
        return out

    def isdb(self, row, prefix):
        """The internet services a policy names in place of addresses."""
        out = []
        if row.get(prefix) == "enable":
            for key in self.ISDB:
                out += [f"{key}:{n}"[:140] for n in self.names(row.get(f"{prefix}-{key}"))]  # fmt: skip
            out = out or ["unknown"]
        return out

    def extras(self, row):
        """The other settings that narrow a policy, as short text for comparing."""
        out = {}
        for key in self.EXTRAS:
            value = row.get(key)
            if isinstance(value, list):
                value = " ".join(sorted(self.names(value)))
            if value in (None, "", 0, "0", "disable", False) or value in self.IDLE.get(
                key, ()
            ):
                continue
            if self.LEANS.get(key) and row.get(self.LEANS[key]) in (
                None,
                "",
                0,
                "disable",
            ):
                continue
            out[key] = str(value)[:500]
        return out

    def rule(self, row, stats):
        number = self.whole(row.get("policyid"), 1, 2**32)
        if number is None:
            return None
        vdom = self.vdom(row)
        action = str(row.get("action") or "deny")
        lists = {
            "srcintf": self.names(row.get("srcintf")),
            "dstintf": self.names(row.get("dstintf")),
            "src": self.names(row.get("srcaddr")),
            "dst": self.names(row.get("dstaddr")),
            "src6": self.names(row.get("srcaddr6")),
            "dst6": self.names(row.get("dstaddr6")),
            "service": self.names(row.get("service")),
            "who": [
                f"{key}:{n}"[:140] for key in self.WHO for n in self.names(row.get(key))
            ],
            "isdb_src": self.isdb(row, "internet-service-src"),
            "isdb_dst": self.isdb(row, "internet-service")
            + [
                f"dynamic:{n}"[:140]
                for n in self.names(row.get("network-service-dynamic"))
            ],
            "isdb_src6": self.isdb(row, "internet-service6-src"),
            "isdb_dst6": self.isdb(row, "internet-service6"),
        }
        lists["isdb_src"] += [
            f"dynamic:{n}"[:140]
            for n in self.names(row.get("network-service-src-dynamic"))
        ]
        used = stats.get((vdom, number))
        return {
            "vdom": vdom,
            "id": number,
            "uuid": self.text(row.get("uuid"), 40),
            "name": self.text(row.get("name")),
            "comment": self.text(row.get("comments"), 255),
            "enabled": row.get("status") != "disable",
            "action": action if action in ("accept", "deny") else "other",
            "schedule": self.text(row.get("schedule")),
            **{k: v[:RULE_MEMBERS] for k, v in lists.items()},
            # Lists cut here must not be compared.
            "whole": all(len(v) <= RULE_MEMBERS for v in lists.values()),
            "negated": [
                name
                for key, name in (
                    ("srcaddr-negate", "src"),
                    ("dstaddr-negate", "dst"),
                    ("srcaddr6-negate", "src6"),
                    ("dstaddr6-negate", "dst6"),
                    ("service-negate", "service"),
                    ("internet-service-src-negate", "isdb_src"),
                    ("internet-service-negate", "isdb_dst"),
                    ("internet-service6-src-negate", "isdb_src6"),
                    ("internet-service6-negate", "isdb_dst6"),
                )
                if row.get(key) == "enable"
            ],
            "extras": self.extras(row),
            "log": self.text(row.get("logtraffic"), 20),
            "hits": self.whole((used or {}).get("hit_count")),
            "bytes": self.whole((used or {}).get("bytes")),
            "sessions": self.whole((used or {}).get("active_sessions")),
            "first_used": self.whole((used or {}).get("first_used"), 1, 2**40),
            "last_used": self.whole((used or {}).get("last_used"), 1, 2**40),
        }

    # ---- the objects the policies name, groups included

    def reach(self, rules, keys, tables):
        """(vdom, name) -> (table, row) of every object the rules lead to."""
        known: dict = {}
        for table in tables:
            for row in self.tables[table] or []:
                name = self.text(row.get("name"))
                if name:
                    known.setdefault((self.vdom(row), name), (table, row))
        todo = [(r["vdom"], n) for r in rules for k in keys for n in r[k]]
        out: dict = {}
        while todo and len(out) < RULE_OBJECTS:
            at = todo.pop()
            if at in out or at not in known:
                continue
            out[at] = known[at]
            table, row = known[at]
            if "grp" in table:
                todo += [(at[0], n) for n in self.names(row.get("member"))]
        return out

    def objects(self, rules):
        out = []
        for family, suffix in ((4, ""), (6, "6")):
            found = self.reach(
                rules,
                ("src" + suffix, "dst" + suffix),
                [t + suffix for t in ("address", "addrgrp", "vip", "vipgrp")],
            )
            for (vdom, name), (table, row) in found.items():
                item = {
                    "vdom": vdom,
                    "family": family,
                    "name": name,
                    "kind": "other",
                    "type": self.text(row.get("type"), 40),
                    "first": None,
                    "last": None,
                    "members": [],
                    "ports": None,
                }
                if "grp" in table:
                    members = self.names(row.get("member"))
                    # A group with exclusions, or a very long one, is only its name.
                    if row.get("exclude") != "enable" and len(members) <= RULE_MEMBERS:
                        item.update(kind="group", members=members)
                elif table.startswith("vip"):
                    item.update(kind="vip", ports=self.forwarded(row))
                    if row.get("src-filter"):
                        item["type"] = "filtered"
                else:
                    span = self.span(row, family)
                    if span:
                        item.update(kind="range", first=span[0], last=span[1])
                out.append(item)
        return out[:RULE_OBJECTS]

    @staticmethod
    def span(row, family):
        """First and last address of a subnet or range object."""
        kind = row.get("type") or ("ipmask" if family == 4 else "ipprefix")
        try:
            if kind in ("ipmask", "ipprefix"):
                value = row.get("subnet") if family == 4 else row.get("ip6")
                net = ipaddress.ip_network(
                    "/".join(str(value or "").split()), strict=False
                )
                pair = net[0], net[-1]
            elif kind == "iprange":
                pair = (
                    ipaddress.ip_address(str(row.get("start-ip"))),
                    ipaddress.ip_address(str(row.get("end-ip"))),
                )
            else:
                return None
        except ValueError:
            return None
        if {p.version for p in pair} != {family} or int(pair[0]) > int(pair[1]):
            return None
        return str(pair[0]), str(pair[1])

    def forwarded(self, row):
        """The inside ports of a virtual IP as "tcp:443-443", or None for every port."""
        balanced = str(row.get("type") or "").endswith("load-balance")
        if row.get("portforward") != "enable" and not balanced:
            return None
        kind = str(row.get("protocol") or "tcp")
        if kind not in ("tcp", "udp", "sctp"):
            return "other"
        value = str(row.get("mappedport") or row.get("extport") or "")
        spans = self.ports(value)
        if not spans or len(spans) != 1 or spans[0] == [0, 0]:
            return "other"
        return f"{kind}:{spans[0][0]}-{spans[0][1]}"

    @staticmethod
    def ports(value):
        """ "80 443 8000-8010" as spans, or None when a source port narrows them."""
        out = []
        for part in str(value or "").split():
            wanted, _, source = part.partition(":")
            if source and source not in ("0-65535", "1-65535"):
                return None
            low, _, high = wanted.partition("-")
            if not low.isdecimal() or (high and not high.isdecimal()):
                return None
            first, last = int(low), int(high or low)
            if not 0 <= first <= last <= 65535:
                return None
            out.append([first, last])
        return out

    def services(self, rules):
        out = []
        found = self.reach(rules, ("service",), ("service", "servicegrp"))
        for (vdom, name), (table, row) in found.items():
            item = {
                "vdom": vdom,
                "name": name,
                "kind": "other",
                "members": [],
                "spans": [],
            }
            if table == "servicegrp":
                members = self.names(row.get("member"))
                if len(members) <= RULE_MEMBERS:
                    item.update(kind="group", members=members)
            else:
                spans = self.spans(row)
                if spans and len(spans) <= RULE_MEMBERS:
                    item.update(kind="ports", spans=spans)
            out.append(item)
        return out[:RULE_OBJECTS]

    def spans(self, row):
        """A service as [protocol, first, last] rows, or None when it is not that simple.

        ICMP rows count type times 256 plus code; "ip" rows are protocol numbers."""
        kind = str(row.get("protocol") or "TCP/UDP/SCTP").upper()
        if (
            row.get("fqdn")
            or str(row.get("iprange") or "0.0.0.0") != "0.0.0.0"
            or row.get("proxy") == "enable"
            or row.get("app-service-type") not in (None, "", "disable")
        ):
            return None
        if kind.startswith("TCP/UDP"):
            out = []
            for name in ("tcp", "udp", "sctp"):
                spans = self.ports(row.get(f"{name}-portrange"))
                if spans is None:
                    return None
                out += [[name, *s] for s in spans]
            return None if row.get("udplite-portrange") else out
        if kind in ("ICMP", "ICMP6"):
            sort, code = row.get("icmptype"), row.get("icmpcode")
            if sort in (None, ""):
                return [[kind.lower(), 0, 65535]]
            sort = self.whole(int(sort) if str(sort).isdecimal() else None, 0, 255)
            if sort is None:
                return None
            if code in (None, ""):
                return [[kind.lower(), sort * 256, sort * 256 + 255]]
            code = self.whole(int(code) if str(code).isdecimal() else None, 0, 255)
            if code is None:
                return None
            return [[kind.lower(), sort * 256 + code, sort * 256 + code]]
        if kind == "IP":
            number = row.get("protocol-number")
            number = self.whole(
                int(number) if str(number).isdecimal() else None, 0, 255
            )
            if number is None:
                return None
            return [["ip", 0, 255]] if number == 0 else [["ip", number, number]]
        return None

    def wan(self):
        """The interfaces and zones that lead to the internet, as [vdom, name] rows."""
        out = set()
        for row in self.tables["interface"] or []:
            if row.get("role") == "wan":
                out.add((self.vdom(row), self.text(row.get("name"), 64)))
        for row in self.tables["sdwan_zone"] or []:
            out.add((self.vdom(row), self.text(row.get("name"), 64)))
        for row in self.tables["sdwan_member"] or []:
            out.add((self.vdom(row), self.text(row.get("interface"), 64)))
        for row in self.tables["zone"] or []:
            vdom = self.vdom(row)
            if any((vdom, n) in out for n in self.names(row.get("interface"))):
                out.add((vdom, self.text(row.get("name"), 64)))
        return sorted([v, n] for v, n in out if n)[:2000]

    def zones(self):
        """Zones with their interfaces, or None when they could not be read. A policy
        names the zone, not an interface in it (segmentation.py)."""
        if self.tables["zone"] is None:
            return None
        return [
            {
                "vdom": self.vdom(row),
                "name": name,
                "members": self.names(row.get("interface"))[:RULE_MEMBERS],
                "open": row.get("intrazone") == "allow",
            }
            for row in self.tables["zone"][:2000]
            if (name := self.text(row.get("name"), 64))
        ]


class SnmpFirewall:
    """A firewall read over SNMP: identity, health and interfaces. GET and GETBULK only."""

    SYSTEM = "1.3.6.1.2.1.1."
    MODEL = "1.3.6.1.2.1.47.1.1.1.1.13.1"
    FORTINET = "1.3.6.1.4.1.12356."
    FORTI: ClassVar[dict] = {
        "serial": "1.3.6.1.4.1.12356.100.1.1.1.0",
        "release": "1.3.6.1.4.1.12356.101.4.1.1.0",
        "cpu": "1.3.6.1.4.1.12356.101.4.1.3.0",
        "memory": "1.3.6.1.4.1.12356.101.4.1.4.0",
        "disk_used": "1.3.6.1.4.1.12356.101.4.1.6.0",
        "disk_size": "1.3.6.1.4.1.12356.101.4.1.7.0",
        "sessions": "1.3.6.1.4.1.12356.101.4.1.8.0",
        "session_rate": "1.3.6.1.4.1.12356.101.4.1.11.0",
        "ha": "1.3.6.1.4.1.12356.101.13.1.1.0",
        "tunnels": "1.3.6.1.4.1.12356.101.12.1.1.0",
    }
    HA: ClassVar[dict] = {1: "standalone", 2: "active-active", 3: "active-passive"}
    # fgVpnTunTable (FORTINET-FORTIGATE-MIB fgVpnTunEntry)
    FORTI_VPN = "1.3.6.1.4.1.12356.101.12.2.2.1"
    VENDORS: ClassVar[dict] = {
        "1.3.6.1.4.1.12356.": "fortinet",
        "1.3.6.1.4.1.9.": "cisco",
        "1.3.6.1.4.1.25461.": "paloalto",
        "1.3.6.1.4.1.3097.": "watchguard",
        "1.3.6.1.4.1.8741.": "sonicwall",
        "1.3.6.1.4.1.2604.": "sophos",
        "1.3.6.1.4.1.2620.": "checkpoint",
        "1.3.6.1.4.1.2636.": "juniper",
        "1.3.6.1.4.1.14988.": "mikrotik",
        "1.3.6.1.4.1.12325.": "freebsd",  # pfSense and OPNsense with bsnmpd
        "1.3.6.1.4.1.29671.": "meraki",
    }
    # SonicWall: SNWL-COMMON-MIB identity, SONICWALL-FIREWALL-IP-STATISTICS-MIB load
    # and sonicSAStatTable (one row per active IPsec SA).
    SONIC: ClassVar[dict] = {
        "model": "1.3.6.1.4.1.8741.2.1.1.1.0",
        "serial": "1.3.6.1.4.1.8741.2.1.1.2.0",
        "release": "1.3.6.1.4.1.8741.2.1.1.3.0",
        "sessions": "1.3.6.1.4.1.8741.1.3.1.2.0",
        "cpu": "1.3.6.1.4.1.8741.1.3.1.3.0",
        "memory": "1.3.6.1.4.1.8741.1.3.1.4.0",
    }
    SONIC_VPN = "1.3.6.1.4.1.8741.1.3.2.1.1.1"
    # Sophos Firewall (SFOS-FIREWALL-MIB): identity, memory and disk percent, and
    # sfosIPSecVpnTunnelTable (one row per configured connection).
    SOPHOS: ClassVar[dict] = {
        "model": "1.3.6.1.4.1.2604.5.1.1.2.0",
        "release": "1.3.6.1.4.1.2604.5.1.1.3.0",
        "serial": "1.3.6.1.4.1.2604.5.1.1.4.0",
        "disk": "1.3.6.1.4.1.2604.5.1.2.4.2.0",
        "memory": "1.3.6.1.4.1.2604.5.1.2.5.2.0",
    }
    SOPHOS_VPN = "1.3.6.1.4.1.2604.5.1.6.1.1.1.1"
    # Check Point (CHECKPOINT-MIB): svnVersion, procUsage, memory, fwNumConn and
    # tunnelTable (peer, peer object name, state: 3 active, 129 idle, 131 down).
    CHECKPOINT: ClassVar[dict] = {
        "release": "1.3.6.1.4.1.2620.1.6.4.1.0",
        "cpu": "1.3.6.1.4.1.2620.1.6.7.2.4.0",
        "memory_total": "1.3.6.1.4.1.2620.1.6.7.4.3.0",
        "memory_free": "1.3.6.1.4.1.2620.1.6.7.4.5.0",
        "sessions": "1.3.6.1.4.1.2620.1.1.25.3.0",
    }
    CHECKPOINT_VPN = "1.3.6.1.4.1.2620.500.9002.1"
    # Juniper SRX (JUNIPER-SRX5000-SPU-MONITORING-MIB jnxJsSPUMonitoringObjectsTable):
    # CPU (4), memory (5) and current flow sessions (6) per services processing unit.
    SRX_SPU = "1.3.6.1.4.1.2636.3.39.1.12.1.1.1"
    # MikroTik RouterOS (MIKROTIK-MIB): software version and serial number.
    MIKROTIK: ClassVar[dict] = {
        "release": "1.3.6.1.4.1.14988.1.1.4.4.0",
        "serial": "1.3.6.1.4.1.14988.1.1.7.3.0",
    }
    # pfSense and OPNsense (BEGEMOT-PF-MIB pfStateTableCount): firewall states.
    PF_STATES = "1.3.6.1.4.1.12325.1.200.1.3.1.0"
    # Cisco ASA and FTD: ENTITY-MIB serial, CISCO-FIREWALL-MIB connections in use
    # (cfwConnectionStatValue protocol ip(40), currentInUse(6)) and failover units,
    # CISCO-IPSEC-FLOW-MONITOR-MIB active IKE tunnels, CISCO-REMOTE-ACCESS-MONITOR-MIB
    # remote access sessions.
    ASA: ClassVar[dict] = {
        "serial": "1.3.6.1.2.1.47.1.1.1.1.11.1",
        "sessions": "1.3.6.1.4.1.9.9.147.1.2.2.2.1.5.40.6",
        "ha_primary": "1.3.6.1.4.1.9.9.147.1.2.1.1.1.3.6",
        "ha_secondary": "1.3.6.1.4.1.9.9.147.1.2.1.1.1.3.7",
        # cfwHardwareInformation names the unit: "... (this device)".
        "ha_primary_unit": "1.3.6.1.4.1.9.9.147.1.2.1.1.1.2.6",
        "ha_secondary_unit": "1.3.6.1.4.1.9.9.147.1.2.1.1.1.2.7",
        "tunnels": "1.3.6.1.4.1.9.9.171.1.2.1.1.0",
        "remote_users": "1.3.6.1.4.1.9.9.392.1.3.1.0",
    }
    ASA_CPU = "1.3.6.1.4.1.9.9.109.1.1.1.1.7"  # cpmCPUTotal1minRev
    ASA_MEMORY = "1.3.6.1.4.1.9.9.48.1.1.1"  # ciscoMemoryPoolUsed .5, Free .6
    ASA_IKE = "1.3.6.1.4.1.9.9.171.1.2.3.1"  # cikeTunnelEntry
    ASA_IPSEC = "1.3.6.1.4.1.9.9.171.1.3.2.1"  # cipSecTunnelEntry
    # PAN-COMMON-MIB panSys, panSession and GlobalProtect gateway objects.
    PAN: ClassVar[dict] = {
        "release": "1.3.6.1.4.1.25461.2.1.2.1.1.0",
        "serial": "1.3.6.1.4.1.25461.2.1.2.1.3.0",
        "ha_state": "1.3.6.1.4.1.25461.2.1.2.1.11.0",
        "ha_mode": "1.3.6.1.4.1.25461.2.1.2.1.13.0",
        "sessions": "1.3.6.1.4.1.25461.2.1.2.3.3.0",
        "gp_tunnels": "1.3.6.1.4.1.25461.2.1.2.5.1.3.0",
    }
    # WATCHGUARD-SYSTEM-STATISTICS-MIB and WATCHGUARD-IPSEC-TUNNEL-MIB.
    WG: ClassVar[dict] = {
        "release": "1.3.6.1.4.1.3097.6.3.1.0",
        "cpu": "1.3.6.1.4.1.3097.6.3.77.0",  # wgSystemCpuUtil1, hundredths of a percent
        "sessions": "1.3.6.1.4.1.3097.6.3.80.0",
    }
    WG_VPN = "1.3.6.1.4.1.3097.6.5.1.2.1"
    TUNNEL_LIMIT = 500
    # Client VPN users: CISCO-REMOTE-ACCESS-MONITOR-MIB crasSessionTable (ASA, FTD),
    # FORTINET-FORTIGATE-MIB fgVpnSslTunnelTable and CHECKPOINT-MIB raUsersTable.
    ASA_CLIENTS = "1.3.6.1.4.1.9.9.392.1.3.21.1"
    FORTI_CLIENTS = "1.3.6.1.4.1.12356.101.12.2.4.1"
    CHECKPOINT_CLIENTS = "1.3.6.1.4.1.2620.500.9000.1"
    # RasProtocol
    ASA_PROTOCOLS: ClassVar[dict] = {
        2: "IPsec",
        3: "L2TP",
        4: "L2TP over IPsec",
        5: "PPTP",
        6: "L2F",
        7: "SSL",
    }
    POLL_BUDGET = 22  # seconds of the 25 a poll may take (observe)
    CLIENT_BUDGET = 8
    ADDR = "1.3.6.1.2.1.4.20.1"  # IP-MIB ipAddrTable
    # Routing over SNMP: IP-FORWARD-MIB inetCidrRouteTable (IPv4 and IPv6), else
    # ipCidrRouteTable, else RFC 1213 ipRouteTable; BGP4-MIB bgpPeerTable;
    # OSPF-MIB ospfNbrTable. Set by observe() when routing reads are on.
    routing_wanted = False
    api_transport = None  # tests supply an httpx transport for the REST API
    host = None  # The address, from collect().
    platform = None  # Set by observe(): what the administrator added it as.
    ROUTE_ROWS = 2000
    INET_ROUTE = "1.3.6.1.2.1.4.24.7.1"
    CIDR_ROUTE = "1.3.6.1.2.1.4.24.4.1"
    OLD_ROUTE = "1.3.6.1.2.1.4.21.1"
    BGP_PEER = "1.3.6.1.2.1.15.3.1"
    BGP_LOCAL_AS = "1.3.6.1.2.1.15.2.0"
    OSPF_NBR = "1.3.6.1.2.1.14.10.1"
    OSPF_ADMIN = "1.3.6.1.2.1.14.1.2.0"
    # IANAipRouteProtocol
    ROUTE_PROTOCOLS: ClassVar[dict] = {
        2: "Connected",
        3: "Static",
        8: "RIP",
        9: "IS-IS",
        13: "OSPF",
        14: "BGP",
        16: "EIGRP",
    }
    BGP_STATES: ClassVar[dict] = {
        1: "Idle",
        2: "Connect",
        3: "Active",
        4: "OpenSent",
        5: "OpenConfirm",
        6: "Established",
    }
    OSPF_STATES: ClassVar[dict] = {
        1: "DOWN",
        2: "ATTEMPT",
        3: "INIT",
        4: "2WAY",
        5: "EXSTART",
        6: "EXCHANGE",
        7: "LOADING",
        8: "FULL",
    }
    TUNNEL_ROWS = 2000
    IF = "1.3.6.1.2.1.2.2.1."
    IFX = "1.3.6.1.2.1.31.1.1.1."
    LOAD = "1.3.6.1.2.1.25.3.3.1.2"
    PORT_LIMIT = 256
    NOUN = "firewalls"

    def __init__(self, opener=None):
        self.opener = opener  # tests supply a fake session

    @staticmethod
    def text(value, limit=120):
        if isinstance(value, bytes):
            value = value.decode("utf-8", "replace")
        value = "".join(ch for ch in str(value or "") if ch.isprintable()).strip()
        return value[:limit] or None

    @staticmethod
    def whole(value, low=0, high=10**15):
        return (
            value
            if isinstance(value, int)
            and not isinstance(value, bool)
            and low <= value <= high
            else None
        )

    async def collect(self, address, username, password):
        if not permitted(address):
            raise PermissionError(address)
        try:
            import snmp_trap  # noqa: F401 - the client borrows its encoders
        except ImportError:
            return {
                "status": "error",
                "reason": f"This Stratum Relay is too old to poll {self.NOUN}. Reinstall it from Sites.",
            }
        self.began = time.monotonic()
        self.host = address
        self.rest = api_login(username, password)
        try:
            port, login = snmp_login(username, password)
        except (ValueError, KeyError):
            return await self.without_snmp("Check the SNMP settings of this device")
        opener = self.opener or Query.open
        try:
            session = await opener(address, port, **login)
        except OSError:
            return await self.without_snmp(
                "The Stratum Relay could not open an SNMP socket"
            )
        try:
            result = await self.read(session)
        except QueryError as problem:
            return await self.without_snmp(str(problem)[:200])
        except AttributeError:
            return {
                "status": "error",
                "reason": f"This Stratum Relay is too old to poll {self.NOUN}. Reinstall it from Sites.",
            }
        except (_st.Refused, IndexError, ValueError):
            return await self.without_snmp("The device's SNMP answer is malformed")
        finally:
            session.close()
        if result["status"] == "error":
            return await self.without_snmp(result["reason"])
        return result

    async def without_snmp(self, reason):
        """What a poll reports when SNMP gave nothing: a FortiGate with a REST API
        token is read over that, and SNMP is reported as a problem of its own."""
        failed = {"status": "error", "reason": reason}
        token, port, pin = getattr(self, "rest", None) or (None, 443, None)
        if self.platform != "fortigate" or not token:
            return failed
        ends = self.began + self.POLL_BUDGET

        async def within(work, otherwise):
            try:
                return await asyncio.wait_for(work, max(0.1, ends - time.monotonic()))
            except (TimeoutError, httpx.HTTPError):
                return otherwise
            except Exception:  # noqa: BLE001 - an odd table must not cost the others
                logging.getLogger(__name__).warning("FortiOS REST read skipped")
                return otherwise

        login, lost = (
            (self.host, token, port, pin),
            {
                "state": "unreachable",
                "fingerprint": None,
            },
        )
        # First and alone: until its certificate is trusted, nothing is sent.
        own, state = await within(
            FortiSystem(self.api_transport).collect(*login), (None, lost)
        )
        if own is None:
            return {**failed, "api_read": {**state, "devices": state["state"]}}

        async def nothing():
            return None, None

        def reader(kind):
            return kind(self.api_transport).collect(*login)

        fabric, tables, people, rules = await asyncio.gather(
            within(
                FortiFabric(self.api_transport).collect(*login, own.get("hostname")),
                (None, lost),
            ),
            within(
                reader(FortiOSRouting) if self.routing_wanted else nothing(),
                (None, lost),
            ),
            within(reader(FortiClients), (None, "unreachable")),
            within(reader(FortiRules), FortiRules.nothing("unreachable"))
            if rules_due(self.host)
            else nothing(),
        )
        routed = tables[1] or state
        result = {
            "status": "partial",
            "reason": f"Read over the REST API only. SNMP: {reason}"[:300],
            **dict.fromkeys(("hostname", "model", "serial", "release")),
            "uptime_seconds": None,
            "ports": None,
            **own,
            "api_read": {**routed, "devices": fabric[1]["state"]},
            "_forti": fabric[0],
        }
        if not own and fabric[0] is None and tables[0] is None:
            return {**failed, "api_read": result["api_read"]}
        result.setdefault(
            "health",
            dict.fromkeys(
                ("cpu", "memory", "disk", "sessions", "session_rate", "tunnels", "ha")
            ),
        )
        if tables[0] is not None:
            result["_routing"] = tables[0]
        if isinstance(rules, dict):
            result["_rules"] = rules
            if rules["state"] != "ok":
                _rules_read.pop(here(self.host), None)
        clients, seen = people
        if clients is not None:
            result["health"]["remote_users"] = len(clients)
        result["_vpn_clients"] = {
            "source": "api",
            "state": seen,
            "complete": clients is not None and len(clients) < CLIENT_ROWS,
            "sessions": None if clients is None else clients[:CLIENT_ROWS],
        }
        if result["ports"]:
            try:
                result["wan"] = await self.internet(
                    SilentSnmp(),
                    "fortinet",
                    result["ports"],
                    (tables[0] or {}).get("IPv4"),
                )
            except Exception:  # noqa: BLE001 - the rest of the poll stands without it
                result["wan"] = None
        return result

    async def read(self, session):
        self.began = time.monotonic()
        system = await session.get(
            self.SYSTEM + n for n in ("1.0", "2.0", "3.0", "5.0")
        )
        if not system:
            return {
                "status": "error",
                "reason": "The device answered but allows no SNMP reads",
            }
        described = self.text(system.get(self.SYSTEM + "1.0"), 200)
        ticks = self.whole(system.get(self.SYSTEM + "3.0"))
        result = {
            "status": "online",
            "hostname": self.text(system.get(self.SYSTEM + "5.0")),
            "model": None,
            "serial": None,
            "release": None,
            "uptime_seconds": uptime_seconds(ticks // 100)
            if ticks is not None
            else None,
        }
        health = dict.fromkeys(
            ("cpu", "memory", "disk", "sessions", "session_rate", "tunnels", "ha")
        )
        vendor = self.vendor(system.get(self.SYSTEM + "2.0"))
        if vendor == "meraki":
            return await self.meraki(session, result, described, health)
        model = await session.get([self.MODEL])
        result["model"] = self.text(model.get(self.MODEL), 80)
        tunnels = None
        fabric = None
        rules = None
        token, port, pin = getattr(self, "rest", None) or (None, 443, None)
        if vendor == "fortinet" and rules_due(self.host):
            if token:
                rules = asyncio.create_task(
                    asyncio.wait_for(
                        FortiRules(self.api_transport).collect(
                            self.host, token, port, pin
                        ),
                        RULES_TIMEOUT,
                    )
                )
            else:
                _rules_read.pop(here(self.host), None)
                result["_rules"] = FortiRules.nothing("no_key")
        if token and vendor == "fortinet":
            # FortiSwitches and FortiAPs come from the REST API while SNMP is read.
            fabric = asyncio.create_task(
                asyncio.wait_for(
                    FortiFabric(self.api_transport).collect(
                        self.host, token, port, pin, result["hostname"]
                    ),
                    FORTI_TIMEOUT,
                )
            )
        try:
            left = self.POLL_BUDGET - (time.monotonic() - self.began)
            try:
                await asyncio.wait_for(
                    self.details(
                        session, result, health, described, vendor, tunnels, fabric
                    ),
                    max(0.1, left),
                )
            except (TimeoutError, QueryError) as problem:
                # It answered: who it is and what was read so far still count.
                result.setdefault("ports", None)
                result.update(
                    health=health,
                    status="partial",
                    reason=str(problem)[:200]
                    or "The device answers SNMP too slowly to read everything in "
                    f"{self.POLL_BUDGET} seconds",
                )
                if fabric and "_forti" not in result:
                    # Read over HTTPS, so it does not depend on how SNMP went.
                    left = self.POLL_BUDGET - (time.monotonic() - self.began)
                    await asyncio.wait({fabric}, timeout=max(0.1, left))
                    if (
                        fabric.done()
                        and not fabric.cancelled()
                        and not fabric.exception()
                    ):
                        found, state = fabric.result()
                        result["_forti"] = found
                        result.setdefault("api_read", state)
                        result["api_read"]["devices"] = state["state"]
            if rules:
                result["_rules"] = await self.settled(rules)
            return result
        finally:
            for task in (fabric, rules):
                if task:
                    task.cancel()

    async def meraki(self, session, result, described, health):
        """A Meraki MX answers the system group and IF-MIB, and stays silent about
        anything else instead of refusing it, so nothing else is asked. Its health,
        tunnels and uplinks come from the Dashboard API (meraki.py)."""
        result.update(model=(described or "")[:80] or None, ports=None, health=health)
        left = self.POLL_BUDGET - (time.monotonic() - self.began)
        try:
            result["ports"] = await asyncio.wait_for(
                self.interfaces(session, addressed=False), max(0.1, left)
            )
        except (TimeoutError, QueryError) as problem:
            result["status"] = "partial"
            result["reason"] = (
                str(problem)[:200] or "The MX answers SNMP too slowly to read it all"
            )
        return result

    async def settled(self, rules):
        """The policies, in the time the poll has left."""
        left = self.POLL_BUDGET - (time.monotonic() - self.began)
        try:
            found = await asyncio.wait_for(rules, max(0.1, left))
        except (TimeoutError, httpx.HTTPError):
            found = FortiRules.nothing("unreachable")
        except Exception:  # noqa: BLE001 - an odd table must not cost the poll
            logging.getLogger(__name__).warning("Firewall policies unavailable")
            found = FortiRules.nothing("unavailable")
        if found["state"] != "ok":
            # Tried again with the next poll, so a fixed token shows at once.
            _rules_read.pop(here(self.host), None)
        return found

    async def details(
        self, session, result, health, described, vendor, tunnels, fabric
    ):
        if vendor == "fortinet":
            tunnels = await self.fortinet(session, result, health, described)
        elif vendor == "cisco":
            tunnels = await self.cisco(session, result, health, described)
        elif vendor == "paloalto":
            await self.paloalto(session, result, health, described)
        elif vendor == "watchguard":
            tunnels = await self.watchguard(session, result, health, described)
        elif vendor == "sonicwall":
            tunnels = await self.sonicwall(session, result, health)
        elif vendor == "sophos":
            tunnels = await self.sophos(session, result, health)
        elif vendor == "checkpoint":
            tunnels = await self.checkpoint(session, result, health)
        elif vendor == "juniper":
            await self.juniper(session, result, health, described)
        elif vendor == "mikrotik":
            found = await session.get(self.MIKROTIK.values())
            for key, oid in self.MIKROTIK.items():
                result[key] = self.text(found.get(oid), 40)
        if health["sessions"] is None and vendor in ("freebsd", None):
            # pfSense and OPNsense: the pf state table, where the agent publishes it.
            states = (await session.get([self.PF_STATES])).get(self.PF_STATES)
            health["sessions"] = self.whole(states, 0, 10**9)
        if vendor in ("freebsd", None) and result["release"] is None:
            match = re.match(
                r"pfSense\b.*?(\d+\.\d+(?:\.\d+)?)-RELEASE", described or ""
            )
            result["release"] = match.group(1) if match else None
        if health["cpu"] is None:
            loads = [
                v
                for v in (await session.walk(self.LOAD, 256)).values()
                if self.whole(v, 0, 100) is not None
            ]
            health["cpu"] = round(sum(loads) / len(loads)) if loads else None
        result["model"] = result["model"] or (described or "")[:80] or None
        try:
            result["ports"] = await self.interfaces(session)
        except Exception as problem:  # noqa: BLE001 - identity and health stand without interfaces
            result["ports"] = None
            result["status"] = "partial"
            result["reason"] = (
                str(problem)[:200]
                if isinstance(problem, QueryError)
                else "The interface tables could not be read over SNMP"
            )
        if vendor in ("paloalto", "juniper"):
            # PAN-OS has no IPsec SA table in SNMP: its route-based VPNs are the
            # tunnel.N interfaces, whose link follows the tunnel (and tunnel monitor).
            # Junos route-based VPNs are the st0.N secure tunnel interfaces.
            prefix = "tunnel." if vendor == "paloalto" else "st0."
            tunnels = [
                {
                    "name": p["port"],
                    "peer": None,
                    "kind": "interface",
                    "status": "up" if p["state"] == "connected" else "down",
                    "uptime_seconds": None,
                    "in_bytes": None,
                    "out_bytes": None,
                    "description": p["description"],
                }
                for p in result["ports"] or []
                if p["port"].startswith(prefix) and p["state"] != "disabled"
            ]
        if tunnels is not None:
            tunnels = tunnels[: self.TUNNEL_LIMIT]
            if tunnels or health["tunnels"] is None:
                # The table is the better count; a scalar stands when it is empty.
                health["tunnels"] = sum(t["status"] == "up" for t in tunnels)
            if tunnels:
                health["tunnels_down"] = sum(t["status"] == "down" for t in tunnels)
            # An empty list matters too: every tunnel the hub knew is now down.
            result["_vpn"] = tunnels
        result["health"] = health
        if self.routing_wanted and result["status"] != "error":
            tables = None
            token, port, pin = getattr(self, "rest", None) or (None, 443, None)
            if token and vendor == "fortinet":
                # The FortiOS REST API when the firewall has a token; SNMP otherwise.
                try:
                    tables, result["api_read"] = await asyncio.wait_for(
                        FortiOSRouting(self.api_transport).collect(
                            self.host, token, port, pin
                        ),
                        10,
                    )
                except TimeoutError:
                    result["api_read"] = {"state": "unreachable", "fingerprint": None}
            if tables is None:
                try:
                    tables = await asyncio.wait_for(self.routing(session), 10)
                except (TimeoutError, QueryError):
                    tables = dict.fromkeys(self.ROUTING_KEYS)
            elif any(v is None for v in tables.values()):
                # A monitor this release lacks: SNMP may still have it.
                try:
                    snmp = await asyncio.wait_for(self.routing(session), 6)
                except (TimeoutError, QueryError):
                    snmp = {}
                tables = {
                    k: v if v is not None else snmp.get(k) for k, v in tables.items()
                }
            result["_routing"] = tables
        if result["status"] != "error" and result.get("ports"):
            try:
                routes = (result.get("_routing") or {}).get("IPv4")
                result["wan"] = await asyncio.wait_for(
                    self.internet(session, vendor, result["ports"], routes), 6
                )
            except Exception:  # noqa: BLE001 - the rest of the poll stands without it
                result["wan"] = None
        if fabric:
            try:
                found, state = await fabric
            except Exception:  # noqa: BLE001 - the firewall's own poll stands without it
                found, state = None, {"state": "unreachable", "fingerprint": None}
            result["_forti"] = found
            result.setdefault("api_read", state)
            result["api_read"]["devices"] = state["state"]
        if result["status"] != "error":
            await self.remote_clients(session, vendor, result)
        return result

    async def remote_clients(self, session, vendor, result):
        """Add who is connected to the client VPN ("_vpn_clients") to a poll.

        Sessions is None when the list was not read this time: the hub then keeps
        what it knows. State says why.
        """
        reader = {
            "paloalto": self.panos_clients,
            "fortinet": self.forti_clients,
            "cisco": self.asa_clients,
            "checkpoint": self.checkpoint_clients,
        }.get(vendor)
        if not reader:
            return
        left = self.POLL_BUDGET - (time.monotonic() - self.began)
        try:
            if left < 1:
                raise TimeoutError
            found, state, source = await asyncio.wait_for(
                reader(session, result), min(self.CLIENT_BUDGET, left)
            )
        except (TimeoutError, QueryError):
            found, state, source = None, "unreachable", "snmp"
        except Exception:  # noqa: BLE001 - an odd table must not cost the poll
            found, state, source = None, "unavailable", "snmp"
        # FortiOS lists only SSL VPN over SNMP: that is not the number of users.
        whole = found is not None and (vendor, source) != ("fortinet", "snmp")
        if whole and result["health"].get("remote_users") is None:
            result["health"]["remote_users"] = len(found)
        result["_vpn_clients"] = {
            "source": source,
            "state": state,
            "complete": found is not None and len(found) < CLIENT_ROWS,
            "sessions": None if found is None else found[:CLIENT_ROWS],
        }

    async def panos_clients(self, _session, result):
        token, port, pin = getattr(self, "rest", None) or (None, 443, None)
        if not token:
            return None, "no_key", "api"
        found, status = await PanosClients(self.api_transport).collect(
            self.host, token, port, pin
        )
        result["api_read"] = status
        if status["state"] == "ok" and rules_due(self.host):
            import flare_paloalto  # it reads this module

            # Beside the users: a slow answer must not cost them.
            with contextlib.suppress(TimeoutError):
                async with asyncio.timeout(3):
                    rules = await flare_paloalto.standing(
                        self.host, token, port, pin, self.api_transport
                    )
                    if rules:
                        result["_flare_rules"] = rules
        return found, status["state"], "api"

    async def forti_clients(self, session, _result):
        token, port, pin = getattr(self, "rest", None) or (None, 443, None)
        state = "no_key"
        if token:
            found, state = await FortiClients(self.api_transport).collect(
                self.host, token, port, pin
            )
            if found is not None:
                return found, "ok", "api"
        # SNMP lists SSL VPN tunnels only: user (3), public (4) and VPN address (5),
        # uptime (6), bytes in (7) and out (8).
        col = await self.columns(session, self.FORTI_CLIENTS, range(3, 9))
        return (
            [
                vpn_client(
                    self.text(user, 128),
                    client_address(col[5].get(i)),
                    public_ip=client_address(col[4].get(i)),
                    kind="SSL VPN",
                    seconds=uptime_seconds(self.whole(col[6].get(i))),
                    in_bytes=self.whole(col[7].get(i), 0, 2**62),
                    out_bytes=self.whole(col[8].get(i), 0, 2**62),
                )
                for i, user in col[3].items()
            ],
            state,
            "snmp",
        )

    async def asa_clients(self, session, result):
        # The user name is the first part of the index: its length, then its characters.
        col = await self.columns(
            session, self.ASA_CLIENTS, (2, 6, 8, 10, 11, 18, 20, 35, 36)
        )
        found = []
        for index in {**col[2], **col[8], **col[6]}:
            parts = [int(p) for p in index.split(".")]
            size = parts[0]
            if len(parts) < size + 2 or any(p > 255 for p in parts[1 : 1 + size]):
                continue
            user = self.text(bytes(parts[1 : 1 + size]), 128)
            ip = client_address(col[8].get(index))
            if not ip and (not user or client_address(user)):
                continue  # A site-to-site session, named by its peer's address.
            protocol = self.ASA_PROTOCOLS.get(self.whole(col[11].get(index)))
            found.append(
                vpn_client(
                    user,
                    ip,
                    public_ip=client_address(col[10].get(index)),
                    os=self.text(col[20].get(index), 80),
                    client=self.text(col[18].get(index), 80),
                    group=self.text(col[2].get(index), 80),
                    kind="Cisco Secure Client"
                    if protocol in (None, "SSL")
                    else protocol,
                    seconds=uptime_seconds(self.whole(col[6].get(index))),
                    in_bytes=self.whole(col[35].get(index), 0, 2**62),
                    out_bytes=self.whole(col[36].get(index), 0, 2**62),
                )
            )
        if not found and result["health"].get("remote_users"):
            return None, "unavailable", "snmp"  # Counted, but this release lists none.
        return found, "ok", "snmp"

    async def checkpoint_clients(self, session, _result):
        # raUsersTable is indexed by the office mode address: public address (19),
        # tunnel state (20; 4 and 131 are being destroyed and down), community (26),
        # logon time (29). It has no user name: that comes from the log (Log Exporter).
        col = await self.columns(session, self.CHECKPOINT_CLIENTS, (19, 20, 26, 29))
        found = []
        for index in {**col[20], **col[19]}:
            # Some releases add more parts after the address.
            ip = client_address(".".join(index.split(".")[:4]))
            if not ip or self.whole(col[20].get(index)) in (4, 131):
                continue
            began = self.whole(col[29].get(index), 10**9, 2**32)
            found.append(
                vpn_client(
                    None,
                    ip,
                    public_ip=client_address(col[19].get(index)),
                    group=self.text(col[26].get(index), 80),
                    kind="Remote Access",
                    seconds=uptime_seconds(max(0, int(time.time()) - began))
                    if began
                    else None,
                )
            )
        return found, "ok", "snmp"

    # FORTINET-FORTIGATE-MIB fgLinkMonitorTable and fgVWLHealthCheckLinkTable
    # (SD-WAN performance SLA per member): state alive(0) or dead(1), then latency,
    # jitter and packet loss as text over the last 30 probes.
    FORTI_MONITOR = "1.3.6.1.4.1.12356.101.4.8.2.1"
    FORTI_SLA = "1.3.6.1.4.1.12356.101.4.9.2.1"
    # Interfaces people and vendors name after the internet side.
    OUTSIDE = re.compile(
        r"^(?:wan|outside|untrust|external|internet|isp|pppoe|red)(?:[\W_\d]|$)",
        re.IGNORECASE,
    )
    OUTSIDE_NOTE = re.compile(r"\b(?:wan|isp|internet|outside)\b", re.IGNORECASE)

    async def internet(self, session, vendor, ports, routes):
        """The firewall's internet links: where the default route leaves, then any
        other interface named as one. Address and state come from the interface;
        latency, jitter and loss only from probes the firewall itself runs."""
        exits: dict = {}
        if routes:
            for r in routes:
                if r["prefix"] == "0.0.0.0/0" and r.get("interface"):
                    cost = (r.get("distance") or 0, r.get("metric") or 0)
                    exits.setdefault(r["interface"], (cost, r.get("next_hop")))
        if not exits:
            exits = await self.default_routes(session)
        probes, monitors = {}, {}
        if vendor == "fortinet":
            probes = await self.forti_probes(session, self.FORTI_SLA, 14)
            monitors = await self.forti_probes(session, self.FORTI_MONITOR, 2)
        links = []
        for p in ports:
            named = self.OUTSIDE.search(p["port"]) or self.OUTSIDE_NOTE.search(
                p.get("description") or ""
            )
            # A named port with neither link nor address is a spare, not a link.
            spare = p["state"] != "connected" and not p.get("address")
            if p["port"] not in exits and (
                not named or spare or p["state"] == "disabled"
            ):
                continue
            _, hop = exits.get(p["port"], (None, None))
            address = next(
                (a.split("/")[0] for a in (p.get("address") or "").split(", ") if a),
                None,
            )
            links.append(
                {
                    "name": p["port"],
                    "status": "up" if p["state"] == "connected" else "down",
                    "ip": address,
                    "gateway": hop,
                    "main": False,
                    "source": "link",
                    "rx_bps": p.get("rx_bps"),
                    "tx_bps": p.get("tx_bps"),
                    "speed": p.get("speed"),
                }
            )
        for link in links:
            probe, source = probes.get(link["name"]), "sla"
            if not probe:
                # A link monitor carries its own name, not the interface: use it when
                # it is named after the link, or when there is only one of each.
                probe, source = monitors.get(link["name"]), "monitor"
                if not probe and len(links) == len(monitors) == 1:
                    probe = next(iter(monitors.values()))
            if probe:
                alive, figures = probe
                link.update(figures, source=source)
                if not alive:
                    link["status"] = "down"
        # The link in use: the cheapest default route whose link works.
        ranked = sorted(
            (x for x in links if x["name"] in exits),
            key=lambda x: (x["status"] != "up", exits[x["name"]][0]),
        )
        if ranked:
            ranked[0]["main"] = True
        return sorted(links, key=lambda x: not x["main"])[:8] or None

    async def default_routes(self, session):
        """{interface: (cost, next hop)} for 0.0.0.0/0, asking for that route alone."""
        out: dict = {}

        def keep(index, hop, metric):
            name = self.names_get(index)
            if name:
                hop = None if hop in (None, "0.0.0.0") else hop
                out.setdefault(name, ((0, self.whole(metric) or 0), hop))

        # inetCidrRouteTable: type ipv4(1), 4 octets 0.0.0.0, prefix length 0.
        for index, port in (
            await session.walk(self.INET_ROUTE + ".7.1.4.0.0.0.0.0", 16)
        ).items():
            try:
                parts = [int(n) for n in index.split(".")]
                hop, _ = self._octets(parts[1 + parts[0] :][1:])
            except (ValueError, IndexError, TypeError):
                continue
            keep(port, hop, 0)
        if out:
            return out
        # ipCidrRouteTable: destination, mask, type of service, next hop.
        for index, port in (
            await session.walk(self.CIDR_ROUTE + ".5.0.0.0.0.0.0.0.0", 16)
        ).items():
            keep(port, ".".join(index.split(".")[-4:]), 0)
        if out:
            return out
        old = {n: f"{self.OLD_ROUTE}.{n}.0.0.0.0" for n in (2, 3, 7)}
        found = await session.get(old.values())
        keep(found.get(old[2]), self.address(found.get(old[7])), found.get(old[3]))
        return out

    async def forti_probes(self, session, table, key):
        """{interface or monitor name: (alive, figures)}, the best target of each."""
        state = await session.walk(table + ".3" if key == 2 else table + ".4", 64)
        if not state:
            return {}
        first = 4 if key == 2 else 5
        names = await session.walk(f"{table}.{key}", 64)
        latency = await session.walk(f"{table}.{first}", 64)
        jitter = await session.walk(f"{table}.{first + 1}", 64)
        loss = await session.walk(f"{table}.{first + 4}", 64)

        def figure(value, high):
            try:
                n = float(self.text(value, 24) or "")
            except ValueError:
                return None
            return round(n, 2) if 0 <= n <= high else None

        out: dict = {}
        for index, value in state.items():
            name = self.text(names.get(index), 64)
            if not name or value not in (0, 1):
                continue
            figures = {
                "latency_ms": figure(latency.get(index), 60000),
                "jitter_ms": figure(jitter.get(index), 60000),
                "loss_pct": figure(loss.get(index), 100),
            }
            if value == 1:  # A dead link has no meaningful latency.
                figures.update(latency_ms=None, jitter_ms=None)
            entry = (value == 0, figures)
            # One far or broken target must not make a good link look bad.
            rank = (value, figures["loss_pct"] or 0, figures["latency_ms"] or 0)
            if name not in out or rank < out[name][0]:
                out[name] = (rank, entry)
        return {name: entry for name, (_, entry) in out.items()}

    ROUTING_KEYS = ("IPv4", "IPv6", "BGP", "OSPF")

    @staticmethod
    def _octets(parts):
        """An InetAddress index part (length, then octets) -> (address, rest)."""
        size = parts[0]
        raw = bytes(parts[1 : 1 + size])
        rest = parts[1 + size :]
        if size == 4 or size == 16:
            return str(ipaddress.ip_address(raw)), rest
        if size == 0:
            return None, rest
        raise ValueError("address")

    async def routing(self, session):
        """Routes and BGP and OSPF neighbors in the shape routing.normalize returns."""
        self.names = getattr(self, "names", None) or {
            k: self.text(v, 64)
            for k, v in (await session.walk(self.IFX + "1", self.PORT_LIMIT)).items()
        }
        names = self.names
        out = dict.fromkeys(self.ROUTING_KEYS)
        routes = await self.inet_routes(session, names)
        if routes is None:
            routes = await self.cidr_routes(session, names)
        if routes is None:
            routes = await self.old_routes(session, names)
        if routes is not None:
            out["IPv4"] = [r for r in routes if ":" not in r["prefix"]]
            v6 = [r for r in routes if ":" in r["prefix"]]
            out["IPv6"] = v6 if v6 or routes and self._inet else None
        out["BGP"] = await self.bgp(session)
        out["OSPF"] = await self.ospf(session)
        return out

    def _route(self, prefix, hop, index, proto, metric):
        if hop in ("0.0.0.0", "::"):
            hop = None
        return {
            "vrf": "default",
            "prefix": prefix,
            "next_hop": hop,
            "interface": self.names_get(index),
            "protocol": self.ROUTE_PROTOCOLS.get(proto, "Other"),
            "distance": None,
            "metric": metric
            if isinstance(metric, int) and 0 <= metric < 2**31
            else None,
        }

    def names_get(self, index):
        names = getattr(self, "names", None) or {}
        return names.get(str(index)) if index else None

    _inet = False

    async def inet_routes(self, session, names):
        protos = await session.walk(self.INET_ROUTE + ".9", self.ROUTE_ROWS)
        if not protos:
            return None
        ifaces = await session.walk(self.INET_ROUTE + ".7", self.ROUTE_ROWS)
        metrics = await session.walk(self.INET_ROUTE + ".12", self.ROUTE_ROWS)
        rows = []
        for index, proto in protos.items():
            try:
                parts = [int(n) for n in index.split(".")]
                dest, parts = self._octets(parts[1:])
                length, parts = parts[0], parts[1:]
                policy, parts = parts[0], parts[1:]
                parts = parts[policy:]
                hop, _ = self._octets(parts[1:])
                prefix = str(ipaddress.ip_network(f"{dest}/{length}", strict=False))
            except (ValueError, IndexError, TypeError):
                continue
            rows.append(
                self._route(prefix, hop, ifaces.get(index), proto, metrics.get(index))
            )
        self._inet = True
        return rows

    async def cidr_routes(self, session, names):
        protos = await session.walk(self.CIDR_ROUTE + ".7", self.ROUTE_ROWS)
        if not protos:
            return None
        ifaces = await session.walk(self.CIDR_ROUTE + ".5", self.ROUTE_ROWS)
        metrics = await session.walk(self.CIDR_ROUTE + ".11", self.ROUTE_ROWS)
        rows = []
        for index, proto in protos.items():
            parts = index.split(".")
            if len(parts) != 13:
                continue
            try:
                net = ipaddress.ip_network(
                    ".".join(parts[:4]) + "/" + ".".join(parts[4:8]), strict=False
                )
            except ValueError:
                continue
            rows.append(
                self._route(
                    str(net),
                    ".".join(parts[9:13]),
                    ifaces.get(index),
                    proto,
                    metrics.get(index),
                )
            )
        return rows

    async def old_routes(self, session, names):
        protos = await session.walk(self.OLD_ROUTE + ".9", self.ROUTE_ROWS)
        if not protos:
            return None
        ifaces = await session.walk(self.OLD_ROUTE + ".2", self.ROUTE_ROWS)
        hops = await session.walk(self.OLD_ROUTE + ".7", self.ROUTE_ROWS)
        masks = await session.walk(self.OLD_ROUTE + ".11", self.ROUTE_ROWS)
        metrics = await session.walk(self.OLD_ROUTE + ".3", self.ROUTE_ROWS)
        rows = []
        for index, proto in protos.items():
            try:
                net = ipaddress.ip_network(f"{index}/{masks.get(index)}", strict=False)
            except ValueError:
                continue
            hop = hops.get(index)
            rows.append(
                self._route(
                    str(net),
                    hop if isinstance(hop, str) else None,
                    ifaces.get(index),
                    proto,
                    metrics.get(index),
                )
            )
        return rows

    async def bgp(self, session):
        states = await session.walk(self.BGP_PEER + ".2", self.ROUTE_ROWS)
        if not states:
            local = (await session.get([self.BGP_LOCAL_AS])).get(self.BGP_LOCAL_AS)
            # BGP4-MIB answers but no peer is configured: an empty list, not unavailable.
            return [] if isinstance(local, int) and local > 0 else None
        remote = await session.walk(self.BGP_PEER + ".9", self.ROUTE_ROWS)
        rows = []
        for peer, state in states.items():
            try:
                peer = str(ipaddress.ip_address(peer))
            except ValueError:
                continue
            asn = self.whole(remote.get(peer), 1, 2**32 - 1)
            rows.append(
                {
                    "vrf": "default",
                    "protocol": "BGP",
                    "peer": peer,
                    "state": self.BGP_STATES.get(state, "Unknown"),
                    "interface": None,
                    "asn": str(asn) if asn else None,
                    "prefixes": None,
                }
            )
        return rows

    async def ospf(self, session):
        states = await session.walk(self.OSPF_NBR + ".6", self.ROUTE_ROWS)
        if not states:
            admin = (await session.get([self.OSPF_ADMIN])).get(self.OSPF_ADMIN)
            return [] if admin in (1, 2) else None  # enabled(1), disabled(2)
        rows = []
        for index, state in states.items():
            # Index: ospfNbrIpAddr (4) and ospfNbrAddressLessIndex.
            peer = ".".join(index.split(".")[:4])
            try:
                peer = str(ipaddress.ip_address(peer))
            except ValueError:
                continue
            rows.append(
                {
                    "vrf": "default",
                    "protocol": "OSPF",
                    "peer": peer,
                    "state": self.OSPF_STATES.get(state, "Unknown"),
                    "interface": None,
                    "asn": None,
                    "prefixes": None,
                }
            )
        return rows

    def vendor(self, object_id):
        object_id = str(object_id or "")
        for prefix, name in self.VENDORS.items():
            if object_id.startswith(prefix):
                return name
        return None

    @staticmethod
    def address(value):
        """An IP address from an IpAddress value or a 4 or 16 byte OCTET STRING."""
        if isinstance(value, bytes) and len(value) in (4, 16):
            return str(ipaddress.ip_address(value))
        if isinstance(value, (bytes, str)):
            text = (
                value.decode("ascii", "replace") if isinstance(value, bytes) else value
            )
            try:
                return str(ipaddress.ip_address(text.strip()))
            except ValueError:
                return None
        return None

    async def columns(self, session, table, numbers):
        return {
            n: await session.walk(f"{table}.{n}", self.TUNNEL_ROWS) for n in numbers
        }

    async def fortinet(self, session, result, health, described):
        found = await session.get(self.FORTI.values())
        value = {k: found.get(oid) for k, oid in self.FORTI.items()}
        result["serial"] = self.text(value["serial"], 40)
        release = self.text(value["release"], 80)
        # "v7.4.4,build2662,240514 (GA.F)" reads better as 7.4.4.
        match = re.match(r"v?(\d+\.\d+(?:\.\d+)?)", release or "")
        result["release"] = match.group(1) if match else release
        size, used = self.whole(value["disk_size"]), self.whole(value["disk_used"])
        health.update(
            cpu=self.whole(value["cpu"], 0, 100),
            memory=self.whole(value["memory"], 0, 100),
            disk=round(100 * used / size)
            if size and used is not None and used <= size
            else None,
            sessions=self.whole(value["sessions"], 0, 10**9),
            session_rate=self.whole(value["session_rate"], 0, 10**9),
            tunnels=self.whole(value["tunnels"], 0, 10**6),
            ha=self.HA.get(value["ha"]),
        )
        result["model"] = (
            result["model"] or (described or "").split(" ")[0][:80] or None
        )
        # fgVpnTunTable: one row per phase 2 selector, named by its phase 1.
        col = await self.columns(session, self.FORTI_VPN, (2, 4, 18, 19, 20))
        tunnels: dict = {}
        for index, status in col[20].items():
            name = self.text(col[2].get(index), 64) or f"tunnel {index}"
            t = tunnels.setdefault(
                name,
                {
                    "name": name,
                    "peer": self.address(col[4].get(index)),
                    "kind": "ipsec",
                    "status": "down",
                    "uptime_seconds": None,
                    "in_bytes": 0,
                    "out_bytes": 0,
                    "selectors": 0,
                    "selectors_up": 0,
                },
            )
            t["selectors"] += 1
            if status == 2:  # down(1), up(2)
                t["status"] = "up"
                t["selectors_up"] += 1
            t["in_bytes"] += self.whole(col[18].get(index)) or 0
            t["out_bytes"] += self.whole(col[19].get(index)) or 0
        return list(tunnels.values())

    async def cisco(self, session, result, health, described):
        """Cisco Secure Firewall ASA and Firepower Threat Defense."""
        # "Cisco Adaptive Security Appliance Version 9.18(3)56" or
        # "Cisco Firepower Threat Defense, Version 7.2.5 (Build 208), ASA Version 9.18(3)53"
        match = re.search(r"Threat Defense,? Version (\d+(?:\.\d+)+)", described or "")
        match = match or re.search(
            r"Version (\d+\.\d+(?:\(\d+\)\d*)?)", described or ""
        )
        result["release"] = match.group(1) if match else None
        found = await session.get(self.ASA.values())
        value = {k: found.get(oid) for k, oid in self.ASA.items()}
        result["serial"] = self.text(value["serial"], 40)
        cpu = [
            v
            for v in (await session.walk(self.ASA_CPU, 64)).values()
            if self.whole(v, 0, 100) is not None
        ]
        used = await session.walk(self.ASA_MEMORY + ".5", 64)
        free = await session.walk(self.ASA_MEMORY + ".6", 64)
        total_used = sum(self.whole(v) or 0 for v in used.values())
        total = total_used + sum(self.whole(v) or 0 for v in free.values())
        states = {self.whole(value["ha_primary"]), self.whole(value["ha_secondary"])}
        health.update(
            cpu=max(cpu) if cpu else None,
            memory=round(100 * total_used / total) if total else None,
            sessions=self.whole(value["sessions"], 0, 10**9),
            tunnels=self.whole(value["tunnels"], 0, 10**6),
            remote_users=self.whole(value["remote_users"], 0, 10**6),
            # cfwHardwareStatusValue: active(9), standby(10) once failover is on.
            ha="active-passive"
            if states & {9, 10}
            else "standalone"
            if states - {None}
            else None,
        )
        if states & {9, 10}:
            for unit in ("primary", "secondary"):
                if "this device" in (self.text(value[f"ha_{unit}_unit"]) or ""):
                    health["ha_role"] = {9: "active", 10: "standby"}.get(
                        self.whole(value[f"ha_{unit}"])
                    )
        # cikeTunnelTable lists the IKE (phase 1) tunnels that are up; IPsec SAs
        # (cipSecTunnelTable) carry the 64-bit byte counters.
        ike = await self.columns(session, self.ASA_IKE, (4, 7, 8, 16))
        sa = await self.columns(session, self.ASA_IPSEC, (2, 27, 40))
        traffic: dict = {}
        for index, parent in sa[2].items():
            pair = traffic.setdefault(parent, [0, 0])
            pair[0] += self.whole(sa[27].get(index)) or 0
            pair[1] += self.whole(sa[40].get(index)) or 0
        tunnels = []
        for index, remote in ike[8].items():
            peer = self.address(remote)
            name = self.text(ike[7].get(index), 64) or peer or f"tunnel {index}"
            active = self.whole(ike[16].get(index))
            moved = traffic.get(int(index)) if index.isdigit() else None
            tunnels.append(
                {
                    "name": name,
                    "peer": peer,
                    "kind": "ipsec",
                    "status": "up",
                    "uptime_seconds": uptime_seconds(active // 100)
                    if active is not None
                    else None,
                    "in_bytes": moved[0] if moved else None,
                    "out_bytes": moved[1] if moved else None,
                    "selectors": sum(1 for p in sa[2].values() if str(p) == index),
                }
            )
        return tunnels

    async def paloalto(self, session, result, health, described):
        found = await session.get(self.PAN.values())
        value = {k: found.get(oid) for k, oid in self.PAN.items()}
        result["serial"] = self.text(value["serial"], 40)
        result["release"] = self.text(value["release"], 40)
        mode = (self.text(value["ha_mode"], 20) or "").lower()
        state = (self.text(value["ha_state"], 20) or "").lower()
        health.update(
            sessions=self.whole(value["sessions"], 0, 10**9),
            remote_users=self.whole(value["gp_tunnels"], 0, 10**6),
            ha={
                "disabled": "standalone",
                "active-passive": "active-passive",
                "active-active": "active-active",
            }.get(mode),
            ha_role=state
            if state in ("active", "passive", "active-primary", "active-secondary")
            else None,
        )
        # hrProcessorLoad.2 is the data plane; .1 the management plane.
        load = await session.get([self.LOAD + ".2", self.LOAD + ".1"])
        cpu = self.whole(load.get(self.LOAD + ".2"), 0, 100)
        health["cpu"] = (
            cpu if cpu is not None else self.whole(load.get(self.LOAD + ".1"), 0, 100)
        )
        if not result["model"]:
            match = re.search(r"\b(PA-\w+)", described or "")
            result["model"] = match.group(1) if match else None

    async def watchguard(self, session, result, health, described):
        found = await session.get(self.WG.values())
        value = {k: found.get(oid) for k, oid in self.WG.items()}
        release = self.text(value["release"], 80)
        match = re.search(r"(\d+\.\d+(?:\.\d+)*)", release or "")
        result["release"] = match.group(1) if match else release
        cpu = self.whole(value["cpu"], 0, 10000)  # hundredths of a percent
        health.update(
            cpu=round(cpu / 100) if cpu is not None else None,
            sessions=self.whole(value["sessions"], 0, 10**9),
        )
        # wgIpsecTunnelTable: one row per active IPsec SA pair. A gateway with no
        # row has no tunnel up; the hub marks one it knew as down.
        col = await self.columns(session, self.WG_VPN, (2, 3, 17, 28, 29))
        tunnels: dict = {}
        for index, remote in col[3].items():
            peer = self.address(remote)
            if not peer:
                continue
            t = tunnels.setdefault(
                peer,
                {
                    "name": peer,
                    "peer": peer,
                    "kind": "ipsec",
                    "status": "up",
                    "uptime_seconds": None,
                    "in_bytes": 0,
                    "out_bytes": 0,
                    "selectors": 0,
                },
            )
            t["selectors"] += 1
            t["in_bytes"] += 1024 * (self.whole(col[28].get(index)) or 0)
            t["out_bytes"] += 1024 * (self.whole(col[29].get(index)) or 0)
            age = self.whole(col[17].get(index), 0, UPTIME_MAX)
            if age is not None:
                t["uptime_seconds"] = max(t["uptime_seconds"] or 0, age)
        return list(tunnels.values())

    async def sonicwall(self, session, result, health):
        found = await session.get(self.SONIC.values())
        value = {k: found.get(oid) for k, oid in self.SONIC.items()}
        result["model"] = self.text(value["model"], 80) or result["model"]
        result["serial"] = self.text(value["serial"], 40)
        release = self.text(value["release"], 80)
        match = re.search(r"(\d+\.\d+(?:\.\d+)*(?:-\w+)?)", release or "")
        result["release"] = match.group(1) if match else release
        health.update(
            cpu=self.whole(value["cpu"], 0, 100),
            memory=self.whole(value["memory"], 0, 100),
            sessions=self.whole(value["sessions"], 0, 10**9),
        )
        # sonicSAStatTable lists active SAs only: peer gateway (2), encrypted (9) and
        # decrypted (11) bytes, policy name (14).
        col = await self.columns(session, self.SONIC_VPN, (2, 9, 11, 14))
        tunnels: dict = {}
        for index, remote in col[2].items():
            peer = self.address(remote)
            if not peer:
                continue
            name = self.text(col[14].get(index), 64) or peer
            t = tunnels.setdefault(
                name,
                {
                    "name": name,
                    "peer": peer,
                    "kind": "ipsec",
                    "status": "up",
                    "uptime_seconds": None,
                    "in_bytes": 0,
                    "out_bytes": 0,
                    "selectors": 0,
                },
            )
            t["selectors"] += 1
            t["in_bytes"] += self.whole(col[11].get(index)) or 0
            t["out_bytes"] += self.whole(col[9].get(index)) or 0
        return list(tunnels.values())

    async def sophos(self, session, result, health):
        found = await session.get(self.SOPHOS.values())
        value = {k: found.get(oid) for k, oid in self.SOPHOS.items()}
        result["model"] = self.text(value["model"], 80) or result["model"]
        result["serial"] = self.text(value["serial"], 40)
        release = self.text(value["release"], 80)
        match = re.search(r"(\d+\.\d+(?:\.\d+)*)", release or "")
        result["release"] = match.group(1) if match else release
        health.update(
            memory=self.whole(value["memory"], 0, 100),
            disk=self.whole(value["disk"], 0, 100),
        )
        # sfosIPSecVpnTunnelTable: name (2), status (9: 0 inactive, 1 active,
        # 2 partially active), activated (10: 0 off, 1 on). Switched-off rows are left out.
        col = await self.columns(session, self.SOPHOS_VPN, (2, 3, 9, 10))
        tunnels = []
        for index, raw in col[2].items():
            name = self.text(raw, 64)
            status = self.whole(col[9].get(index))
            if not name or status is None or self.whole(col[10].get(index)) == 0:
                continue
            tunnels.append(
                {
                    "name": name,
                    "peer": None,
                    "kind": "ipsec",
                    "status": "up" if status in (1, 2) else "down",
                    "uptime_seconds": None,
                    "in_bytes": None,
                    "out_bytes": None,
                    "description": self.text(col[3].get(index), 120),
                }
            )
        return tunnels

    async def checkpoint(self, session, result, health):
        found = await session.get(self.CHECKPOINT.values())
        value = {k: found.get(oid) for k, oid in self.CHECKPOINT.items()}
        result["release"] = self.text(value["release"], 40)
        total = self.whole(value["memory_total"])
        free = self.whole(value["memory_free"])
        health.update(
            cpu=self.whole(value["cpu"], 0, 100),
            memory=round(100 * (total - free) / total)
            if total and free is not None and free <= total
            else None,
            sessions=self.whole(value["sessions"], 0, 10**9),
        )
        # tunnelTable: peer address (1), peer object name (2), state (3).
        col = await self.columns(session, self.CHECKPOINT_VPN, (1, 2, 3))
        tunnels: dict = {}
        for index, state in col[3].items():
            peer = self.address(col[1].get(index))
            name = self.text(col[2].get(index), 64) or peer
            state = self.whole(state)
            if not name or state is None or state == 4:  # 4: being destroyed
                continue
            t = tunnels.setdefault(
                name,
                {
                    "name": name,
                    "peer": peer,
                    "kind": "ipsec",
                    "status": "down",
                    "uptime_seconds": None,
                    "in_bytes": None,
                    "out_bytes": None,
                },
            )
            if state == 3:
                t["status"] = "up"
        return list(tunnels.values())

    async def juniper(self, session, result, health, described):
        match = re.search(r"JUNOS\s+([\w.\-]+)", described or "")
        result["release"] = match.group(1).rstrip(",") if match else None
        if not result["model"]:
            match = re.search(r"\b(v?srx[\w-]*)", described or "", re.IGNORECASE)
            result["model"] = match.group(1).upper() if match else None
        col = await self.columns(session, self.SRX_SPU, (4, 5, 6))

        def average(values):
            numbers = [
                n for n in (self.whole(v, 0, 100) for v in values) if n is not None
            ]
            return round(sum(numbers) / len(numbers)) if numbers else None

        sessions = [
            n
            for n in (self.whole(v, 0, 10**9) for v in col[6].values())
            if n is not None
        ]
        health.update(
            cpu=average(col[4].values()),
            memory=average(col[5].values()),
            sessions=sum(sessions) if sessions else None,
        )

    async def interfaces(self, session, addressed=True):
        names = await session.walk(self.IFX + "1", self.PORT_LIMIT)
        if not names:
            names = await session.walk(self.IF + "2", self.PORT_LIMIT)
        if not names:
            return None
        oper = await session.walk(self.IF + "8", self.PORT_LIMIT)
        admin = await session.walk(self.IF + "7", self.PORT_LIMIT)
        rate = await session.walk(self.IFX + "15", self.PORT_LIMIT)
        alias = await session.walk(self.IFX + "18", self.PORT_LIMIT)

        async def octets():
            return (
                await session.walk(self.IFX + "6", self.PORT_LIMIT),
                await session.walk(self.IFX + "10", self.PORT_LIMIT),
                time.monotonic(),
            )

        first_in, first_out, began = await octets()
        await asyncio.sleep(2)
        last_in, last_out, ended = await octets()
        elapsed = max(ended - began, 0.5)

        def bps(before, after, index):
            a, b = self.whole(before.get(index)), self.whole(after.get(index))
            if a is None or b is None or b < a:
                return None
            return min(int((b - a) * 8 / elapsed), 10**13)

        addresses: dict = {}
        try:
            # IP-MIB ipAddrTable: each interface address, for the Network column.
            owner = (
                await session.walk(self.ADDR + ".2", self.PORT_LIMIT)
                if addressed
                else {}
            )
            masks = (
                await session.walk(self.ADDR + ".3", self.PORT_LIMIT) if owner else {}
            )
            for ip, index in owner.items():
                try:
                    net = ipaddress.ip_network(f"{ip}/{masks.get(ip)}", strict=False)
                except ValueError:
                    continue
                if not ip.startswith("127."):
                    addresses.setdefault(str(index), []).append(f"{ip}/{net.prefixlen}")
        except QueryError:
            addresses = {}
        self.names = {}
        ports, seen = [], set()
        for index, raw in names.items():
            name = self.text(raw, 64)
            if not name or name in seen:
                continue
            seen.add(name)
            self.names[index] = name
            state = (
                "connected"
                if oper.get(index) == 1
                else "disabled"
                if admin.get(index) == 2
                else "notconnect"
            )
            mbps = self.whole(rate.get(index), 1, 10**6)
            ports.append(
                {
                    "port": name,
                    "state": state,
                    "speed": mbps,
                    "vlan": None,
                    "description": self.text(alias.get(index), 120),
                    "rx_bps": bps(first_in, last_in, index),
                    "tx_bps": bps(first_out, last_out, index),
                    "address": ", ".join(addresses.get(index, [])[:4]) or None,
                }
            )
        return ports


class SnmpSwitch(SnmpFirewall):
    """Any switch read over SNMP, for switches whose API Stratum does not use.

    Standard MIBs only, GET and GETBULK only: SNMPv2-MIB system, ENTITY-MIB for the
    chassis model, serial and software, IF-MIB ports and rates, BRIDGE-MIB and
    Q-BRIDGE-MIB for access VLANs, trunks and learned MACs, LLDP-MIB neighbors, plus
    Cisco's VTP and VLAN-membership MIBs because Catalyst switches leave Q-BRIDGE
    port VLANs out. A table the switch does not offer reads as unavailable.
    """

    NOUN = "switches over SNMP"
    ENTITY = "1.3.6.1.2.1.47.1.1.1.1."
    BASE_PORT = "1.3.6.1.2.1.17.1.4.1.2"
    PVID = "1.3.6.1.2.1.17.7.1.4.5.1.1"
    STATIC_EGRESS = "1.3.6.1.2.1.17.7.1.4.3.1.2"
    STATIC_UNTAGGED = "1.3.6.1.2.1.17.7.1.4.3.1.4"
    CURRENT_EGRESS = "1.3.6.1.2.1.17.7.1.4.2.1.4"
    CURRENT_UNTAGGED = "1.3.6.1.2.1.17.7.1.4.2.1.5"
    VLAN_FDB = "1.3.6.1.2.1.17.7.1.4.2.1.3"
    FDB_PORT = "1.3.6.1.2.1.17.7.1.2.2.1.2"
    FDB_STATUS = "1.3.6.1.2.1.17.7.1.2.2.1.3"
    CISCO_TRUNK = "1.3.6.1.4.1.9.9.46.1.6.1.1.14"
    CISCO_ACCESS = "1.3.6.1.4.1.9.9.68.1.2.2.1.2"
    LLDP_LOCAL = "1.0.8802.1.1.2.1.3.7.1."
    LLDP_REMOTE = "1.0.8802.1.1.2.1.4.1.1."
    LLDP_ADDRESS = "1.0.8802.1.1.2.1.4.2.1.3"
    # ethernetCsmacd, fastEther, fastEtherFX, gigabitEthernet, ieee8023adLag
    PORT_TYPES = (6, 62, 69, 117, 161)
    # lldpRemSysCapEnabled bits, most significant first (LLDP-MIB LldpSystemCapabilitiesMap).
    CAPABILITIES = (
        None,
        "repeater",
        "bridge",
        "access-point",
        "router",
        "telephone",
        "docsis",
        "station",
    )
    LEARNED_LIMIT = 8192
    # POWER-ETHERNET-MIB (RFC 3621) pethMainPsePower and pethMainPseConsumptionPower,
    # in watts per stack member or module.
    POE_BUDGET = "1.3.6.1.2.1.105.1.3.1.1.2"
    POE_USED = "1.3.6.1.2.1.105.1.3.1.1.4"
    # EtherLike-MIB dot3StatsTable: alignment errors 2, FCS errors 3, duplex status 19.
    DOT3 = "1.3.6.1.2.1.10.7.2.1."
    # When to stop reading cables (loop time). 0: not with this poll (observe).
    links_until = 0.0

    async def read(self, session):
        system = await session.get(self.SYSTEM + n for n in ("1.0", "3.0", "5.0"))
        if not system:
            return {
                "status": "error",
                "reason": "The switch answered but allows no SNMP reads",
            }
        described = self.text(system.get(self.SYSTEM + "1.0"), 255)
        ticks = self.whole(system.get(self.SYSTEM + "3.0"))
        result = {
            "status": "online",
            "hostname": self.text(system.get(self.SYSTEM + "5.0")),
            "uptime_seconds": uptime_seconds(ticks // 100)
            if ticks is not None
            else None,
            **await self.chassis(session, described),
        }
        try:
            ports, by_index = await self.interfaces(session)
        except QueryError:
            raise
        except Exception:  # noqa: BLE001 - identity stands without interfaces
            ports, by_index = None, {}
        result["ports"] = ports
        if ports is None:
            result.update(status="partial", reason="Interfaces unavailable")
        bridge: dict = {}
        if ports:
            try:
                bridge = await self.vlans(session, by_index)
            except QueryError:
                raise
            except Exception:  # noqa: BLE001 - VLANs are optional
                bridge = {}
        result["neighbors"] = await self.optional(self.neighbors, session, by_index)
        result["_learned"] = await self.optional(
            self.learned, session, bridge.get("ports", {}), by_index
        )
        result.update(await self.optional(self.power, session) or {})
        if by_index and self.links_until > asyncio.get_running_loop().time() + 1:
            # Last, so that nothing else waits for it. Its own time limit.
            with contextlib.suppress(Exception):
                async with asyncio.timeout_at(self.links_until):
                    result["_links"] = await self.links(session, by_index)
        return result

    async def power(self, session):
        budgets = await session.walk(self.POE_BUDGET, 64)
        used = await session.walk(self.POE_USED, 64) if budgets else {}
        return poe_units(
            poe_unit(i, used.get(i), budgets[i])
            for i in sorted(budgets, key=_index_key)
        )

    async def links(self, session, by_index):
        """Damaged frames and duplex of each port, from IF-MIB and EtherLike-MIB."""
        total = await session.walk(self.IF + "14", 1024)
        align = await session.walk(self.DOT3 + "2", 1024)
        fcs = await session.walk(self.DOT3 + "3", 1024)
        duplex = await session.walk(self.DOT3 + "19", 1024)
        return [
            link_row(
                row["port"],
                crc=link_total(align.get(i), fcs.get(i)),
                errors=link_count(total.get(i)),
                duplex={2: "half", 3: "full"}.get(duplex.get(i)),
            )
            for i, row in by_index.items()
        ]

    async def optional(self, method, *args):
        try:
            return await method(*args)
        except QueryError:
            raise
        except Exception:  # noqa: BLE001 - optional tables cannot invalidate the poll
            return None

    @staticmethod
    def release_from(described):
        match = re.search(
            r"(?i)\b(?:version|revision|release|junos|software)\s*:?\s*v?"
            r"((?:[a-z]{1,3}\.)?\d[\w.()-]*)",
            described or "",
        )
        return match.group(1).rstrip(".-")[:80] if match else None

    async def chassis(self, session, described):
        """Model, serial and release from the first chassis in ENTITY-MIB."""
        classes = await session.walk(self.ENTITY + "5", 512)
        index = next(
            (
                i
                for i, v in sorted(classes.items(), key=lambda kv: _index_key(kv[0]))
                if v == 3
            ),
            None,
        )
        found = {}
        if index is not None:
            found = await session.get(
                self.ENTITY + f"{column}.{index}" for column in (2, 10, 11, 13)
            )

        def column(n, limit=80):
            return self.text(found.get(f"{self.ENTITY}{n}.{index}"), limit)

        return {
            "model": column(13)
            or column(2)
            or (described or "").split(",")[0][:80]
            or None,
            "serial": column(11, 40),
            "release": column(10) or self.release_from(described),
        }

    async def interfaces(self, session):
        """(ports, {ifIndex: port}) for physical ports and port channels."""
        types = await session.walk(self.IF + "3", 1024)
        keep = {i for i, t in types.items() if t in self.PORT_TYPES}
        if not keep:
            return None, {}
        names = await session.walk(self.IFX + "1", 1024)
        if not names:
            names = await session.walk(self.IF + "2", 1024)
        oper = await session.walk(self.IF + "8", 1024)
        admin = await session.walk(self.IF + "7", 1024)
        rate = await session.walk(self.IFX + "15", 1024)
        alias = await session.walk(self.IFX + "18", 1024)

        async def octets():
            return (
                await session.walk(self.IFX + "6", 1024),
                await session.walk(self.IFX + "10", 1024),
                time.monotonic(),
            )

        first_in, first_out, began = await octets()
        await asyncio.sleep(2)
        last_in, last_out, ended = await octets()
        elapsed = max(ended - began, 0.5)

        def bps(before, after, i):
            a, b = self.whole(before.get(i)), self.whole(after.get(i))
            if a is None or b is None or b < a:
                return None
            return min(int((b - a) * 8 / elapsed), 10**13)

        ports, by_index, seen = [], {}, set()
        for i in sorted(keep, key=_index_key):
            name = self.text(names.get(i), 64)
            if not name or name in seen:
                continue
            seen.add(name)
            mbps = self.whole(rate.get(i), 1, 10**7)
            row = {
                "port": name,
                "state": "connected"
                if oper.get(i) == 1
                else "disabled"
                if admin.get(i) == 2
                else "notconnect",
                "speed": speed(mbps * 10**6) if mbps else None,
                "vlan": None,
                "description": self.text(alias.get(i), 120),
                "rx_bps": bps(first_in, last_in, i),
                "tx_bps": bps(first_out, last_out, i),
                "if_index": int(i),
            }
            ports.append(row)
            by_index[i] = row
        return ports, by_index

    @staticmethod
    def members(bitmap):
        """Bridge port numbers set in a Q-BRIDGE PortList (port 1 is the high bit)."""
        if not isinstance(bitmap, bytes):
            return set()
        return {
            octet * 8 + bit + 1
            for octet, value in enumerate(bitmap)
            for bit in range(8)
            if value & (0x80 >> bit)
        }

    @staticmethod
    def vlan_of(index):
        """The VLAN id at the end of a table index, when it is one."""
        last = index.rsplit(".", 1)[-1]
        return int(last) if last.isdigit() and 1 <= int(last) <= 4094 else None

    async def vlans(self, session, by_index):
        """Access VLAN or "trunk" on each port. Returns {"ports": {bridge port: ifIndex}}."""
        base = {
            int(k): str(v)
            for k, v in (await session.walk(self.BASE_PORT, 1024)).items()
            if k.isdigit() and self.whole(v, 1) is not None
        }
        tagged: set[int] = set()
        egress = await session.walk(self.STATIC_EGRESS, 4094)
        untagged = await session.walk(self.STATIC_UNTAGGED, 4094)
        if not egress:
            egress = await session.walk(self.CURRENT_EGRESS, 4094)
            untagged = await session.walk(self.CURRENT_UNTAGGED, 4094)
        for index, bitmap in egress.items():
            tagged |= self.members(bitmap) - self.members(untagged.get(index))
        pvid = await session.walk(self.PVID, 1024)
        for bridge_port, i in base.items():
            row = by_index.get(i)
            if not row:
                continue
            if bridge_port in tagged:
                row["vlan"] = "trunk"
            elif self.whole(pvid.get(str(bridge_port)), 1, 4094) is not None:
                row["vlan"] = pvid[str(bridge_port)]
        # Catalyst: VTP trunk status and the access VLAN, by ifIndex.
        trunking = await session.walk(self.CISCO_TRUNK, 1024)
        access = await session.walk(self.CISCO_ACCESS, 1024) if trunking else {}
        for i, row in by_index.items():
            if trunking.get(i) == 1:
                row["vlan"] = "trunk"
            elif self.whole(access.get(i), 1, 4094) is not None:
                row["vlan"] = access[i]
        return {"ports": base}

    async def learned(self, session, base, by_index):
        """MACs learned on each port, from dot1qTpFdbPort. None when not offered."""
        rows = await session.walk(self.FDB_PORT, self.LEARNED_LIMIT)
        if not rows:
            return None
        status = await session.walk(self.FDB_STATUS, self.LEARNED_LIMIT)
        # The forwarding database id is usually the VLAN id; dot1qVlanFdbId says when not.
        fdb = {}
        for index, value in (await session.walk(self.VLAN_FDB, 4094)).items():
            vlan = self.vlan_of(index)
            if vlan and self.whole(value) is not None:
                fdb[value] = vlan
        out = []
        for index, bridge_port in rows.items():
            parts = index.split(".")
            if len(parts) != 7 or not all(p.isdigit() for p in parts):
                continue
            if status.get(index, 3) != 3:  # 3 learned; skip self, mgmt and other
                continue
            row = by_index.get(base.get(bridge_port))
            fid = int(parts[0])
            vlan = fdb.get(fid, fid if 1 <= fid <= 4094 else None)
            octets = [int(p) for p in parts[1:]]
            if not row or vlan is None or any(o > 255 for o in octets):
                continue
            if octets[0] & 1:  # group addresses are not clients
                continue
            mac = ":".join(f"{o:02x}" for o in octets)
            out.append(
                {
                    "port": row["port"],
                    "mac": mac,
                    "vlan": vlan,
                    "ip": None,
                    "name": None,
                }
            )
        return out

    async def neighbors(self, session, by_index):
        """LLDP neighbors. None when the switch offers no LLDP-MIB."""
        names = await session.walk(self.LLDP_REMOTE + "9", 1024)
        ports = await session.walk(self.LLDP_REMOTE + "7", 1024)
        if not names and not ports:
            return None
        port_desc = await session.walk(self.LLDP_REMOTE + "8", 1024)
        caps = await session.walk(self.LLDP_REMOTE + "12", 1024)
        system = await session.walk(self.LLDP_REMOTE + "10", 1024)
        addresses: dict[str, str] = {}
        for index in await session.walk(self.LLDP_ADDRESS, 1024):
            # timeMark.localPort.remIndex.subtype.length.address…  (subtype 1: IPv4)
            parts = index.split(".")
            if len(parts) == 9 and parts[3] == "1" and parts[4] == "4":
                addresses.setdefault(".".join(parts[:3]), ".".join(parts[5:]))
        local_id = await session.walk(self.LLDP_LOCAL + "3", 1024)
        local_desc = await session.walk(self.LLDP_LOCAL + "4", 1024)
        by_name = {row["port"]: row for row in by_index.values()}

        def local(number):
            for table in (local_desc, local_id):
                name = self.text(table.get(number), 64)
                if name in by_name:
                    return name
            # Many switches number LLDP ports by ifIndex.
            row = by_index.get(number)
            return row["port"] if row else self.text(local_desc.get(number), 64)

        out = []
        for index in list(dict.fromkeys([*names, *ports]))[:512]:
            parts = index.split(".")
            if len(parts) != 3:
                continue
            port = local(parts[1])
            if not port:
                continue
            bits = caps.get(index)
            enabled = [
                name
                for n, name in enumerate(self.CAPABILITIES)
                if name
                and isinstance(bits, bytes)
                and bits[:1]
                and bits[0] & (0x80 >> n)
            ]
            out.append(
                {
                    "port": port,
                    "remote_name": self.text(names.get(index), 120),
                    "remote_address": addresses.get(index),
                    "remote_port": self.text(port_desc.get(index), 64)
                    or self.text(ports.get(index), 64),
                    "protocol": "LLDP",
                    "platform": self.text(system.get(index), 120),
                    "capabilities": enabled,
                }
            )
        return out


def _index_key(index):
    return tuple(int(p) if p.isdigit() else 0 for p in str(index).split("."))


class MerakiDashboard:
    """The Meraki Dashboard API reader (meraki.py). Hub only: site connectors carry
    no meraki module and never poll a Meraki organization."""

    def __init__(self, transport=None):
        self.transport = transport

    async def collect(self, address: str, username: str, password: str) -> dict:
        import meraki

        return await meraki.Dashboard(self.transport).collect(
            address, username, password
        )


class FortiMember:
    """A FortiSwitch or FortiAP. Its FortiGate's poll writes its samples (fortinet.py)."""

    def __init__(self, transport=None):
        self.transport = transport

    async def collect(self, address: str, username: str, password: str) -> dict:
        raise ValueError("Polled through its FortiGate")


class MerakiMember:
    """A Meraki MS switch or MX appliance. Its organization's poll writes its samples."""

    def __init__(self, transport=None):
        self.transport = transport

    async def collect(self, address: str, username: str, password: str) -> dict:
        raise ValueError("Polled through its Meraki organization")


class SnmpUps(SnmpFirewall):
    """A UPS read over SNMP through its network management card. GET and GETBULK only.

    UPS-MIB (RFC 1628) first: Eaton, CyberPower, Vertiv (Liebert), Tripp Lite and
    most cards publish it. APC PowerNet-MIB when the card is APC's or RFC 1628 is
    missing. Nothing here can switch the UPS, its outlets or a self-test: the UPS
    control groups are never named. Values the card does not publish read as None.
    """

    NOUN = "UPS units"
    UPS = "1.3.6.1.2.1.33.1."
    RFC: ClassVar[dict] = {
        "maker": "1.3.6.1.2.1.33.1.1.1.0",  # upsIdentManufacturer
        "model": "1.3.6.1.2.1.33.1.1.2.0",  # upsIdentModel
        "release": "1.3.6.1.2.1.33.1.1.3.0",  # upsIdentUPSSoftwareVersion
        "agent": "1.3.6.1.2.1.33.1.1.4.0",  # upsIdentAgentSoftwareVersion
        "name": "1.3.6.1.2.1.33.1.1.5.0",  # upsIdentName
        "battery": "1.3.6.1.2.1.33.1.2.1.0",  # upsBatteryStatus
        "on_battery": "1.3.6.1.2.1.33.1.2.2.0",  # upsSecondsOnBattery
        "minutes": "1.3.6.1.2.1.33.1.2.3.0",  # upsEstimatedMinutesRemaining
        "charge": "1.3.6.1.2.1.33.1.2.4.0",  # upsEstimatedChargeRemaining, percent
        "battery_volts": "1.3.6.1.2.1.33.1.2.5.0",  # upsBatteryVoltage, 0.1 V DC
        "battery_temp": "1.3.6.1.2.1.33.1.2.7.0",  # upsBatteryTemperature, degrees C
        "source": "1.3.6.1.2.1.33.1.4.1.0",  # upsOutputSource
        "out_hz": "1.3.6.1.2.1.33.1.4.2.0",  # upsOutputFrequency, 0.1 Hz
        "alarms": "1.3.6.1.2.1.33.1.6.1.0",  # upsAlarmsPresent
        "test": "1.3.6.1.2.1.33.1.7.3.0",  # upsTestResultsSummary
        "va": "1.3.6.1.2.1.33.1.9.5.0",  # upsConfigOutputVA
        "watts": "1.3.6.1.2.1.33.1.9.6.0",  # upsConfigOutputPower
    }
    RFC_INPUT = (
        "1.3.6.1.2.1.33.1.3.3.1."  # upsInputEntry: 2 frequency (0.1 Hz), 3 voltage
    )
    RFC_OUTPUT = (
        "1.3.6.1.2.1.33.1.4.4.1."  # upsOutputEntry: 2 voltage, 4 power W, 5 load %
    )
    RFC_ALARM = "1.3.6.1.2.1.33.1.6.2.1.2"  # upsAlarmDescr: a well-known alarm OID
    WELL_KNOWN = "1.3.6.1.2.1.33.1.6.3."
    ALARMS: ClassVar[dict] = {
        1: "Battery needs replacing",
        2: "On battery",
        3: "Battery low",
        4: "Battery depleted",
        5: "Temperature out of range",
        6: "Input power out of tolerance",
        7: "Output out of tolerance",
        8: "Output overload",
        9: "On bypass",
        10: "Bypass out of tolerance",
        11: "Output off as requested",
        12: "UPS off as requested",
        13: "Charger failed",
        14: "Output off",
        15: "UPS system off",
        16: "Fan failure",
        17: "Fuse failure",
        18: "General fault",
        19: "Self-test failed",
        20: "Communication with the UPS lost",
        21: "Awaiting power",
        22: "Shutdown pending",
        23: "Shutdown imminent",
        24: "Self-test in progress",
    }
    RFC_BATTERY: ClassVar[dict] = {2: "normal", 3: "low", 4: "depleted"}
    # other, none, normal, bypass, battery, booster, reducer
    RFC_SOURCE: ClassVar[dict] = {
        1: "other",
        2: "off",
        3: "mains",
        4: "bypass",
        5: "battery",
        6: "boost",
        7: "trim",
    }
    RFC_TEST: ClassVar[dict] = {
        1: "passed",
        2: "warning",
        3: "failed",
        4: "aborted",
        5: "running",
        6: "none",
    }
    # PowerNet-MIB upsBasic*, upsAdv* (APC Network Management Card 2 and 3).
    APC: ClassVar[dict] = {
        "model": "1.3.6.1.4.1.318.1.1.1.1.1.1.0",  # upsBasicIdentModel
        "name": "1.3.6.1.4.1.318.1.1.1.1.1.2.0",  # upsBasicIdentName
        "release": "1.3.6.1.4.1.318.1.1.1.1.2.1.0",  # upsAdvIdentFirmwareRevision
        "serial": "1.3.6.1.4.1.318.1.1.1.1.2.3.0",  # upsAdvIdentSerialNumber
        "battery": "1.3.6.1.4.1.318.1.1.1.2.1.1.0",  # upsBasicBatteryStatus
        "on_battery": "1.3.6.1.4.1.318.1.1.1.2.1.2.0",  # upsBasicBatteryTimeOnBattery, ticks
        "charge": "1.3.6.1.4.1.318.1.1.1.2.2.1.0",  # upsAdvBatteryCapacity, percent
        "battery_temp": "1.3.6.1.4.1.318.1.1.1.2.2.2.0",  # upsAdvBatteryTemperature, C
        "runtime": "1.3.6.1.4.1.318.1.1.1.2.2.3.0",  # upsAdvBatteryRunTimeRemaining, ticks
        "replace": "1.3.6.1.4.1.318.1.1.1.2.2.4.0",  # upsAdvBatteryReplaceIndicator
        "in_volts": "1.3.6.1.4.1.318.1.1.1.3.2.1.0",  # upsAdvInputLineVoltage
        "in_hz": "1.3.6.1.4.1.318.1.1.1.3.2.4.0",  # upsAdvInputFrequency
        "source": "1.3.6.1.4.1.318.1.1.1.4.1.1.0",  # upsBasicOutputStatus
        "out_volts": "1.3.6.1.4.1.318.1.1.1.4.2.1.0",  # upsAdvOutputVoltage
        "out_hz": "1.3.6.1.4.1.318.1.1.1.4.2.2.0",  # upsAdvOutputFrequency
        "load": "1.3.6.1.4.1.318.1.1.1.4.2.3.0",  # upsAdvOutputLoad, percent
        "test": "1.3.6.1.4.1.318.1.1.1.7.2.3.0",  # upsAdvTestDiagnosticsResults
        "test_date": "1.3.6.1.4.1.318.1.1.1.7.2.4.0",  # upsAdvTestLastDiagnosticsDate
    }
    APC_BATTERY: ClassVar[dict] = {2: "normal", 3: "low", 4: "fault"}
    APC_SOURCE: ClassVar[dict] = {
        2: "mains",
        3: "battery",
        4: "boost",
        5: "off",
        6: "bypass",
        7: "off",
        8: "other",
        9: "bypass",
        10: "bypass",
        11: "off",
        12: "trim",
        13: "mains",  # eco mode
    }
    APC_TEST: ClassVar[dict] = {1: "passed", 2: "failed", 3: "aborted", 4: "running"}
    VENDORS: ClassVar[dict] = {
        "1.3.6.1.4.1.318.": "apc",
        "1.3.6.1.4.1.534.": "eaton",
        "1.3.6.1.4.1.705.": "eaton",  # MGE, now Eaton
        "1.3.6.1.4.1.3808.": "cyberpower",
        "1.3.6.1.4.1.476.": "vertiv",
        "1.3.6.1.4.1.850.": "tripplite",
    }
    ALARM_LIMIT = 24

    async def read(self, session):
        system = await session.get(
            self.SYSTEM + n for n in ("1.0", "2.0", "3.0", "5.0")
        )
        if not system:
            return {
                "status": "error",
                "reason": "The UPS card answered but allows no SNMP reads",
            }
        ticks = self.whole(system.get(self.SYSTEM + "3.0"))
        vendor = self.vendor(system.get(self.SYSTEM + "2.0")) or "other"
        result = {
            "status": "online",
            "hostname": self.text(system.get(self.SYSTEM + "5.0")),
            "model": None,
            "serial": None,
            "release": None,
            "uptime_seconds": uptime_seconds(ticks // 100)
            if ticks is not None
            else None,
        }
        ups = dict.fromkeys(
            (
                "source",
                "battery",
                "charge",
                "runtime",
                "on_battery",
                "battery_temp",
                "battery_volts",
                "replace",
                "in_volts",
                "in_hz",
                "out_volts",
                "out_hz",
                "load",
                "watts",
                "va",
                "rated_watts",
                "test",
                "test_date",
            )
        )
        ups.update(vendor=vendor, mib=None, alarms=[], phases=None, maker=None)
        rfc = await session.get(self.RFC.values())
        if any(oid in rfc for oid in (self.RFC["battery"], self.RFC["source"])):
            ups["mib"] = "rfc1628"
            await self.rfc1628(session, rfc, result, ups)
        if vendor == "apc" or ups["mib"] is None:
            apc = await session.get(self.APC.values())
            if any(oid in apc for oid in (self.APC["battery"], self.APC["source"])):
                ups["mib"] = "powernet" if ups["mib"] is None else ups["mib"]
                self.powernet(apc, result, ups)
        if ups["mib"] is None:
            return {
                "status": "error",
                "reason": "The device answered SNMP but publishes neither the UPS-MIB "
                "(RFC 1628) nor APC PowerNet-MIB. Check it is a UPS network card.",
            }
        result["model"] = result["model"] or self.text(
            system.get(self.SYSTEM + "1.0"), 80
        )
        if ups["battery"] is None and ups["charge"] is None and ups["source"] is None:
            result["status"] = "partial"
        result["ups"] = ups
        return result

    def tenth(self, value, high):
        value = self.whole(value, 0, high * 10)
        return None if value is None else round(value / 10, 1)

    async def rfc1628(self, session, found, result, ups):
        get = found.get
        rfc = self.RFC
        result["model"] = self.text(get(rfc["model"]), 80)
        result["release"] = self.text(get(rfc["release"]), 60) or self.text(
            get(rfc["agent"]), 60
        )
        ups["maker"] = self.text(get(rfc["maker"]), 40)
        ups["battery"] = self.RFC_BATTERY.get(self.whole(get(rfc["battery"])))
        ups["source"] = self.RFC_SOURCE.get(self.whole(get(rfc["source"])))
        ups["charge"] = self.whole(get(rfc["charge"]), 0, 100)
        minutes = self.whole(get(rfc["minutes"]), 0, 100000)
        ups["runtime"] = None if minutes is None else minutes * 60
        ups["on_battery"] = self.whole(get(rfc["on_battery"]), 0, 10**8)
        ups["battery_temp"] = self.whole(get(rfc["battery_temp"]), 0, 150)
        ups["battery_volts"] = self.tenth(get(rfc["battery_volts"]), 2000)
        ups["out_hz"] = self.tenth(get(rfc["out_hz"]), 1000)
        ups["test"] = self.RFC_TEST.get(self.whole(get(rfc["test"])))
        ups["va"] = self.whole(get(rfc["va"]), 1, 10**7)
        ups["rated_watts"] = self.whole(get(rfc["watts"]), 1, 10**7)
        # Input and output tables: one row per phase. Single-phase units have one.
        try:
            inputs = await session.walk(self.RFC_INPUT[:-1], 64)
            outputs = await session.walk(self.RFC_OUTPUT[:-1], 64)
        except QueryError:
            inputs = outputs = {}

        def column(table, number, low, high):
            return [
                v
                for k, v in sorted(table.items())
                if k.startswith(f"{number}.") and self.whole(v, low, high) is not None
            ]

        volts = column(inputs, 3, 0, 1000)
        hertz = column(inputs, 2, 0, 10000)
        ups["phases"] = len(volts) or None
        ups["in_volts"] = min(volts) if volts else None
        ups["in_hz"] = round(hertz[0] / 10, 1) if hertz else None
        out_volts = column(outputs, 2, 0, 1000)
        watts = column(outputs, 4, 0, 10**7)
        loads = column(outputs, 5, 0, 200)
        ups["out_volts"] = min(out_volts) if out_volts else None
        ups["watts"] = sum(watts) if watts else None
        ups["load"] = max(loads) if loads else None
        alarms = self.whole(get(rfc["alarms"]), 0, 1000)
        if alarms:
            try:
                rows = await session.walk(self.RFC_ALARM, self.ALARM_LIMIT)
            except QueryError:
                rows = {}
            for value in rows.values():
                oid = value.decode() if isinstance(value, bytes) else str(value)
                number = (
                    oid[len(self.WELL_KNOWN) :]
                    if oid.startswith(self.WELL_KNOWN)
                    else ""
                )
                label = self.ALARMS.get(int(number)) if number.isdigit() else None
                label = label or "Vendor alarm"
                if label not in ups["alarms"]:
                    ups["alarms"].append(label)
            if not ups["alarms"]:
                ups["alarms"] = [f"{alarms} alarm{'s' if alarms > 1 else ''} present"]
        if "Battery needs replacing" in ups["alarms"]:
            ups["replace"] = True

    def powernet(self, found, result, ups):
        """APC values fill only what UPS-MIB left empty."""
        get = found.get
        apc = self.APC

        def fill(key, value):
            if ups.get(key) is None and value is not None:
                ups[key] = value

        result["model"] = result["model"] or self.text(get(apc["model"]), 80)
        result["serial"] = result["serial"] or self.text(get(apc["serial"]), 40)
        result["release"] = result["release"] or self.text(get(apc["release"]), 60)
        ups["maker"] = ups["maker"] or "APC"
        fill("battery", self.APC_BATTERY.get(self.whole(get(apc["battery"]))))
        fill("source", self.APC_SOURCE.get(self.whole(get(apc["source"]))))
        fill("charge", self.whole(get(apc["charge"]), 0, 100))
        fill("battery_temp", self.whole(get(apc["battery_temp"]), 0, 150))
        runtime = self.whole(get(apc["runtime"]), 0, 10**10)
        fill("runtime", None if runtime is None else runtime // 100)
        on_battery = self.whole(get(apc["on_battery"]), 0, 10**10)
        fill("on_battery", None if on_battery is None else on_battery // 100)
        replace = self.whole(get(apc["replace"]))
        if replace in (1, 2) and ups["replace"] is not True:
            ups["replace"] = replace == 2
        fill("in_volts", self.whole(get(apc["in_volts"]), 0, 1000))
        fill("in_hz", self.whole(get(apc["in_hz"]), 0, 1000))
        fill("out_volts", self.whole(get(apc["out_volts"]), 0, 1000))
        fill("out_hz", self.whole(get(apc["out_hz"]), 0, 1000))
        fill("load", self.whole(get(apc["load"]), 0, 200))
        fill("test", self.APC_TEST.get(self.whole(get(apc["test"]))))
        fill("test_date", self.text(get(apc["test_date"]), 20))


def esxi_moment(text):
    """Unix seconds of a time the host wrote, such as 2026-01-31T10:20:40Z."""
    moment = yang_moment(text)
    return None if moment is None else int(moment)


class EsxiProblem(UniFiProblem):
    """Why an ESXi host could not be read, in fixed text."""


class EsxiFault(ValueError):
    """A SOAP fault from the host. Only the fault's type name is kept."""


class Xml:
    """One element of a SOAP reply.

    A small reader on purpose: the Windows connector is a frozen build that ships
    only the standard library modules it used when it was built, so a signed update
    of this file must not import a new one. Document types are refused, so no entity
    beyond XML's own five and character references is ever expanded.
    """

    __slots__ = ("kids", "kind", "name", "tag", "text")
    TOKEN = re.compile(
        r"<!\[CDATA\[(.*?)\]\]>|<!--.*?-->|<\?.*?\?>"
        r"|<((?:[^<>\"']|\"[^\"<]*\"|'[^'<]*')*)>",
        re.DOTALL,
    )
    KIND = re.compile(r"""\s([\w.-]+:)?type\s*=\s*["']([^"'<]*)["']""")
    ENTITY = re.compile(r"&(#\d{1,7}|#x[0-9a-fA-F]{1,6}|amp|lt|gt|quot|apos);")
    NAMED: ClassVar[dict] = {
        "amp": "&",
        "lt": "<",
        "gt": ">",
        "quot": '"',
        "apos": "'",
    }
    DEPTH = 64

    def __init__(self, name, kind=None):
        self.name = name
        self.kind = kind  # The type attribute: xsi:type or a reference's type.
        self.tag = ""  # The opening tag as it came, for the other attributes.
        self.kids: list[Xml] = []
        self.text = ""

    @classmethod
    def _plain(cls, text):
        def one(found):
            code = found.group(1)
            if code[0] != "#":
                return cls.NAMED[code]
            number = int(code[1:]) if code[1] != "x" else int("0" + code[1:], 0)
            return chr(number) if number < 0x110000 else ""

        return cls.ENTITY.sub(one, text) if "&" in text else text

    @classmethod
    def read(cls, data: bytes):
        text = data.decode("utf-8", "replace")
        root = cls("")
        stack = [root]
        at = 0
        for found in cls.TOKEN.finditer(text):
            here = stack[-1]
            if not here.kids and found.start() > at:
                here.text += cls._plain(text[at : found.start()])
            at = found.end()
            if found.group(1) is not None:
                here.text += found.group(1)
                continue
            tag = found.group(2)
            if tag is None or tag.startswith("?"):
                continue
            if tag.startswith("!"):
                raise ValueError("Document types are not accepted")
            if tag.startswith("/"):
                if len(stack) < 2 or tag[1:].strip().split(":")[-1] != here.name:
                    raise ValueError("Unbalanced reply")
                stack.pop()
                continue
            closed = tag.endswith("/")
            name = tag.rstrip("/").split(None, 1)[0].split(":")[-1]
            # A reference's own type names the object; its xsi:type only says it is one.
            kinds = sorted(cls.KIND.findall(tag))
            node = cls(name, kinds[0][1].split(":")[-1] if kinds else None)
            node.tag = tag
            here.kids.append(node)
            if not closed:
                if len(stack) > cls.DEPTH:
                    raise ValueError("Reply nested too deeply")
                stack.append(node)
        if len(stack) != 1 or not root.kids:
            raise ValueError("Incomplete reply")
        return root

    def all(self, name):
        return [k for k in self.kids if k.name == name]

    def one(self, *path):
        """The element at a path of names, or None."""
        node: Xml | None = self
        for name in path:
            node = next((k for k in node.kids if k.name == name), None)
            if node is None:
                return None
        return node

    def get(self, *path, limit=128):
        """The printable text at a path, or None."""
        node = self.one(*path)
        if node is None:
            return None
        value = "".join(ch if ch.isprintable() else " " for ch in node.text)
        return value.strip()[:limit] or None

    def whole(self, *path, low=0, high=2**62):
        try:
            value = int(self.get(*path) or "")
        except ValueError:
            return None
        return value if low <= value <= high else None

    def flag(self, *path):
        return {"true": True, "1": True, "false": False, "0": False}.get(
            self.get(*path) or ""
        )


class EsxiHost(HttpsMonitor):
    """A VMware ESXi host over its vSphere Web Services API (SOAP, HTTPS 443).

    Every host answers it, also without vCenter and with the free license, and the
    built-in Read-only role is enough. The fixed operations sent, each marked
    System.View or System.Read in the API: RetrieveServiceContent, Login,
    CreateContainerView (a list held by this session), RetrievePropertiesEx,
    ContinueRetrievePropertiesEx, QueryNetworkHint, QueryPerf and Logout. Nothing
    here can change the host, a virtual switch or a virtual machine.
    """

    HOST_LIMIT = 40 * 1024 * 1024  # All replies of one poll together.
    VMS = 1024  # A host runs at most 1,024 virtual machines.
    NICS = 10  # A virtual machine has at most 10 network adapters.
    SAMPLES = 15  # Five minutes of the host's 20-second statistics.
    INTERVAL = 20
    # API versions this driver speaks, best first. A host accepts any it lists.
    VERSIONS = ("7.0.0.0", "6.7", "6.5", "6.0", "5.5")
    HOST_FIELDS = (
        "name",
        "summary.hardware",
        "summary.quickStats",
        "hardware.systemInfo",
        "runtime.inMaintenanceMode",
        "runtime.bootTime",
        "config.product",
        "config.network.vswitch",
        "config.network.proxySwitch",
        "config.network.portgroup",
        "config.network.pnic",
        "config.network.vnic",
        "configManager.networkSystem",
    )
    VM_FIELDS = (
        "name",
        "runtime.powerState",
        "guest.hostName",
        "guest.ipAddress",
        "guest.net",
        "guest.toolsRunningStatus",
        "summary.config",
        "summary.quickStats",
        "config.hardware.device",
    )
    # net.* counters read per adapter: average KB/s, and packets dropped per sample.
    COUNTERS: ClassVar[dict] = {
        ("net", "received", "average"): "rx",
        ("net", "transmitted", "average"): "tx",
        ("net", "droppedRx", "summation"): "rx_drops",
        ("net", "droppedTx", "summation"): "tx_drops",
    }
    POWER: ClassVar[dict] = {
        "poweredOn": "on",
        "poweredOff": "off",
        "suspended": "suspended",
    }
    ADAPTERS: ClassVar[dict] = {
        "VirtualVmxnet3": "VMXNET3",
        "VirtualVmxnet3Vrdma": "PVRDMA",
        "VirtualVmxnet2": "VMXNET2",
        "VirtualVmxnet": "VMXNET",
        "VirtualE1000e": "E1000E",
        "VirtualE1000": "E1000",
        "VirtualPCNet32": "PCNet32",
        "VirtualSriovEthernetCard": "SR-IOV",
    }
    TEAMING: ClassVar[dict] = {
        "loadbalance_srcid": "Originating port",
        "loadbalance_srcmac": "Source MAC",
        "loadbalance_ip": "IP hash",
        "loadbalance_loadbased": "Physical NIC load",
        "failover_explicit": "Explicit failover",
    }
    DENIED = (
        "The host refused the login. Check the username and password. ESXi locks an "
        "account for 15 minutes after 5 wrong passwords."
    )

    def __init__(self, transport=None):
        super().__init__(transport)
        self.read_bytes = 0
        self.services: Xml | None = None

    # ------------------------------------------------------------ the SOAP session

    @staticmethod
    def quote(value):
        return (
            str(value)
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace('"', "&quot;")
        )

    def ref(self, tag, target):
        """A managed object reference from the host, sent back as an argument."""
        return (
            f'<{tag} type="{self.quote(target.kind or "")}">'
            f"{self.quote(target.text.strip())}</{tag}>"
        )

    def service(self, name):
        found = self.services.one(name) if self.services else None
        if found is None:
            raise ValueError("Service unavailable")
        return found

    async def _send(self, client, method, path, **options):
        data = bytearray()
        async with client.stream(method, path, **options) as response:
            async for chunk in response.aiter_bytes(chunk_size=65536):
                self.read_bytes += len(chunk)
                if self.read_bytes > self.HOST_LIMIT:
                    raise ValueError("Reply too large")
                data.extend(chunk)
        return response, bytes(data)

    async def call(self, client, operation, target, arguments=""):
        """One operation. Returns its returnval elements."""
        response, data = await self._send(
            client,
            "POST",
            "/sdk",
            content=(
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"'
                ' xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><soapenv:Body>'
                f'<{operation} xmlns="urn:vim25">{target}{arguments}</{operation}>'
                "</soapenv:Body></soapenv:Envelope>"
            ).encode(),
        )
        # A fault comes with status 500 and its own envelope.
        if response.status_code not in (200, 500):
            response.raise_for_status()
            raise ValueError("Unexpected answer")
        # Hosts with many machines answer in megabytes: read those off the event loop.
        root = (
            await asyncio.to_thread(Xml.read, data)
            if len(data) > 200_000
            else Xml.read(data)
        )
        body = root.one("Envelope", "Body")
        if body is None:
            raise ValueError("Not a SOAP reply")
        fault = body.one("Fault")
        if fault is not None:
            detail = fault.one("detail")
            first = detail.kids[0] if detail is not None and detail.kids else None
            raise EsxiFault(
                (first.kind or first.name.removesuffix("Fault"))[:60]
                if first is not None
                else "Unknown"
            )
        answer = body.one(operation + "Response")
        if answer is None:
            raise ValueError("Unexpected answer")
        for cookie in response.headers.get_list("set-cookie"):
            # Kept as sent: the value is quoted, which cookie jars may rewrite.
            session = cookie.split(";", 1)[0].strip()
            if session.startswith("vmware_soap_session="):
                client.headers["Cookie"] = session
        return answer.all("returnval")

    async def version(self, client):
        """The newest API version both sides know, as the SOAPAction header names it."""
        listed: list = []
        try:
            response, data = await self._send(
                client, "GET", "/sdk/vimServiceVersions.xml"
            )
            if response.status_code == 200:
                for space in Xml.read(data).kids[0].all("namespace"):
                    if space.get("name") == "urn:vim25":
                        older = space.one("priorVersions")
                        listed = [
                            space.get("version"),
                            *(v.get() for v in (older.kids if older else [])),
                        ]
        except (ValueError, IndexError):
            pass
        listed = [v for v in listed if v and re.fullmatch(r"[\w.]{1,16}", v)]
        return next(
            (v for v in self.VERSIONS if v in listed), listed[0] if listed else "6.5"
        )

    @contextlib.asynccontextmanager
    async def client(self, address, username, password):
        async with super().client(address, username, password) as session:
            session.auth = None
            session.headers["Content-Type"] = "text/xml; charset=utf-8"
            session.headers["SOAPAction"] = f"urn:vim25/{await self.version(session)}"
            root = '<_this type="ServiceInstance">ServiceInstance</_this>'
            self.services = (await self.call(session, "RetrieveServiceContent", root))[
                0
            ]
            if self.services.get("about", "apiType") == "VirtualCenter":
                # Known before the login, so the password was not sent.
                raise EsxiProblem(
                    "This address is a vCenter Server. Add each ESXi host by its own "
                    "management address."
                )
            manager = self.ref("_this", self.service("sessionManager"))
            try:
                await self.call(
                    session,
                    "Login",
                    manager,
                    f"<userName>{self.quote(account(username)[0])}</userName>"
                    f"<password>{self.quote(password)}</password>",
                )
            except EsxiFault as exc:
                raise EsxiProblem(
                    self.DENIED
                    if str(exc) in ("InvalidLogin", "NoPermission")
                    else "The host did not accept a new session. Check that it is "
                    "licensed and not in lockdown mode."
                ) from None
            try:
                yield session
            finally:
                with contextlib.suppress(httpx.HTTPError, OSError, ValueError):
                    await self.call(session, "Logout", manager)

    async def properties(self, client, kind, paths, targets=None):
        """Chosen properties of every object of one type: [(reference, {path: value})]."""
        chosen = "".join(f"<pathSet>{p}</pathSet>" for p in paths)
        spec = f"<propSet><type>{kind}</type>{chosen}</propSet>"
        if targets is None:
            view = (
                await self.call(
                    client,
                    "CreateContainerView",
                    self.ref("_this", self.service("viewManager")),
                    self.ref("container", self.service("rootFolder"))
                    + f"<type>{kind}</type><recursive>true</recursive>",
                )
            )[0]
            objects = (
                f"<objectSet>{self.ref('obj', view)}<skip>true</skip>"
                '<selectSet xsi:type="TraversalSpec"><type>ContainerView</type>'
                "<path>view</path><skip>false</skip></selectSet></objectSet>"
            )
        else:
            objects = "".join(
                f"<objectSet>{self.ref('obj', t)}</objectSet>" for t in targets
            )
        collector = self.ref("_this", self.service("propertyCollector"))
        found = []
        pages = await self.call(
            client,
            "RetrievePropertiesEx",
            collector,
            f"<specSet>{spec}{objects}</specSet><options><maxObjects>100</maxObjects></options>",
        )
        while pages:
            for row in pages[0].all("objects"):
                values = {
                    p.get("name"): p.one("val")
                    for p in row.all("propSet")
                    if p.one("val") is not None
                }
                found.append((row.one("obj"), values))
            token = pages[0].get("token")
            if not token or len(found) >= self.VMS:
                break
            pages = await self.call(
                client,
                "ContinueRetrievePropertiesEx",
                collector,
                f"<token>{self.quote(token)}</token>",
            )
        return found[: self.VMS]

    # ------------------------------------------------------------ what a host reports

    async def identity(self, client):
        return self.describe((await self.host(client, self.HOST_FIELDS[:7]))[1])

    async def host(self, client, paths):
        try:
            rows = await self.properties(client, "HostSystem", paths)
        except EsxiFault as exc:
            if str(exc) == "NoPermission":
                rows = []
            else:
                raise
        if not rows:
            raise EsxiProblem(
                "The account signs in but may not read the host. Give it the "
                "Read-only role on the host (Host, Actions, Permissions)."
            )
        return rows[0]

    def describe(self, host):
        empty = Xml("")
        product = host.get("config.product", empty)
        hardware = host.get("summary.hardware", empty)
        system = host.get("hardware.systemInfo", empty)
        about = (self.services or empty).one("about") or empty
        serial = system.get("serialNumber", limit=60)
        if serial is None:
            for item in system.all("otherIdentifyingInfo"):
                if item.get("identifierType", "key") in (
                    "ServiceTag",
                    "SerialNumberTag",
                ):
                    serial = item.get("identifierValue", limit=60)
        release = product.get("version", limit=24) or about.get("version", limit=24)
        build = product.get("build", limit=16) or about.get("build", limit=16)
        stats = host.get("summary.quickStats", empty)
        model = " ".join(
            p
            for p in (hardware.get("vendor", limit=60), hardware.get("model", limit=80))
            if p
        )
        named = host.get("name")
        return {
            "hostname": named.get(limit=120) if named else None,
            "model": model or None,
            "serial": serial,
            "release": f"{release} build {build}" if release and build else release,
            "uptime_seconds": uptime_seconds(stats.whole("uptime")),
        }

    @classmethod
    def policy(cls, node):
        """Security, teaming and uplink order from a HostNetworkPolicy."""
        security = node.one("security") if node else None
        teaming = node.one("nicTeaming") if node else None
        order = teaming.one("nicOrder") if teaming else None

        def nics(name):
            rows = order.all(name) if order else []
            return [n for n in (r.get(limit=32) for r in rows) if n][:32]

        return {
            "promiscuous": security.flag("allowPromiscuous") if security else None,
            "mac_changes": security.flag("macChanges") if security else None,
            "forged": security.flag("forgedTransmits") if security else None,
            "teaming": cls.TEAMING.get(teaming.get("policy") or "")
            if teaming
            else None,
            "active": nics("activeNic"),
            "standby": nics("standbyNic"),
        }

    def network(self, host):
        """Virtual switches, port groups, kernel adapters and physical NICs."""

        def rows(name):
            value = host.get("config.network." + name)
            return value.kids if value else []

        physical, devices = [], {}
        for nic in rows("pnic")[:64]:
            name = nic.get("device", limit=32)
            if not name:
                continue
            devices[nic.get("key")] = name
            speed_mb = nic.whole("linkSpeed", "speedMb", high=10**7)
            physical.append(
                {
                    "name": name,
                    "mac": xe_mac(nic.get("mac")),
                    "driver": nic.get("driver", limit=32),
                    # No linkSpeed element means the link is down.
                    "mbps": speed_mb or None,
                    "up": nic.one("linkSpeed") is not None,
                }
            )
        switches = []
        for row in rows("vswitch")[:128]:
            spec = row.one("spec")
            switches.append(
                {
                    "name": row.get("name", limit=64) or "vSwitch",
                    "kind": "standard",
                    "mtu": row.whole("mtu", high=65535),
                    "ports": row.whole("numPorts", high=10**6),
                    "ports_free": row.whole("numPortsAvailable", high=10**6),
                    "uplinks": [
                        devices[k.get()] for k in row.all("pnic") if k.get() in devices
                    ][:32],
                }
                | self.policy(spec.one("policy") if spec else None)
            )
        by_uuid = {}
        for row in rows("proxySwitch")[:32]:
            name = row.get("dvsName", limit=80) or "Distributed switch"
            by_uuid[row.get("dvsUuid")] = name
            switches.append(
                {
                    "name": name,
                    "kind": "distributed",
                    "mtu": row.whole("mtu", high=65535),
                    "ports": row.whole("numPorts", high=10**6),
                    "ports_free": row.whole("numPortsAvailable", high=10**6),
                    "uplinks": [
                        devices[k.get()] for k in row.all("pnic") if k.get() in devices
                    ][:32],
                }
                | self.policy(None)
            )
        groups = []
        for row in rows("portgroup")[:512]:
            spec = row.one("spec")
            name = spec.get("name", limit=128) if spec else None
            if name:
                groups.append(
                    {
                        "name": name,
                        "switch": spec.get("vswitchName", limit=64),
                        "vlan": spec.whole("vlanId", high=4095),
                    }
                    | self.policy(row.one("computedPolicy"))
                )
        kernel = []
        for row in rows("vnic")[:64]:
            spec = row.one("spec")
            port_ = spec.one("distributedVirtualPort") if spec else None
            kernel.append(
                {
                    "name": row.get("device", limit=32) or "vmk",
                    "portgroup": row.get("portgroup")
                    or (port_.get("portgroupKey") if port_ else None),
                    "switch": by_uuid.get(port_.get("switchUuid")) if port_ else None,
                    "ip": spec.get("ip", "ipAddress", limit=45) if spec else None,
                    "mac": xe_mac(spec.get("mac")) if spec else None,
                    "mtu": spec.whole("mtu", high=65535) if spec else None,
                }
            )
        where = {g["name"]: g for g in groups}
        for item in kernel:
            if item["switch"] is None and item["portgroup"] in where:
                item["switch"] = where[item["portgroup"]]["switch"]
        return physical, switches, groups, kernel, by_uuid

    def machine(self, target, values, groups, by_uuid):
        """One virtual machine with its network adapters."""
        empty = Xml("")
        config = values.get("summary.config", empty)
        stats = values.get("summary.quickStats", empty)

        def text(path, limit=128):
            node = values.get(path)
            return node.get(limit=limit) if node else None

        # VMware Tools reports addresses and the network name per adapter.
        seen: dict = {}
        for row in values.get("guest.net", empty).kids:
            ips = [i for i in (a.get(limit=45) for a in row.all("ipAddress")) if i]
            seen[row.get("deviceConfigId")] = (row.get("network"), ips[:8])
        power = self.POWER.get(text("runtime.powerState") or "", "unknown")
        nics = []
        for device in values.get("config.hardware.device", empty).kids:
            backing = device.one("backing")
            if device.one("macAddress") is None or backing is None:
                continue
            key = device.get("key", limit=12)
            if not key or not key.isdigit() or len(nics) >= self.NICS:
                continue
            told, ips = seen.get(key, (None, []))
            port_ = backing.one("port")
            if port_ is not None:
                # A distributed port group's name lives in vCenter, not on the host.
                group = told or port_.get("portgroupKey")
                switch = by_uuid.get(port_.get("switchUuid"))
                vlan = None
            else:
                group = backing.get("deviceName") or told
                known = groups.get(group)
                switch = known["switch"] if known else None
                vlan = known["vlan"] if known else None
            nics.append(
                {
                    "key": key,
                    "label": device.get("deviceInfo", "label", limit=60)
                    or f"Network adapter {len(nics) + 1}",
                    "type": self.ADAPTERS.get(device.kind or ""),
                    "mac": xe_mac(device.get("macAddress")),
                    "portgroup": group,
                    "switch": switch,
                    "vlan": vlan,
                    "connected": power == "on"
                    and device.flag("connectable", "connected") is not False,
                    "ips": ips,
                    "rx_bps": None,
                    "tx_bps": None,
                    "rx_drops": None,
                    "tx_drops": None,
                }
            )
        return {
            "id": target.text.strip()[:64],
            "name": text("name") or config.get("name") or "Unnamed",
            "power": power,
            "guest": config.get("guestFullName", limit=100),
            "hostname": text("guest.hostName"),
            "ip": text("guest.ipAddress", 45),
            "tools": {
                "guestToolsRunning": True,
                "guestToolsExecutingScripts": True,
                "guestToolsNotRunning": False,
            }.get(text("guest.toolsRunningStatus") or ""),
            "cpus": config.whole("numCpu", high=4096),
            "memory_mb": config.whole("memorySizeMB", high=10**9),
            "cpu_mhz": stats.whole("overallCpuUsage", high=10**8),
            "memory_used_mb": stats.whole("guestMemoryUsage", high=10**9),
            "uptime_seconds": uptime_seconds(stats.whole("uptimeSeconds")),
            "nics": nics,
        }

    async def hints(self, client, host):
        """The switch port behind each uplink, from CDP or LLDP frames the host heard."""
        system = host.get("configManager.networkSystem")
        if system is None:
            return None
        found = []
        for hint in await self.call(
            client, "QueryNetworkHint", self.ref("_this", system)
        ):
            name = hint.get("device", limit=32)
            cdp, lldp = hint.one("connectedSwitchPort"), hint.one("lldpInfo")
            if not name or (cdp is None and lldp is None):
                continue
            told = {}
            for item in lldp.all("parameter") if lldp else []:
                told[(item.get("key") or "").lower()] = item.get("value")
            remote = lldp.get("portId") if lldp else None
            found.append(
                {
                    "port": name,
                    "remote_name": told.get("system name")
                    or (cdp.get("systemName") or cdp.get("devId") if cdp else None)
                    or (lldp.get("chassisId") if lldp else None),
                    "remote_address": told.get("management address")
                    or (cdp.get("mgmtAddr") or cdp.get("address") if cdp else None),
                    # Some switches send a MAC as the port ID and name the port in text.
                    "remote_port": (cdp.get("portId") if cdp else None)
                    or (
                        told.get("port description") or remote
                        if remote
                        and re.fullmatch(r"(?:[0-9a-fA-F]{2}[:.-]?){6}", remote)
                        else remote
                    ),
                    "protocol": "LLDP + CDP"
                    if cdp and lldp
                    else "CDP"
                    if cdp
                    else "LLDP",
                    "platform": cdp.get("hardwarePlatform") if cdp else None,
                    "capabilities": ["bridge"],
                }
            )
        return found[:64]

    async def traffic(self, client, host, machines):
        """The last minutes of 20-second network statistics, per adapter.

        Keys are "<vm>/<adapter key>", and "host/<vmnic>" for the uplinks. Values are
        KB/s as the host counts them, and packets dropped.
        """
        manager = self.service("perfManager")
        ((_, values),) = await self.properties(
            client, "PerformanceManager", ("perfCounter",), [manager]
        )
        wanted = {}
        for row in values["perfCounter"].kids:
            name = (
                row.get("groupInfo", "key"),
                row.get("nameInfo", "key"),
                row.get("rollupType"),
            )
            if name in self.COUNTERS:
                wanted[row.get("key")] = self.COUNTERS[name]
        if not {"rx", "tx"} <= set(wanted.values()):
            raise ValueError("Network statistics unavailable")
        metrics = "".join(
            f"<metricId><counterId>{self.quote(k)}</counterId><instance>*</instance></metricId>"
            for k in wanted
        )
        targets = [(host, "host")]
        targets += [(ref, vm["id"]) for ref, vm in machines if vm["power"] == "on"]
        prefix = {(r.kind, r.text.strip()): name for r, name in targets}
        rows: dict = {}
        for start in range(0, len(targets), 64):
            specs = "".join(
                f"<querySpec>{self.ref('entity', ref)}<maxSample>{self.SAMPLES}</maxSample>"
                f"{metrics}<intervalId>{self.INTERVAL}</intervalId><format>csv</format></querySpec>"
                for ref, _ in targets[start : start + 64]
            )
            for entity in await self.call(
                client, "QueryPerf", self.ref("_this", manager), specs
            ):
                ref = entity.one("entity")
                owner = prefix.get((ref.kind, ref.text.strip())) if ref else None
                info = (entity.one("sampleInfoCSV") or Xml("")).text.split(",")
                times = [esxi_moment(t) for t in info[1::2]]
                if owner is None or not times:
                    continue
                for series in entity.all("value"):
                    field = wanted.get(series.get("id", "counterId"))
                    instance = series.get("id", "instance", limit=40)
                    # The instance without a name adds every adapter up.
                    if (
                        field is None
                        or not instance
                        or not re.fullmatch(r"[\w.-]{1,40}", instance)
                    ):
                        continue
                    numbers = (series.one("value") or Xml("")).text.split(",")
                    cell = rows.setdefault(f"{owner}/{instance}", {})
                    for t, raw in zip(times, numbers, strict=False):
                        if t is not None and raw.strip().isdigit():
                            cell.setdefault(t, {})[field] = min(int(raw), 10**10)
        return {
            key: [
                [t, *(cell[t].get(f) for f in ("rx", "tx", "rx_drops", "tx_drops"))]
                for t in sorted(cell)[-self.SAMPLES :]
            ]
            for key, cell in rows.items()
        }

    async def collect(self, address: str, username: str, password: str) -> dict:
        deadline = asyncio.get_running_loop().time() + 22
        async with self.client(address, username, password) as client:
            target, host = await self.host(client, self.HOST_FIELDS)
            result: dict = self.describe(host) | {"status": "online"}
            physical, switches, groups, kernel, by_uuid = self.network(host)
            missing = []
            try:
                found = await self.properties(client, "VirtualMachine", self.VM_FIELDS)
            except EsxiFault:
                found = None
                missing.append("virtual machines")
            named = {g["name"]: g for g in groups}
            machines = [
                (ref, self.machine(ref, values, named, by_uuid))
                for ref, values in found or []
            ]
            try:
                result["neighbors"] = await self.hints(client, host)
            except (ValueError, httpx.HTTPError):
                result["neighbors"] = None
            series: dict = {}
            try:
                async with asyncio.timeout_at(deadline):
                    series = await self.traffic(client, target, machines)
            except (
                ValueError,
                KeyError,
                TimeoutError,
                httpx.HTTPError,
            ):
                missing.append("traffic")
        self.rates(physical, machines, series)
        empty = Xml("")
        hardware = host.get("summary.hardware", empty)
        stats = host.get("summary.quickStats", empty)
        cores = hardware.whole("numCpuCores", low=1, high=4096)
        mhz = hardware.whole("cpuMhz", low=1, high=10**6)
        size = hardware.whole("memorySize", low=1)
        used_mhz = stats.whole("overallCpuUsage", high=10**9)
        used_mb = stats.whole("overallMemoryUsage", high=10**9)
        maintenance = host.get("runtime.inMaintenanceMode")
        carried = {u: s["name"] for s in switches for u in s["uplinks"]}
        result["ports"] = [
            port(
                nic["name"],
                "connected" if nic["up"] else "down",
                str(nic["mbps"] * 10**6) if nic["mbps"] else None,
                f"Uplink of {carried[nic['name']]}" if nic["name"] in carried else None,
            )
            | {"rx_bps": nic["rx_bps"], "tx_bps": nic["tx_bps"]}
            for nic in physical
        ]
        result["_esxi"] = {
            "cpu_model": hardware.get("cpuModel", limit=100),
            "cores": cores,
            "cpu_pct": None
            if None in (cores, mhz, used_mhz)
            else min(100, round(100 * used_mhz / (cores * mhz))),
            "memory_pct": None
            if None in (size, used_mb)
            else min(100, round(100 * used_mb * 2**20 / size)),
            "memory_bytes": size,
            "maintenance": maintenance.flag() if maintenance else None,
            "nics": physical,
            "switches": switches,
            "portgroups": groups,
            "kernel": kernel,
            "vms": None if found is None else [vm for _, vm in machines],
            "series": series,
        }
        if missing:
            result.update(
                status="partial",
                reason=f"The host did not report its {' and '.join(missing)}",
            )
        return result

    @staticmethod
    def rates(physical, machines, series):
        """The newest 20-second sample as bits per second, and drops in the window."""

        def fill(item, key):
            rows = series.get(key) or []
            last = rows[-1] if rows else [None] * 5
            for name, at in (("rx_bps", 1), ("tx_bps", 2)):
                item[name] = None if last[at] is None else last[at] * 8000
            for name, at in (("rx_drops", 3), ("tx_drops", 4)):
                known = [r[at] for r in rows if r[at] is not None]
                item[name] = sum(known) if known else None

        for nic in physical:
            fill(nic, "host/" + nic["name"])
        for _, vm in machines:
            for nic in vm["nics"]:
                fill(nic, f"{vm['id']}/{nic['key']}")


class ProxmoxProblem(UniFiProblem):
    """Why a Proxmox VE node could not be read, in fixed text."""


class ProxmoxHost(HttpsMonitor):
    """A Proxmox VE node over its REST API (HTTPS 8006) with an API token.

    The username is the token's full ID, ``user@realm!name``, and the password its
    secret. Only the fixed GET requests in this class are sent, and the PVEAuditor role
    allows all of them, so nothing here can change the node or a guest. A cluster answers
    for every node: this reads the one that owns the address (``local`` in
    /cluster/status). Checked against the published API of Proxmox VE 7 to 9.

    Proxmox VE counts the bytes of each guest's tap or veth device. They are returned as
    counters and virtual.settle makes the rates from two polls. The API reports neither
    traffic, speed nor carrier of a physical adapter: only whether it is switched on.
    """

    HOST_LIMIT = 40 * 1024 * 1024  # All replies of one poll together.
    GUESTS = 1024
    NICS = 32  # net0 to net31.
    AT_ONCE = 8
    TOKEN = re.compile(r"[^\s:/!=;]{1,64}@[A-Za-z][\w.-]{0,31}![A-Za-z][\w.-]{1,127}")
    MODELS: ClassVar[dict] = {
        "virtio": "VirtIO",
        "e1000": "E1000",
        "e1000e": "E1000E",
        "vmxnet3": "VMXNET3",
        "rtl8139": "RTL8139",
    }
    SYSTEMS: ClassVar[dict] = {
        "l24": "Linux",
        "l26": "Linux",
        "solaris": "Solaris",
        "wxp": "Windows XP",
        "w2k": "Windows 2000",
        "w2k3": "Windows Server 2003",
        "w2k8": "Windows Server 2008",
        "wvista": "Windows Vista",
        "win7": "Windows 7 or Server 2008 R2",
        "win8": "Windows 8 or Server 2012",
        "win10": "Windows 10 or Server 2016/2019",
        "win11": "Windows 11 or Server 2022/2025",
    }
    ZONES: ClassVar[dict] = {
        "simple": "Simple SDN zone",
        "vlan": "VLAN SDN zone",
        "qinq": "QinQ SDN zone",
        "vxlan": "VXLAN SDN zone, tunnelled",
        "evpn": "EVPN SDN zone, tunnelled",
    }
    DENIED = (
        "The host refused the API token. Check the token ID (user@realm!name) and its "
        "secret, and that neither the token nor its user has expired."
    )
    BLIND = (
        "The token signs in but may not read the host. Give the PVEAuditor role on the "
        "path / to the token, and to its user too when privilege separation is on."
    )

    def __init__(self, transport=None):
        super().__init__(transport)
        self.read_bytes = 0

    @contextlib.asynccontextmanager
    async def client(self, address, username, password):
        login = account(username)[0]
        if not self.TOKEN.fullmatch(login) or not re.fullmatch(
            r"[\x21-\x7e]{1,128}", password
        ):
            raise ProxmoxProblem(
                "Use an API token: its full ID, such as stratum@pve!monitor, and its secret."
            )
        async with super().client(address, username, password) as session:
            session.auth = None
            session.base_url = f"https://{address}:{PORTS['proxmox']}"
            session.headers["Authorization"] = f"PVEAPIToken={login}={password}"
            yield session

    async def get(self, client, path):
        """The ``data`` of one read."""
        data = bytearray()
        async with client.stream("GET", "/api2/json" + path) as response:
            if response.status_code == 401:
                raise ProxmoxProblem(self.DENIED)
            response.raise_for_status()
            async for chunk in response.aiter_bytes(chunk_size=65536):
                self.read_bytes += len(chunk)
                if self.read_bytes > self.HOST_LIMIT:
                    raise ValueError("Reply too large")
                data.extend(chunk)
        found = json.loads(bytes(data))
        if not isinstance(found, dict) or "data" not in found:
            raise ValueError("Unexpected answer")
        return found["data"]

    async def rows(self, client, path):
        found = await self.get(client, path)
        return [r for r in found or [] if isinstance(r, dict)]

    async def optional(self, client, path):
        """Rows that an older release or a narrower role may not give, or None."""
        try:
            return await self.rows(client, path)
        except ProxmoxProblem:
            raise
        except (ValueError, TypeError, httpx.HTTPError):
            return None

    async def each(self, reads, until):
        """Many small reads, a few at a time: {key: answer} of those that came in time."""
        gate = asyncio.Semaphore(self.AT_ONCE)

        async def one(read):
            async with gate:
                return await read()

        tasks = {key: asyncio.ensure_future(one(read)) for key, read in reads.items()}
        if not tasks:
            return {}
        try:
            left = max(0.1, until - asyncio.get_running_loop().time())
            await asyncio.wait(tasks.values(), timeout=left)
        finally:
            for task in tasks.values():
                task.cancel()
            done = await asyncio.gather(*tasks.values(), return_exceptions=True)
        return {
            key: answer
            for key, answer in zip(tasks, done, strict=True)
            if not isinstance(answer, BaseException)
        }

    # ------------------------------------------------------------ values as sent

    @staticmethod
    def text(value, limit=128):
        """Printable text of a string or number, or None."""
        if isinstance(value, bool) or not isinstance(value, (str, int, float)):
            return None
        shown = "".join(ch if ch.isprintable() else " " for ch in str(value))
        return shown.strip()[:limit] or None

    @staticmethod
    def number(value, high=2**62):
        """A number the API may also send as a string, or None."""
        if isinstance(value, bool):
            return None
        try:
            found = float(value) if not isinstance(value, int) else value
            return found if 0 <= found <= high else None
        except (TypeError, ValueError):
            return None

    @classmethod
    def whole(cls, value, high=2**62):
        # Counters are above what a float holds exactly: read those as integers.
        if isinstance(value, str) and value.isdigit() and len(value) < 21:
            value = int(value)
        found = cls.number(value, high)
        return None if found is None else int(found)

    @classmethod
    def on(cls, value):
        return cls.text(value) in ("1", "yes", "on", "true") or value is True

    @staticmethod
    def options(line):
        """'virtio=BC:24:11:..,bridge=vmbr0,tag=20' as a dictionary."""
        pairs = (part.partition("=") for part in str(line).split(","))
        return {k.strip(): v.strip() for k, _, v in pairs if k.strip()}

    # ------------------------------------------------------------ what a node reports

    async def node(self, client):
        """This node's name, its cluster's name and its status."""
        try:
            rows = await self.rows(client, "/cluster/status")
            name = next((r.get("name") for r in rows if self.on(r.get("local"))), None)
            if not re.fullmatch(r"[A-Za-z0-9-]{1,63}", str(name or "")):
                raise ValueError("Node name unavailable")
            status = await self.get(client, f"/nodes/{name}/status")
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code == 403:
                raise ProxmoxProblem(self.BLIND) from None
            raise
        cluster = next(
            (r.get("name") for r in rows if r.get("type") == "cluster"), None
        )
        return name, self.text(cluster, 64), status

    def describe(self, name, status):
        # pve-manager/9.3.1/2a4b6c8d
        release = str(status.get("pveversion") or "").split("/")
        return {
            "hostname": name,
            "model": "Proxmox VE",
            "serial": None,  # The API does not tell the server's serial number.
            "release": self.text(release[1], 24) if len(release) > 1 else None,
            "uptime_seconds": uptime_seconds(status.get("uptime")),
        }

    async def identity(self, client):
        name, _, status = await self.node(client)
        return self.describe(name, status)

    def network(self, rows, zones, vnets, node):
        """Bridges and SDN zones as switches, with their uplinks and the host's addresses.

        Returns (physical adapters, switches, groups, kernel, place), where place(bridge,
        options) names the switch, group and VLAN of a guest's adapter.
        """
        known = {}
        for row in rows:
            name = self.text(row.get("iface"), 40)
            if name:
                known[name] = row
        other = {
            alt: name
            for name, row in known.items()
            for alt in row.get("altnames") or []
            if isinstance(alt, str)
        }

        def words(row, key):
            return re.split(r"[\s;,]+", str(row.get(key) or "").strip())

        def trace(name, depth=0):
            """The physical adapters behind a bridge port, and the VLAN it adds."""
            name = other.get(name, name)
            row = known.get(name)
            kind = row.get("type") if row else None
            if not name or name == "none" or depth > 5:
                return [], None
            if kind == "eth":
                return [name], None
            tagged = re.fullmatch(r"(.+)\.(\d{1,4})", name)
            if kind == "vlan" or (row is None and tagged):
                under = (row or {}).get("vlan-raw-device") or (tagged and tagged[1])
                vlan = self.whole((row or {}).get("vlan-id") or (tagged and tagged[2]))
                nics = trace(str(under), depth + 1)[0] if under else []
                return nics, vlan if vlan and vlan < 4095 else None
            keys = {
                "bond": "slaves",
                "OVSBond": "ovs_bonds",
                "bridge": "bridge_ports",
                "OVSBridge": "ovs_ports",
            }
            if row is None or kind not in keys:
                return [], None
            found = [trace(n, depth + 1) for n in words(row, keys[kind])]
            nics = list(dict.fromkeys(n for part in found for n in part[0]))
            vlans = {part[1] for part in found if part[0]}
            return nics, vlans.pop() if len(vlans) == 1 else None

        blank = dict.fromkeys(("promiscuous", "mac_changes", "forged"))
        switches: dict = {}
        base: dict = {}
        for name, row in known.items():
            if row.get("type") not in ("bridge", "OVSBridge"):
                continue
            ovs = row["type"] == "OVSBridge"
            uplinks, base[name] = trace(name)
            uplinks = uplinks[:32]
            bonds = [
                known[p]
                for p in words(row, "ovs_ports" if ovs else "bridge_ports")
                if known.get(p, {}).get("type") in ("bond", "OVSBond")
            ]
            mode = self.text(bonds[0].get("bond_mode"), 30) if bonds else None
            first = self.text(bonds[0].get("bond-primary"), 40) if bonds else None
            first = other.get(first, first)
            backup = mode == "active-backup" and first in uplinks
            switches[name] = blank | {
                "name": name,
                "kind": "ovs" if ovs else "bridge",
                "detail": "VLAN aware"
                if self.on(row.get("bridge_vlan_aware"))
                else None,
                "mtu": self.whole(row.get("mtu"), 65535),
                "ports": None,
                "ports_free": None,
                "uplinks": uplinks,
                "teaming": f"Bond {mode}" if mode else None,
                "active": [first] if backup else uplinks,
                "standby": [n for n in uplinks if n != first] if backup else [],
            }
        groups: dict = {}

        def group(switch, name, vlan):
            groups.setdefault(
                (switch, name),
                blank
                | {
                    "name": name,
                    "switch": switch,
                    "vlan": vlan,
                    "teaming": None,
                    "active": [],
                    "standby": [],
                },
            )
            return switch, name, vlan

        def segment(switch, vlan):
            vlan = vlan or base.get(switch) or 0
            return group(switch, f"VLAN {vlan}" if vlan else "Untagged", vlan)

        nets: dict = {}
        named: dict = {}
        for zone in zones or []:
            ident = self.text(zone.get("zone"), 16)
            members = words(zone, "nodes")
            if not ident or (members != [""] and node not in members):
                continue
            under = switches.get(zone.get("bridge")) or {}
            named[ident] = f"{ident} (SDN)" if ident in switches else ident
            kind = str(zone.get("type"))
            uplinks = under.get("uplinks", []) if kind in ("vlan", "qinq") else []
            switches[named[ident]] = blank | {
                "name": named[ident],
                "kind": "sdn",
                "detail": self.ZONES.get(kind, "SDN zone"),
                "mtu": self.whole(zone.get("mtu"), 65535),
                "ports": None,
                "ports_free": None,
                "uplinks": uplinks,
                "teaming": under.get("teaming") if uplinks else None,
                "active": under.get("active", []) if uplinks else [],
                "standby": under.get("standby", []) if uplinks else [],
            }
        for net in vnets or []:
            ident, zone = self.text(net.get("vnet"), 16), named.get(net.get("zone"))
            if not ident or zone is None:
                continue
            tag = self.whole(net.get("tag"), 2**24)
            tunnel = "tunnelled" in switches[zone]["detail"]
            label = f"{ident} (VNI {tag})" if tunnel and tag else ident
            nets[ident] = group(
                zone, label, tag if tag and not tunnel and tag < 4095 else None
            )

        def place(bridge, chosen):
            tag = self.whole(chosen.get("tag"), 4094)
            if bridge in nets:
                switch, label, vlan = nets[bridge]
                return switch, label, tag or vlan
            if bridge not in switches:
                return None, bridge, tag
            trunks = chosen.get("trunks")
            if trunks and re.fullmatch(r"[\d;-]{1,400}", trunks):
                told = "Trunk " + trunks.replace(";", ",")
                if tag:
                    told = f"VLAN {tag}, trunk " + trunks.replace(";", ",")
                return group(bridge, told[:120], None)
            return segment(bridge, tag)

        kernel = []
        for name, row in known.items():
            address = str(row.get("cidr") or row.get("address") or "").split("/")[0]
            if not address:
                continue
            switch = label = None
            tagged = re.fullmatch(r"(.+)\.(\d{1,4})", name)
            if name in switches:
                switch, label, _ = segment(name, None)
            elif row.get("type") == "vlan" and tagged and tagged[1] in switches:
                switch, label, _ = segment(tagged[1], self.whole(tagged[2], 4094))
            elif row.get("type") == "vlan" and row.get("vlan-raw-device") in switches:
                switch, label, _ = segment(
                    row["vlan-raw-device"], self.whole(row.get("vlan-id"), 4094)
                )
            elif row.get("type") == "OVSIntPort" and row.get("ovs_bridge") in switches:
                switch, label, _ = segment(
                    row["ovs_bridge"], self.whole(row.get("ovs_tag"), 4094)
                )
            kernel.append(
                {
                    "name": name,
                    "portgroup": label,
                    "switch": switch,
                    "ip": self.text(address, 45),
                    "mac": None,
                    "mtu": self.whole(row.get("mtu"), 65535),
                }
            )
        used = {n for s in switches.values() for n in s["uplinks"]}
        physical = [
            {
                "name": name,
                "mac": None,
                "driver": None,
                "mbps": None,
                "up": self.on(row.get("active")),
            }
            | dict.fromkeys(("rx_bps", "tx_bps", "rx_drops", "tx_drops"))
            for name, row in known.items()
            if row.get("type") == "eth" and (self.on(row.get("exists")) or name in used)
        ]
        physical.sort(key=lambda n: (n["name"] not in used, n["name"]))
        return physical[:64], switches, groups, kernel[:64], place

    def guest(self, row, kind, config, mhz):
        """One virtual machine or container, without its adapters."""
        running = row.get("status") == "running"
        cpus = self.number(row.get("cpus"), 4096)
        load = self.number(row.get("cpu"), 4096)
        memory, used = self.whole(row.get("maxmem")), self.whole(row.get("mem"))
        system = self.text((config or {}).get("ostype"), 40)
        if kind == "lxc":
            distribution = system if system and system != "unmanaged" else None
            guest = " · ".join(filter(None, ("Container", distribution)))
        else:
            guest = self.SYSTEMS.get(system or "")
        ident = str(int(row["vmid"]))
        return {
            "id": ident,
            "name": self.text(row.get("name")) or f"Guest {ident}",
            "power": "on"
            if running
            else "suspended"
            if row.get("lock") == "suspended"
            else "off",
            "guest": guest,
            "hostname": self.text((config or {}).get("hostname")),
            "ip": None,
            "tools": None,
            "cpus": None if cpus is None else max(1, int(-(-cpus // 1))),
            "memory_mb": None if memory is None else memory // 2**20,
            "cpu_mhz": None
            if not running or None in (cpus, load, mhz)
            else round(cpus * load * mhz),
            "memory_used_mb": None if not running or used is None else used // 2**20,
            "uptime_seconds": uptime_seconds(row.get("uptime")) if running else None,
            "nics": [],
        }

    def adapters(self, machine, config, kind, place):
        for at in range(self.NICS):
            line = config.get(f"net{at}")
            if not isinstance(line, str):
                continue
            chosen = self.options(line)
            if kind == "lxc":
                mac, model = chosen.get("hwaddr"), "veth"
                label = f"net{at} ({chosen['name']})" if chosen.get("name") else None
            else:
                model = next((m for m in self.MODELS if m in chosen), None)
                mac = chosen.get("macaddr") or (chosen.get(model) if model else None)
                model = model or chosen.get("model")
                label = None
            switch, group, vlan = place(self.text(chosen.get("bridge"), 40), chosen)
            machine["nics"].append(
                {
                    "key": str(at),
                    "label": self.text(label, 60) or f"net{at}",
                    "type": self.text(self.MODELS.get(model or "", model), 20),
                    "mac": xe_mac(mac) if mac else None,
                    "portgroup": group,
                    "switch": switch,
                    "vlan": vlan,
                    "connected": machine["power"] == "on"
                    and not self.on(chosen.get("link_down")),
                    "ips": [],
                }
                | dict.fromkeys(("rx_bps", "tx_bps", "rx_drops", "tx_drops"))
            )

    def addresses(self, machine, found):
        """IP addresses the guest agent or the container reports, by hardware address."""
        by_mac: dict = {}
        for row in found:
            mac = xe_mac(row.get("hardware-address") or row.get("hwaddr") or "")
            told = [
                a.get("ip-address")
                for a in row.get("ip-addresses") or []
                if isinstance(a, dict)
            ]
            # Containers before Proxmox VE 8.4 only have inet and inet6.
            told = told or [
                str(row[k]).split("/")[0] for k in ("inet", "inet6") if row.get(k)
            ]
            for ip in told:
                ip = self.text(ip, 45)
                if mac and ip and not ip.lower().startswith("fe80"):
                    by_mac.setdefault(mac, []).append(ip)
        for nic in machine["nics"]:
            if nic["mac"] in by_mac:
                nic["ips"] = list(dict.fromkeys(by_mac[nic["mac"]]))[:8]
        every = [ip for nic in machine["nics"] for ip in nic["ips"]]
        machine["ip"] = next((i for i in every if ":" not in i), None) or next(
            iter(every), None
        )

    async def guests(self, client, node, mhz, place, deadline):
        """Every guest on the node with its adapters: (machines or None, all read)."""
        listed = []
        refused = 0
        for kind in ("qemu", "lxc"):
            found = await self.optional(client, f"/nodes/{node}/{kind}")
            refused += found is None
            # A template never runs and has no traffic.
            listed += [
                (kind, r)
                for r in found or []
                if self.whole(r.get("vmid"), 10**9) and not self.on(r.get("template"))
            ]
        if not listed:
            # Lists show only what the token may see: tell "none" from "not allowed".
            rights = None
            with contextlib.suppress(ValueError, httpx.HTTPError):
                rights = await self.get(client, "/access/permissions?path=/vms")
            granted = (rights or {}).get("/vms") if isinstance(rights, dict) else None
            blind = rights is not None and "VM.Audit" not in (granted or {})
            return (None, True) if refused or blind else ([], True)
        listed = sorted(listed, key=lambda g: int(g[1]["vmid"]))[: self.GUESTS]

        def config(kind, ident):
            current = "?current=1" if kind == "qemu" else ""
            return lambda: self.get(
                client, f"/nodes/{node}/{kind}/{ident}/config{current}"
            )

        configs = await self.each(
            {int(r["vmid"]): config(k, int(r["vmid"])) for k, r in listed},
            deadline - 5,
        )
        machines, asks = [], {}
        for kind, row in listed:
            ident = int(row["vmid"])
            told = configs.get(ident)
            told = told if isinstance(told, dict) else None
            machine = self.guest(row, kind, told, mhz)
            machines.append(machine)
            if told is None:
                continue
            self.adapters(machine, told, kind, place)
            if machine["power"] != "on" or not machine["nics"]:
                continue
            if kind == "lxc":
                asks[ident] = f"/nodes/{node}/lxc/{ident}/interfaces"
            else:
                agent = self.options(told.get("agent") or "0")
                if "1" in agent or self.on(agent.get("enabled")):
                    machine["tools"] = False
                    asks[ident] = (
                        f"/nodes/{node}/qemu/{ident}/agent/network-get-interfaces"
                    )

        def ask(path):
            async def one():
                try:
                    return await self.get(client, path)
                except httpx.HTTPStatusError as exc:
                    if exc.response.status_code == 403:
                        return "refused"
                    raise

            return one

        answers = await self.each({i: ask(p) for i, p in asks.items()}, deadline)
        for (kind, _), machine in zip(listed, machines, strict=True):
            found = answers.get(int(machine["id"]))
            if found == "refused":
                # Before Proxmox VE 9 the role may not ask the agent: nothing is known.
                machine["tools"] = None
            if kind == "qemu" and isinstance(found, dict):
                machine["tools"] = True
                found = found.get("result")
            if isinstance(found, list):
                self.addresses(machine, [r for r in found if isinstance(r, dict)])
        return machines, len(configs) == len(listed)

    async def collect(self, address: str, username: str, password: str) -> dict:
        deadline = asyncio.get_running_loop().time() + 20
        async with self.client(address, username, password) as client:
            name, cluster, status = await self.node(client)
            result: dict = self.describe(name, status) | {"status": "online"}
            # Read first, so that slow guests do not move the moment of the counters.
            counted = await self.optional(client, f"/nodes/{name}/netstat")
            at = time.time()
            rows = await self.optional(client, f"/nodes/{name}/network")
            zones = await self.optional(client, "/cluster/sdn/zones?running=1")
            vnets = await self.optional(client, "/cluster/sdn/vnets?running=1")
            physical, switches, groups, kernel, place = self.network(
                rows or [], zones, vnets, name
            )
            cpu = status.get("cpuinfo") or {}
            mhz = self.number(cpu.get("mhz"), 10**6)
            machines, complete = await self.guests(client, name, mhz, place, deadline)
        missing = [
            told
            for told, absent in (
                ("network", rows is None),
                ("virtual machines", machines is None),
                ("network adapters of every machine", not complete),
                ("traffic", counted is None),
            )
            if absent
        ]
        adapters = {
            f"{vm['id']}/{nic['key']}" for vm in machines or [] for nic in vm["nics"]
        }
        values = {}
        for row in counted or []:
            key = f"{row.get('vmid')}/{str(row.get('dev')).removeprefix('net')}"
            if key in adapters:
                into, out = (self.whole(row.get(k), 2**64) for k in ("in", "out"))
                values[key] = [into, out, None, None]
        memory = status.get("memory") or {}
        size = self.whole(memory.get("total")) or None
        used = self.whole(memory.get("used"))
        load = self.number(status.get("cpu"), 1)
        carried = {
            u: s["name"] for s in reversed(switches.values()) for u in s["uplinks"]
        }
        result["ports"] = [
            port(
                nic["name"],
                "connected" if nic["up"] else "down",
                None,
                f"Uplink of {carried[nic['name']]}" if nic["name"] in carried else None,
            )
            for nic in physical
        ]
        result["neighbors"] = []
        result["_esxi"] = {
            "cpu_model": self.text(cpu.get("model"), 100),
            "cores": self.whole(cpu.get("cores"), 4096) or None,
            "cpu_pct": None if load is None else round(100 * load),
            "memory_pct": None
            if None in (size, used)
            else min(100, round(100 * used / size)),
            "memory_bytes": size,
            "maintenance": None,
            "cluster": cluster,
            "nics": physical,
            "switches": list(switches.values())[:160],
            "portgroups": list(groups.values())[:512],
            "kernel": kernel,
            "vms": machines,
        }
        if counted is not None:
            result["_esxi"]["counters"] = {"at": at, "values": values}
        if missing:
            result.update(
                status="partial",
                reason=f"The host did not report its {' and '.join(missing)}",
            )
        return result


def md4(data: bytes) -> bytes:
    """MD4 (RFC 1320). NTLM needs it, and OpenSSL 3 no longer offers it."""
    mask = 0xFFFFFFFF
    data += (
        b"\x80" + bytes((55 - len(data)) % 64) + (8 * len(data)).to_bytes(8, "little")
    )
    state = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476]
    rounds = (
        (lambda x, y, z: x & y | ~x & z, 0, (3, 7, 11, 19), range(16)),
        (
            lambda x, y, z: x & y | x & z | y & z,
            0x5A827999,
            (3, 5, 9, 13),
            (0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15),
        ),
        (
            lambda x, y, z: x ^ y ^ z,
            0x6ED9EBA1,
            (3, 9, 11, 15),
            (0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15),
        ),
    )
    for start in range(0, len(data), 64):
        block = data[start : start + 64]
        words = [int.from_bytes(block[i : i + 4], "little") for i in range(0, 64, 4)]
        a, b, c, d = state
        for mix, constant, shifts, order in rounds:
            for i, k in enumerate(order):
                total = (a + mix(b, c, d) + words[k] + constant) & mask
                turn = shifts[i % 4]
                a, b, c, d = d, (total << turn | total >> 32 - turn) & mask, b, c
        state = [
            (old + new) & mask for old, new in zip(state, (a, b, c, d), strict=True)
        ]
    return b"".join(n.to_bytes(4, "little") for n in state)


class HypervProblem(UniFiProblem):
    """Why a Hyper-V host could not be read, in fixed text."""


class NtlmAuth(httpx.Auth):
    """Windows sign-in for WinRM: NTLMv2 inside the Negotiate scheme (MS-NLMP).

    Only used inside TLS, so messages are not sealed. The answer is bound to the
    host's certificate (channel binding) and carries an integrity code. Windows
    authenticates the connection, so requests after the first need no header. One
    sign-in per poll is tried: a wrong password must not lock the account.
    """

    requires_response_body = True
    # Unicode, target name, NTLM, always sign, extended session security, target
    # information, 128 and 56 bit.
    FLAGS = 0x1 | 0x4 | 0x200 | 0x8000 | 0x80000 | 0x800000 | 0x20000000 | 0x80000000
    SCHEME = re.compile(r"^(Negotiate|NTLM)(?:\s+([A-Za-z0-9+/=]+))?$", re.IGNORECASE)
    DENIED = (
        "The host refused the login. Check the username (NAME for a local account, "
        "DOMAIN\\name for a domain account) and the password, and that NTLM is allowed."
    )

    def __init__(self, username, password):
        domain, _, name = username.rpartition("\\")
        self.domain = "" if domain == "." else domain
        self.name = name
        self.password = password
        self.refused = False

    @staticmethod
    def seal(key, *parts):
        return hmac.new(key, b"".join(parts), "md5").digest()

    def hello(self):
        return (
            b"NTLMSSP\0"
            + (1).to_bytes(4, "little")
            + self.FLAGS.to_bytes(4, "little")
            + bytes(16)
        )

    @staticmethod
    def binding(response):
        """The channel binding of the host's certificate (RFC 5929), or None."""
        stream = response.extensions.get("network_stream")
        peer = stream.get_extra_info("ssl_object") if stream else None
        der = peer.getpeercert(binary_form=True) if peer else None
        if not der:
            return None
        name = "sha256"
        with contextlib.suppress(Exception):
            from cryptography import x509

            used = x509.load_der_x509_certificate(der).signature_hash_algorithm
            if used and used.name in ("sha384", "sha512"):
                name = used.name
        data = b"tls-server-end-point:" + hashlib.new(name, der).digest()
        return hashlib.md5(
            bytes(16) + len(data).to_bytes(4, "little") + data, usedforsecurity=False
        ).digest()

    def answer(self, hello, challenge, binding=None, nonce=None):
        """The authenticate message for the host's challenge."""

        def number(at, size):
            return int.from_bytes(challenge[at : at + size], "little")

        if (
            len(challenge) < 48
            or challenge[:8] != b"NTLMSSP\0"
            or number(8, 4) != 2
            or not number(20, 4) & 0x1
        ):
            raise ValueError("Unexpected sign-in answer")
        size, start = number(40, 2), number(44, 4)
        told, pairs, stamp, flags = challenge[start : start + size], [], None, 0
        at = 0
        while at + 4 <= len(told):
            kind, length = (
                int.from_bytes(told[at + i : at + i + 2], "little") for i in (0, 2)
            )
            value = told[at + 4 : at + 4 + length]
            at += 4 + length
            if kind == 0:
                break
            if kind == 7 and length == 8:
                stamp = value
            if kind == 6 and length == 4:
                flags = int.from_bytes(value, "little")
            elif kind != 10:
                pairs.append((kind, value))
        # 2: this message carries an integrity code.
        pairs.append((6, (flags | 2).to_bytes(4, "little")))
        if binding:
            pairs.append((10, binding))
        target = b"".join(
            k.to_bytes(2, "little") + len(v).to_bytes(2, "little") + v for k, v in pairs
        ) + bytes(4)
        nonce = nonce or os.urandom(8)
        moment = stamp or int((time.time() + 11644473600) * 10**7).to_bytes(8, "little")
        key = self.seal(
            md4(self.password.encode("utf-16-le")),
            (self.name.upper() + self.domain).encode("utf-16-le"),
        )
        server = challenge[24:32]
        blob = b"\1\1" + bytes(6) + moment + nonce + bytes(4) + target + bytes(4)
        proof = self.seal(key, server, blob)
        fields = (
            # A host that sends its time wants no LM answer.
            bytes(24) if stamp else self.seal(key, server, nonce) + nonce,
            proof + blob,
            self.domain.encode("utf-16-le"),
            self.name.encode("utf-16-le"),
            b"",
            b"",
        )
        head, body, offset = b"", b"", 88
        for value in fields:
            length = len(value).to_bytes(2, "little")
            head += length + length + (offset + len(body)).to_bytes(4, "little")
            body += value
        agreed = number(20, 4) & self.FLAGS
        start = (
            b"NTLMSSP\0"
            + (3).to_bytes(4, "little")
            + head
            + agreed.to_bytes(4, "little")
            + bytes(8)
        )
        code = self.seal(
            self.seal(key, proof), hello, challenge, start + bytes(16) + body
        )
        return start + code + body

    def offered(self, response):
        """The scheme the host accepts and what it said with it."""
        for line in response.headers.get_list("www-authenticate"):
            for part in line.split(","):
                found = self.SCHEME.match(part.strip())
                if found:
                    return found.group(1), base64.b64decode(found.group(2) or "")
        return None, b""

    def auth_flow(self, request):
        response = yield request
        if response.status_code != 401:
            return
        scheme, _ = self.offered(response)
        if scheme is None:
            raise HypervProblem(
                "The host does not offer Windows sign-in (Negotiate) for WinRM. Turn it "
                'on: winrm set winrm/config/service/auth @{Negotiate="true"}'
            )
        if self.refused:
            raise HypervProblem(self.DENIED)
        hello = self.hello()
        opening = httpx.Request(
            "POST",
            request.url,
            headers={
                "Host": request.headers["Host"],
                "Authorization": f"{scheme} {base64.b64encode(hello).decode()}",
                "Content-Length": "0",
            },
        )
        response = yield opening
        _, challenge = self.offered(response)
        if response.status_code != 401 or not challenge:
            raise HypervProblem(self.DENIED)
        reply = self.answer(hello, challenge, self.binding(response))
        request.headers["Authorization"] = (
            f"{scheme} {base64.b64encode(reply).decode()}"
        )
        self.refused = True  # Until the host accepts it.
        response = yield request
        if response.status_code == 401:
            raise HypervProblem(self.DENIED)
        self.refused = False


class HypervHost(HttpsMonitor):
    """A Microsoft Hyper-V host over WinRM (WS-Management, HTTPS 5986).

    Nothing is installed on the host and no command runs there. The only operations
    sent are Enumerate and Pull of fixed WMI classes, the same data Hyper-V Manager
    reads. Classes and fields are Microsoft's documented Hyper-V WMI provider (v2),
    NetAdapter provider and performance counters, on Windows Server 2016 and later.

    Traffic is the byte counter of each adapter. The hub works out the rates.
    """

    HOST_LIMIT = 40 * 1024 * 1024  # All replies of one poll together.
    VMS = 1024
    NICS = 32
    ROWS = 20000  # The most rows read of one class.
    PORT = 5986
    HYPERV = "root/virtualization/v2"
    NETWORK = "root/StandardCimv2"
    SYSTEM = "root/cimv2"
    GUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.IGNORECASE)
    ENVELOPE = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"'
        ' xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"'
        ' xmlns:n="http://schemas.xmlsoap.org/ws/2004/09/enumeration"'
        ' xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"><s:Header>'
        "<a:To>{to}</a:To>"
        '<w:ResourceURI s:mustUnderstand="true">'
        "http://schemas.microsoft.com/wbem/wsman/1/wmi/{space}/*</w:ResourceURI>"
        '<a:ReplyTo><a:Address s:mustUnderstand="true">'
        "http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous"
        "</a:Address></a:ReplyTo>"
        '<a:Action s:mustUnderstand="true">'
        "http://schemas.xmlsoap.org/ws/2004/09/enumeration/{action}</a:Action>"
        '<w:MaxEnvelopeSize s:mustUnderstand="true">512000</w:MaxEnvelopeSize>'
        "<a:MessageID>uuid:{message}</a:MessageID>"
        "<w:OperationTimeout>PT8.000S</w:OperationTimeout>"
        "</s:Header><s:Body>{body}</s:Body></s:Envelope>"
    )
    # Msvm_ComputerSystem.EnabledState. Saved is 6 (32769 before), paused 9 (32768).
    POWER: ClassVar[dict] = {
        2: "on",
        3: "off",
        4: "on",
        6: "suspended",
        9: "suspended",
        10: "on",
        32768: "suspended",
        32769: "suspended",
    }
    BLIND = (
        "The account signs in but may not read Hyper-V. Check that the host has the "
        "Hyper-V role, and that the account is in Remote Management Users, Hyper-V "
        "Administrators and Performance Monitor Users and may read the three WMI "
        "namespaces named in the Hyper-V guide."
    )

    def __init__(self, transport=None):
        super().__init__(transport)
        self.read_bytes = 0

    # ------------------------------------------------------------ the WS-Man session

    def client(self, address, username, password):
        if not permitted(address):
            raise PermissionError()
        login, pin = account(username)
        transport, verify = device_trust(self.transport, pin)
        return recorded(
            httpx.AsyncClient(
                base_url=f"https://{address}:{self.PORT}",
                verify=verify,
                auth=NtlmAuth(login, password),
                trust_env=False,
                timeout=10,
                transport=transport,
                headers={"Content-Type": "application/soap+xml;charset=UTF-8"},
            )
        )

    async def call(self, client, space, action, body):
        """One Enumerate or Pull. Returns its response element."""
        data = bytearray()
        # Windows ties the sign-in to the connection: requests go one after another.
        async with client.stream(
            "POST",
            "/wsman",
            content=self.ENVELOPE.format(
                to=f"{client.base_url}wsman",
                space=space,
                action=action,
                message=os.urandom(16).hex(),
                body=body,
            ).encode(),
        ) as response:
            async for chunk in response.aiter_bytes(chunk_size=65536):
                self.read_bytes += len(chunk)
                if self.read_bytes > self.HOST_LIMIT:
                    raise ValueError("Reply too large")
                data.extend(chunk)
        # A fault comes with status 400 or 500 and its own envelope.
        if response.status_code not in (200, 400, 500):
            response.raise_for_status()
            raise ValueError("Unexpected answer")
        root = (
            await asyncio.to_thread(Xml.read, bytes(data))
            if len(data) > 200_000
            else Xml.read(bytes(data))
        )
        found = root.one("Envelope", "Body")
        if found is None:
            raise ValueError("Not a SOAP reply")
        fault = found.one("Fault")
        if fault is not None:
            code = fault.get("Code", "Subcode", "Value", limit=60) or "Unknown"
            raise EsxiFault(code.split(":")[-1])
        answer = found.one(action + "Response")
        if answer is None:
            raise ValueError("Unexpected answer")
        return answer

    async def rows(self, client, space, kind, fields, where=""):
        """Chosen fields of every instance of one WMI class."""
        query = f"select {','.join(fields)} from {kind}{where}"
        answer = await self.call(
            client,
            space,
            "Enumerate",
            "<n:Enumerate><w:OptimizeEnumeration/><w:MaxElements>500</w:MaxElements>"
            '<w:Filter Dialect="http://schemas.microsoft.com/wbem/wsman/1/WQL">'
            f"{EsxiHost.quote(query)}</w:Filter></n:Enumerate>",
        )
        found: list = []
        while True:
            items = answer.one("Items")
            found += items.kids if items else []
            context = answer.one("EnumerationContext")
            if (
                answer.one("EndOfSequence") is not None
                or context is None
                or not context.text.strip()
                or len(found) >= self.ROWS
            ):
                return found[: self.ROWS]
            answer = await self.call(
                client,
                space,
                "Pull",
                "<n:Pull><n:EnumerationContext>"
                f"{EsxiHost.quote(context.text.strip())}</n:EnumerationContext>"
                "<n:MaxElements>500</n:MaxElements></n:Pull>",
            )

    # ------------------------------------------------------------ readers

    @classmethod
    def ids(cls, text):
        """Every GUID in an identifier or object path, in order."""
        return [g.lower() for g in cls.GUID.findall(text or "")]

    @staticmethod
    def moment(row, name):
        """Unix seconds of a WMI time, sent as <Datetime> inside the field."""
        text = row.get(name, "Datetime", limit=40) or row.get(name, limit=40)
        found = re.fullmatch(r"(.{19})(?:\.\d+)?(Z|[+-]\d\d:\d\d)?", text or "")
        return (
            yang_moment(found.group(1) + (found.group(2) or "Z").replace("Z", "+00:00"))
            if found
            else None
        )

    @staticmethod
    def texts(row, name, limit=45):
        """A field that holds a list comes as one element per value."""
        return [t for t in (k.get(limit=limit) for k in row.all(name)) if t]

    @staticmethod
    def ranges(vlans):
        """10,11,12,20 as 10-12,20."""
        spans: list = []
        for n in sorted({v for v in vlans if 0 < v < 4095}):
            if spans and spans[-1][1] == n - 1:
                spans[-1][1] = n
            else:
                spans.append([n, n])
        return ",".join(str(a) if a == b else f"{a}-{b}" for a, b in spans)

    @classmethod
    def network_of(cls, row):
        """How a switch port treats VLANs: a name for the group and its VLAN."""
        mode = row.whole("OperationMode") if row else None
        if mode == 2:
            native = row.whole("NativeVlanId", high=4094)
            allowed = [k.whole(high=4095) or 0 for k in row.all("TrunkVlanIdArray")]
            name = "Trunk " + (cls.ranges(allowed) or "without VLANs")
            return (name + (f", native {native}" if native else ""))[:128], None
        if mode == 3:
            pair = [row.whole(f"{k}VlanId", low=1) for k in ("Primary", "Secondary")]
            return "Private VLAN " + "/".join(str(n) for n in pair if n), None
        vlan = row.whole("AccessVlanId", high=4094) if row else None
        return (f"VLAN {vlan}", vlan) if vlan else ("Untagged", 0)

    # ------------------------------------------------------------ what a host reports

    async def identity(self, client):
        return self.describe(*await self.system(client))

    async def system(self, client):
        """The computer, its operating system and its serial number."""
        try:
            (computer,) = await self.rows(
                client,
                self.SYSTEM,
                "Win32_ComputerSystem",
                ("Name", "Domain", "PartOfDomain", "Manufacturer", "Model"),
            )
            (windows,) = await self.rows(
                client,
                self.SYSTEM,
                "Win32_OperatingSystem",
                (
                    "Caption",
                    "Version",
                    "LastBootUpTime",
                    "LocalDateTime",
                    "TotalVisibleMemorySize",
                    "FreePhysicalMemory",
                ),
            )
        except EsxiFault as exc:
            if str(exc) == "AccessDenied":
                raise HypervProblem(self.BLIND) from None
            raise
        try:
            bios = await self.rows(client, self.SYSTEM, "Win32_BIOS", ("SerialNumber",))
        except EsxiFault:
            bios = []
        # The connection check must not accept a Windows server without Hyper-V.
        try:
            guests = await self.rows(
                client,
                self.HYPERV,
                "Msvm_ComputerSystem",
                ("Name", "ElementName", "EnabledState", "OnTimeInMilliseconds"),
            )
        except EsxiFault:
            guests = []
        if not guests:
            raise HypervProblem(self.BLIND)
        return computer, windows, bios, guests

    def describe(self, computer, windows, bios, _guests):
        name = computer.get("Name", limit=64)
        joined = computer.flag("PartOfDomain")
        domain = computer.get("Domain", limit=120) if joined else None
        maker, model = computer.get("Manufacturer", limit=60), computer.get("Model")
        booted, current = (
            self.moment(windows, k) for k in ("LastBootUpTime", "LocalDateTime")
        )
        return {
            "hostname": f"{name}.{domain}".lower() if name and domain else name,
            "model": " ".join(p for p in (maker, model) if p)[:160] or None,
            "serial": bios[0].get("SerialNumber", limit=60) if bios else None,
            "release": " ".join(
                p
                for p in (
                    (windows.get("Caption") or "").removeprefix("Microsoft ").strip(),
                    f"({windows.get('Version', limit=24)})",
                )
                if p
            ),
            "uptime_seconds": uptime_since(booted, current) if booted else None,
        }

    async def adapters(self, client):
        """Windows network adapters by GUID, hidden ones left out."""
        found = {}
        for row in await self.rows(
            client,
            self.NETWORK,
            "MSFT_NetAdapter",
            (
                "Name",
                "InterfaceGuid",
                "PermanentAddress",
                "DriverName",
                "Speed",
                "MtuSize",
                "MediaConnectState",
                "InterfaceOperationalStatus",
                "HardwareInterface",
                "Hidden",
            ),
        ):
            guid, name = self.ids(row.get("InterfaceGuid")), row.get("Name", limit=80)
            if not guid or not name or row.flag("Hidden"):
                continue
            up = (
                row.whole("MediaConnectState") == 1
                and row.whole("InterfaceOperationalStatus") == 1
            )
            bits = row.whole("Speed", low=1, high=10**13)
            driver = (row.get("DriverName") or "").replace("/", "\\").split("\\")[-1]
            found[guid[0]] = {
                "name": name,
                "mac": xe_mac(row.get("PermanentAddress") or ""),
                "driver": driver[:32] or None,
                "mbps": bits // 10**6 or None if bits and up else None,
                "up": up,
                "mtu": row.whole("MtuSize", high=65535),
                "hardware": row.flag("HardwareInterface") is True,
            }
        return found

    async def switches(self, client, adapters):
        """Virtual switches by GUID, every switch port, and the names of the uplinks."""
        found = {}
        for row in await self.rows(
            client, self.HYPERV, "Msvm_VirtualEthernetSwitch", ("Name", "ElementName")
        ):
            guid = self.ids(row.get("Name"))
            if guid:
                found[guid[0]] = {
                    "name": row.get("ElementName", limit=80) or "Virtual switch",
                    "kind": "private",
                    "mtu": None,
                    "ports": None,
                    "ports_free": None,
                    "uplinks": [],
                    "promiscuous": None,
                    "mac_changes": None,
                    "forged": None,
                    "teaming": None,
                    "active": [],
                    "standby": [],
                }
        names: dict = {}
        for item in found.values():
            # Hyper-V allows two switches with one name. The views tell them by name.
            names[item["name"]] = names.get(item["name"], 0) + 1
            if names[item["name"]] > 1:
                item["name"] = f"{item['name'][:74]} ({names[item['name']]})"
        # Switch embedded teaming: the switch has one team port, the team its members.
        teams: dict = {}
        with contextlib.suppress(EsxiFault):
            for row in await self.rows(
                client,
                self.HYPERV,
                "Msvm_VirtualEthernetSwitchNicTeamingMember",
                ("*",),
            ):
                ends = [
                    self.ids(self.every(row.one(k)))
                    for k in ("Antecedent", "Dependent")
                ]
                if all(ends):
                    teams.setdefault(ends[0][-1], []).append(ends[1][-1])
        ports = {}
        for row in await self.rows(
            client,
            self.HYPERV,
            "Msvm_EthernetPortAllocationSettingData",
            ("InstanceID", "ElementName", "EnabledState", "HostResource"),
        ):
            path = self.ids(row.get("InstanceID", limit=256))
            if len(path) < 2:
                continue
            resources = self.texts(row, "HostResource", limit=1000)
            ports[path[0], path[1]] = row
            switch = found.get(path[0])
            if switch is None:
                continue
            for text in resources:
                if "Msvm_ExternalEthernetPort" in text:
                    switch["kind"] = "external"
                    outside = self.ids(text)[-1:]
                    for guid in teams.get(outside[0], outside) if outside else []:
                        nic = adapters.get(guid)
                        if nic and nic["name"] not in switch["uplinks"]:
                            switch["uplinks"].append(nic["name"])
                            switch["mtu"] = nic["mtu"] or switch["mtu"]
                    if outside and outside[0] in teams:
                        switch["teaming"] = "Switch embedded"
                elif "Msvm_ComputerSystem" in text and switch["kind"] == "private":
                    switch["kind"] = "internal"
        for item in found.values():
            item["uplinks"] = sorted(item["uplinks"])[:32]
            if len(item["uplinks"]) > 1:
                item["active"] = item["uplinks"]
        return found, ports

    @classmethod
    def every(cls, node):
        """All text below an element, such as the keys of an object reference."""
        if node is None:
            return ""
        return " ".join([node.text, *(cls.every(k) for k in node.kids)])

    async def machines(self, client, guests, switches, ports, vlans):
        """Virtual machines with their network adapters, and what was not readable."""
        missing: list = []

        async def owned(kind, fields, by="InstanceID", space=self.HYPERV):
            """Rows by virtual machine. Checkpoints and templates have other owners."""
            held: dict = {}
            try:
                for row in await self.rows(client, space, kind, fields):
                    path = self.ids(row.get(by, limit=256))
                    if path:
                        held.setdefault(path[0], []).append((path, row))
            except EsxiFault:
                missing.append(kind)
            return held

        cards: dict = {}
        for kind, label in (
            ("Msvm_SyntheticEthernetPortSettingData", "Synthetic"),
            ("Msvm_EmulatedEthernetPortSettingData", "Legacy"),
        ):
            for owner, rows in (
                await owned(kind, ("InstanceID", "ElementName", "Address"))
            ).items():
                cards.setdefault(owner, []).extend((p, r, label) for p, r in rows)
        processors = await owned(
            "Msvm_ProcessorSettingData", ("InstanceID", "VirtualQuantity")
        )
        planned = await owned(
            "Msvm_MemorySettingData",
            ("InstanceID", "VirtualQuantity", "Limit", "DynamicMemoryEnabled"),
        )
        assigned = await owned(
            "Msvm_Memory", ("SystemName", "BlockSize", "NumberOfBlocks"), "SystemName"
        )
        share = await owned(
            "Msvm_Processor", ("SystemName", "LoadPercentage"), "SystemName"
        )
        told = await owned(
            "Msvm_KvpExchangeComponent",
            ("SystemName", "GuestIntrinsicExchangeItems"),
            "SystemName",
        )
        addresses: dict = {}
        for rows in (
            await owned(
                "Msvm_GuestNetworkAdapterConfiguration", ("InstanceID", "IPAddresses")
            )
        ).values():
            for path, row in rows:
                addresses[path[-1]] = self.texts(row, "IPAddresses")[:8]
        empty = Xml("")

        def first(held, guid):
            rows = held.get(guid)
            return rows[0][1] if rows else empty

        found = []
        for row in guests:
            guid = self.ids(row.get("Name"))
            if not guid or len(found) >= self.VMS:
                continue  # The host itself is in this class too, under its own name.
            uid = guid[0]
            power = self.POWER.get(row.whole("EnabledState") or 0, "unknown")
            nics = []
            for path, card, label in cards.get(uid, [])[: self.NICS]:
                if len(path) < 2:
                    continue
                place = ports.get((uid, path[1]))
                targets = (
                    self.ids(" ".join(self.texts(place, "HostResource", limit=1000)))
                    if place
                    else []
                )
                switch = next((switches[t] for t in targets if t in switches), None)
                group, vlan = self.network_of(vlans.get((uid, path[1])))
                nics.append(
                    {
                        "key": path[1],
                        "label": card.get("ElementName", limit=80) or "Network Adapter",
                        "type": label,
                        "mac": xe_mac(card.get("Address") or ""),
                        "portgroup": group if switch else None,
                        "switch": switch["name"] if switch else None,
                        "vlan": vlan if switch else None,
                        "connected": power == "on"
                        and switch is not None
                        and place.whole("EnabledState") != 3,
                        "ips": addresses.get(path[1], []) if power == "on" else [],
                        "rx_bps": None,
                        "tx_bps": None,
                        "rx_drops": None,
                        "tx_drops": None,
                    }
                )
            cpus = first(processors, uid).whole("VirtualQuantity", high=4096)
            busy = [
                n
                for _, r in share.get(uid, [])
                if (n := r.whole("LoadPercentage", high=100)) is not None
            ]
            plan = first(planned, uid)
            size = plan.whole("VirtualQuantity", high=10**9)
            # A machine with several NUMA nodes has one row per node.
            parts = [
                (r.whole("BlockSize") or 0) * (r.whole("NumberOfBlocks") or 0) // 2**20
                for _, r in assigned.get(uid, [])
            ]
            used = parts[0] if power == "on" and len(parts) == 1 and parts[0] else None
            ceiling = plan.whole("Limit", high=10**9)
            if plan.flag("DynamicMemoryEnabled") and ceiling and ceiling < 2**20:
                size = ceiling  # The default ceiling of 1 TB says nothing.
            if size and used:
                size = max(size, used)
            guest = self.guest(first(told, uid)) if power == "on" else {}
            ips = [i for n in nics for i in n["ips"]]
            uptime = row.whole("OnTimeInMilliseconds")
            found.append(
                {
                    "id": uid,
                    "name": row.get("ElementName") or "Unnamed",
                    "power": power,
                    "guest": (guest.get("OSName") or "")[:100] or None,
                    "hostname": guest.get("FullyQualifiedDomainName"),
                    "ip": next((i for i in ips if ":" not in i), None),
                    "tools": True if guest else None,
                    "cpus": cpus,
                    "memory_mb": size,
                    # Of the machine's own processors, turned into MHz by collect.
                    "cpu_mhz": round(sum(busy) / len(busy)) if busy else None,
                    "memory_used_mb": used,
                    "uptime_seconds": uptime_seconds(uptime // 1000)
                    if uptime and power == "on"
                    else None,
                    "nics": nics,
                }
            )
        essential = {
            "Msvm_SyntheticEthernetPortSettingData": "virtual network adapters"
        }
        return found, [essential[k] for k in missing if k in essential]

    @staticmethod
    def guest(row):
        """What integration services report: items of XML text with a Name and Data."""
        found = {}
        for item in row.all("GuestIntrinsicExchangeItems")[:64]:
            pair = dict(
                re.findall(
                    r'<PROPERTY\s+NAME="(Name|Data)"[^>]*>\s*<VALUE>([^<]{0,400})</VALUE>',
                    item.text,
                )
            )
            text = "".join(
                ch if ch.isprintable() else " "
                for ch in Xml._plain(pair.get("Data", ""))
            )
            if pair.get("Name") and text.strip():
                found[pair["Name"]] = text.strip()[:128]
        return found

    async def own_adapters(self, client, switches, ports, vlans, adapters):
        """The host's own virtual adapters ("vEthernet (name)") and their addresses."""
        places = {}
        for (owner, port_id), row in ports.items():
            if owner in switches and any(
                "Msvm_ComputerSystem" in t
                for t in self.texts(row, "HostResource", limit=1000)
            ):
                places.setdefault(row.get("ElementName", limit=80), (owner, port_id))
        addresses = {}
        with contextlib.suppress(EsxiFault):
            for row in await self.rows(
                client,
                self.SYSTEM,
                "Win32_NetworkAdapterConfiguration",
                ("SettingID", "IPAddress"),
                " where IPEnabled=TRUE",
            ):
                guid = self.ids(row.get("SettingID"))
                if guid:
                    addresses[guid[0]] = self.texts(row, "IPAddress")
        found = []
        for guid, nic in adapters.items():
            named = re.fullmatch(r"vEthernet \((.+)\)", nic["name"])
            place = places.get(named.group(1)) if named else None
            if place is None:
                continue
            ips = addresses.get(guid, [])
            found.append(
                {
                    "name": nic["name"],
                    "portgroup": self.network_of(vlans.get(place))[0],
                    "switch": switches[place[0]]["name"],
                    "ip": next((i for i in ips if ":" not in i), next(iter(ips), None)),
                    "mac": nic["mac"],
                    "mtu": nic["mtu"],
                }
            )
        return found[:64]

    async def counters(self, client, adapters, known):
        """The byte counters of every virtual and physical adapter."""
        values, at = {}, None
        for row in await self.rows(
            client,
            self.SYSTEM,
            "Win32_PerfRawData_NvspNicStats_HyperVVirtualNetworkAdapter",
            (
                "Name",
                "BytesReceivedPersec",
                "BytesSentPersec",
                "DroppedPacketsIncomingPersec",
                "DroppedPacketsOutgoingPersec",
                "Timestamp_Sys100NS",
            ),
        ):
            stamp = row.whole("Timestamp_Sys100NS", low=1, high=2**64)
            if stamp and at is None:
                at = stamp / 10**7 - 11644473600  # Windows counts from 1601.
            # "<machine>_<adapter>_<machine GUID>--<adapter GUID>"
            path = self.ids(row.get("Name", limit=1000))[-2:]
            if len(path) == 2 and tuple(path) in known:
                values["/".join(path)] = [
                    row.whole(k, high=2**64)
                    for k in (
                        "BytesReceivedPersec",
                        "BytesSentPersec",
                        "DroppedPacketsIncomingPersec",
                        "DroppedPacketsOutgoingPersec",
                    )
                ]
        physical = {n["name"] for n in adapters}
        for row in await self.rows(
            client,
            self.NETWORK,
            "MSFT_NetAdapterStatisticsSettingData",
            (
                "Name",
                "ReceivedBytes",
                "SentBytes",
                "ReceivedDiscardedPackets",
                "OutboundDiscardedPackets",
            ),
        ):
            name = row.get("Name", limit=80)
            if name in physical:
                values["host/" + name] = [
                    row.whole(k, high=2**64)
                    for k in (
                        "ReceivedBytes",
                        "SentBytes",
                        "ReceivedDiscardedPackets",
                        "OutboundDiscardedPackets",
                    )
                ]
        # A host without running machines gives no time of its own.
        return (at if at and at > 0 else time.time()), values

    async def load(self, client):
        """Run time of each logical processor in 100 ns, and the host's clock."""
        found = {}
        for row in await self.rows(
            client,
            self.SYSTEM,
            "Win32_PerfRawData_HvStats_HyperVHypervisorLogicalProcessor",
            ("Name", "PercentTotalRunTime", "Timestamp_Sys100NS"),
        ):
            name = row.get("Name")
            ran = row.whole("PercentTotalRunTime", high=2**64)
            at = row.whole("Timestamp_Sys100NS", low=1, high=2**64)
            if name and name != "_Total" and None not in (ran, at):
                found[name] = (ran, at)
        return found

    async def collect(self, address: str, username: str, password: str) -> dict:
        deadline = asyncio.get_running_loop().time() + 22
        missing: list = []

        async def part(name, reading, otherwise):
            """One part of the report. What cannot be read is named, not fatal."""
            try:
                async with asyncio.timeout_at(deadline):
                    return await reading
            except (ValueError, KeyError, TimeoutError, httpx.HTTPError) as exc:
                if isinstance(exc, HypervProblem):
                    raise
                if name and name not in missing:
                    missing.append(name)
                return otherwise

        async with self.client(address, username, password) as client:
            computer, windows, bios, guests = await self.system(client)
            result: dict = self.describe(computer, windows, bios, guests) | {
                "status": "online",
                "neighbors": None,  # Windows does not report LLDP neighbors here.
            }
            before = await part(None, self.load(client), {})
            adapters = await part("physical adapters", self.adapters(client), {})
            switches, ports = await part(
                "virtual switches", self.switches(client, adapters), ({}, {})
            )
            vlans = {}
            for row in await part(
                "VLANs",
                self.rows(
                    client,
                    self.HYPERV,
                    "Msvm_EthernetSwitchPortVlanSettingData",
                    (
                        "InstanceID",
                        "OperationMode",
                        "AccessVlanId",
                        "NativeVlanId",
                        "TrunkVlanIdArray",
                        "PrimaryVlanId",
                        "SecondaryVlanId",
                    ),
                ),
                [],
            ):
                path = self.ids(row.get("InstanceID", limit=256))
                if len(path) >= 2:
                    vlans[path[0], path[1]] = row
            machines, lost = await part(
                "virtual machines",
                self.machines(client, guests, switches, ports, vlans),
                (None, []),
            )
            missing += lost
            carried = {u: s["name"] for s in switches.values() for u in s["uplinks"]}
            physical = [
                nic
                for nic in adapters.values()
                if nic["hardware"] or nic["name"] in carried
            ]
            physical.sort(key=lambda n: n["name"])
            physical = physical[:64]
            known = {
                (vm["id"], nic["key"]) for vm in machines or [] for nic in vm["nics"]
            }
            at, values = await part(
                "traffic", self.counters(client, physical, known), (None, {})
            )
            after = await part(None, self.load(client), {})
            kernel = await part(
                None,
                self.own_adapters(client, switches, ports, vlans, adapters),
                [],
            )
            processors = await part(
                None,
                self.rows(
                    client,
                    self.SYSTEM,
                    "Win32_Processor",
                    ("Name", "NumberOfCores", "MaxClockSpeed"),
                ),
                [],
            )
        mhz = processors[0].whole("MaxClockSpeed", high=10**5) if processors else None
        for vm in machines or []:
            share, cpus = vm["cpu_mhz"], vm["cpus"]
            vm["cpu_mhz"] = (
                None
                if None in (share, cpus, mhz) or vm["power"] != "on"
                else share * cpus * mhz // 100
            )
        size, free = (
            windows.whole(k, high=2**50)
            for k in ("TotalVisibleMemorySize", "FreePhysicalMemory")
        )
        result["ports"] = [
            port(
                nic["name"],
                "connected" if nic["up"] else "down",
                str(nic["mbps"] * 10**6) if nic["mbps"] else None,
                f"Uplink of {carried[nic['name']]}" if nic["name"] in carried else None,
            )
            | {"rx_bps": None, "tx_bps": None}
            for nic in physical
        ]
        result["_esxi"] = {
            "cpu_model": processors[0].get("Name", limit=100) if processors else None,
            "cores": sum(p.whole("NumberOfCores", high=1024) or 0 for p in processors)
            or None,
            "cpu_pct": self.busy(before, after),
            "memory_pct": min(100, round(100 * (size - free) / size))
            if size and free is not None and free <= size
            else None,
            "memory_bytes": size * 1024 if size else None,
            "maintenance": None,
            "nics": [
                {k: nic[k] for k in ("name", "mac", "driver", "mbps", "up")}
                | dict.fromkeys(("rx_bps", "tx_bps", "rx_drops", "tx_drops"))
                for nic in physical
            ],
            "switches": list(switches.values())[:160],
            "portgroups": self.groups(machines or [], kernel),
            "kernel": kernel,
            "vms": machines,
            "counters": {"at": at, "values": values} if values else None,
        }
        if missing:
            result.update(
                status="partial",
                reason=f"The host did not report its {' and '.join(missing)}",
            )
        return result

    @staticmethod
    def busy(before, after):
        """Processor use of the whole host between two readings, in percent."""
        shares = [
            (ran - before[name][0]) / (at - before[name][1])
            for name, (ran, at) in after.items()
            if name in before and at > before[name][1] and ran >= before[name][0]
        ]
        return min(100, round(100 * sum(shares) / len(shares))) if shares else None

    @staticmethod
    def groups(machines, kernel):
        """Hyper-V has no port groups: one group per VLAN in use on each switch."""
        found: dict = {}
        used = [nic for vm in machines for nic in vm["nics"]]
        for item in [*used, *kernel]:
            if item["switch"] and item["portgroup"]:
                vlan = re.fullmatch(r"VLAN (\d+)", item["portgroup"])
                found[item["switch"], item["portgroup"]] = (
                    int(vlan.group(1))
                    if vlan
                    else 0
                    if item["portgroup"] == "Untagged"
                    else None
                )
        return [
            {
                "name": name,
                "switch": switch,
                "vlan": vlan,
                "promiscuous": None,
                "mac_changes": None,
                "forged": None,
                "teaming": None,
                "active": [],
                "standby": [],
            }
            for (switch, name), vlan in found.items()
        ][:512]


DRIVERS: dict[str, type[Monitor]] = {
    "snmp": SnmpSwitch,
    "fortigate": SnmpFirewall,
    "fortiswitch": FortiMember,
    "fortiap": FortiMember,
    "asa": SnmpFirewall,
    "ftd": SnmpFirewall,
    "panos": SnmpFirewall,
    "watchguard": SnmpFirewall,
    "sonicwall": SnmpFirewall,
    "sophos": SnmpFirewall,
    "pfsense": SnmpFirewall,
    "opnsense": SnmpFirewall,
    "checkpoint": SnmpFirewall,
    "srx": SnmpFirewall,
    "mikrotik": SnmpFirewall,
    "barracuda": SnmpFirewall,
    "firewall": SnmpFirewall,
    "ups": SnmpUps,
    "esxi": EsxiHost,
    "proxmox": ProxmoxHost,
    "hyperv": HypervHost,
    "ios": ClassicCatalyst,
    "cbs": CiscoBusiness,
    "nxos": Nexus,
    "eos": Arista,
    "sonic": Sonic,
    "iosxe": Catalyst,
    "c9800": Catalyst9800,
    "aos8": ArubaMobility,
    "junos": Junos,
    "os10": DellOS10,
    "aoscx": ArubaCX,
    "aoss": ArubaOS,
    "unifi": UniFi,
    "unifi-device": UniFiMember,
    "meraki": MerakiDashboard,
    "meraki-ms": MerakiMember,
    "meraki-mx": MerakiMember,
}


# ---------------------------------------------------------------- cables and optics
# What tells a failing cable or optic: frames that arrived damaged, the duplex mode and
# the light levels of transceivers. Read beside a poll every LINK_EVERY seconds, since
# the counters add up by themselves. link_health.py keeps the history and judges it.
#
# Sources, all read only:
# - IOS XE: Cisco-IOS-XE-interfaces-oper statistics and ether-state, and
#   Cisco-IOS-XE-transceiver-oper (16.12 and later; it carries no thresholds).
# - NX-OS: show interface, show interface transceiver details.
# - EOS: show interfaces counters errors, show interfaces status,
#   show interfaces transceiver dom thresholds.
# - Junos: get-interface-information extensive, get-interface-optics-diagnostics-information.
# - IOS: show interfaces counters errors, show interfaces transceiver detail.
# - SONiC: openconfig-interfaces counters. OS10: ietf-interfaces statistics (RFC 8343).
# - SNMP switches: ifInErrors, dot3StatsAlignmentErrors, FCSErrors and DuplexStatus.
# Transmit errors stay out: on Catalyst switches they mean a full buffer, not a bad link.

LINK_EVERY = 900
LINK_ROWS = 2000
_links_read: dict = {}


def links_due(platform, address):
    """Whether to read cables and optics with this poll. Always in a real device test."""
    if RECORDER.get() is not None:
        return True
    t = time.monotonic()
    last = _links_read.get((platform, here(address)))
    if last is not None and t - last < LINK_EVERY - 30:
        return False
    if len(_links_read) > 20000:
        _links_read.clear()
    _links_read[platform, here(address)] = t
    return True


def link_count(value):
    """A counter as a whole number, or None."""
    if isinstance(value, bool) or not re.fullmatch(r"[0-9]{1,20}", str(value).strip()):
        return None
    return int(value) if int(value) < 2**64 else None


def link_total(*values):
    """The sum of the counters a device reports, None when it reports none of them."""
    known = [n for n in map(link_count, values) if n is not None]
    return min(sum(known), 2**64 - 1) if known else None


def link_level(value, low=-60, high=20):
    """A reading such as -2.33, "-2.33 dBm" or "- Inf" (no light, given as -40)."""
    if isinstance(value, bool) or value is None:
        return None
    text = str(value).strip()
    if re.match(r"(?i)-\s*inf", text):
        return -40.0 if low < 0 else None
    found = re.match(r"-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?", text)
    number = float(found[0]) if found else None
    return round(number, 2) if number is not None and low <= number <= high else None


def link_duplex(value):
    text = str(value or "").lower()
    return "half" if "half" in text else "full" if "full" in text else None


def link_optic(lanes, *, kind=None, temp=None, **limits):
    """Light levels of one transceiver, or None for copper and modules without them."""
    rows = [
        {"lane": n, "rx": link_level(rx), "tx": link_level(tx)}
        for n, (rx, tx) in enumerate(lanes[:16], 1)
    ]
    if not any(r["rx"] is not None or r["tx"] is not None for r in rows):
        return None
    keys = ("rx_low_alarm", "rx_low_warn", "rx_high_alarm", "tx_low_alarm")
    kind = xe_label(kind)
    return {
        "type": kind[:64] if kind else None,
        "temp": link_level(temp, -60, 200),
        "temp_high": link_level(limits.get("temp_high"), 1, 200),
        **{k: link_level(limits.get(k)) for k in keys},
        "lanes": rows,
    }


def link_row(port, *, crc=None, errors=None, duplex=None, optic=None):
    return {
        "port": port,
        "crc": crc,
        "errors": errors,
        "duplex": link_duplex(duplex),
        "optic": optic,
    }


class LinkMonitor(HttpsMonitor):
    """Error counters, duplex and light levels of the platforms read over HTTPS."""

    PLATFORMS = ("iosxe", "nxos", "eos", "junos", "sonic", "os10")
    BUDGET = 8

    def __init__(self, platform, ports, transport=None):
        super().__init__(transport)
        self.platform = platform
        self.names = {xe_port(p["port"]): p["port"] for p in ports or []}
        self.found: dict = {}

    def note(self, name, **values):
        """Add what one table says about a port that the poll also reported."""
        name = self.names.get(xe_port(name))
        if name is None or len(self.found) >= LINK_ROWS:
            return
        row = self.found.setdefault(name, link_row(name))
        row.update({k: v for k, v in values.items() if v is not None})

    async def collect(self, address: str, username: str, password: str) -> dict:
        if not permitted(address) or not self.names:
            return {}
        driver = {
            "iosxe": Catalyst,
            "nxos": Nexus,
            "eos": Arista,
            "junos": Junos,
            "sonic": Sonic,
            "os10": DellOS10,
        }[self.platform](self.transport)
        with contextlib.suppress(TimeoutError, httpx.HTTPError, OSError):
            async with asyncio.timeout(self.BUDGET):
                async with driver.client(address, username, password) as client:
                    for step in getattr(self, self.platform)(driver, client):
                        try:
                            await step()
                        except httpx.HTTPStatusError as exc:
                            if exc.response.status_code in (401, 429):
                                break
                        except (
                            KeyError,
                            IndexError,
                            TypeError,
                            ValueError,
                            AttributeError,
                        ):
                            continue
        return {"_links": list(self.found.values())} if self.found else {}

    # Each platform gives its reads in order. One that fails leaves the others.

    def iosxe(self, driver, client):
        async def counters():
            path = "Cisco-IOS-XE-interfaces-oper:interfaces"
            for r in (await driver.table(client, path))["interface"]:
                stats = r.get("statistics") or {}
                state = r.get("ether-state") or {}
                self.note(
                    r["name"],
                    crc=link_count(stats.get("in-crc-errors")),
                    errors=link_total(
                        stats["in-errors-64"]
                        if "in-errors-64" in stats
                        else stats.get("in-errors")
                    ),
                    duplex=link_duplex(state.get("negotiated-duplex-mode")),
                )

        async def optics():
            path = "Cisco-IOS-XE-transceiver-oper:transceiver-oper-data"

            def level(row, key):
                return (row.get(key) or {}).get("instant")

            for r in (await driver.table(client, path))["transceiver"]:
                if r.get("present") is False:
                    continue
                lanes = r.get("xcvr-physical-channel") or []
                self.note(
                    r["name"],
                    optic=link_optic(
                        [
                            (level(x, "input-power"), level(x, "output-power"))
                            for x in (lanes if len(lanes) > 1 else [r])
                        ],
                        kind=r.get("ethernet-pmd"),
                        temp=r.get("internal-temp"),
                    ),
                )

        return counters, optics

    def nxos(self, driver, client):
        async def counters():
            reply = await driver._show(client, "show interface")
            for r in DiscoveryMonitor.rows(reply, {"ROW_interface"}):
                self.note(
                    r["interface"],
                    crc=link_count(r.get("eth_crc")),
                    errors=link_count(r.get("eth_inerr")),
                    duplex=link_duplex(r.get("eth_duplex")),
                )

        async def optics():
            reply = await driver._show(client, "show interface transceiver details")
            for r in DiscoveryMonitor.rows(reply, {"ROW_interface"}):
                lanes = list(DiscoveryMonitor.rows(r, {"ROW_lane"})) or [r]
                first = lanes[0]
                self.note(
                    r["interface"],
                    optic=link_optic(
                        [(x.get("rx_pwr"), x.get("tx_pwr")) for x in lanes],
                        kind=r.get("type"),
                        temp=first.get("temperature"),
                        temp_high=first.get("temp_alrm_hi"),
                        rx_low_alarm=first.get("rx_pwr_alrm_lo"),
                        rx_low_warn=first.get("rx_pwr_warn_lo"),
                        rx_high_alarm=first.get("rx_pwr_alrm_hi"),
                        tx_low_alarm=first.get("tx_pwr_alrm_lo"),
                    ),
                )

        return counters, optics

    def eos(self, driver, client):
        async def counters():
            reply = await driver._show(client, "show interfaces counters errors")
            for name, r in reply["interfaceErrorCounters"].items():
                self.note(
                    name,
                    crc=link_total(
                        r.get("fcsErrors"),
                        r.get("alignmentErrors"),
                        r.get("symbolErrors"),
                    ),
                    errors=link_count(r.get("inErrors")),
                )

        async def duplex():
            reply = await driver._show(client, "show interfaces status")
            for name, r in reply["interfaceStatuses"].items():
                self.note(name, duplex=link_duplex(r.get("duplex")))

        async def optics():
            reply = await driver._show(
                client, "show interfaces transceiver dom thresholds"
            )
            for name, r in reply["interfaces"].items():
                shown = r.get("parameters") or {}
                rx, tx, heat = (
                    shown.get(k) or {} for k in ("rxPower", "txPower", "temperature")
                )
                into, out = rx.get("channels") or {}, tx.get("channels") or {}
                lanes = sorted(
                    into.keys() | out.keys(), key=lambda k: (len(str(k)), str(k))
                )
                limit = rx.get("threshold") or {}
                self.note(
                    name,
                    optic=link_optic(
                        [(into.get(k), out.get(k)) for k in lanes],
                        kind=r.get("mediaType"),
                        temp=next(iter((heat.get("channels") or {}).values()), None),
                        temp_high=(heat.get("threshold") or {}).get("highAlarm"),
                        rx_low_alarm=limit.get("lowAlarm"),
                        rx_low_warn=limit.get("lowWarn"),
                        rx_high_alarm=limit.get("highAlarm"),
                        tx_low_alarm=(tx.get("threshold") or {}).get("lowAlarm"),
                    ),
                )

        return counters, duplex, optics

    def junos(self, driver, client):
        def first(node, key):
            found = node.get(key)
            return found[0] if isinstance(found, list) and found else {}

        def level(node, key):
            # "- Inf" arrives as text, a number as text or as a number.
            return first(node, key).get("data")

        async def counters():
            # A flag needs the body form: "Submitting a POST Request to the REST API".
            reply = await driver._rpc(
                client,
                "",
                body="<get-interface-information><extensive/></get-interface-information>",
            )
            for r in reply["interface-information"][0]["physical-interface"]:
                mac = first(r, "ethernet-mac-statistics")
                self.note(
                    junos_value(r, "name"),
                    crc=link_total(level(mac, "input-crc-errors")),
                    errors=link_count(
                        level(first(r, "input-error-list"), "input-errors")
                    ),
                    duplex=link_duplex(junos_value(r, "link-mode")),
                )

        async def optics():
            reply = await driver._rpc(
                client, "get-interface-optics-diagnostics-information"
            )
            for r in reply["interface-information"][0]["physical-interface"]:
                seen = first(r, "optics-diagnostics")
                lanes = seen.get("optics-diagnostics-lane-values") or [seen]

                def power(x):
                    rx = level(x, "laser-rx-optical-power-dbm")
                    return (
                        level(x, "rx-signal-avg-optical-power-dbm")
                        if rx is None
                        else rx,
                        level(x, "laser-output-power-dbm"),
                    )

                self.note(
                    junos_value(r, "name"),
                    optic=link_optic(
                        [power(x) for x in lanes],
                        temp=level(seen, "module-temperature"),
                        temp_high=level(
                            seen, "module-temperature-high-alarm-threshold"
                        ),
                        rx_low_alarm=level(
                            seen, "laser-rx-power-low-alarm-threshold-dbm"
                        ),
                        rx_low_warn=level(
                            seen, "laser-rx-power-low-warn-threshold-dbm"
                        ),
                        rx_high_alarm=level(
                            seen, "laser-rx-power-high-alarm-threshold-dbm"
                        ),
                        tx_low_alarm=level(
                            seen, "laser-tx-power-low-alarm-threshold-dbm"
                        ),
                    ),
                )

        return counters, optics

    def sonic(self, driver, client):
        async def counters():
            path = "openconfig-interfaces:interfaces"
            for r in (await yang(client, path, path))["interface"]:
                stats = (r.get("state") or {}).get("counters") or {}
                ethernet = (r.get("openconfig-if-ethernet:ethernet") or {}).get(
                    "state"
                ) or {}
                self.note(
                    r["name"],
                    crc=link_count(stats.get("in-fcs-errors")),
                    errors=link_count(stats.get("in-errors")),
                    duplex=link_duplex(ethernet.get("negotiated-duplex-mode")),
                )

        return (counters,)

    def os10(self, driver, client):
        async def counters():
            for path in (
                "ietf-interfaces:interfaces-state",
                "ietf-interfaces:interfaces",
            ):
                reply = await driver._optional(client, path) or {}
                found = reply.get(path) or reply.get(path.split(":")[1]) or {}
                for r in found.get("interface") or []:
                    self.note(
                        r["name"],
                        errors=link_count((r.get("statistics") or {}).get("in-errors")),
                    )
                if self.found:
                    return

        return (counters,)


# ---------------------------------------------------------------- the VXLAN fabric
# Tunnel endpoint, peers, VNIs and EVPN neighbors of a Nexus, read beside a poll. The
# configuration is read less often: it is one large reply. Its text is dropped here
# (fabric_parse), like in a read of the Configure page.
#
# Vendor references (checked 2026-12-29): Cisco Nexus 9000 VXLAN Configuration Guide
# 10.4(x), "Verifying the VXLAN BGP EVPN Configuration". Table names as NX-OS 9.3(4)
# answers them (netenglabs/suzieq test data and genieparser).
FABRIC_EVERY = 300
FABRIC_CONFIG_EVERY = 3600
FABRIC_ROWS = 4096
_fabric_read: dict = {}


def fabric_due(address):
    """(read the state, read the configuration) with this poll."""
    if RECORDER.get() is not None:
        return True, True
    t = time.monotonic()
    at, every, config = _fabric_read.get(here(address), (None, 0, None))
    if at is not None and t - at < every - 30:
        return False, False
    return True, config is None or t - config >= FABRIC_CONFIG_EVERY - 30


class FabricMonitor(HttpsMonitor):
    # Together with the rest of a poll these stay inside its lease of 60 seconds.
    BUDGET = 8
    CONFIG_BUDGET = 12
    ROOM = 22

    def __init__(self, transport=None):
        super().__init__(transport)
        self.config = True

    @staticmethod
    async def ask(client, command, kind="cli_show"):
        """The reply, {} for an empty one, None when the switch does not know the
        command (the feature is off)."""
        payload = {
            "version": "1.0",
            "type": kind,
            "chunk": "0",
            "sid": "1",
            "input": command,
            "output_format": "json",
        }
        r = await client.post("/ins", json={"ins_api": payload}, timeout=18)
        if r.status_code not in (400, 500):
            r.raise_for_status()
        try:
            out = r.json()["ins_api"]["outputs"]["output"]
        except (ValueError, KeyError, TypeError):
            return None
        if isinstance(out, list):
            out = out[0] if out else {}
        if not isinstance(out, dict) or str(out.get("code")) != "200":
            return None
        return out.get("body") or {}

    @staticmethod
    def endpoint(reply):
        for r in DiscoveryMonitor.rows(reply, ("ROW_nve_if",)):
            shared = str(r.get("secondary-ip") or "")
            return {
                "up": str(r.get("if-state")).lower() == "up",
                "bgp": "control" in str(r.get("host-reach-mode")).lower(),
                "source": str(r.get("source-if") or "")[:32],
                "address": fabric_ip(r.get("primary-ip")),
                "shared": fabric_ip(shared),
            }
        return None

    @staticmethod
    def peers(reply):
        out = {}
        for r in DiscoveryMonitor.rows(reply, ("ROW_nve_peers",)):
            if address := fabric_ip(r.get("peer-ip")):
                out[address] = {
                    "address": address,
                    "up": str(r.get("peer-state")).lower() == "up",
                }
        return list(out.values())[:FABRIC_ROWS]

    @staticmethod
    def vnis(reply):
        out = {}
        for r in DiscoveryMonitor.rows(reply, ("ROW_nve_vni",)):
            kind = re.match(r"(L[23]) ?\[([^\]]*)\]", str(r.get("type")))
            if not kind or not str(r.get("vni")).isdecimal():
                continue
            vni, name = int(r["vni"]), kind[2].strip()
            if not 1 <= vni <= FABRIC_VNIS:
                continue
            layer3 = kind[1] == "L3"
            out[vni] = {
                "vni": vni,
                "up": str(r.get("vni-state")).lower() == "up",
                "l3": layer3,
                "vlan": int(name)
                if not layer3
                and re.fullmatch(r"[1-9]\d{0,3}", name)
                and int(name) <= 4094
                else None,
                "vrf": name[:32] if layer3 else "",
            }
        return list(out.values())[:FABRIC_ROWS]

    @staticmethod
    def sessions(reply):
        """(own AS, router ID, EVPN neighbors)"""
        asn = router = ""
        out = {}
        for r in DiscoveryMonitor.rows(reply, ("ROW_vrf",)):
            if str(r.get("vrf-name-out") or "default") != "default":
                continue
            asn = str(r.get("vrf-local-as") or "")[:20]
            router = fabric_ip(r.get("vrf-router-id"))
            for af in DiscoveryMonitor.rows(r, ("ROW_saf",)):
                if "evpn" not in str(af.get("af-name")).lower():
                    continue
                for n in DiscoveryMonitor.rows(af, ("ROW_neighbor",)):
                    peer = str(n.get("neighborid") or "")
                    with contextlib.suppress(ValueError):
                        peer = str(ipaddress.ip_address(peer))
                        count = str(n.get("prefixreceived"))
                        out[peer] = {
                            "address": peer,
                            "asn": str(n.get("neighboras") or "")[:20],
                            "up": str(n.get("state")).lower() == "established",
                            "state": str(n.get("state") or "")[:20],
                            "routes": min(int(count), 2**31 - 1)
                            if count.isdecimal()
                            else None,
                        }
        return asn, router, list(out.values())[:FABRIC_ROWS]

    async def collect(self, address: str, username: str, password: str) -> dict:
        if not permitted(address):
            return {}
        out: dict = {"vtep": None, "peers": [], "vnis": [], "sessions": []}
        out.update(asn="", router_id="", config=None)
        text = None
        driver = Nexus(self.transport)
        async with driver.client(address, username, password) as client:
            async with asyncio.timeout(self.BUDGET):
                nve = await self.ask(client, "show nve interface nve 1")
                bgp = await self.ask(client, "show bgp l2vpn evpn summary")
                if nve:
                    out["vtep"] = self.endpoint(nve)
                if out["vtep"]:
                    peers = await self.ask(client, "show nve peers")
                    vnis = await self.ask(client, "show nve vni")
                    # None: not known. An empty list says that there are none.
                    out["peers"] = None if peers is None else self.peers(peers)
                    out["vnis"] = None if vnis is None else self.vnis(vnis)
                if bgp:
                    out["asn"], out["router_id"], out["sessions"] = self.sessions(bgp)
            part = bool(out["vtep"] or out["sessions"])
            if part and self.config:
                with contextlib.suppress(TimeoutError, httpx.HTTPError):
                    async with asyncio.timeout(self.CONFIG_BUDGET):
                        text = await self.ask(
                            client, "show running-config", "cli_show_ascii"
                        )
        if isinstance(text, str) and "\ninterface " in text:
            out["config"] = fabric_parse(text)[0]
        t = time.monotonic()
        if len(_fabric_read) > 20000:
            _fabric_read.clear()
        # The configuration is asked for again in an hour, also when the login may not.
        _, _, last = _fabric_read.get(here(address), (0, 0, None))
        last = t if self.config and part else last
        _fabric_read[here(address)] = (
            t,
            FABRIC_CONFIG_EVERY if not part else FABRIC_EVERY if last else 0,
            last,
        )
        return {"_fabric": out}


def fabric_ip(value):
    """An IPv4 address, or "" for none."""
    try:
        found = ipaddress.IPv4Address(str(value))
    except ValueError:
        return ""
    return "" if found.is_unspecified else str(found)


async def observe(
    platform,
    address,
    credentials,
    with_routing,
    driver: Monitor | None = None,
    host_key=None,
):
    """The same bounded monitoring path runs on either side of the WAN."""
    links = False
    started = time.monotonic()
    try:
        if driver is None:
            driver = DRIVERS[platform]()
        if type(driver) is SnmpFirewall:
            # Firewalls read routes over SNMP in the same session as the poll.
            driver.routing_wanted = bool(with_routing)
            driver.platform = platform
        links = links_due(platform, address)
        if links and isinstance(driver, (SnmpSwitch, ClassicCatalyst)):
            # Read in the session of the poll, in the time it leaves.
            driver.links_until = asyncio.get_running_loop().time() + 22
        result = await asyncio.wait_for(driver.collect(address, *credentials), 25)
    except UniFiProblem as e:
        result = {"status": "error", "reason": e.reason}
    except httpx.HTTPStatusError as e:
        result = {"status": "error", "reason": f"HTTP {e.response.status_code}"}
    except (TimeoutError, httpx.TimeoutException):
        result = {
            "status": "error",
            "reason": "The device answers SNMP too slowly for one poll"
            if isinstance(driver, SnmpFirewall)
            else "Timeout",
        }
    except (httpx.RequestError, PinMismatch) as e:
        result = await certificate_problem(platform, address, e)
    except PermissionError:
        result = {"status": "error", "reason": "Outside permitted ranges"}
    except Exception:  # noqa: BLE001 - never expose vendor errors or credentials in samples
        result = {
            "status": "error",
            "reason": await restconf_problem(driver, address, credentials)
            if platform in ("iosxe", "c9800") and isinstance(driver, HttpsMonitor)
            else "Check credentials, platform and API support",
        }
    if (
        platform in DiscoveryMonitor.PROFILES
        and result.get("ports")
        and isinstance(driver, HttpsMonitor)
    ):
        try:
            supplement = DiscoveryMonitor(platform, result, driver.transport)
            result.update(await supplement.collect(address, *credentials))
        except Exception:  # noqa: BLE001 - optional tables cannot invalidate the port poll
            result.update(neighbors=None, _learned=None)
    if (
        links
        and platform in LinkMonitor.PLATFORMS
        and result.get("ports")
        and isinstance(driver, HttpsMonitor)
    ):
        try:
            monitor = LinkMonitor(platform, result["ports"], driver.transport)
            result.update(await monitor.collect(address, *credentials))
        except Exception:  # noqa: BLE001 - cable and optic readings are optional
            logging.getLogger(__name__).warning("Cable and optic readings unavailable")
    if platform == "nxos" and result.get("ports") and isinstance(driver, HttpsMonitor):
        wanted, config = fabric_due(address)
        try:
            if wanted and time.monotonic() - started < FabricMonitor.ROOM:
                fabric = FabricMonitor(driver.transport)
                # The large reply waits for a poll that reads nothing else.
                fabric.config = config and (not links or RECORDER.get() is not None)
                result.update(await fabric.collect(address, *credentials))
        except Exception:  # noqa: BLE001 - the fabric is a reading of its own
            logging.getLogger(__name__).warning("Fabric readings unavailable")
    if (
        with_routing
        # Keep in step with platforms.CONTROLLERS. Connector modules import no registry:
        # over-the-air connector releases ship the fixed set in connector_runtime.MODULES.
        # Cisco Business has no routing reads.
        and platform not in ("c9800", "unifi", "aos8", "meraki", "fortiap", "cbs")
        and platform not in HOSTS
        # Firewalls and switches read over SNMP have no routing reads.
        and not issubclass(DRIVERS.get(platform, Monitor), SnmpFirewall)
        and result["status"] in ("online", "partial")
    ):
        try:
            monitor = RoutingMonitor(platform, result.get("release"), host_key=host_key)
            result["_routing"] = await monitor.collect(address, *credentials)
            if monitor.offer:
                result["ssh_key"] = monitor.offer
        except Exception:  # noqa: BLE001 - preserve the device poll when optional reads fail
            logging.getLogger(__name__).warning("Routing observations unavailable")
    return result


# ---------------------------------------------------------------- save to startup
# One fixed, documented save call per platform (see config_save.py for references).
# Lives here because site connectors ship this module: a connector release may only
# replace its fixed module set (connector_runtime.MODULES). Returns an outcome code,
# never device text, so the hub can trust nothing but the code.

SAVE_TIMEOUT = 20
SAVE_NOT_NEEDED = (
    "junos",
    "unifi",
    "unifi-device",
    # A FortiGate writes a REST API change to its configuration itself.
    "fortiswitch",
    "fortiap",
    # Firewalls are only read over SNMP: Stratum never changes them.
    "fortigate",
    "asa",
    "ftd",
    "panos",
    "watchguard",
    "sonicwall",
    "sophos",
    "pfsense",
    "opnsense",
    "checkpoint",
    "srx",
    "mikrotik",
    "barracuda",
    "firewall",
    # A UPS is only read over SNMP: Stratum never changes it.
    "ups",
    # A virtualization host is only read over its API.
    *HOSTS,
    # Meraki is read from the Dashboard API: the cloud keeps the configuration.
    "meraki",
    "meraki-ms",
    "meraki-mx",
)
SAVE_CODES = (
    "saved",
    "not_needed",
    "refused",
    "unconfirmed",
    "unreachable",
    "outside",
    "unsupported",
)


async def _save_nxos(addr, username, password, transport):
    async with HttpsMonitor(transport).client(addr, username, password) as client:
        r = await client.post(
            "/ins",
            json={
                "ins_api": {
                    "version": "1.0",
                    "type": "cli_show_ascii",
                    "chunk": "0",
                    "sid": "1",
                    "input": "copy running-config startup-config",
                    "output_format": "json",
                }
            },
            timeout=SAVE_TIMEOUT,
        )
        r.raise_for_status()
        out = r.json()["ins_api"]["outputs"]["output"]
        code = str(out.get("code"))
        if code in ("401", "403"):
            raise PermissionError()
        if code != "200" or re.search(
            r"(?i)\b(?:fail|error|denied)", str(out.get("body") or "")
        ):
            raise ValueError()


async def _save_eos(addr, username, password, transport):
    async with HttpsMonitor(transport).client(addr, username, password) as client:
        cmds = ["enable", "copy running-config startup-config"]
        r = await client.post(
            "/command-api",
            json={
                "jsonrpc": "2.0",
                "method": "runCmds",
                "id": 1,
                "params": {"version": 1, "cmds": cmds, "format": "text"},
            },
            timeout=SAVE_TIMEOUT,
        )
        r.raise_for_status()
        reply = r.json()
        if reply.get("error"):
            message = str(reply["error"].get("message") or "")
            if re.search(r"(?i)authoriz|privilege|denied", message):
                raise PermissionError()
            raise ValueError()
        if len(reply.get("result") or []) != len(cmds):
            raise ValueError()


async def _save_iosxe(addr, username, password, transport):
    async with HttpsMonitor(transport).client(addr, username, password) as client:
        r = await client.post(
            "/restconf/operations/cisco-ia:save-config",
            headers={
                "Accept": "application/yang-data+json",
                "Content-Type": "application/yang-data+json",
            },
            timeout=SAVE_TIMEOUT,
        )
        r.raise_for_status()
        if r.status_code == 204 or not r.content:
            return
        result = str((r.json().get("cisco-ia:output") or {}).get("result") or "")
        if not re.search(r"(?i)success", result):
            raise ValueError()


async def _save_ios(addr, username, password, transport):
    async with ssh_connect(
        addr,
        username=username,
        password=password,
        known_hosts=known_hosts_file(),
        config=None,
        agent_path=None,
        client_keys=None,
        preferred_auth="password",
    ) as session:
        output = await session.run(
            "write memory", check=True, timeout=SAVE_TIMEOUT, encoding="utf-8"
        )
        if "[OK]" not in str(output.stdout):
            raise ValueError()


async def _save_cbs(addr, username, password, transport):
    try:
        async with business_shell(addr, username, password) as shell:
            await shell.save()
    except asyncssh.PermissionDenied:
        raise PermissionError() from None


async def _save_aoscx(addr, username, password, transport):
    driver = ArubaCX(transport)
    async with driver.client(addr, username, password) as client:
        r = await client.put(
            f"{driver.API}/fullconfigs/startup-config?from={driver.API}/fullconfigs/running-config",
            timeout=SAVE_TIMEOUT,
        )
        r.raise_for_status()


async def _save_aoss(addr, username, password, transport):
    driver = ArubaOS(transport)
    async with driver.client(addr, username, password) as client:
        await driver.cli(client, "write memory")


SAVE_CALLS = {
    "nxos": _save_nxos,
    "eos": _save_eos,
    "iosxe": _save_iosxe,
    "c9800": _save_iosxe,
    "ios": _save_ios,
    "cbs": _save_cbs,
    "aoscx": _save_aoscx,
    "aoss": _save_aoss,
}


async def save_startup(platform, addr, account, transport=None):
    """Save running to startup. Returns one of SAVE_CODES and never raises."""
    if platform in SAVE_NOT_NEEDED:
        return "not_needed"
    if platform not in SAVE_CALLS:
        return "unsupported"
    if not permitted(addr):
        return "outside"
    username, password = account
    try:
        await asyncio.wait_for(
            SAVE_CALLS[platform](addr, username, password, transport),
            SAVE_TIMEOUT + 5,
        )
    except PermissionError:
        return "refused"
    except Exception as exc:  # noqa: BLE001 - outcome codes only, no device replies
        status = getattr(getattr(exc, "response", None), "status_code", None)
        if status in (401, 403):
            return "refused"
        if status is None and not isinstance(exc, (ValueError, KeyError, TypeError)):
            return "unreachable"
        return "unconfirmed"
    return "saved"


# ---------------------------------------------------------------- Clock checks and restarts
# Scheduled restarts and software installs run on the side that polls the device (the
# central worker or the site connector), so the code lives here: a connector release can
# replace only connector_runtime.MODULES. The server decides when; this side reads the
# device clock, refuses when it is wrong, and sends one fixed, documented call.
#
# The device clock is compared with Stratum's clock. A connector's own clock may be off,
# so the job carries the server's time when it was handed out and the poller measures its
# own offset from that ("skew"). Results are fixed codes; device replies are never kept.
#
# Vendor references (checked 2026-12-19):
# - IOS XE / Catalyst 9800 clock: Cisco-IOS-XE-device-hardware-oper
#   device-hardware-data/device-hardware/device-system-data/current-time ("Current time
#   on device in UTC"). NTP: Cisco-IOS-XE-ntp-oper ntp-status-info/ntp-associations,
#   peer-selection-status ntp-peer-sys-peer marks the server the clock follows.
# - Other HTTPS APIs: the HTTP Date header, which RFC 9110 section 6.6.1 requires from an
#   origin server that has a clock (nginx on NX-OS, EOS; AOS-CX; Junos REST).
# - IOS XE restart: RESTCONF RPC Cisco-IOS-XE-rpc:reload {force, reason}.
# - NX-OS: NX-API cli_conf "terminal dont-ask ; reload" (the cisco.nxos nxos_reboot module).
# - EOS: eAPI "reload now" ("now: the reset begins immediately without a confirmation
#   prompt", EOS Switch Booting Commands).
# - AOS-CX: POST /boot?image=<primary|secondary> (pyaoscx Device.boot_firmware), always
#   the image the switch is running now, read from GET /firmware.
# - Junos REST API: POST /rpc/request-reboot ("request system reboot").
CLOCK_LIMIT = 120
CLOCK_CODES = ("ok", "clock", "ntp", "unread")
RESTART_CODES = (
    "sent",
    "clock",
    "ntp",
    "unread",
    "refused",
    "unreachable",
    "failed",
    "image",
    "save_failed",
    "unsupported",
)
RESTARTS = ("nxos", "eos", "iosxe", "c9800", "aoscx", "junos")
YANG_JSON = {
    "Accept": "application/yang-data+json",
    "Content-Type": "application/yang-data+json",
}
XE_CLOCK = "/restconf/data/Cisco-IOS-XE-device-hardware-oper:device-hardware-data/device-hardware/device-system-data/current-time"
XE_NTP = "/restconf/data/Cisco-IOS-XE-ntp-oper:ntp-oper-data/ntp-status-info"
XE_RELOAD = "/restconf/operations/Cisco-IOS-XE-rpc:reload"
XE_SAVE = "/restconf/operations/cisco-ia:save-config"
NTP_SELECTED = ("ntp-peer-sys-peer", "ntp-peer-pps-peer")


def http_date(response):
    """The device's clock from a reply's Date header, as a Unix time, or None."""
    import email.utils

    try:
        value = email.utils.parsedate_to_datetime(response.headers.get("date", ""))
    except (TypeError, ValueError, IndexError):
        return None
    return value.timestamp() if value and value.tzinfo else None


def yang_time(value):
    """A yang:date-and-time string as a Unix time, or None."""
    from datetime import datetime

    try:
        moment = datetime.fromisoformat(str(value).strip())
    except ValueError:
        return None
    return moment.timestamp() if moment.tzinfo else None


def clock_verdict(clock):
    """ok, clock (more than CLOCK_LIMIT seconds off), ntp (configured, not synchronized)
    or unread. NTP that is not configured is allowed when the clock itself is right."""
    if not isinstance(clock, dict) or not isinstance(clock.get("offset"), (int, float)):
        return "unread"
    if abs(clock["offset"]) > CLOCK_LIMIT:
        return "clock"
    if clock.get("ntp") == "unsynced":
        return "ntp"
    return "ok"


def _skew(job):
    """How far this poller's clock is ahead of the server's, from the job's stamp."""
    server = job.get("server") if isinstance(job, dict) else None
    received = job.get("received") if isinstance(job, dict) else None
    if not isinstance(server, (int, float)) or not isinstance(received, (int, float)):
        return 0.0
    return float(received) - float(server)


def _offset(device_time, read_at, job):
    """Device clock minus Stratum's clock, in seconds, rounded to 0.1 s. read_at is
    this poller's time.time() when the reply arrived."""
    if device_time is None:
        return None
    return round(device_time - (read_at - _skew(job)), 1)


async def _xe_ntp(client):
    try:
        r = await client.get(XE_NTP, headers=YANG_JSON)
    except httpx.HTTPError:
        return "unknown"
    if r.status_code in (204, 404):
        return "none"
    if r.status_code >= 400:
        return "unknown"
    try:
        info = r.json().get("Cisco-IOS-XE-ntp-oper:ntp-status-info") or {}
    except ValueError:
        return "unknown"
    peers = info.get("ntp-associations") or []
    if not peers:
        return "none"
    if any(p.get("peer-selection-status") in NTP_SELECTED for p in peers):
        return "synced"
    return "unsynced"


async def _clock_xe(client):
    import time

    r = await client.get(XE_CLOCK, headers=YANG_JSON)
    at = time.time()
    r.raise_for_status()
    value = None
    with contextlib.suppress(ValueError, AttributeError):
        value = yang_time(
            r.json().get("Cisco-IOS-XE-device-hardware-oper:current-time")
        )
    return (value if value is not None else http_date(r)), at, await _xe_ntp(client)


async def _clock_nxos(client):
    import time

    r = await client.post(
        "/ins",
        json={
            "ins_api": {
                "version": "1.0",
                "type": "cli_show",
                "chunk": "0",
                "sid": "1",
                "input": "show clock",
                "output_format": "json",
            }
        },
    )
    at = time.time()
    r.raise_for_status()
    return http_date(r), at, "unknown"


async def _clock_eos(client):
    import time

    r = await client.post(
        "/command-api",
        json={
            "jsonrpc": "2.0",
            "method": "runCmds",
            "id": 1,
            "params": {"version": 1, "cmds": ["show clock"], "format": "json"},
        },
    )
    at = time.time()
    r.raise_for_status()
    value = None
    with contextlib.suppress(ValueError, KeyError, IndexError, TypeError):
        utc = r.json()["result"][0].get("utcTime")
        value = float(utc) if isinstance(utc, (int, float)) else None
    return (value if value is not None else http_date(r)), at, "unknown"


async def _clock_get(client, path):
    import time

    r = await client.get(path, headers={"Accept": "application/json"})
    at = time.time()
    r.raise_for_status()
    return http_date(r), at, "unknown"


def _restart_session(platform, address, username, password, transport):
    if platform in ("iosxe", "c9800"):
        return Catalyst(transport).client(address, username, password)
    if platform == "nxos":
        return Nexus(transport).client(address, username, password)
    if platform == "eos":
        return Arista(transport).client(address, username, password)
    if platform == "junos":
        return Junos(transport).client(address, username, password)
    if platform == "aoscx":
        return ArubaCX(transport).client(address, username, password)
    raise LookupError(platform)


async def _read_clock(platform, client):
    if platform in ("iosxe", "c9800"):
        return await _clock_xe(client)
    if platform == "nxos":
        return await _clock_nxos(client)
    if platform == "eos":
        return await _clock_eos(client)
    if platform == "junos":
        return await _clock_get(client, "/rpc/get-system-uptime-information")
    if platform == "aoscx":
        return await _clock_get(client, ArubaCX.API + "/firmware")
    raise LookupError(platform)


def _clock_report(device_time, at, ntp, job):
    report = {"offset": _offset(device_time, at, job), "ntp": ntp}
    report["verdict"] = clock_verdict(report)
    return report


async def read_clock(platform, address, account, job=None, transport=None):
    """{"offset", "ntp", "verdict"} for a device, or {"verdict": "unread", "error"}."""
    if platform not in RESTARTS:
        return {"verdict": "unread", "error": "unsupported"}
    if not permitted(address):
        return {"verdict": "unread", "error": "unreachable"}
    username, password = account
    try:
        async with asyncio.timeout(25):
            async with _restart_session(
                platform, address, username, password, transport
            ) as client:
                return _clock_report(*await _read_clock(platform, client), job or {})
    except httpx.HTTPStatusError as exc:
        code = exc.response.status_code
        return {
            "verdict": "unread",
            "error": "refused" if code in (401, 403) else "failed",
        }
    except Exception:  # noqa: BLE001 - fixed outcomes only
        return {"verdict": "unread", "error": "unreachable"}


async def _aoscx_image(client):
    r = await client.get(
        ArubaCX.API + "/firmware", headers={"Accept": "application/json"}
    )
    r.raise_for_status()
    info = r.json()
    booted = str(info.get("booted_image") or "").lower()
    if booted in ("primary", "secondary"):
        return booted
    current = info.get("current_version")
    primary, secondary = info.get("primary_version"), info.get("secondary_version")
    if current and current == primary:
        return "primary"
    if current and current == secondary:
        return "secondary"
    return None


async def _send_restart(platform, client):
    """Send the one restart call. A dropped connection after sending counts as sent."""
    if platform in ("iosxe", "c9800"):
        request = client.post(
            XE_RELOAD,
            headers=YANG_JSON,
            json={
                "Cisco-IOS-XE-rpc:input": {
                    "force": True,
                    "reason": "Stratum scheduled restart",
                }
            },
            timeout=20,
        )
    elif platform == "nxos":
        request = client.post(
            "/ins",
            json={
                "ins_api": {
                    "version": "1.0",
                    "type": "cli_conf",
                    "chunk": "0",
                    "sid": "1",
                    "input": "terminal dont-ask ; reload",
                    "output_format": "json",
                }
            },
            timeout=20,
        )
    elif platform == "eos":
        request = client.post(
            "/command-api",
            json={
                "jsonrpc": "2.0",
                "method": "runCmds",
                "id": 1,
                "params": {"version": 1, "cmds": ["enable", "reload now"]},
            },
            timeout=20,
        )
    elif platform == "junos":
        request = client.post(
            "/rpc/request-reboot", headers={"Accept": "application/json"}, timeout=20
        )
    elif platform == "aoscx":
        image = await _aoscx_image(client)
        if image is None:
            return "image"
        request = client.post(
            ArubaCX.API + "/boot", params={"image": image}, timeout=20
        )
    else:
        return "unsupported"
    try:
        r = await request
    except (httpx.ReadTimeout, httpx.RemoteProtocolError, httpx.ReadError):
        return "sent"
    if r.status_code in (401, 403):
        return "refused"
    if r.status_code >= 400:
        return "failed"
    if platform == "eos":
        with contextlib.suppress(ValueError):
            error = r.json().get("error")
            if error:
                message = str(error.get("message") or "")
                return (
                    "refused"
                    if re.search(r"(?i)authoriz|privilege|denied", message)
                    else "failed"
                )
    if platform == "nxos":
        with contextlib.suppress(ValueError, KeyError, TypeError):
            out = r.json()["ins_api"]["outputs"]["output"]
            outputs = out if isinstance(out, list) else [out]
            if any(str(o.get("code")) in ("401", "403") for o in outputs):
                return "refused"
            if any(str(o.get("code")) not in ("200", "") for o in outputs):
                return "failed"
    return "sent"


async def _save_before_restart(platform, client):
    """Save running to startup in the same session. True when the device confirmed."""
    if platform in ("iosxe", "c9800"):
        r = await client.post(XE_SAVE, headers=YANG_JSON, timeout=30)
        if r.status_code >= 400:
            return False
        if r.status_code == 204 or not r.content:
            return True
        with contextlib.suppress(ValueError, AttributeError):
            result = str((r.json().get("cisco-ia:output") or {}).get("result") or "")
            return bool(re.search(r"(?i)success", result))
        return False
    if platform == "nxos":
        r = await client.post(
            "/ins",
            json={
                "ins_api": {
                    "version": "1.0",
                    "type": "cli_show_ascii",
                    "chunk": "0",
                    "sid": "1",
                    "input": "copy running-config startup-config",
                    "output_format": "json",
                }
            },
            timeout=60,
        )
        if r.status_code >= 400:
            return False
        with contextlib.suppress(ValueError, KeyError, TypeError):
            out = r.json()["ins_api"]["outputs"]["output"]
            return str(out.get("code")) == "200" and not re.search(
                r"(?i)\b(?:fail|error|denied)", str(out.get("body") or "")
            )
        return False
    if platform == "eos":
        r = await client.post(
            "/command-api",
            json={
                "jsonrpc": "2.0",
                "method": "runCmds",
                "id": 1,
                "params": {
                    "version": 1,
                    "cmds": ["enable", "copy running-config startup-config"],
                    "format": "text",
                },
            },
            timeout=60,
        )
        with contextlib.suppress(ValueError):
            reply = r.json()
            return r.status_code < 400 and not reply.get("error")
        return False
    if platform == "aoscx":
        path = "/fullconfigs/startup-config?from={api}/fullconfigs/running-config"
        r = await client.put(ArubaCX.API + path.format(api=ArubaCX.API), timeout=60)
        return r.status_code < 400
    # Junos commits are already persistent.
    return True


async def restart(platform, address, account, job, transport=None):
    """Read the clock, refuse if it is wrong, save if asked, then restart.

    Returns {"code": one of RESTART_CODES, "clock": {...}}. Never raises."""
    if platform not in RESTARTS:
        return {"code": "unsupported", "clock": {}}
    if not permitted(address):
        return {"code": "unreachable", "clock": {}}
    username, password = account
    clock: dict = {}
    try:
        async with asyncio.timeout(90):
            async with _restart_session(
                platform, address, username, password, transport
            ) as client:
                clock = _clock_report(*await _read_clock(platform, client), job)
                if clock["verdict"] != "ok":
                    return {"code": clock["verdict"], "clock": clock}
                if job.get("save") and not await _save_before_restart(platform, client):
                    return {"code": "save_failed", "clock": clock}
                return {"code": await _send_restart(platform, client), "clock": clock}
    except httpx.HTTPStatusError as exc:
        code = exc.response.status_code
        return {"code": "refused" if code in (401, 403) else "failed", "clock": clock}
    except (httpx.ConnectError, httpx.ConnectTimeout, OSError, TimeoutError):
        return {"code": "unreachable", "clock": clock}
    except Exception:  # noqa: BLE001 - fixed outcomes only
        return {"code": "failed", "clock": clock}


# ---------------------------------------------------------------- Switch port settings
# Reads one port's configuration and applies the settings an administrator reviewed
# (port_config.py). It lives here because site connectors ship this module. Only fixed
# commands are built, from validated values; replies become the normalized record below
# or an outcome code, and device text never leaves this module.
#
# An apply re-reads the port and stops when it no longer matches what was reviewed,
# sends only the fields that change, reads the port back and puts the old settings back
# when the result is not what was asked for.
#
# Vendor references (checked 2026-12-22):
# - IOS XE: RESTCONF GET and PUT of native/interface/<type>=<name>. Leaves follow
#   Cisco-IOS-XE-switch, -spanning-tree, -ethernet, -power and -interfaces in YangModels
#   vendor/cisco/xe 1691 to 2621: switchport-config from 17.4 (switchport before),
#   never-choice from 17.3, portfast-v2 and port-settings from 17.15.
# - NX-OS: NX-API cli_show_ascii "show running-config interface <port> all", cli_conf.
# - EOS: eAPI configuration session with "commit timer" (as NAPALM's commit-confirm), so
#   the switch undoes the change itself when Stratum cannot reach it to confirm.
# - IOS: one SSH shell with the pinned host key.
# - Cisco Business 250/350: one SSH shell with the confirmed host key. Speed, duplex, BPDU
#   guard and voice VLAN work differently there and are left alone.
# - AOS-CX: REST v10.08 interface GET ?selector=writable, then PUT (as pyaoscx does).
# - FortiSwitch behind a FortiGate: FortiOS cmdb/switch-controller/managed-switch/<id>/
#   ports/<port> PUT with only the changed attributes (6.4 to 7.6), and POST
#   cmdb/system/interface for a new VLAN on the FortiLink interface.
PORT_TIMEOUT = 70
# Waits before each read-back: a port can take half a minute to forward again.
PORT_RETRY = (0.5, 3, 10, 20)
EOS_COMMIT_TIMER = "00:03:00"
# Safe undo: the switch itself puts the old settings back when Stratum does not call it
# off in time. See "Safe undo" below.
UNDO_NAME = "STRATUM-UNDO"
UNDO_SECONDS = 180
# The longest a guarded change may take. Well inside the shortest timer (NX-OS, 150 s).
UNDO_TIMEOUT = 110
# How long a change to a link waits before it is checked over a new connection.
UNDO_SETTLE = 6
UNDO_PLATFORMS = ("iosxe", "ios", "nxos", "eos", "aoscx", "junos")
# Settings that can cut the path to a switch. A description or a voice VLAN cannot.
UNDO_FIELDS = (
    "enabled",
    "mode",
    "access_vlan",
    "native_vlan",
    "allowed_vlans",
    "edge",
    "bpdu_guard",
    "speed",
    "duplex",
    "poe",
    "storm",
    "mtu",
)
# Bouncing a port: how long it stays shut (PoE devices lose power), and the longest the
# whole job may take, inside site_jobs.LIMITS["port"].
BOUNCE_WAIT = 5
BOUNCE_TIMEOUT = 85
PORT_CODES = (
    "read",
    "applied",
    "unchanged",
    "changed",
    "vlan_missing",
    "rejected",
    "reverted",
    "partial",
    "unconfirmed",
    "refused",
    "unreachable",
    "outside",
    "unreadable",
    "unsupported",
    "vlan_exists",
    "vlan_name",
    "vrf_exists",
    "already_blocked",
    "quarantine_off",
    # A ban at a firewall (firewall_ban.py).
    "address_taken",
    "vdom_unknown",
    "no_undo",
    "undoing",
    "undone",
    "ssh_key",
    # Through a UniFi controller (unifi_config.py).
    "offline",
    "uplink",
    "voice",
    "key_refused",
    "no_poe",
    "limit",
    "gone",
    "in_use",
)
PORT_BASE = (
    "description",
    "enabled",
    "mode",
    "access_vlan",
    "native_vlan",
    "allowed_vlans",
)
PORT_FEATURES = {
    "iosxe": (
        *PORT_BASE,
        "voice_vlan",
        "edge",
        "bpdu_guard",
        "speed",
        "duplex",
        "poe",
        "storm",
        "mtu",
    ),
    "ios": (
        *PORT_BASE,
        "voice_vlan",
        "edge",
        "bpdu_guard",
        "speed",
        "duplex",
        "poe",
        "storm",
    ),
    "nxos": (*PORT_BASE, "edge", "bpdu_guard", "speed", "duplex", "storm", "mtu"),
    "eos": (*PORT_BASE, "edge", "bpdu_guard", "storm"),
    "aoscx": PORT_BASE,
    "cbs": (*PORT_BASE, "edge", "bpdu_guard", "poe", "storm"),
    "fortiswitch": (*PORT_BASE, "edge", "bpdu_guard", "speed", "duplex", "poe"),
    "junos": (*PORT_BASE, "mtu"),
    "os10": (*PORT_BASE, "edge", "bpdu_guard", "mtu"),
    # SONiC has no command for a description.
    "sonic": (*PORT_BASE[1:], "mtu"),
    "aoss": (*PORT_BASE, "edge", "bpdu_guard"),
    "unifi-device": (*PORT_BASE, "speed", "duplex", "poe", "storm"),
}
# BPDU guard is on or off here: there is no "as the switch decides" for one port.
BPDU_TWO = ("fortiswitch", "os10", "aoss")
# One VLAN setting serves as the access VLAN or as the trunk's native VLAN.
ONE_TAG = ("aoscx", "fortiswitch", "junos", "os10", "sonic", "aoss", "unifi-device")
# Storm control takes whole percentages. The next ones check the whole change before
# taking any of it.
PORT_PERCENT = ("cbs", "unifi-device")
PORT_WHOLE = ("iosxe", "eos", "aoscx", "fortiswitch", "unifi-device")
# The largest frame of a port, in bytes. "default" is a port without the setting, which
# IOS XE, Junos and OS10 ("no mtu") can be put back to. NX-OS and SONiC always hold a
# number.
PORT_MTU = (1280, 9216)
MTU_DEFAULT = ("iosxe", "junos", "os10")
# FortiOS names speed and duplex together (cmdb managed-switch ports "speed").
FORTI_SPEEDS = (
    "10half",
    "10full",
    "100half",
    "100full",
    "1000auto",
    "1000full",
    "2500auto",
    "2500full",
    "5000auto",
    "5000full",
    "10000full",
    "25000full",
    "40000auto",
    "40000full",
    "100000full",
)
PORT_SPEEDS = (10, 100, 1000, 2500, 5000, 10000, 25000, 40000, 100000)
# No quotes, semicolons, question marks, or control characters: a description is
# placed on one command line. An NX-API request separates commands with " ; ".
PORT_TEXT = re.compile(r"[A-Za-z0-9_. :/()\[\],#&+@=*-]{0,64}")
XE_KINDS = {
    "fa": "FastEthernet",
    "gi": "GigabitEthernet",
    "tw": "TwoGigabitEthernet",
    "fi": "FiveGigabitEthernet",
    "te": "TenGigabitEthernet",
    "twe": "TwentyFiveGigE",
    "fo": "FortyGigabitEthernet",
    "hu": "HundredGigE",
    "po": "Port-channel",
}


class PortProblem(Exception):
    """A port change that stopped with a known outcome code."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


def port_name(platform, name):
    """The interface name used in configuration, or None when it is not a switch port."""
    name = str(name or "").strip()
    if platform in ("iosxe", "ios", "cbs"):
        found = re.fullmatch(r"([a-z-]+)(\d+(?:/\d+){0,3})", xe_port(name))
        if not found or found[1] not in XE_KINDS:
            return None
        return XE_KINDS[found[1]] + found[2]
    if platform == "nxos":
        found = re.fullmatch(
            r"(eth(?:ernet)?|po(?:rt-channel)?)(\d+(?:/\d+){0,3})", name, re.IGNORECASE
        )
        if not found:
            return None
        physical = found[1].lower().startswith("eth")
        return ("Ethernet" if physical else "port-channel") + found[2]
    if platform == "eos":
        found = re.fullmatch(
            r"(et(?:hernet)?|po(?:rt-channel)?)(\d+(?:/\d+){0,3})", name, re.IGNORECASE
        )
        if not found:
            return None
        physical = found[1].lower().startswith("et")
        return ("Ethernet" if physical else "Port-Channel") + found[2]
    if platform == "aoscx":
        return name if ArubaCX.PHYSICAL.fullmatch(name) else None
    if platform == "fortiswitch":
        # port1, or a trunk with the name an administrator gave it (15 characters).
        return name if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_. -]{0,14}", name) else None
    if platform == "unifi-device":
        return name if re.fullmatch(r"Port [1-9]\d{0,2}", name) else None
    if platform in _OTHER_PORTS:
        return name if re.fullmatch(_OTHER_PORTS[platform], name) else None
    return None


def port_group(name):
    """port_channel() for every platform: also ae0 (Junos) and Trk1 (ArubaOS-Switch)."""
    return port_channel(name) or bool(re.match(r"(?i)(?:ae|trk)\d", str(name or "")))


def port_channel(name):
    """True for an aggregate (port-channel or LAG) rather than a physical port."""
    return bool(re.match(r"(?i)po(?!rt ?\d)|lag", str(name or "")))


def vlan_members(text):
    """The VLAN IDs in "1-5,10", "all" or "none". ValueError when it is not a list."""
    text = str(text).replace(" ", "").lower()
    if text == "all":
        return set(range(1, 4095))
    if text == "none":
        return set()
    values: set[int] = set()
    for item in text.split(","):
        found = re.fullmatch(r"([1-9]\d{0,3})(?:-([1-9]\d{0,3}))?", item)
        if not found:
            raise ValueError("vlans")
        first, last = int(found[1]), int(found[2] or found[1])
        if not first <= last <= 4094:
            raise ValueError("vlans")
        values.update(range(first, last + 1))
    return values


def vlan_text(values):
    """The shortest form of a VLAN set: "all", "none" or "1-5,10"."""
    values = sorted(values)
    if not values:
        return "none"
    if len(values) == 4094:
        return "all"
    spans: list[list[int]] = []
    for v in values:
        if spans and spans[-1][1] == v - 1:
            spans[-1][1] = v
        else:
            spans.append([v, v])
    return ",".join(str(a) if a == b else f"{a}-{b}" for a, b in spans)


def port_defaults(platform):
    """Every field with the platform's default, None where Stratum does not manage it."""
    features = PORT_FEATURES[platform]
    values = {
        "description": "",
        "enabled": True,
        "mode": "access",
        "access_vlan": 1,
        "native_vlan": 1,
        "allowed_vlans": "all",
        "voice_vlan": "off",
        "edge": False,
        "bpdu_guard": "default",
        "speed": "auto",
        "duplex": "auto",
        "poe": "auto",
        "storm": "off",
        "mtu": "default",
    }
    return {
        **{k: v if k in features else None for k, v in values.items()},
        # Read only: the port-channel this port belongs to.
        "channel": None,
    }


def _storm(value):
    level = float(value)
    return "off" if level >= 100 else f"{level:g}"


def port_parse(platform, name, text):
    """One interface section of a running configuration (NX-OS, EOS, IOS, CBS)."""
    wanted = xe_port(name)
    section, inside = [], False
    for raw in str(text).replace("\r", "").splitlines():
        head = re.match(r"^interface\s+(\S+)\s*$", raw)
        if head:
            inside = xe_port(head[1]) == wanted
            if inside:
                section.append("")
            continue
        if inside and raw[:1].isspace():
            section.append(raw.strip())
        elif inside and raw.strip():
            inside = False
    if not section:
        raise ValueError("interface")
    c = port_defaults(platform)
    if platform == "ios":
        # Without "switchport mode" the port negotiates (DTP).
        c["mode"] = "dynamic"
    routed = False
    allowed = None
    for line in filter(None, section):
        off = line.startswith("no ")
        rest = line[3:] if off else line
        if rest == "switchport":
            routed = off
        elif rest == "shutdown":
            c["enabled"] = off
        elif rest.startswith("description"):
            text = "" if off else rest[len("description ") :].strip()
            if platform == "cbs" and re.fullmatch(r'".*"', text):
                # Cisco Business quotes a description with spaces.
                text = text[1:-1].strip()
            c["description"] = text
        elif off:
            continue
        elif found := re.fullmatch(r"switchport mode (\S+)(.*)", rest):
            plain = found[1] in ("access", "trunk", "dynamic")
            tail = found[2].strip()
            c["mode"] = (
                found[1]
                if plain and (not tail or found[1] == "dynamic")
                # Dot1q tunnels, private VLANs and FEX fabric ports.
                else "other"
            )
        elif platform == "cbs" and rest == "switchport access vlan none":
            c["mode"] = "other"
        elif platform == "cbs" and (
            found := re.fullmatch(r"switchport trunk allowed vlan remove (\S+)", rest)
        ):
            before = vlan_members("all") if allowed is None else allowed
            allowed = before - vlan_members(found[1])
        elif found := re.fullmatch(r"switchport access vlan (\d+)", rest):
            c["access_vlan"] = int(found[1])
        elif found := re.fullmatch(r"switchport trunk native vlan (\S+)", rest):
            if not found[1].isdecimal():
                c["mode"] = "other"
            else:
                c["native_vlan"] = int(found[1])
        elif found := re.fullmatch(
            r"switchport trunk allowed vlan (add |except )?(\S+)", rest
        ):
            values = vlan_members(found[2])
            if found[1] == "except ":
                values = vlan_members("all") - values
            allowed = (allowed or set()) | values
        elif found := re.fullmatch(r"switchport voice vlan (\S+)", rest):
            if c["voice_vlan"] is not None:
                c["voice_vlan"] = int(found[1]) if found[1].isdecimal() else "custom"
        elif rest.startswith(("spanning-tree portfast", "spanning-tree port type ")):
            words = set(rest.split()[2:])
            c["edge"] = not words & {"disable", "normal", "network", "auto"}
        elif found := re.fullmatch(r"spanning-tree bpduguard (enable|disable)", rest):
            c["bpdu_guard"] = "on" if found[1] == "enable" else "off"
        elif found := re.fullmatch(r"speed (.+)", rest):
            if c["speed"] is not None:
                value = found[1].strip()
                c["speed"] = (
                    value
                    if value == "auto"
                    or value.isdecimal()
                    and int(value) in PORT_SPEEDS
                    else "custom"
                )
        elif found := re.fullmatch(r"duplex (auto|full|half)", rest):
            if c["duplex"] is not None:
                c["duplex"] = found[1]
        elif found := re.fullmatch(r"power inline (.+)", rest):
            if c["poe"] is not None:
                value = found[1].strip()
                if value == "never":
                    c["poe"] = "off"
                elif value != "auto" and not value.startswith(("police", "port ")):
                    c["poe"] = "custom"
        elif found := re.fullmatch(r"storm-control broadcast (?:level )?(.+)", rest):
            if c["storm"] is not None:
                level = found[1].split()
                if platform == "cbs" and len(level) > 1:
                    # Also traps or shuts the port down: leave it to the CLI.
                    level = ["custom"]
                c["storm"] = (
                    _storm(level[0])
                    if re.fullmatch(r"\d+(?:\.\d+)?", level[0])
                    else "custom"
                )
        elif found := re.fullmatch(r"mtu (\d+)", rest):
            if c["mtu"] is not None and not off:
                c["mtu"] = int(found[1])
        elif found := re.match(r"channel-group (\d+)", rest):
            c["channel"] = int(found[1])
    if allowed is not None:
        c["allowed_vlans"] = vlan_text(allowed)
    if routed:
        c["mode"] = "routed"
    return c


def port_settled(platform, config):
    """Settings as a read reports them. AOS-CX keeps one VLAN tag and one trunk list,
    so the fields of the mode a port is not in read back as defaults."""
    if platform not in ONE_TAG or not isinstance(config, dict):
        return config
    if platform == "fortiswitch":
        config = forti_settled(config)
    if platform == "unifi-device":
        import unifi_config

        return unifi_config.settled(config)
    if platform in PORT_OTHERS:
        return other_settled(config)
    if config.get("mode") == "trunk":
        return dict(config, access_vlan=1)
    if config.get("mode") == "access":
        return dict(config, native_vlan=1, allowed_vlans="all")
    return config


def forti_settled(config):
    """FortiOS keeps the native VLAN out of the allowed list, and speed and duplex in
    one value: a speed with no such duplex takes the one it has."""
    config = dict(config)
    if config.get("mode") == "trunk" and config.get("allowed_vlans") not in (
        None,
        "all",
    ):
        with contextlib.suppress(ValueError):
            tagged = vlan_members(config["allowed_vlans"])
            config["allowed_vlans"] = vlan_text(tagged - {config.get("native_vlan")})
    rate = str(config.get("speed"))
    if rate == "auto":
        config["duplex"] = "auto"
    elif rate.isdecimal() and rate + str(config.get("duplex")) not in FORTI_SPEEDS:
        for duplex in ("full", "auto"):
            if rate + duplex in FORTI_SPEEDS:
                config["duplex"] = duplex
                break
    return config


def port_diff(platform, before, after):
    """The managed fields that differ, in the order they are applied."""
    return [
        k
        for k in PORT_FEATURES[platform]
        # True == 1 in Python: a boolean is never a VLAN.
        if before.get(k) != after.get(k)
        or type(before.get(k)) is not type(after.get(k))
    ]


def port_valid(platform, before, after):
    """Refuse anything that is not one of the fixed, documented values."""
    fields = port_diff(platform, before, after)
    v = after
    forti = platform == "fortiswitch"
    vlan = lambda x: type(x) is int and 1 <= x <= 4094
    rules = {
        "description": lambda x: (
            isinstance(x, str)
            and x == x.strip()
            and (
                # A name in a request, never on a command line.
                len(x) <= 64 and x.isprintable()
                if platform == "unifi-device"
                else PORT_TEXT.fullmatch(x)
            )
            and not (forti and len(x) > 63)
        ),
        "enabled": lambda x: type(x) is bool,
        "mode": lambda x: x in ("access", "trunk"),
        "access_vlan": vlan,
        "native_vlan": vlan,
        "allowed_vlans": lambda x: (
            isinstance(x, str)
            and vlan_text(vlan_members(x)) == x
            and not (platform in ("fortiswitch", "unifi-device") and x == "none")
        ),
        "voice_vlan": lambda x: x == "off" or vlan(x),
        "edge": lambda x: type(x) is bool,
        "bpdu_guard": lambda x: (
            x in ("on", "off") or (x == "default" and platform not in BPDU_TWO)
        ),
        "speed": lambda x: (
            x == "auto"
            or (isinstance(x, str) and x.isdecimal() and x in map(str, PORT_SPEEDS))
        ),
        "duplex": lambda x: x in ("auto", "full", "half"),
        "poe": lambda x: x in ("auto", "off"),
        "storm": lambda x: (
            x == "off"
            or (
                isinstance(x, str)
                and re.fullmatch(r"\d{1,2}(?:\.\d{1,2})?", x)
                and _storm(x) == x
                and float(x) > 0
            )
        ),
    }
    rules["mtu"] = lambda x: (
        (x == "default" and platform in MTU_DEFAULT)
        or (type(x) is int and PORT_MTU[0] <= x <= PORT_MTU[1])
    )
    if platform in PORT_PERCENT:
        # Whole percentages only.
        rules["storm"] = lambda x: (
            x == "off" or (isinstance(x, str) and bool(re.fullmatch(r"[1-9]\d?", x)))
        )
    try:
        return set(after) == set(before) and all(rules[k](v[k]) for k in fields)
    except (ValueError, TypeError, KeyError):
        return False


def _forti_lines(name, before, after):
    """The FortiOS CLI equivalent of the REST change, shown for review."""
    changed = set(port_diff("fortiswitch", before, after))
    lines = []
    switch = lambda on: "enable" if on else "disable"
    if "description" in changed:
        lines.append(f'set description "{after["description"]}"')
    if changed & {"mode", "access_vlan", "native_vlan", "allowed_vlans"}:
        trunk = after["mode"] == "trunk"
        lines.append(
            f"set vlan (VLAN {after['native_vlan' if trunk else 'access_vlan']})"
        )
        whole = trunk and after["allowed_vlans"] == "all"
        lines.append(f"set allowed-vlans-all {switch(whole)}")
        if trunk and not whole:
            lines.append(f"set allowed-vlans (VLANs {after['allowed_vlans']})")
    if "edge" in changed:
        lines.append(f"set edge-port {switch(after['edge'])}")
    if "bpdu_guard" in changed:
        lines.append(f"set stp-bpdu-guard {switch(after['bpdu_guard'] == 'on')}d")
    if changed & {"speed", "duplex"}:
        lines.append(f"set speed {forti_speed(after)}")
    if "poe" in changed:
        lines.append(f"set poe-status {switch(after['poe'] != 'off')}")
    if "enabled" in changed:
        lines.append(f"set status {'up' if after['enabled'] else 'down'}")
    return [f'edit "{name}"', *(" " + line for line in lines)] if lines else []


def forti_speed(config):
    if config["speed"] == "auto":
        return "auto"
    return config["speed"] + config["duplex"]


def port_lines(platform, name, before, after):
    """The configuration lines that turn `before` into `after`.

    VLAN values come before the mode, so a new trunk never carries every VLAN for a
    moment. Turning a port off or on comes last.
    """
    if platform == "fortiswitch":
        return _forti_lines(name, before, after)
    if platform == "unifi-device":
        return []  # A request to the controller. There is no command to show.
    if platform in PORT_OTHERS:
        return other_port_lines(platform, name, before, after)
    changed = port_diff(platform, before, after)
    lines: list[str] = []
    cx = platform == "aoscx"
    nx = platform == "nxos"
    trunk = after["mode"] == "trunk"
    if "description" in changed:
        text = after["description"]
        if platform == "cbs" and " " in text:
            text = f'"{text}"'
        lines.append(f"description {text}" if text else "no description")
    if cx:
        # The CLI equivalent of the REST change, shown for review.
        if after["mode"] == "access" and {"mode", "access_vlan"} & set(changed):
            lines.append(f"vlan access {after['access_vlan']}")
        if trunk and {"mode", "native_vlan"} & set(changed):
            lines.append(f"vlan trunk native {after['native_vlan']}")
        if trunk and {"mode", "allowed_vlans"} & set(changed):
            if "mode" not in changed:
                lines.append("no vlan trunk allowed")
            lines.append(f"vlan trunk allowed {after['allowed_vlans']}")
    else:
        if "access_vlan" in changed:
            lines.append(f"switchport access vlan {after['access_vlan']}")
        if "voice_vlan" in changed:
            lines.append(
                "no switchport voice vlan"
                if after["voice_vlan"] == "off"
                else f"switchport voice vlan {after['voice_vlan']}"
            )
        if "native_vlan" in changed:
            lines.append(f"switchport trunk native vlan {after['native_vlan']}")
        if "allowed_vlans" in changed:
            # Long lists are split: IOS cuts a command line at 254 characters.
            chunks, part = [], ""
            for item in after["allowed_vlans"].split(","):
                if part and len(part) + len(item) > 180:
                    chunks.append(part)
                    part = ""
                part += ("," if part else "") + item
            chunks.append(part)
            lines.append("switchport trunk allowed vlan " + chunks[0])
            lines += ["switchport trunk allowed vlan add " + c for c in chunks[1:]]
        if "mode" in changed:
            if after["mode"] in ("access", "trunk"):
                lines.append(f"switchport mode {after['mode']}")
            else:
                # Only reached when a change is undone.
                lines.append("no switchport mode")
        # The keyword that makes a trunk an edge port follows the mode.
        if "edge" in changed or ("mode" in changed and after["edge"]):
            if nx:
                lines.append(
                    f"spanning-tree port type edge{' trunk' if trunk else ''}"
                    if after["edge"]
                    else "no spanning-tree port type"
                )
            elif after["edge"]:
                lines.append(
                    "spanning-tree portfast"
                    + (" trunk" if trunk and platform not in ("eos", "cbs") else "")
                )
            else:
                lines.append("no spanning-tree portfast")
        if "bpdu_guard" in changed:
            lines.append(
                {
                    "on": "spanning-tree bpduguard enable",
                    "off": "spanning-tree bpduguard disable",
                }.get(after["bpdu_guard"], "no spanning-tree bpduguard")
            )
        if "speed" in changed:
            lines.append(f"speed {after['speed']}")
        if "duplex" in changed:
            lines.append(f"duplex {after['duplex']}")
        if "poe" in changed:
            lines.append(
                "power inline " + ("never" if after["poe"] == "off" else "auto")
            )
        if "storm" in changed:
            lines.append(
                "no storm-control broadcast"
                + ("" if platform in ("eos", "cbs") else " level")
                if after["storm"] == "off"
                else f"storm-control broadcast level {after['storm']}"
                if platform == "cbs"
                else f"storm-control broadcast level {float(after['storm']):.2f}"
            )
        if "mtu" in changed:
            lines.append(
                "no mtu" if after["mtu"] == "default" else f"mtu {after['mtu']}"
            )
    if "enabled" in changed:
        lines.append("no shutdown" if after["enabled"] else "shutdown")
    return ["interface " + name, *(" " + line for line in lines)] if lines else []


# Replies that mean a line was not accepted. IOS also prints "%Warning:" and
# "% Access VLAN does not exist. Creating vlan 45", which are not refusals.
PORT_DENIED = re.compile(
    r"(?i)authorization failed|permission denied|privilege|not authorized"
)
PORT_REFUSED = re.compile(
    r"(?im)^\s*(?:%\s*(?:invalid|incomplete|ambiguous|bad|error|cannot|unrecognized|failed|unable|not )"
    r"|command rejected|error[: ]|invalid )|command rejected"
)


def undo_lines(platform, name, before, after):
    """The lines a switch runs to put `before` back, or None when they cannot be
    written: a setting Stratum only knows as "custom" has no line."""
    target = dict(after)
    for field in port_diff(platform, before, after):
        old = before[field]
        plain = old != "custom" and (
            field != "description" or bool(PORT_TEXT.fullmatch(str(old)))
        )
        if plain:
            target[field] = old
        elif field in UNDO_FIELDS:
            return None
        # A description that cannot be quoted keeps its new text. It cuts nothing.
    return port_lines(platform, name, after, target) or None


def undo_applet(lines):
    """The commands of an Embedded Event Manager applet that runs `lines` and then
    removes itself."""
    return [
        "enable",
        "configure terminal",
        *(line.strip() for line in lines),
        f"no event manager applet {UNDO_NAME}",
        "end",
    ]


class _Undo:
    """What every port adapter can do about the undo a switch holds by itself."""

    async def arm(self, before, after):
        """Have the switch put `before` back by itself, unless disarm() follows."""
        raise PortProblem("no_undo")

    async def disarm(self):
        """Call the undo off. Raises when that is not certain."""

    async def tidy(self):
        """Remove what an undo that ran may have left behind."""
        await self.disarm()

    def follow(self, earlier):
        """Take over a change that was sent over an earlier connection."""

    def untouched(self):
        """Whether what lies beside the item is as it was before the change."""
        return True


class _PortCli(_Undo):
    """Read one interface section and send interface lines over a vendor's API."""

    def __init__(self, platform, name):
        self.platform, self.name = platform, name

    async def text(self) -> str:
        raise NotImplementedError

    async def send(self, lines):
        raise NotImplementedError

    async def read(self):
        return port_parse(self.platform, self.name, await self.text())

    async def apply(self, before, after):
        await self.send(port_lines(self.platform, self.name, before, after))

    async def restore(self, before, after):
        """Undo: `after` is what the port holds now."""
        lines = port_lines(self.platform, self.name, after, before)
        if lines:
            await self.send(lines)

    async def confirm(self):
        """Keep the change. Only EOS holds it open."""

    def undo(self, before, after):
        """The lines the switch runs to put `before` back, or None."""
        return undo_lines(self.platform, self.name, before, after)


class _PortNexus(_PortCli):
    def __init__(self, platform, name, client):
        super().__init__(platform, name)
        self.client = client

    async def _call(self, kind, text):
        r = await self.client.post(
            "/ins",
            json={
                "ins_api": {
                    "version": "1.0",
                    "type": kind,
                    "chunk": "0",
                    "sid": "1",
                    "input": text,
                    "output_format": "json",
                }
            },
            timeout=20,
        )
        r.raise_for_status()
        out = r.json()["ins_api"]["outputs"]["output"]
        rows = out if isinstance(out, list) else [out]
        for row in rows:
            if str(row.get("code")) in ("401", "403") or PORT_DENIED.search(
                f"{row.get('msg')} {row.get('clierror')}"
            ):
                raise PortProblem("refused")
            if str(row.get("code")) != "200":
                raise PortProblem("rejected")
        return rows

    async def show(self, line):
        rows = await self._call("cli_show_ascii", line)
        return str(rows[0].get("body") or "")

    async def text(self):
        return await self.show(f"show running-config interface {self.name} all")

    async def send(self, lines):
        rows = await self._call("cli_conf", " ; ".join(x.strip() for x in lines))
        if any(PORT_REFUSED.search(str(row.get("body") or "")) for row in rows):
            raise PortProblem("rejected")

    async def _scheduler(self):
        """(whether the scheduler is on, its configuration)"""
        rows = await self.show("show feature | include scheduler")
        if not re.search(r"(?m)^scheduler\s+\d+\s+enabled", rows):
            return False, ""
        return True, await self.show("show scheduler config")

    async def arm(self, before, after):
        lines = self.undo(before, after)
        # The switch's own clock, in its own time zone, is what its scheduler uses.
        clock = re.search(
            r"(\d\d):(\d\d):(\d\d)\.\d+ .*?([A-Z][a-z]{2}) +(\d{1,2}) (\d{4})",
            await self.show("show clock"),
        )
        if not lines or not clock:
            raise PortProblem("no_undo")
        hour, minute, second, month, day, year = clock.groups()
        at = datetime.strptime(
            f"{year} {month} {day} {hour}:{minute}:{second}", "%Y %b %d %H:%M:%S"
        ) + timedelta(seconds=UNDO_SECONDS + 29)
        # Whole minutes only: this is 2.5 to 3.5 minutes from now.
        when = at.strftime("%Y:%m:%d:%H:%M")
        on, config = await self._scheduler()
        if UNDO_NAME in config:
            await self.disarm()
            on, _ = await self._scheduler()
        # The name remembers that the scheduler was off, so it is turned off again.
        name = UNDO_NAME if on else UNDO_NAME + "-F"
        await self.send(
            [
                *([] if on else ["feature scheduler"]),
                f"scheduler job name {name}",
                "configure terminal",
                *lines,
            ]
        )
        await self.send(
            [
                f"scheduler schedule name {name}",
                f"job name {name}",
                f"time start {when}",
            ]
        )
        _, config = await self._scheduler()
        held = [line.strip() for line in config.splitlines()]
        if not all(line.strip() in held for line in lines) or not re.search(
            rf"(?mi)^\s*schedule name\s*:\s*{name}\s*$", config
        ):
            raise PortProblem("no_undo")

    async def disarm(self):
        on, config = await self._scheduler()
        if not on or UNDO_NAME not in config:
            return
        ours = UNDO_NAME + "-F" in config
        name = UNDO_NAME + ("-F" if ours else "")
        for kind in ("schedule", "job"):
            if re.search(rf"(?mi)^\s*{kind} name\s*:\s*{name}\s*$", config):
                await self.send([f"no scheduler {kind} name {name}"])
        _, config = await self._scheduler()
        if UNDO_NAME in config:
            raise PortProblem("no_undo")
        if ours and not re.search(r"(?mi)^\s*job name\s*:\s*\S", config):
            await self.send(["no feature scheduler"])


class _PortArista(_PortCli):
    def __init__(self, platform, name, client):
        super().__init__(platform, name)
        self.client = client
        self.session = ""

    async def _call(self, *cmds):
        r = await self.client.post(
            "/command-api",
            json={
                "jsonrpc": "2.0",
                "method": "runCmds",
                "id": 1,
                "params": {
                    "version": 1,
                    "cmds": ["enable", *cmds],
                    "format": "text",
                },
            },
            timeout=20,
        )
        r.raise_for_status()
        reply = r.json()
        if reply.get("error"):
            message = str(reply["error"].get("message") or "")
            raise PortProblem("refused" if PORT_DENIED.search(message) else "rejected")
        return reply["result"]

    async def show(self, line):
        return str((await self._call(line))[-1].get("output") or "")

    async def text(self):
        return await self.show(f"show running-config interfaces {self.name}")

    async def apply(self, before, after):
        await self.hold(port_lines(self.platform, self.name, before, after))

    async def hold(self, lines):
        """Commit lines with a timer: EOS undoes them unless confirm() follows."""
        import secrets

        self.session = "stratum-" + secrets.token_hex(4)
        enter = f"configure session {self.session}"
        try:
            await self._call(enter, *(x.strip() for x in lines))
            await self._call(f"{enter} commit timer {EOS_COMMIT_TIMER}")
        except PortProblem:
            # Nothing in an uncommitted session has reached the running configuration.
            with contextlib.suppress(PortProblem):
                await self._call(f"{enter} abort")
            raise

    async def arm(self, before, after):
        """Every change here is committed with a timer, so nothing more is needed."""

    def follow(self, earlier):
        self.session = earlier.session

    async def restore(self, before, after):
        await self._call(f"configure session {self.session} abort")

    async def confirm(self):
        await self._call(f"configure session {self.session} commit")


class _PortIos(_PortCli):
    """One interactive shell: older IOS accepts a single channel per connection."""

    PROMPT = re.compile(r"(?:^|\n)[\w.:/-]+(?:\([\w-]+\))?[#>] ?$")

    def __init__(self, platform, name, proc):
        super().__init__(platform, name)
        self.proc = proc
        self.ready = False
        self.armed = False

    async def _line(self, line=None):
        if line is not None:
            self.proc.stdin.write(line + "\n")
        text = ""
        async with asyncio.timeout(15):
            while not self.PROMPT.search(text.replace("\r", "")):
                block = await self.proc.stdout.read(4096)
                if not block or len(text) > 131072:
                    raise ConnectionError()
                text += block
        text = text.replace("\r", "")
        # The line comes back first, and one that sets a privilege is no refusal.
        reply = text.replace(line, "", 1) if line else text
        if PORT_DENIED.search(reply) and not text.lstrip().startswith("show "):
            raise PortProblem("refused")
        return text

    async def text(self):
        return await self.show(f"show running-config interface {self.name}")

    async def show(self, line):
        if not self.ready:
            if not (await self._line()).rstrip().endswith("#"):
                # Not in privileged EXEC: the login cannot configure.
                raise PortProblem("refused")
            await self._line("terminal length 0")
            self.ready = True
        # Descriptions are configuration text, so skip the wording checks here.
        self.proc.stdin.write(line + "\n")
        text = ""
        # Filtering a large configuration takes a small switch a while.
        async with asyncio.timeout(15 if self.name else 30):
            while not self.PROMPT.search(text.replace("\r", "")):
                block = await self.proc.stdout.read(4096)
                if not block or len(text) > 131072:
                    raise ConnectionError()
                text += block
        return text

    async def send(self, lines):
        await self._line("configure terminal")
        problem = None
        try:
            for line in lines:
                reply = await self._line(line.strip())
                if (
                    line.strip() == "switchport mode trunk"
                    and "encapsulation" in reply.lower()
                    and PORT_REFUSED.search(reply)
                ):
                    # Catalyst 3560 and 3750 also support ISL and want this first.
                    reply = await self._line("switchport trunk encapsulation dot1q")
                    if not PORT_REFUSED.search(reply):
                        reply = await self._line("switchport mode trunk")
                if PORT_REFUSED.search(reply):
                    problem = PortProblem("rejected")
                    break
        finally:
            await self._line("end")
        if problem:
            raise problem

    async def _applets(self):
        """What the event manager has registered: a line with each applet's name and
        its actions. Much quicker than the running configuration."""
        text = await self.show(
            f"show event manager policy registered | include {UNDO_NAME}|action "
        )
        if PORT_REFUSED.search(text):
            raise PortProblem("no_undo")
        # The first line repeats the command.
        return [x.strip() for x in text.replace("\r", "").splitlines()[1:]]

    async def arm(self, before, after):
        lines = self.undo(before, after)
        if not lines:
            raise PortProblem("no_undo")
        await self.disarm()
        steps = [
            f'action {n:03d} cli command "{text}"'
            for n, text in enumerate(undo_applet(lines), 1)
        ]
        self.armed = True
        await self.send(
            [
                # "bypass" lets it run where a server authorizes each command. That
                # server may be what the change cut off. Needs IOS 15.0.
                f"event manager applet {UNDO_NAME} authorization bypass",
                f"event timer countdown time {UNDO_SECONDS} maxrun 60",
                *steps,
            ]
        )
        held = await self._applets()
        if not set(steps) <= set(held) or not any(
            "timer countdown" in x and x.endswith(UNDO_NAME) for x in held
        ):
            raise PortProblem("no_undo")

    async def disarm(self):
        if not self.armed and not any(
            x.endswith(UNDO_NAME) for x in await self._applets()
        ):
            return
        await self.send([f"no event manager applet {UNDO_NAME}"])
        if any(x.endswith(UNDO_NAME) for x in await self._applets()):
            raise PortProblem("no_undo")
        self.armed = False


class _PortBusiness(_PortCli):
    def __init__(self, platform, name, shell):
        super().__init__(platform, name)
        self.shell = shell

    async def text(self):
        if not self.shell.privileged:
            raise PortProblem("refused")
        text = await self.shell.show(
            f"show running-config interface {self.name}", seconds=15
        )
        if not re.search(r"(?m)^interface ", text):
            # A port with factory settings has no section.
            if re.sub(r"(?i)empty configuration", "", text).strip(" \n!."):
                raise ValueError("interface")
            return f"interface {self.name}\n"
        return text

    async def send(self, lines):
        await self.shell.run("configure terminal")
        try:
            for line in lines:
                if self.shell.REFUSED.search(await self.shell.run(line.strip(), 15)):
                    raise PortProblem("rejected")
        finally:
            await self.shell.run("end")


def _release_at_least(release, major, minor):
    found = re.match(r"(\d+)\.(\d+)", str(release or ""))
    return bool(found) and (int(found[1]), int(found[2])) >= (major, minor)


def _child(row, *path):
    for key in path:
        row = row.get(key) if isinstance(row, dict) else None
    return row if isinstance(row, dict) else {}


SW = "Cisco-IOS-XE-switch:"
STP = "Cisco-IOS-XE-spanning-tree:spanning-tree"
ETH = "Cisco-IOS-XE-ethernet:"
POE = "Cisco-IOS-XE-power:power"


def _xe_trees(row):
    """The switchport containers in a reply. Releases from 17.4 answer with
    switchport-config, and may still show the deprecated switchport beside it."""
    trees = [
        t
        for t in (_child(row, "switchport-config", "switchport"), row.get("switchport"))
        if isinstance(t, dict) and t
    ]
    return trees


def _xe_vlans(node):
    def listed(value):
        return ",".join(map(str, value)) if isinstance(value, list) else str(value)

    if "none" in node:
        return "none"
    if "except" in node:
        return vlan_text(vlan_members("all") - vlan_members(listed(node["except"])))
    parts = [listed(node[k]) for k in ("vlans", "add") if k in node]
    if not parts:
        return "all"
    return vlan_text(set().union(*map(vlan_members, parts)))


def port_from_xe(row):
    """Normalize one native interface entry."""
    c = port_defaults("iosxe")
    c["mode"] = "dynamic"
    c["description"] = str(row.get("description") or "")
    c["enabled"] = "shutdown" not in row
    sw = next(iter(_xe_trees(row)), {})
    mode = _child(sw, SW + "mode")
    if "trunk" in mode:
        c["mode"] = "trunk"
    elif "access" in mode:
        c["mode"] = "access"
    elif mode and "dynamic" not in mode:
        c["mode"] = "other"
    if _child(row, "switchport-conf").get("switchport") is False:
        c["mode"] = "routed"
    vid = _child(sw, SW + "access", "vlan").get("vlan")
    if vid is not None:
        c["access_vlan"] = int(vid)
    vid = _child(sw, SW + "trunk", "native", "vlan").get("vlan-id")
    if vid is not None:
        c["native_vlan"] = int(vid)
    c["allowed_vlans"] = _xe_vlans(_child(sw, SW + "trunk", "allowed", "vlan"))
    voice = _child(sw, SW + "voice", "vlan")
    if voice:
        vid = str(voice.get("vlan"))
        c["voice_vlan"] = int(vid) if vid.isdecimal() else "custom"
    stp = _child(row, STP)
    for key in ("portfast-v2", "portfast"):
        if isinstance(stp.get(key), dict):
            words = stp[key]
            # The deprecated container is present and empty for plain portfast.
            if words or key == "portfast":
                c["edge"] = not words.keys() & {"disable", "network"}
                break
    guard = _child(stp, "bpduguard")
    c["bpdu_guard"] = (
        "on" if "enable" in guard else "off" if "disable" in guard else "default"
    )
    settings = _child(row, ETH + "port-settings")
    speed_row = _child(settings, "speed") or _child(row, ETH + "speed")
    if speed_row:
        value = str(
            speed_row.get("speed-value") or next(iter(speed_row)).removeprefix("value-")
        )
        c["speed"] = (
            value
            if value == "auto" or value.isdecimal() and int(value) in PORT_SPEEDS
            else "custom"
        )
    c["duplex"] = str(settings.get("duplex") or row.get(ETH + "duplex") or "auto")
    inline = _child(row, POE, "inline")
    if inline.keys() & {"never", "never-choice"}:
        c["poe"] = "off"
    elif (
        "static-choice" in inline
        or "static" in inline
        or _child(inline, "auto-choice").get("max")
        or _child(inline, "auto").get("max")
    ):
        c["poe"] = "custom"
    level = _child(row, "storm-control", "broadcast", "level")
    if level:
        rising = _child(level, "threshold").get("rising-threshold")
        c["storm"] = _storm(rising) if rising is not None else "custom"
    number = _child(row, ETH + "channel-group").get("number")
    c["channel"] = int(number) if number is not None else None
    if str(row.get("mtu", "")).isdecimal():
        c["mtu"] = int(row["mtu"])
    return c


def port_to_xe(row, before, after, release):
    """The same entry with only the changed settings replaced. Everything else on the
    interface is sent back as the switch reported it."""
    row = json.loads(json.dumps(row))
    changed = set(port_diff("iosxe", before, after))

    def flag(on, key):
        row.pop(key, None)
        if on:
            row[key] = [None]

    if "description" in changed:
        row.pop("description", None)
        if after["description"]:
            row["description"] = after["description"]
    if "enabled" in changed:
        flag(not after["enabled"], "shutdown")
    if changed & {"mode", "access_vlan", "voice_vlan", "native_vlan", "allowed_vlans"}:
        if not _xe_trees(row):
            if _release_at_least(release, 17, 4):
                row["switchport-config"] = {"switchport": {}}
                trees = [row["switchport-config"]["switchport"]]
            else:
                row["switchport"] = {}
                trees = [row["switchport"]]
        else:
            trees = _xe_trees(row)
        for sw in trees:
            if "mode" in changed:
                sw[SW + "mode"] = {after["mode"]: {}}
            if "access_vlan" in changed:
                sw[SW + "access"] = {"vlan": {"vlan": after["access_vlan"]}}
            if "voice_vlan" in changed:
                voice = sw.setdefault(SW + "voice", {})
                voice.pop("vlan", None)
                if after["voice_vlan"] != "off":
                    voice["vlan"] = {"vlan": after["voice_vlan"]}
                if not voice:
                    del sw[SW + "voice"]
            trunk = sw.setdefault(SW + "trunk", {})
            if "native_vlan" in changed:
                native = trunk.setdefault("native", {}).setdefault("vlan", {})
                native["vlan-id"] = after["native_vlan"]
            if "allowed_vlans" in changed:
                trunk.pop("allowed", None)
                if after["allowed_vlans"] == "none":
                    trunk["allowed"] = {"vlan": {"none": [None]}}
                elif after["allowed_vlans"] != "all":
                    trunk["allowed"] = {"vlan": {"vlans": after["allowed_vlans"]}}
            if not trunk:
                del sw[SW + "trunk"]
    if changed & {"edge", "bpdu_guard"} or ("mode" in changed and after["edge"]):
        stp = row.setdefault(STP, {})
        if "edge" in changed or "mode" in changed:
            v2 = "portfast-v2" in stp or (
                "portfast" not in stp and _release_at_least(release, 17, 15)
            )
            stp.pop("portfast", None)
            stp.pop("portfast-v2", None)
            if after["edge"]:
                trunk_port = after["mode"] == "trunk"
                if v2:
                    stp["portfast-v2"] = {"trunk" if trunk_port else "access": [None]}
                else:
                    stp["portfast"] = {"trunk": [None]} if trunk_port else {}
        if "bpdu_guard" in changed:
            stp.pop("bpduguard", None)
            if after["bpdu_guard"] != "default":
                word = "enable" if after["bpdu_guard"] == "on" else "disable"
                stp["bpduguard"] = {word: [None]}
        if not stp:
            del row[STP]
    if changed & {"speed", "duplex"}:
        old = row.keys() & {ETH + "speed", ETH + "duplex"}
        modern = ETH + "port-settings" in row or (
            not old and _release_at_least(release, 17, 15)
        )
        for key in ("speed", "duplex"):
            if key not in changed:
                continue
            value = after[key]
            row.pop(ETH + key, None)
            target = row.setdefault(ETH + "port-settings", {}) if modern else None
            if target is not None:
                target.pop(key, None)
            if value == "auto":
                continue
            if target is not None:
                target[key] = {"speed-value": value} if key == "speed" else value
            else:
                row[ETH + key] = {"value-" + value: [None]} if key == "speed" else value
        if row.get(ETH + "port-settings") == {}:
            del row[ETH + "port-settings"]
    if "poe" in changed:
        inline = row.setdefault(POE, {}).setdefault("inline", {})
        for key in (
            "never",
            "never-choice",
            "auto",
            "auto-choice",
            "static",
            "static-choice",
        ):
            inline.pop(key, None)
        if after["poe"] == "off":
            word = "never-choice" if _release_at_least(release, 17, 3) else "never"
            inline[word] = [None]
        if not inline:
            del row[POE]["inline"]
        if not row[POE]:
            del row[POE]
    if "storm" in changed:
        storm = row.setdefault("storm-control", {})
        cast = storm.setdefault("broadcast", {})
        cast.pop("level", None)
        if after["storm"] != "off":
            level = f"{float(after['storm']):.2f}"
            cast["level"] = {"threshold": {"rising-threshold": level}}
        if not cast:
            del storm["broadcast"]
        if not storm:
            del row["storm-control"]
    if "mtu" in changed:
        # Leaf "mtu" of the interface (Cisco-IOS-XE-interfaces, 64 to 18000).
        row.pop("mtu", None)
        if after["mtu"] != "default":
            row["mtu"] = after["mtu"]
    return row


def _http_port_problem(r):
    if r.status_code in (401, 403):
        raise PortProblem("refused")
    if r.status_code >= 400:
        # Both APIs check the whole entry first: nothing was changed.
        raise PortProblem("rejected")


def undo_xe(release, lines):
    """The undo applet in the model of the release (Cisco-IOS-XE-eem)."""
    choice = _release_at_least(release, 17, 6)
    command = "cli-choice" if choice else "cli"
    steps = [
        {"name": f"{n:03d}", command: {"command": text}}
        for n, text in enumerate(undo_applet(lines), 1)
    ]
    clock = (
        {"time-set": f"{UNDO_SECONDS}.000"}
        if _release_at_least(release, 17, 14)
        else {"time": UNDO_SECONDS}
    )
    timer = {"timer-choice" if choice else "timer": {"countdown": clock}}
    entry: dict = {"name": UNDO_NAME, "authorization": "bypass", "event": timer}
    if _release_at_least(release, 17, 15):
        entry["action-config"] = {"action": steps}
    else:
        entry["action"] = steps
    return entry


class _PortCatalyst(_Undo):
    APPLET = (
        "/restconf/data/Cisco-IOS-XE-native:native/event/Cisco-IOS-XE-eem:manager"
        f"/applet={UNDO_NAME}"
    )

    def __init__(self, name, client, release):
        kind, number = re.fullmatch(r"([A-Za-z-]+)(\d.*)", name).groups()
        self.key = "Cisco-IOS-XE-native:" + kind
        self.path = (
            "/restconf/data/Cisco-IOS-XE-native:native/interface/"
            f"{kind}={quote(number, safe='')}"
        )
        self.name = name
        self.client, self.release = client, release
        self.original: dict = {}

    def follow(self, earlier):
        self.original = earlier.original

    async def arm(self, before, after):
        lines = undo_lines("iosxe", self.name, before, after)
        if not lines:
            raise PortProblem("no_undo")
        entry = undo_xe(self.release, lines)
        await self.disarm()
        r = await self.client.put(
            self.APPLET,
            headers=YANG_JSON,
            json={"Cisco-IOS-XE-eem:applet": entry},
            timeout=20,
        )
        if r.status_code in (401, 403):
            raise PortProblem("refused")
        if r.status_code >= 400:
            raise PortProblem("no_undo")
        r = await self.client.get(self.APPLET, headers=YANG_JSON, timeout=15)
        r.raise_for_status()
        held = r.json()["Cisco-IOS-XE-eem:applet"]
        held = held[0] if isinstance(held, list) else held
        steps = lambda e: sorted(
            (a["name"], (a.get("cli-choice") or a.get("cli") or {}).get("command"))
            for a in _child(e, "action-config").get("action") or e.get("action") or []
        )
        event = _child(held, "event")
        timer = _child(event, "timer-choice") or _child(event, "timer")
        clock = _child(timer, "countdown")
        seconds = float(clock.get("time-set") or clock.get("time") or 0)
        if steps(held) != steps(entry) or seconds != UNDO_SECONDS:
            raise PortProblem("no_undo")

    async def disarm(self):
        r = await self.client.get(self.APPLET, headers=YANG_JSON, timeout=15)
        if r.status_code in (204, 404):
            return
        if r.status_code >= 400:
            raise PortProblem("no_undo")
        r = await self.client.delete(self.APPLET, headers=YANG_JSON, timeout=20)
        if r.status_code >= 400 and r.status_code != 404:
            raise PortProblem("no_undo")

    async def _entry(self):
        r = await self.client.get(self.path, headers=YANG_JSON, timeout=15)
        if r.status_code == 404:
            raise PortProblem("unreadable")
        if r.status_code in (401, 403):
            raise PortProblem("refused")
        r.raise_for_status()
        entry = r.json()[self.key]
        entry = entry[0] if isinstance(entry, list) else entry
        if not isinstance(entry, dict) or "name" not in entry:
            raise ValueError("interface")
        return entry

    async def _put(self, entry):
        r = await self.client.put(
            self.path, headers=YANG_JSON, json={self.key: entry}, timeout=30
        )
        _http_port_problem(r)

    async def read(self):
        entry = await self._entry()
        self.original = self.original or entry
        return port_from_xe(entry)

    async def apply(self, before, after):
        await self._put(port_to_xe(self.original, before, after, self.release))

    async def restore(self, before, after):
        await self._put(self.original)

    async def confirm(self):
        """The change is already in the running configuration."""


class _PortAruba(_Undo):
    TIMER = ArubaCX.API + "/configs/autocheckpoint"

    def __init__(self, name, client):
        self.name, self.client = name, client
        self.armed = False
        self.path = f"{ArubaCX.API}/system/interfaces/{quote(name, safe='')}"
        self.original: dict = {}

    async def _entry(self):
        r = await self.client.get(
            self.path, params={"selector": "writable", "depth": "1"}, timeout=15
        )
        if r.status_code == 404:
            raise PortProblem("unreadable")
        if r.status_code in (401, 403):
            raise PortProblem("refused")
        r.raise_for_status()
        entry = r.json()
        if not isinstance(entry, dict):
            raise TypeError("interface")
        return entry

    def follow(self, earlier):
        self.original, self.armed = earlier.original, earlier.armed

    async def arm(self, before, after):
        """The switch's own "checkpoint auto": the whole configuration goes back to
        what it is now unless it is confirmed. Refused when one is already running."""
        r = await self.client.post(
            self.TIMER, json={"minutes": UNDO_SECONDS // 60}, timeout=20
        )
        if r.status_code in (401, 403):
            raise PortProblem("refused")
        if r.status_code >= 400:
            raise PortProblem("no_undo")
        self.armed = True

    async def disarm(self):
        if not self.armed:
            return
        r = await self.client.put(
            self.TIMER, params={"skip_checkpoint": "true"}, timeout=20
        )
        if r.status_code == 400:
            # Releases that do not know the parameter keep a checkpoint.
            r = await self.client.put(self.TIMER, timeout=20)
        if r.status_code >= 400:
            raise PortProblem("no_undo")
        self.armed = False

    @staticmethod
    def _ids(value):
        """VLAN IDs from {"10": uri}, a URI, or a list of URIs."""
        if isinstance(value, dict):
            return [int(k) for k in value]
        items = value if isinstance(value, list) else [value] if value else []
        return [int(str(uri).rsplit("/", 1)[-1]) for uri in items]

    async def read(self):
        entry = await self._entry()
        self.original = self.original or entry
        c = port_defaults("aoscx")
        c["description"] = str(entry.get("description") or "")
        admin = _child(entry, "user_config").get("admin") or entry.get("admin")
        c["enabled"] = str(admin or "down") == "up"
        mode = str(entry.get("vlan_mode") or "")
        tag = next(iter(self._ids(entry.get("vlan_tag"))), 1)
        if entry.get("routing"):
            c["mode"] = "routed"
        elif mode.startswith("native") or mode == "trunk":
            c["mode"] = "trunk"
            c["native_vlan"] = tag
            trunks = self._ids(entry.get("vlan_trunks"))
            c["allowed_vlans"] = vlan_text(set(trunks)) if trunks else "all"
        elif mode in ("", "access"):
            c["access_vlan"] = tag
        else:
            c["mode"] = "other"
        return c

    async def _vlan(self, vid):
        uri = f"{ArubaCX.API}/system/vlans/{vid}"
        return {str(vid): uri}

    async def apply(self, before, after):
        entry = json.loads(json.dumps(self.original))
        changed = set(port_diff("aoscx", before, after))
        if "description" in changed:
            entry["description"] = after["description"] or None
        if "enabled" in changed:
            state = "up" if after["enabled"] else "down"
            if isinstance(entry.get("user_config"), dict) and not port_channel(
                self.name
            ):
                entry["user_config"]["admin"] = state
            entry["admin"] = state
        if changed & {"mode", "access_vlan", "native_vlan", "allowed_vlans"}:
            wanted = set()
            if after["mode"] == "trunk":
                tag = after["native_vlan"]
                if after["allowed_vlans"] != "all":
                    wanted = vlan_members(after["allowed_vlans"])
                if before["mode"] != "trunk":
                    entry["vlan_mode"] = "native-untagged"
            else:
                tag = after["access_vlan"]
                entry["vlan_mode"] = "access"
            r = await self.client.get(ArubaCX.API + "/system/vlans", timeout=15)
            r.raise_for_status()
            # The API links to VLANs that exist, so name the problem before writing.
            if not wanted | {tag} <= set(self._ids(r.json())):
                raise PortProblem("vlan_missing")
            entry["vlan_tag"] = await self._vlan(tag)
            entry["vlan_trunks"] = {}
            for vid in sorted(wanted):
                entry["vlan_trunks"].update(await self._vlan(vid))
        await self._put(entry)

    async def _put(self, entry):
        _http_port_problem(await self.client.put(self.path, json=entry, timeout=30))

    async def restore(self, before, after):
        await self._put(self.original)

    async def confirm(self):
        """The change is already in the running configuration."""


def forti_login(address, account, transport=None):
    """The FortiGate's REST API with the token stored for it."""
    token, port, pin = api_login(*account)
    if not token:
        raise PortProblem("refused")
    return FortiApi(address, token, port, pin, transport, timeout=15)


async def forti_find(api, serial):
    """(switch configuration, {VLAN interface: number} on its FortiLink) by serial."""
    base = "cmdb/switch-controller/managed-switch"
    rows = await api.rows(base)
    if rows is None:
        raise PortProblem("refused" if api.denied else "unreadable")
    row = next((r for r in rows if FortiFabric.serial(r) == serial), None)
    if not serial or row is None:
        raise PortProblem("unreadable")
    found = await api.rows(
        "cmdb/system/interface", format="name|vlanid|interface|type|status"
    )
    if found is None:
        raise PortProblem("refused" if api.denied else "unreadable")
    link = row.get("fsw-wan1-peer")
    vlans = {
        r["name"]: r["vlanid"]
        for r in found
        if isinstance(r.get("name"), str)
        and FortiFabric.whole(r.get("vlanid"), 1, 4094)
        and (not link or r.get("interface") == link)
    }
    return row, vlans, {r.get("name") for r in found}


class _PortForti(_Undo):
    """One port of a FortiSwitch, changed in its FortiGate's configuration."""

    def __init__(self, name, api, member):
        self.name, self.api, self.member = name, api, member
        self.original: dict = {}
        self.vlans: dict = {}
        self.vdom = None
        self.path = ""

    def follow(self, earlier):
        self.original, self.sent = earlier.original, getattr(earlier, "sent", ())

    async def read(self):
        row, self.vlans, _ = await forti_find(self.api, self.member)
        self.vdom = row.get("_vdom")
        mkey = quote(str(row.get("switch-id")), safe="")
        self.path = (
            f"cmdb/switch-controller/managed-switch/{mkey}"
            f"/ports/{quote(self.name, safe='')}"
        )
        ports = [p for p in row.get("ports") or [] if isinstance(p, dict)]
        entry = next((p for p in ports if p.get("port-name") == self.name), None)
        if entry is None:
            raise PortProblem("unreadable")
        self.original = self.original or entry
        # FortiOS 7.2 and later report the inter-switch links in the monitor only.
        live = {}
        for item in (
            await FortiFabric.optional(
                self.api, "monitor/switch-controller/managed-switch/status"
            )
            or []
        ):
            if FortiFabric.serial(item) == self.member:
                live = next(
                    (
                        p
                        for p in item.get("ports") or []
                        if isinstance(p, dict) and p.get("interface") == self.name
                    ),
                    {},
                )
        c = port_defaults("fortiswitch")
        c["description"] = str(entry.get("description") or "")
        c["enabled"] = entry.get("status") != "down"
        c["edge"] = entry.get("edge-port") != "disable"
        c["bpdu_guard"] = "on" if entry.get("stp-bpdu-guard") == "enabled" else "off"
        capable = entry.get("poe-capable", live.get("poe_capable"))
        c["poe"] = (
            ("off" if entry.get("poe-status") == "disable" else "auto")
            if capable in (1, True)
            else None
        )
        rate = str(entry.get("speed") or "auto")
        found = re.fullmatch(r"(\d+)(half|full|auto)", rate)
        if found and int(found[1]) in PORT_SPEEDS:
            c["speed"], c["duplex"] = found[1], found[2]
        elif rate not in ("auto", "auto-module"):
            c["speed"] = "custom"
        mode, native, tagged = forti_vlans({**live, **entry}, self.vlans)
        c["mode"] = mode
        if mode == "trunk":
            c["native_vlan"], c["allowed_vlans"] = native, vlan_text(tagged)
        elif native:
            c["access_vlan"] = native
        c["channel"] = next(
            (
                str(p["port-name"])[:15]
                for p in ports
                if p.get("type") == "trunk"
                and any(
                    isinstance(m, dict) and m.get("member-name") == self.name
                    for m in p.get("members") or []
                )
            ),
            None,
        )
        return c

    def vlan(self, number):
        """The interface name of a VLAN, the shortest when several share the number."""
        names = [n for n, v in self.vlans.items() if v == number]
        if not names:
            raise PortProblem("vlan_missing")
        current = str(self.original.get("vlan") or "")
        return current if current in names else min(names, key=lambda n: (len(n), n))

    async def apply(self, before, after):
        changed = set(port_diff("fortiswitch", before, after))
        body: dict = {}
        if "description" in changed:
            body["description"] = after["description"]
        if changed & {"mode", "access_vlan", "native_vlan", "allowed_vlans"}:
            trunk = after["mode"] == "trunk"
            body["vlan"] = self.vlan(after["native_vlan" if trunk else "access_vlan"])
            whole = trunk and after["allowed_vlans"] == "all"
            body["allowed-vlans-all"] = "enable" if whole else "disable"
            if not whole:
                held = forti_names(self.original, "allowed-vlans")
                # FortiOS needs its quarantine VLAN to stay on the port.
                names = [n for n in held if forti_hidden(n)]
                for number in (
                    sorted(vlan_members(after["allowed_vlans"])) if trunk else []
                ):
                    kept = [n for n in held if self.vlans.get(n) == number]
                    names += kept or [self.vlan(number)]
                body["allowed-vlans"] = [{"vlan-name": n} for n in names]
        if "edge" in changed:
            body["edge-port"] = "enable" if after["edge"] else "disable"
        if "bpdu_guard" in changed:
            on = after["bpdu_guard"] == "on"
            body["stp-bpdu-guard"] = "enabled" if on else "disabled"
        if changed & {"speed", "duplex"}:
            body["speed"] = forti_speed(after)
        if "poe" in changed:
            body["poe-status"] = "disable" if after["poe"] == "off" else "enable"
        if "enabled" in changed:
            body["status"] = "up" if after["enabled"] else "down"
        self.sent = tuple(body)
        await self._put(body)

    async def _put(self, body):
        _http_port_problem(await self.api.send("PUT", self.path, self.vdom, body))

    async def restore(self, before, after):
        body = {}
        for key in self.sent:
            value = self.original.get(key)
            if key == "allowed-vlans":
                value = [{"vlan-name": n} for n in forti_names(self.original, key)]
            body[key] = "" if value is None else value
        await self._put(body)

    async def confirm(self):
        """FortiOS saved the change already."""


VLAN_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,14}")


async def _forti_vlan_job(address, account, job, transport=None):
    """Create a VLAN for the FortiSwitches behind a FortiGate: an interface on their
    FortiLink, without an address, so nothing is routed until someone adds one."""
    if not permitted(address):
        return {"code": "outside", "config": None}
    wanted = job.get("vlan") or {}
    number, name = wanted.get("id"), str(wanted.get("name") or "")
    about = str(wanted.get("description") or "")
    if (
        type(number) is not int
        or not 1 <= number <= 4094
        or not VLAN_NAME.fullmatch(name)
        or not PORT_TEXT.fullmatch(about)
    ):
        return {"code": "unsupported", "config": None}
    sent = False
    try:
        async with (
            asyncio.timeout(PORT_TIMEOUT),
            forti_login(address, account, transport) as api,
        ):
            row, vlans, names = await forti_find(api, job.get("member"))
            link = row.get("fsw-wan1-peer")
            if not link:
                return {"code": "unsupported", "config": None}
            if number in vlans.values():
                return {"code": "vlan_exists", "config": None}
            if name.lower() in {str(n).lower() for n in names}:
                return {"code": "vlan_name", "config": None}
            body = {
                "name": name,
                "vdom": row.get("_vdom") or "root",
                "type": "vlan",
                "interface": link,
                "vlanid": number,
            }
            if about:
                body["description"] = about
            sent = True
            reply = await api.send(
                "POST", "cmdb/system/interface", row.get("_vdom"), body
            )
            _http_port_problem(reply)
            _, vlans, _ = await forti_find(api, job.get("member"))
            done = vlans.get(name) == number
            return {"code": "applied" if done else "unconfirmed", "config": None}
    except PortProblem as exc:
        return {"code": exc.code, "config": None}
    except Exception as exc:  # noqa: BLE001 - outcome codes only, no device replies
        return {"code": "unconfirmed" if sent else _port_failure(exc), "config": None}


@contextlib.asynccontextmanager
async def _port_adapter(
    platform, address, account, name, release, transport, member=None, host_key=None
):
    username, password = account
    if platform == "fortiswitch":
        async with forti_login(address, account, transport) as api:
            yield _PortForti(name, api, member)
        return
    if platform == "unifi-device":
        import unifi_config

        async with unifi_config.port_adapter(
            address, account, name, member, transport
        ) as port:
            yield port
        return
    if platform == "ios":
        async with (
            ssh_connect(
                address,
                username=username,
                password=password,
                known_hosts=known_hosts_file(),
                config=None,
                agent_path=None,
                client_keys=None,
                preferred_auth="password",
                connect_timeout=8,
                login_timeout=8,
            ) as session,
            session.create_process(
                term_type="vt100", term_size=(250, 48), encoding="utf-8"
            ) as proc,
        ):
            yield _PortIos(platform, name, proc)
        return
    if platform == "cbs":
        async with business_shell(address, username, password) as shell:
            yield _PortBusiness(platform, name, shell)
        return
    if platform in PORT_OTHERS:
        async with _switch_adapter(
            platform, address, account, {"host_key": host_key}, transport
        ) as whole:
            yield _PortOther(platform, name, whole.shell)
        return
    driver = ArubaCX(transport) if platform == "aoscx" else HttpsMonitor(transport)
    async with driver.client(address, username, password) as client:
        if platform == "iosxe":
            yield _PortCatalyst(name, client, release)
        elif platform == "aoscx":
            yield _PortAruba(name, client)
        elif platform == "nxos":
            yield _PortNexus(platform, name, client)
        else:
            yield _PortArista(platform, name, client)


def _port_failure(exc):
    """An outcome code for an exception raised before anything was changed."""
    import asyncssh

    if isinstance(exc, PortProblem):
        return exc.code
    status = getattr(getattr(exc, "response", None), "status_code", None)
    if status in (401, 403) or isinstance(exc, (asyncssh.PermissionDenied, Denied)):
        return "refused"
    if isinstance(exc, asyncssh.HostKeyNotVerifiable):
        return "ssh_key"
    if status is not None or isinstance(
        exc, (ValueError, KeyError, TypeError, AttributeError, StopIteration)
    ):
        return "unreadable"
    return "unreachable"


# ---------------------------------------------------------------- blocking one client
# A controller refuses one MAC address, wherever it connects (quarantine.py). Each call
# writes one entry, reads it back, and removes only an entry like the one it wrote.
#
# References (checked 2026-12-23):
# - Catalyst 9800: Cisco-IOS-XE-wireless-general-cfg, general-cfg-data /
#   exclusion-list-file-records / exclusion-list-file-record {mac-addr, description}
#   (YangModels vendor/cisco/xe 1731 to 17181), the model of
#   "wireless exclusionlist <mac> description <text>".
# - FortiGate: user/quarantine targets {entry, macs {mac, drop}} (FortiOS CLI reference
#   "config user quarantine"; FortiLink guide "Quarantines"). FortiSwitch ports, and
#   tunnel-mode SSIDs that have quarantine on.
# - UniFi: cmd/stamgr block-sta and unblock-sta, what the console's own Block button
#   sends. Ubiquiti's published Network API has no call for it, so a console may refuse
#   it, and "blocked" is read back before the block counts.
BLOCKERS = ("c9800", "fortigate", "unifi")
XE_EXCLUDED = (
    "/restconf/data/Cisco-IOS-XE-wireless-general-cfg:general-cfg-data"
    "/exclusion-list-file-records/exclusion-list-file-record="
)
BLOCK_NOTE = "Quarantined by Stratum"
CLIENT_MAC = re.compile(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}")


class _Block9800:
    def __init__(self, client, mac):
        self.client, self.mac = client, mac
        self.path = XE_EXCLUDED + quote(mac, safe="")

    async def read(self):
        """(blocked, by Stratum)."""
        r = await self.client.get(self.path, headers=YANG_JSON, timeout=15)
        if r.status_code in (204, 404):
            return False, False
        r.raise_for_status()
        rows = next(iter(r.json().values()))
        row = rows[0] if isinstance(rows, list) else rows
        return True, row.get("description") == BLOCK_NOTE

    async def write(self, blocked):
        if blocked:
            row = {"mac-addr": self.mac, "description": BLOCK_NOTE}
            key = "Cisco-IOS-XE-wireless-general-cfg:exclusion-list-file-record"
            r = await self.client.put(
                self.path, headers=YANG_JSON, json={key: row}, timeout=30
            )
        else:
            r = await self.client.delete(self.path, headers=YANG_JSON, timeout=30)
        _http_port_problem(r)


class _BlockForti:
    PATH = "cmdb/user/quarantine"

    def __init__(self, api, mac, member):
        self.api, self.mac, self.member = api, mac, member
        self.entry = "stratum-" + mac.replace(":", "")
        self.vdom = None

    async def _vdom(self):
        """The VDOM that manages the client's FortiSwitch or FortiAP."""
        for path in (
            "cmdb/switch-controller/managed-switch",
            "cmdb/wireless-controller/wtp",
        ):
            for row in await self.api.rows(path) or []:
                if self.member in (FortiFabric.serial(row), row.get("wtp-id")):
                    return row.get("_vdom") or "root"
        raise PortProblem("refused" if self.api.denied else "unreadable")

    async def read(self):
        self.vdom = self.vdom or await self._vdom()
        r = await self.api.client.get(
            "/api/v2/" + self.PATH, params={"vdom": self.vdom}
        )
        if r.status_code in (401, 403):
            raise PortProblem("refused")
        r.raise_for_status()
        found = r.json()["results"]
        found = found[0] if isinstance(found, list) else found
        if found.get("quarantine") == "disable":
            raise PortProblem("quarantine_off")
        for target in found.get("targets") or []:
            for item in target.get("macs") or []:
                if str(item.get("mac")).lower() == self.mac:
                    return True, target.get("entry") == self.entry
        return False, False

    async def write(self, blocked):
        path = self.PATH + "/targets"
        if blocked:
            body = {
                "entry": self.entry,
                "description": BLOCK_NOTE,
                "macs": [{"mac": self.mac, "drop": "enable"}],
            }
            r = await self.api.send("POST", path, self.vdom, body)
        else:
            path += "/" + quote(self.entry, safe="")
            r = await self.api.send("DELETE", path, self.vdom, None)
        _http_port_problem(r)


class _BlockUniFi:
    def __init__(self, unifi, client, username, mac):
        self.unifi, self.client, self.mac = unifi, client, mac
        self.username = username
        self.reference = None

    async def read(self):
        if self.reference is None:
            sites = await self.unifi.page(self.client, "/v1/sites") or []
            for site in self.unifi.pick(sites, self.username):
                # Network 9.0 lists no internalReference. Its only site is "default".
                reference = site.get("internalReference") or (
                    "default" if len(sites) == 1 else None
                )
                rows = await self.unifi.legacy(
                    self.client, reference, "user/" + self.mac
                )
                if rows:
                    self.reference = reference
                    break
            else:
                raise PortProblem("unreadable")
        else:
            rows = await self.unifi.legacy(
                self.client, self.reference, "user/" + self.mac
            )
            if not rows:
                raise PortProblem("unconfirmed")
        # UniFi keeps no note of who blocked a client, so the caller decides.
        return rows[0].get("blocked") is True, True

    async def write(self, blocked):
        r = await self.client.post(
            f"{self.unifi.root(self.client)}/api/s/{self.reference}/cmd/stamgr",
            json={"cmd": "block-sta" if blocked else "unblock-sta", "mac": self.mac},
        )
        _http_port_problem(r)


@contextlib.asynccontextmanager
async def _block_adapter(platform, address, account, mac, member, transport):
    username, password = account
    if platform == "fortigate":
        async with forti_login(address, account, transport) as api:
            yield _BlockForti(api, mac, member)
    elif (
        platform == "unifi"
        and UniFiHosted.applies(address)
        and UniFiHosted.account(username)[0] != UniFiHosted.KEY
    ):
        import unifi_config

        async with unifi_config.sites(address, account, transport) as found:
            yield unifi_config.Block(found, mac)
    elif platform == "unifi":
        unifi = UniFi(transport)
        async with unifi.client(address, password, UniFiTarget(username)) as client:
            yield _BlockUniFi(unifi, client, username, mac)
    else:
        async with HttpsMonitor(transport).client(
            address, username, password
        ) as client:
            yield _Block9800(client, mac)


async def client_block(platform, address, account, job, transport=None):
    """Block one client on its controller, or lift the block Stratum set.

    job: {"kind": "block", "mac", "blocked", "member"}. Returns the shape of port_job,
    without a config, and never raises."""
    mac, wanted = str(job.get("mac") or ""), job.get("blocked")
    result = lambda code: {"code": code, "config": None}
    if (
        platform not in BLOCKERS
        or not CLIENT_MAC.fullmatch(mac)
        or type(wanted) is not bool
    ):
        return result("unsupported")
    hosted = platform == "unifi" and UniFiHosted.applies(address)
    if not hosted and not permitted(address):
        return result("outside")
    sent = False
    try:
        async with (
            asyncio.timeout(PORT_TIMEOUT),
            _block_adapter(
                platform, address, account, mac, job.get("member"), transport
            ) as at,
        ):
            blocked, ours = await at.read()
            if wanted and blocked:
                # Somebody blocked it on the controller. Releasing that is not ours.
                return result("already_blocked")
            if not wanted and not (blocked and ours):
                return result("unchanged")
            sent = True
            try:
                await at.write(wanted)
            except PortProblem as exc:
                return result(exc.code)
            blocked, _ = await at.read()
            return result("applied" if blocked == wanted else "rejected")
    except Exception as exc:  # noqa: BLE001 - outcome codes only, no device replies
        return result("unconfirmed" if sent else _port_failure(exc))


# ---------------------------------------------------------------- Wi-Fi of a Catalyst 9800
# Reads what a Catalyst 9800 has configured for its Wi-Fi, and changes one item of it
# (wireless_config.py): a network (WLAN), a policy profile, a policy, site or RF tag, an RF
# profile, or an access point. Fixed RESTCONF paths of the published models only:
#
# - Cisco-IOS-XE-wireless-wlan-cfg, -site-cfg, -rf-cfg and -ap-cfg hold the configuration.
#   GET leaves out what has its default, so the defaults of the models are filled in here.
# - Cisco-IOS-XE-wireless-access-point-cfg-rpc sets the name, location and radios of an
#   access point, and -cmd-rpc restarts it. Both take the access point's name.
# - Cisco-IOS-XE-wireless-access-point-oper says what each access point has now.
# (YangModels vendor/cisco/xe 1731 to 17181; checked 2026-12-24.)
#
# The item is read first and must be as it was reviewed. Only what differs is sent. It is
# read back, and put back when the controller did not take all of it. A passphrase is
# never reported: only whether the network has one.
WIFI = "(Wi-Fi)"  # port_jobs.port of these jobs. No port has this name.
WIFI_PLATFORMS = ("c9800",)
# Off, change and on again, a slow read-back and putting it back. Inside
# site_jobs.LIMITS["port"], with room for the save.
WIFI_TIMEOUT = 100
WIFI_TOPICS = (
    "wlans",
    "policies",
    "policy_tags",
    "site_tags",
    "rf_tags",
    "rf_profiles",
    "aps",
)
_WIFI_WLAN = "Cisco-IOS-XE-wireless-wlan-cfg:wlan-cfg-data/"
_WIFI_SITE = "Cisco-IOS-XE-wireless-site-cfg:site-cfg-data/"
_WIFI_RF = "Cisco-IOS-XE-wireless-rf-cfg:rf-cfg-data/"
_WIFI_AP = "Cisco-IOS-XE-wireless-ap-cfg:ap-cfg-data/ap-tags/ap-tag"
_WIFI_OPER = "Cisco-IOS-XE-wireless-access-point-oper:access-point-oper-data/"
_WIFI_RPC = "Cisco-IOS-XE-wireless-access-point-cfg-rpc"
_WIFI_CMD = "Cisco-IOS-XE-wireless-access-point-cmd-rpc"
# topic: (list, its key)
WIFI_LISTS = {
    "wlans": (_WIFI_WLAN + "wlan-cfg-entries/wlan-cfg-entry", "profile-name"),
    "policies": (_WIFI_WLAN + "wlan-policies/wlan-policy", "policy-profile-name"),
    "policy_tags": (_WIFI_WLAN + "policy-list-entries/policy-list-entry", "tag-name"),
    "site_tags": (_WIFI_SITE + "site-tag-configs/site-tag-config", "site-tag-name"),
    "rf_tags": (_WIFI_RF + "rf-tags/rf-tag", "tag-name"),
    "rf_profiles": (_WIFI_RF + "rf-profiles/rf-profile", "name"),
}
# As the models of all releases allow it: printable, without a space at either end.
WIFI_NAME = re.compile(r"[!-~](?:[ -~]{0,30}[!-~])?")
WIFI_TEXT = re.compile(r"[ -~]*")
WIFI_SSID = re.compile(r"[ -~]{1,32}")
WIFI_AP_NAME = re.compile(r"[A-Za-z0-9_-]{1,32}")  # 17.3 allows no more than this.
WIFI_KEY = re.compile(r"[ -~]{8,63}|[0-9A-Fa-f]{64}")
WIFI_DEFAULTS = {
    "policies": "default-policy-profile",
    "policy_tags": "default-policy-tag",
    "site_tags": "default-site-tag",
    "rf_tags": "default-rf-tag",
}
_AKM = "auth-key-mgmt-"
# security: (WPA2, WPA3, protected frames, key methods that are on)
WIFI_SECURITY: dict[str, tuple] = {
    "open": (False, False, "disabled", ()),
    "owe": (False, True, "required", ("akm-owe",)),
    "psk2": (True, False, "disabled", (_AKM + "psk",)),
    "psk23": (True, True, "optional", (_AKM + "psk", _AKM + "sae")),
    "sae": (False, True, "required", (_AKM + "sae",)),
    "dot1x2": (True, False, "disabled", (_AKM + "dot1x",)),
    "dot1x23": (True, True, "optional", (_AKM + "dot1x", _AKM + "dot1x-sha256")),
    "dot1x3": (False, True, "required", (_AKM + "dot1x-sha256",)),
}
WIFI_KEYED = ("psk2", "psk23", "sae")
WIFI_SIGNED = ("dot1x2", "dot1x23", "dot1x3")
_WIFI_AKMS = (
    _AKM + "dot1x",
    _AKM + "dot1x-sha256",
    _AKM + "psk",
    _AKM + "sae",
    "akm-owe",
)
# Beside the key method, and not shown. They go when the security changes.
_WIFI_EXTRA = tuple(_AKM + x for x in ("ft-dot1x", "ft-psk", "ft-sae", "psk-sha256"))
# With any of these the security is left to the controller's own pages.
_WIFI_OTHER = (
    "wpa1-enabled",
    "wep-enabled",
    "osen",
    "mpsk-enable",
    "easy-psk",
    "transition-mode-wlan-id",
    _AKM + "cckm",
    *(f"rsn-cipher-suite-{x}" for x in ("gcmp128", "gcmp256", "ccmp256")),
)
WIFI_BANDS = {
    "2.4": (1, "band-2-dot-4-ghz", "dot11-2-dot-4-ghz-band"),
    "5": (2, "band-5-ghz", "dot11-5-ghz-band"),
    "6": (4, "band-6-ghz", "dot11-6-ghz-band"),
}
WIFI_CHANNELS = {
    "2.4": tuple(range(1, 15)),
    "5": (*range(36, 65, 4), *range(100, 145, 4), *range(149, 174, 4)),
    "6": tuple(range(1, 234, 4)),
}
_WIFI_RADIOS = {
    "radio-80211bg": "2.4",
    "radio-80211a": "5",
    "radio-80211-6ghz": "6",
}
WIFI_WIDTHS = ("20", "40", "80", "160", "best")
_WIFI_ISOLATE = "p2p-blocking-action-"
# What a radio does now. It changes by itself, so it takes no part in any comparison.
WIFI_LIVE = ("on_channel", "width", "dbm", "levels")


def _wifi_text(value, size=255):
    good = isinstance(value, str) and len(value) <= size and value.isprintable()
    return value if good else ""


def _wifi_int(value, default, low=0, high=2**31):
    """Counters come as numbers, or as text for the larger types."""
    if isinstance(value, str) and re.fullmatch(r"-?\d{1,10}", value):
        value = int(value)
    return value if type(value) is int and low <= value <= high else default


def _wifi_band(value):
    return next((b for b, x in WIFI_BANDS.items() if value in x), "")


def _wifi_security(row):
    on = lambda leaf, default=False: row.get(leaf, default) is True
    if any(row.get(leaf) not in (None, False, 0) for leaf in _WIFI_OTHER):
        return "other"
    wpa2, wpa3 = on("wpa2-enabled", True), on("wpa3-enabled")
    if not on("security-wpa", True) or not (wpa2 or wpa3):
        return "open"
    used = {k for k in _WIFI_AKMS if on(k, k == _AKM + "dot1x")}
    # Fast roaming and SHA-256 forms of a key method count as that method.
    for extra, akm in zip(_WIFI_EXTRA, ("dot1x", "psk", "sae", "psk"), strict=True):
        if on(extra):
            used.add(_AKM + (akm + "-sha256" if akm == "dot1x" and wpa3 else akm))
    if wpa2 and used and used <= {_AKM + "dot1x", _AKM + "dot1x-sha256"}:
        return "dot1x23" if wpa3 else "dot1x2"
    for name, (two, three, _, akms) in WIFI_SECURITY.items():
        if (two, three) == (wpa2, wpa3) and used == set(akms):
            return name
    return "other"


def _wifi_wlan(row):
    vap = _child(row, "apf-vap-id-data")
    policies = _child(row, "wlan-radio-policies").get("wlan-radio-policy")
    bands = sorted({_wifi_band(_child(x).get("band")) for x in policies or []} - {""})
    old = str(row.get("radio-policy") or "").removeprefix("apf-vap-radio-")
    if not bands and old not in ("", "all"):
        bands = {"80211a-only": ["5"], "80211ag-only": ["2.4", "5"]}.get(old, ["2.4"])
    isolate = str(vap.get("p2p-block-action") or _WIFI_ISOLATE + "none")
    isolate = isolate.removeprefix(_WIFI_ISOLATE)
    return {
        "name": _wifi_text(row.get("profile-name"), 32),
        "id": _wifi_int(row.get("wlan-id"), 0, 1, 4096),
        "ssid": wireless.ssid(vap.get("ssid")) or "",
        "description": _wifi_text(row.get("description")),
        "enabled": vap.get("wlan-status") is True,
        "hidden": vap.get("broadcast-ssid") is False,
        "isolate": isolate if isolate in ("none", "drop") else "other",
        "security": _wifi_security(row),
        "has_key": bool(row.get("psk")),
        "auth": _wifi_text(row.get("authentication-list")),
        "portal": row.get("webauth-enabled") is True,
        "bands": bands,
        # What has to go when the security changes.
        "extra": [k for k in _WIFI_EXTRA if row.get(k) is True],
        "h2e": row.get("sae-pwe-mode") not in (None, "both-h2e-hnp"),
    }


def _wifi_policy(row):
    timeout = _child(row, "wlan-timeout")
    return {
        "name": _wifi_text(row.get("policy-profile-name"), 32),
        "description": _wifi_text(row.get("description")),
        "enabled": row.get("status") is True,
        "vlan": _wifi_text(str(row.get("interface-name", "1")), 32),
        "session": _wifi_int(timeout.get("session-timeout"), 1800, 0, 86400),
        "idle": _wifi_int(timeout.get("idle-timeout"), 300, 15, 100000),
    }


def _wifi_policy_tag(row):
    maps = _child(row, "wlan-policies").get("wlan-policy") or []
    return {
        "name": _wifi_text(row.get("tag-name"), 32),
        "description": _wifi_text(row.get("description")),
        "maps": sorted(
            (
                {
                    "wlan": _wifi_text(x.get("wlan-profile-name"), 32),
                    "policy": _wifi_text(x.get("policy-profile-name"), 32),
                }
                for x in maps
            ),
            key=lambda x: x["wlan"],
        ),
    }


def _wifi_site_tag(row):
    local = row.get("is-local-site", True) is not False
    flex = row.get("flex-profile", "default-flex-profile")
    return {
        "name": _wifi_text(row.get("site-tag-name"), 32),
        "description": _wifi_text(row.get("description")),
        "join": _wifi_text(row.get("ap-join-profile", "default-ap-profile"), 32),
        "local": local,
        "flex": "" if local else _wifi_text(flex, 32),
    }


_WIFI_RF_LEAVES = {
    "2.4": ("dot11b-rf-profile-name", "default_rf_24gh"),
    "5": ("dot11a-rf-profile-name", "default_rf_5gh"),
    "6": ("dot11-6ghz-rf-prof-name", "default-rf-profile-6ghz"),
}


def _wifi_rf_tag(row):
    get = lambda band: _wifi_text(row.get(*_WIFI_RF_LEAVES[band]), 32)
    return {
        "name": _wifi_text(row.get("tag-name"), 32),
        "description": _wifi_text(row.get("description")),
        "rf24": get("2.4"),
        "rf5": get("5"),
        "rf6": get("6"),
    }


def _wifi_rf_profile(row):
    width = str(row.get("rf-dca-chan-width") or "rf-dca-chan-width-best")
    width = width.removeprefix("rf-dca-chan-width-").removesuffix("-mhz")
    return {
        "name": _wifi_text(row.get("name"), 32),
        "description": _wifi_text(row.get("description")),
        "band": _wifi_band(row.get("band")),
        "enabled": row.get("status") is True,
        "power_min": _wifi_int(row.get("tx-power-min"), -10, -10, 30),
        "power_max": _wifi_int(row.get("tx-power-max"), 30, -10, 30),
        "width": width if width in WIFI_WIDTHS else "other",
    }


def _wifi_ap(row, tags, radios):
    """tags: the access point's own entry in the configuration, or None. Without one a
    rule or the default of the controller gives it its tags."""
    info, static = _child(row, "tag-info"), _child(row, "device-detail", "static-info")
    found = _child(info, "resolved-tag-info")
    given = tags or {}

    def tag(kind, box, leaf):
        if tags is not None:
            return _wifi_text(given.get(f"{kind}-tag") or f"default-{kind}-tag", 32)
        told = _child(info, box).get(leaf) or found.get(f"resolved-{kind}-tag")
        return _wifi_text(told, 32)

    return {
        "id": wireless.mac(row.get("wtp-mac")) or "",
        "wired": wireless.mac(_child(static, "board-data").get("wtp-enet-mac")) or "",
        "name": _wifi_text(row.get("name"), 64),
        "model": _wifi_text(_child(static, "ap-models").get("model"), 64),
        "location": _wifi_text(_child(row, "ap-location").get("location"), 256),
        "enabled": _child(row, "ap-state").get("ap-admin-state")
        != "adminstate-disabled",
        "policy_tag": tag("policy", "policy-tag-info", "policy-tag-name"),
        "site_tag": tag("site", "site-tag", "site-tag-name"),
        "rf_tag": tag("rf", "rf-tag", "rf-tag-name"),
        "pinned": tags is not None,
        "radios": sorted(
            filter(None, map(_wifi_radio, radios)), key=lambda r: r["slot"]
        ),
    }


def _wifi_radio(row):
    slot = _wifi_int(row.get("radio-slot-id"), None, 0, 3)
    active = _wifi_band(row.get("current-active-band"))
    own = _WIFI_RADIOS.get(row.get("radio-type"))
    if slot is None or not (active or own):
        return None
    channel = _child(row, "phy-ht-cfg", "cfg-data")
    power, levels = {}, {}
    for part in row.get("radio-band-info") or []:
        power = power or _child(part, "phy-tx-pwr-cfg", "cfg-data")
        levels = levels or _child(part, "phy-tx-pwr-lvl-cfg", "cfg-data")
    on = _wifi_int(channel.get("curr-freq"), 0, 0, 233)
    level = _wifi_int(power.get("current-tx-power-level"), 0, 0, 8)
    fixed = channel.get("phy-ht-cfg-config-type") == "customized"
    held = power.get("phy-tx-power-config-type") == "customized"
    return {
        "slot": slot,
        "band": own if own and active in ("", own) else active,
        # A radio that can move between bands is set on the controller.
        "flexible": not (own and active in ("", own)),
        "enabled": row.get("admin-state") != "disabled",
        "channel": on if fixed and on else "auto",
        "power": level if held and level else "auto",
        "levels": _wifi_int(levels.get("num-supp-power-levels"), 8, 1, 8),
        "on_channel": on or None,
        "width": _wifi_int(channel.get("chan-width"), None, 20, 320),
        "dbm": _wifi_int(levels.get("curr-tx-power-in-dbm"), None, -30, 40),
    }


_WIFI_READ = {
    "wlans": _wifi_wlan,
    "policies": _wifi_policy,
    "policy_tags": _wifi_policy_tag,
    "site_tags": _wifi_site_tag,
    "rf_tags": _wifi_rf_tag,
    "rf_profiles": _wifi_rf_profile,
}


def wifi_key(topic, item):
    return str(item.get("id" if topic == "aps" else "name") or "")


def wifi_settled(topic, item):
    """An item without what changes by itself."""
    if topic != "aps" or not item:
        return item or {}
    radios = [
        {k: v for k, v in r.items() if k not in WIFI_LIVE}
        for r in item.get("radios") or []
    ]
    return {**item, "radios": radios}


def _wifi_fields(topic, before, after):
    return {k for k in after if after[k] != before.get(k)}


_WIFI_TAGS = ("policy_tag", "site_tag", "rf_tag")


def wifi_valid(topic, before, after, key=""):
    """Whether a change is one this driver sends. The server says why not; this stops a
    job that did not come from its review."""
    if topic not in WIFI_TOPICS or not (before or after):
        return False
    if before and after and wifi_key(topic, before) != wifi_key(topic, after):
        return False
    if key and (topic != "wlans" or not WIFI_KEY.fullmatch(key)):
        return False
    own = WIFI_DEFAULTS.get(topic)
    if topic == "aps":
        return bool(before and after) and _wifi_ap_valid(before, after)
    if not WIFI_NAME.fullmatch(wifi_key(topic, before or after)):
        return False
    if topic == "policy_tags" and (before or after)["name"] == own:
        return False  # The controller keeps this one itself.
    if not after:
        return (before["name"]) != own
    changed = _wifi_fields(topic, before, after)
    text = [after[k] for k in ("description", "auth") if k in changed]
    if not all(map(WIFI_TEXT.fullmatch, text)):
        return False
    if topic == "wlans":
        if before and changed & {"id", "bands", "portal", "extra", "h2e"}:
            return False
        if "security" in changed and "other" in (
            after["security"],
            before.get("security"),
        ):
            return False
        keyed = after["security"] in WIFI_KEYED
        return (
            1 <= after["id"] <= 4096
            and ("ssid" not in changed or bool(WIFI_SSID.fullmatch(after["ssid"])))
            and ("isolate" not in changed or after["isolate"] in ("none", "drop"))
            and (keyed or not key)
            and (not keyed or bool(key) or bool(before.get("has_key")))
        )
    if topic == "policies":
        return bool(WIFI_NAME.fullmatch(after["vlan"]))
    if topic == "policy_tags":
        names = [x["wlan"] for x in after["maps"]]
        return (
            len(names) <= 16
            and len(set(names)) == len(names)
            and all(WIFI_NAME.fullmatch(v) for x in after["maps"] for v in x.values())
        )
    if topic == "site_tags":
        given = [after["join"], *([] if after["local"] else [after["flex"]])]
        return all(WIFI_NAME.fullmatch(x) for x in given)
    if topic == "rf_tags":
        return all(WIFI_NAME.fullmatch(after[k]) for k in ("rf24", "rf5", "rf6"))
    return (
        after["band"] in WIFI_BANDS
        and not (before and "band" in changed)
        and after["power_min"] <= after["power_max"]
        and ("width" not in changed or after["width"] in WIFI_WIDTHS)
    )


def _wifi_ap_valid(before, after):
    changed = _wifi_fields(
        "aps", wifi_settled("aps", before), wifi_settled("aps", after)
    )
    if changed - {"name", "location", "enabled", "radios", "pinned", *_WIFI_TAGS}:
        return False
    if changed & {*_WIFI_TAGS, "pinned"}:
        # The access point leaves for a minute, so nothing else can be read back then.
        return (
            not changed - {*_WIFI_TAGS, "pinned"}
            and bool(CLIENT_MAC.fullmatch(after["wired"]))
            and after["pinned"]
            and all(WIFI_NAME.fullmatch(after[t]) for t in _WIFI_TAGS)
        )
    if "name" in changed and not WIFI_AP_NAME.fullmatch(after["name"]):
        return False
    if "location" in changed and not re.fullmatch(r"[ -~]{1,256}", after["location"]):
        return False
    if len(before["radios"]) != len(after["radios"]):
        return False
    for old, new in zip(before["radios"], after["radios"], strict=True):
        moved = {k for k in new if new[k] != old.get(k)} - set(WIFI_LIVE)
        if moved - {"enabled", "channel", "power"} or (moved and old["flexible"]):
            return False
        if "channel" in moved and (
            new["channel"] not in ("auto", *WIFI_CHANNELS[new["band"]])
        ):
            return False
        if "power" in moved and (
            new["power"] not in ("auto", *range(1, old["levels"] + 1))
        ):
            return False
    return True


def _wifi_wlan_body(before, after, key):
    changed = _wifi_fields("wlans", before, after)
    body: dict = {}
    if not before:
        body["wlan-id"] = after["id"]
    if "description" in changed and (before or after["description"]):
        body["description"] = after["description"]
    vap: dict = {}
    if "ssid" in changed:
        vap["ssid"] = after["ssid"]
    if "enabled" in changed:
        vap["wlan-status"] = after["enabled"]
    if "hidden" in changed:
        vap["broadcast-ssid"] = not after["hidden"]
    if "isolate" in changed:
        vap["p2p-block-action"] = _WIFI_ISOLATE + after["isolate"]
    if vap:
        body["apf-vap-id-data"] = vap
    if "security" in changed:
        two, three, frames, akms = WIFI_SECURITY[after["security"]]
        body |= {
            "security-wpa": two or three,
            "wpa2-enabled": two,
            "wpa2-aes": two or three,
            "wpa3-enabled": three,
            "pmf-options": "apf-vap-pmf-" + frames,
            **{k: k in akms for k in _WIFI_AKMS},
            **dict.fromkeys(before.get("extra") or (), False),
        }
        if after["security"] in ("owe", "psk23", "sae"):
            body["ft-mode"] = "dot11r-disabled"
        if before.get("h2e") and _AKM + "sae" not in akms:
            body["sae-pwe-mode"] = "both-h2e-hnp"
    if "auth" in changed:
        body["authentication-list"] = after["auth"]
    if key:
        body |= {
            "psk": key,
            "psk-type": "clear",
            "psk-key-type": "key-hex" if len(key) == 64 else "key-ascii",
        }
    return body


def _wifi_body(topic, before, after, key=""):
    """The leaves of a configuration entry that a change sets."""
    if topic == "wlans":
        return _wifi_wlan_body(before, after, key)
    changed = _wifi_fields(topic, before, after)
    if not before and not after["description"]:
        changed.discard("description")
    out: dict = {}
    if "description" in changed:
        out["description"] = after["description"]
    if topic == "policies":
        if "enabled" in changed:
            out["status"] = after["enabled"]
        if "vlan" in changed:
            out["interface-name"] = after["vlan"]
        times = {f"{k}-timeout": after[k] for k in ("session", "idle") if k in changed}
        if times:
            out["wlan-timeout"] = times
    elif topic == "policy_tags":
        old = {x["wlan"]: x["policy"] for x in before.get("maps") or []}
        rows = [
            {"wlan-profile-name": x["wlan"], "policy-profile-name": x["policy"]}
            for x in after["maps"]
            if old.get(x["wlan"]) != x["policy"]
        ]
        if rows:
            out["wlan-policies"] = {"wlan-policy": rows}
    elif topic == "site_tags":
        if "local" in changed:
            out["is-local-site"] = after["local"]
        if "join" in changed:
            out["ap-join-profile"] = after["join"]
        if "flex" in changed and not after["local"]:
            out["flex-profile"] = after["flex"]
    elif topic == "rf_tags":
        for field, band in (("rf24", "2.4"), ("rf5", "5"), ("rf6", "6")):
            leaf, default = _WIFI_RF_LEAVES[band]
            if field in changed and (before or after[field] != default):
                out[leaf] = after[field]
    else:
        if not before:
            out["band"] = WIFI_BANDS[after["band"]][2]
        if "enabled" in changed:
            out["status"] = after["enabled"]
        for field, leaf in (
            ("power_min", "tx-power-min"),
            ("power_max", "tx-power-max"),
        ):
            if field in changed:
                out[leaf] = after[field]
        if "width" in changed:
            width = after["width"]
            out["rf-dca-chan-width"] = "rf-dca-chan-width-" + (
                width if width == "best" else f"{width}-mhz"
            )
    return out


def _wifi_step(method, path, row=None):
    return {"method": method, "path": "/restconf/" + path, "body": row}


def _wifi_entry(topic, name):
    return f"data/{WIFI_LISTS[topic][0]}={quote(name, safe='')}"


def _wifi_row(topic, name, values):
    path, field = WIFI_LISTS[topic]
    label = path.split(":")[0] + ":" + path.split("/")[-1]
    return {label: {field: name, **values}}


def _wifi_call(rpc, name, /, module=_WIFI_RPC, **values):
    return _wifi_step(
        "POST",
        f"operations/{module}:{rpc}",
        {f"{module}:input": {**values, "ap-name": name}},
    )


def _wifi_ap_steps(before, after):
    changed = _wifi_fields(
        "aps", wifi_settled("aps", before), wifi_settled("aps", after)
    )
    name, steps = before["name"], []
    if changed & {*_WIFI_TAGS, "pinned"}:
        tags = {t.replace("_", "-"): after[t] for t in _WIFI_TAGS}
        path = f"data/{_WIFI_AP}={quote(after['wired'], safe='')}"
        row = {
            "Cisco-IOS-XE-wireless-ap-cfg:ap-tag": {"ap-mac": after["wired"], **tags}
        }
        return [_wifi_step("PUT", path, row)]
    if "location" in changed:
        steps.append(_wifi_call("set-ap-location", name, location=after["location"]))
    if "enabled" in changed:
        mode = "enabled" if after["enabled"] else "disabled"
        steps.append(_wifi_call("set-ap-admin-state", name, mode="admin-state-" + mode))
    for old, new in zip(before["radios"], after["radios"], strict=True):
        slot, (number, word, _) = new["slot"], WIFI_BANDS[new["band"]]
        at = {"slot-id": slot, "band": number}
        if new["enabled"] != old["enabled"]:
            mode = "enabled" if new["enabled"] else "disabled"
            steps.append(
                _wifi_call(
                    "set-ap-slot-admin-state", name, mode="admin-state-" + mode, **at
                )
            )
        if new["channel"] != old["channel"]:
            named = {"slot-id": slot, "band": word}
            if new["channel"] == "auto":
                steps.append(_wifi_call("set-ap-slot-phy-ht-customize", name, **named))
            elif new["band"] == "6":
                steps.append(
                    _wifi_call(
                        "set-rad-slot-phy-ht-chan", name, chan=new["channel"], **at
                    )
                )
            else:
                steps.append(
                    _wifi_call(
                        "set-ap-slot-phy-ht-chan", name, chan=new["channel"], **named
                    )
                )
        if new["power"] != old["power"]:
            if new["power"] == "auto":
                steps.append(
                    _wifi_call(
                        "set-ap-slot-tx-power-customize", name, mode="config-auto", **at
                    )
                )
            else:
                level = {"tx-power-level": new["power"]}
                steps.append(
                    _wifi_call("set-ap-slot-tx-power-level", name, **level, **at)
                )
    if "name" in changed:
        # Last: every call before it names the access point.
        steps.append(_wifi_call("set-ap-name", name, name=after["name"]))
    return steps


def wifi_steps(topic, before, after, key=""):
    """The requests of a change, in order: what the review shows and what is sent."""
    if topic == "aps":
        return _wifi_ap_steps(before, after)
    name = wifi_key(topic, before or after)
    path = _wifi_entry(topic, name)
    if not after:
        return [_wifi_step("DELETE", path)]
    body = _wifi_body(topic, before, after, key)
    if not before:
        return [_wifi_step("PUT", path, _wifi_row(topic, name, body))]
    steps = []
    if topic == "policy_tags":
        kept = {x["wlan"] for x in after["maps"]}
        steps += [
            _wifi_step(
                "DELETE",
                f"{path}/wlan-policies/wlan-policy={quote(x['wlan'], safe='')}",
            )
            for x in before["maps"]
            if x["wlan"] not in kept
        ]
    if not body:
        return steps
    if topic in ("wlans", "policies") and before["enabled"]:
        state = lambda on: _wifi_row(
            topic,
            name,
            {"apf-vap-id-data": {"wlan-status": on}}
            if topic == "wlans"
            else {"status": on},
        )
        quiet = _wifi_fields(topic, before, after) <= {"description", "enabled"}
        if not quiet or key:
            # Off while it changes: the controller takes some settings only then, and
            # clients sign in again to the new ones.
            vap = body.pop("apf-vap-id-data", {})
            vap.pop("wlan-status", None)
            body.pop("status", None)
            if vap:
                body["apf-vap-id-data"] = vap
            steps.append(_wifi_step("PATCH", path, state(False)))
            steps.append(_wifi_step("PATCH", path, _wifi_row(topic, name, body)))
            if after["enabled"]:
                steps.append(_wifi_step("PATCH", path, state(True)))
            return steps
    return [*steps, _wifi_step("PATCH", path, _wifi_row(topic, name, body))]


def wifi_restart(name):
    return [_wifi_call("ap-reset", name, module=_WIFI_CMD)]


class _WifiCatalyst:
    LIMIT = 16 * 1024 * 1024
    POINTS = (
        "wtp-mac;name;device-detail/static-info(board-data/wtp-enet-mac;ap-models/model);"
        "ap-location/location;ap-state/ap-admin-state;tag-info"
    )
    RADIOS = (
        "wtp-mac;radio-slot-id;radio-type;admin-state;current-active-band;"
        "phy-ht-cfg/cfg-data;radio-band-info(phy-tx-pwr-cfg/cfg-data;"
        "phy-tx-pwr-lvl-cfg/cfg-data)"
    )

    def __init__(self, client):
        self.client = client
        self.sent = False

    async def rows(self, path, fields=""):
        """A list, or the one entry a key names. Nothing there is an empty list."""
        label = path.split(":")[0] + ":" + path.split("/")[-1].split("=")[0]
        url = "/restconf/data/" + path + (f"?fields={fields}" if fields else "")
        async with self.client.stream(
            "GET", url, headers=YANG_JSON, timeout=30
        ) as reply:
            if reply.status_code in (204, 404):
                return []
            if fields and reply.status_code in (400, 501):
                found = None
            else:
                reply.raise_for_status()
                data = bytearray()
                async for chunk in reply.aiter_bytes(65536):
                    data.extend(chunk)
                    if len(data) > self.LIMIT:
                        raise PortProblem("unreadable")
                found = json.loads(data)[label]
        if found is None:
            # Without the filter the reply is only longer.
            return await self.rows(path)
        found = found if isinstance(found, list) else [found]
        return [x for x in found if isinstance(x, dict)]

    async def load(self):
        state: dict = {}
        for topic, (path, _) in WIFI_LISTS.items():
            read = _WIFI_READ[topic]
            state[topic] = [x for x in map(read, await self.rows(path)) if x["name"]]
        names = lambda rows, leaf: sorted(
            {n for x in rows if (n := _wifi_text(x.get(leaf), 32))}
        )
        site = await self.rows(_WIFI_SITE + "ap-cfg-profiles/ap-cfg-profile")
        state["joins"] = names(site, "profile-name")
        state["aps"] = await self.points()
        return state

    async def points(self):
        try:
            points = await self.rows(_WIFI_OPER + "capwap-data", self.POINTS)
            radios = await self.rows(_WIFI_OPER + "radio-oper-data", self.RADIOS)
            tags = await self.tags()
        except (httpx.TransportError, PortProblem, KeyError, ValueError):
            return None  # The configuration is still worth showing.
        held: dict[str, list] = {}
        for r in radios:
            held.setdefault(str(r.get("wtp-mac")).lower(), []).append(r)
        found = [self.point(p, tags, held) for p in points]
        return [x for x in found if x["id"] and x["name"]]

    async def tags(self):
        rows = await self.rows(_WIFI_AP)
        return {wireless.mac(x.get("ap-mac")): x for x in rows}

    @staticmethod
    def point(row, tags, held):
        board = _child(row, "device-detail", "static-info", "board-data")
        own = tags.get(wireless.mac(board.get("wtp-enet-mac")))
        return _wifi_ap(row, own, held.get(str(row.get("wtp-mac")).lower(), []))

    async def item(self, topic, like):
        """(the item as it is now or {}, its raw entry). like names it."""
        key = wifi_key(topic, like)
        if topic != "aps":
            found = await self.rows(_wifi_entry(topic, key).removeprefix("data/"))
            return (_WIFI_READ[topic](found[0]), found[0]) if found else ({}, None)
        path = "capwap-data=" + quote(key, safe="")
        found = await self.rows(_WIFI_OPER + path)
        mac = quote(like["wired"], safe="")
        entry = await self.rows(f"{_WIFI_AP}={mac}") if like["wired"] else []
        tags = entry[0] if entry else None
        if not found:
            return {}, tags
        radios = []
        for slot in range(4):
            place = f"radio-oper-data={quote(key, safe='')},{slot}"
            radios += await self.rows(_WIFI_OPER + place)
        return _wifi_ap(found[0], tags, radios), tags

    async def free(self, topic, before, after):
        """Whether nothing came to use an item since it was reviewed for removal, and
        no other network took the number of a new one."""
        if topic == "wlans" and not before:
            rows = await self.rows(WIFI_LISTS["wlans"][0])
            return all(_wifi_wlan(x)["id"] != after["id"] for x in rows)
        if after or topic == "aps":
            return True
        name = before["name"]
        if topic in ("wlans", "policies"):
            rows = await self.rows(WIFI_LISTS["policy_tags"][0])
            side = "wlan" if topic == "wlans" else "policy"
            return all(
                m[side] != name for x in rows for m in _wifi_policy_tag(x)["maps"]
            )
        if topic == "rf_profiles":
            rows = await self.rows(WIFI_LISTS["rf_tags"][0])
            return all(name not in _wifi_rf_tag(x).values() for x in rows)
        leaf = topic.removesuffix("s").replace("_", "-")
        return all(x.get(leaf) != name for x in (await self.tags()).values())

    async def alone(self, point):
        """Whether the name an access point is addressed by is only its own."""
        rows = await self.rows(_WIFI_OPER + "capwap-data", "wtp-mac;name")
        return [
            wireless.mac(x.get("wtp-mac"))
            for x in rows
            if x.get("name") == point["name"]
        ] == [point["id"]]

    async def send(self, step):
        self.sent = True
        reply = await self.client.request(
            step["method"],
            step["path"],
            headers=YANG_JSON,
            json=step["body"],
            timeout=30,
        )
        _http_port_problem(reply)

    async def restore(self, topic, before, after, now_, raw):
        """Put an item back: its entry exactly as it was read, or without it none."""
        if topic == "aps":
            if raw is None and before["pinned"] != after["pinned"]:
                path = f"data/{_WIFI_AP}={quote(after['wired'], safe='')}"
                return await self.send(_wifi_step("DELETE", path))
            for step in _wifi_ap_steps(now_ or after, before):
                await self.send(step)
            return None
        path = _wifi_entry(topic, wifi_key(topic, before or after))
        if raw is None:
            return await self.send(_wifi_step("DELETE", path)) if now_ else None
        return await self.send(
            _wifi_step("PUT", path, _wifi_row(topic, wifi_key(topic, before), raw))
        )


def _wifi_wanted(topic, before, after, key):
    """The item as it reads once the change is in."""
    out = dict(after)
    if key:
        out["has_key"] = True
    if topic == "wlans" and after and before.get("security") != after["security"]:
        out["extra"] = []
        out["h2e"] = bool(before.get("h2e")) and after["security"] in ("sae", "psk23")
    return out


async def _wifi_apply(at, topic, before, after, key):
    """One reviewed change. Returns an outcome code."""

    def same(a, b):
        return wifi_settled(topic, a) == wifi_settled(topic, b)

    now_, raw = await at.item(topic, before or after)
    if not same(now_, before) or not await at.free(topic, before, after):
        return "changed"
    steps = wifi_steps(topic, before, after, key)
    if not steps:
        return "unchanged"
    # After new tags the access point is away. Its entry in the configuration counts.
    tagged = topic == "aps" and _wifi_fields(topic, before, after) & {
        *_WIFI_TAGS,
        "pinned",
    }
    if topic == "aps" and not tagged and not await at.alone(before):
        return "changed"

    async def look():
        found, entry = await at.item(topic, before or after)
        if tagged and not found:
            tags = entry or {}
            found = {**after, **{t: tags.get(t.replace("_", "-")) for t in _WIFI_TAGS}}
        return found

    wanted = _wifi_wanted(topic, before, after, key)
    sent, problem = 0, ""
    for step in steps:
        try:
            await at.send(step)
        except PortProblem as exc:
            problem = exc.code
            break
        except httpx.HTTPError:
            problem, sent = "unconfirmed", sent + 1
            break
        sent += 1
    if problem and not sent:
        return problem
    for wait in PORT_RETRY:
        # What an access point says about itself follows a few seconds later.
        await asyncio.sleep(wait)
        try:
            now_ = await look()
        except (httpx.TransportError, httpx.HTTPStatusError):
            now_ = None
            continue
        if problem or same(now_, wanted):
            break
    if now_ is None:
        return "unconfirmed"
    if not problem and same(now_, wanted):
        return "applied"
    with contextlib.suppress(PortProblem):
        await at.restore(topic, before, after, now_, raw)
    for wait in PORT_RETRY[:3]:
        await asyncio.sleep(wait)
        now_ = await look()
        if same(now_, before):
            return "rejected" if problem and problem != "unconfirmed" else "reverted"
    return "partial"


async def wifi_job(platform, address, account, job, transport=None):
    """Read the Wi-Fi of a controller, or change one item of it.

    job: {"op": "read"|"apply"|"restart", "topic", "before", "after", "key"}. Returns the
    shape of port_job with everything read under "settings", and never raises."""
    op, topic = job.get("op"), job.get("topic")
    before, after = job.get("before") or {}, job.get("after") or {}
    key = str(job.get("key") or "")

    def result(code, state=None):
        return {"code": code, "config": None, "settings": state}

    if platform not in WIFI_PLATFORMS or op not in ("read", "apply", "restart"):
        return result("unsupported")
    if not permitted(address):
        return result("outside")
    if op == "apply" and not wifi_valid(topic, before, after, key):
        return result("unsupported")
    username, password = account
    at = None
    try:
        async with (
            asyncio.timeout(WIFI_TIMEOUT),
            HttpsMonitor(transport).client(address, username, password) as client,
        ):
            at = _WifiCatalyst(client)
            if op == "read":
                return result("read", await at.load())
            if op == "restart":
                now_, _ = await at.item("aps", before)
                if now_.get("name") != before["name"] or not await at.alone(before):
                    return result("changed")
                for step in wifi_restart(before["name"]):
                    await at.send(step)
                return result("applied")
            code = await _wifi_apply(at, topic, before, after, key)
            state = None
            with contextlib.suppress(Exception):
                state = await at.load()
            points = (state or {}).get("aps")
            if (
                topic == "aps"
                and code == "applied"
                and points is not None
                and after["id"] not in [x["id"] for x in points]
            ):
                points.append(after)  # On its way back with its new tags.
            return result(code, state)
    except PortProblem as exc:
        return result(exc.code)
    except Exception as exc:  # noqa: BLE001 - outcome codes only, no device replies
        return result("unconfirmed" if at and at.sent else _port_failure(exc))


# ---------------------------------------------------------------- Safe undo
# A change to a port can cut the path Stratum itself uses. Nobody can undo it from here
# then, so the switch is given the undo first and runs it by itself unless Stratum calls
# it off. Stratum calls it off only after reading the port over a new connection and, at
# a connector site, after the connector has reached the server again.
#
# Vendor references (checked 2026-12-23):
# - IOS and IOS XE: an Embedded Event Manager applet with "event timer countdown" and
#   "authorization bypass" (15.0(1)M). Over RESTCONF it is Cisco-IOS-XE-eem in YangModels
#   vendor/cisco/xe 1691 to 2621: timer-choice and cli-choice from 17.6, time-set from
#   17.14, action-config from 17.15. It holds only this port's old settings, so nobody
#   else's work is undone.
# - NX-OS: a one-time job of "feature scheduler". Its two-stage "commit confirmed" is not
#   available through NX-API, and "configure replace" needs a complete configuration.
# - EOS: the commit timer of the configuration session.
# - AOS-CX: "checkpoint auto", REST configs/autocheckpoint POST {minutes} and PUT to
#   confirm. It puts the whole configuration back.
# - Cisco Business and FortiSwitch have nothing like it, and the site connector has no
#   password to put the old settings back with. The page says so before the change.


async def _port_guarded(
    platform, connect, job, before, after, alive, valid=None, whole=None
):
    """Apply a change that can cut Stratum off. connect() opens the switch; alive(since),
    at a connector site, tells whether the server was reached after that moment.

    job["undo"]: "must" sends nothing unless the switch holds the undo, "try" goes on
    without one, "skip" does not ask for one. "must" and "skip" are for links, which are
    checked again after a few seconds. valid checks the values instead of port_valid.
    whole: the switch takes all of a change or nothing."""
    valid = valid or port_valid
    if whole is None:
        whole = platform in PORT_WHOLE
    armed = sent = False
    config = problem = None
    port = None
    careful = job["undo"] != "try"

    def result(code, config=None):
        return {"code": code, "config": config, "undo": "armed" if armed else "none"}

    try:
        async with asyncio.timeout(UNDO_TIMEOUT):
            try:
                async with connect() as port:
                    config = await port.read()
                    if config != before:
                        return result("changed", config)
                    if not valid(platform, before, after):
                        return result("unsupported", config)
                    if job["undo"] != "skip":
                        code = "no_undo"
                        try:
                            await port.arm(before, after)
                            armed = True
                        except PortProblem as exc:
                            code = exc.code
                        except (
                            httpx.HTTPStatusError,
                            ValueError,
                            KeyError,
                            TypeError,
                            AttributeError,
                        ):
                            pass  # An answer Stratum does not understand.
                        if not armed:
                            with contextlib.suppress(Exception):
                                await port.disarm()
                            if code == "refused":
                                return result("refused", config)
                            if job["undo"] == "must":
                                return result("no_undo", config)
                    sent = True
                    try:
                        await port.apply(before, after)
                    except PortProblem as exc:
                        problem = exc.code
                        if whole:
                            # The switch checks the whole change before taking any of it.
                            await port.disarm()
                            return result(problem, config)
            except Exception:  # The change itself can cut the reply.
                if not sent:
                    raise
            since = time.monotonic()
            for wait in (UNDO_SETTLE if careful else PORT_RETRY[0], *PORT_RETRY[1:]):
                await asyncio.sleep(wait)
                if careful:
                    since = time.monotonic()
                try:
                    async with connect() as again:
                        again.follow(port)
                        config = await again.read()
                        good = not problem and config == after
                        if good and (alive is None or await alive(since)):
                            await again.confirm()
                            await again.disarm()
                            return result("applied", config)
                        if good:
                            problem = "undone"
                        if config != before or not again.untouched():
                            with contextlib.suppress(PortProblem):
                                await again.restore(before, config)
                            config = await again.read()
                            if config != before or not again.untouched():
                                # A switch that holds the undo gets the last word.
                                return result("undoing" if armed else "partial", config)
                            problem = problem or "reverted"
                        await again.disarm()
                        return result(problem or "rejected", config)
                except Exception:  # noqa: BLE001 - the next attempt may get through
                    config = None
            return result("undoing" if armed else "unconfirmed")
    except Exception as exc:  # noqa: BLE001 - outcome codes only, no device replies
        if sent:
            return result("undoing" if armed else "unconfirmed")
        return result(_port_failure(exc))


# ---------------------------------------------------------------- missing VLANs of a switch
# Creates the VLANs a replaced switch had (replacement.py). VLANs are only added: the
# switch is read first, and a VLAN it already has keeps its name and settings.
#
# Vendor references (checked 2026-12-23):
# - IOS XE: RESTCONF PATCH of native/vlan/vlan-list {id, name}, and the VLANs in use from
#   Cisco-IOS-XE-vlan-oper (YangModels vendor/cisco/xe 1691, 17121 and 1791).
# - IOS, NX-OS and EOS: "vlan <id>", "name <text>" and "show vlan brief" ("show vlan" on
#   EOS). Cisco Business: "vlan database", and the name under "interface vlan <id>".
# - AOS-CX: REST v10.08 POST system/vlans {id, name} (as pyaoscx).
VLAN_SETS = ("iosxe", "ios", "nxos", "eos", "aoscx", "cbs")
VLAN_SET_MAX = 64  # In one job, to stay inside PORT_TIMEOUT.
VLAN_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,31}")
VLAN_SHOWN = re.compile(r"(?m)^\s{0,8}(\d{1,4})\*?(?=\s)")


def vlan_set_valid(vlans):
    return (
        isinstance(vlans, list)
        and 0 < len(vlans) <= VLAN_SET_MAX
        and all(
            isinstance(v, dict)
            and set(v) == {"id", "name"}
            and type(v["id"]) is int
            # 1 always exists, and Cisco keeps 1002 to 1005 for itself.
            and 1 < v["id"] <= 4094
            and v["id"] not in range(1002, 1006)
            and (
                v["name"] == ""
                or isinstance(v["name"], str)
                and VLAN_LABEL.fullmatch(v["name"])
            )
            for v in vlans
        )
    )


def vlan_set_lines(platform, vlans):
    """The lines that create VLANs, as an administrator would type them."""
    if platform == "cbs":
        out = ["vlan database", f"vlan {vlan_text({v['id'] for v in vlans})}", "exit"]
        for v in vlans:
            if v["name"]:
                out += [f"interface vlan {v['id']}", f" name {v['name']}", "exit"]
        return out
    out = []
    for v in vlans:
        out.append(f"vlan {v['id']}")
        if v["name"]:
            out.append(f" name {v['name']}")
        out.append("exit")
    return out


class _VlansCli:
    def __init__(self, platform, shell):
        self.platform, self.shell = platform, shell

    async def read(self):
        if self.platform == "cbs":
            if not self.shell.shell.privileged:
                raise PortProblem("refused")
            text = await self.shell.shell.show("show vlan", 15)
        else:
            text = await self.shell.show(
                "show vlan" if self.platform == "eos" else "show vlan brief"
            )
        found = {int(n) for n in VLAN_SHOWN.findall(text)}
        # Every switch has VLAN 1: without it this was not the VLAN table.
        if 1 not in found:
            raise PortProblem("unreadable")
        return found

    async def add(self, vlans):
        lines = vlan_set_lines(self.platform, vlans)
        if self.platform == "eos":
            await self.shell.hold(lines)
        else:
            await self.shell.send(lines)

    async def confirm(self):
        await self.shell.confirm()


class _VlansCatalyst:
    NATIVE = "/restconf/data/Cisco-IOS-XE-native:native"

    def __init__(self, client):
        self.client = client

    async def read(self):
        found = {1}
        answered = False
        for path in (
            self.NATIVE + "/vlan",
            "/restconf/data/Cisco-IOS-XE-vlan-oper:vlans",
        ):
            r = await self.client.get(path, headers=YANG_JSON, timeout=15)
            if r.status_code in (401, 403):
                raise PortProblem("refused")
            if r.status_code in (204, 404):
                continue
            r.raise_for_status()
            answered = True
            body = next(iter(r.json().values()))
            for key in ("Cisco-IOS-XE-vlan:vlan-list", "vlan-list", "vlan"):
                for row in body.get(key) or []:
                    # Older releases keep a range in one entry.
                    found |= vlan_members(row["id"])
        if not answered:
            raise PortProblem("unreadable")
        return found

    async def add(self, vlans):
        rows = [
            {"id": v["id"], **({"name": v["name"]} if v["name"] else {})} for v in vlans
        ]
        # PATCH on the parent: a new switch may have no VLAN container yet.
        _http_port_problem(
            await self.client.patch(
                self.NATIVE,
                headers=YANG_JSON,
                json={
                    "Cisco-IOS-XE-native:native": {
                        "vlan": {"Cisco-IOS-XE-vlan:vlan-list": rows}
                    }
                },
                timeout=30,
            )
        )

    async def confirm(self):
        """The change is already in the running configuration."""


class _VlansAruba:
    PATH = ArubaCX.API + "/system/vlans"

    def __init__(self, client):
        self.client = client

    async def read(self):
        r = await self.client.get(self.PATH, timeout=15)
        r.raise_for_status()
        return set(_PortAruba._ids(r.json()))

    async def add(self, vlans):
        for v in vlans:
            _http_port_problem(
                await self.client.post(
                    self.PATH,
                    json={"id": v["id"], "name": v["name"] or f"VLAN{v['id']}"},
                    timeout=15,
                )
            )

    async def confirm(self):
        """The change is already in the running configuration."""


@contextlib.asynccontextmanager
async def _vlans_adapter(platform, address, account, transport):
    if platform in ("ios", "nxos", "eos", "cbs"):
        async with _port_adapter(
            platform, address, account, "", None, transport
        ) as shell:
            yield _VlansCli(platform, shell)
        return
    driver = ArubaCX(transport) if platform == "aoscx" else HttpsMonitor(transport)
    async with driver.client(address, *account) as client:
        yield _VlansAruba(client) if platform == "aoscx" else _VlansCatalyst(client)


async def vlans_job(platform, address, account, job, transport=None):
    """Create the VLANs of job["vlans"] that the switch does not have. Returns the
    shape of port_job and never raises."""

    def result(code):
        return {"code": code, "config": None}

    vlans = job.get("vlans")
    if platform not in VLAN_SETS or not vlan_set_valid(vlans):
        return result("unsupported")
    if not permitted(address):
        return result("outside")
    wanted = {v["id"] for v in vlans}
    sent = False
    try:
        async with (
            asyncio.timeout(PORT_TIMEOUT),
            _vlans_adapter(platform, address, account, transport) as switch,
        ):
            before = await switch.read()
            missing = [v for v in vlans if v["id"] not in before]
            if not missing:
                return result("unchanged")
            sent, problem = True, None
            try:
                await switch.add(missing)
            except PortProblem as exc:
                problem = exc.code
            for wait in PORT_RETRY:
                found = await switch.read()
                if problem or wanted <= found:
                    break
                await asyncio.sleep(wait)
            if wanted <= found:
                await switch.confirm()
                return result("applied")
            return result("partial" if found - before else problem or "rejected")
    except Exception as exc:  # noqa: BLE001 - outcome codes only, no device replies
        return result("unconfirmed" if sent else _port_failure(exc))


# ---------------------------------------------------------------- VRFs of a switch
# Lists the VRFs of a switch and adds one an administrator reviewed (vrfs.py). A new VRF
# has no interfaces, so adding it moves no traffic. An existing VRF is never changed: the
# name is looked up first, and only a VRF this job created is taken away again when the
# switch did not take all of it.
#
# Vendor references (checked 2026-12-23):
# - IOS XE: RESTCONF native/vrf/definition=<name> {name, description, rd, address-family
#   {ipv4, ipv6}} and native/ip/vrf (the older "ip vrf"), Cisco-IOS-XE-native and -ip in
#   YangModels vendor/cisco/xe 1691, 17121 and 2621. Interfaces from Cisco-IOS-XE-vrf-oper,
#   which 16.9 does not have.
# - IOS and NX-OS: "show running-config | section ^vrf ..." as cisco.ios and cisco.nxos
#   (ios_vrf_global, nxos_vrf_global) read it; "vrf definition" and "vrf context".
# - EOS: "vrf instance", "ip routing vrf" and "ipv6 unicast-routing vrf" (as netlab's
#   eos.vrf.j2). The route distinguisher belongs to router bgp there and is left alone.
# - AOS-CX: REST v10.08 system/vrfs, POST {name, rd} (as pyaoscx).
# - Junos, OS10 and SONiC: lines for an administrator to paste. "config vrf add" of
#   sonic-utilities takes names that begin with Vrf, up to 15 characters.
VRF_FIELDS: dict[str, tuple[str, ...]] = {
    "iosxe": ("description", "rd", "ipv4", "ipv6"),
    "ios": ("description", "rd", "ipv4", "ipv6"),
    "nxos": ("description", "rd"),
    "eos": ("description", "ipv4", "ipv6"),
    "aoscx": ("rd",),
    "junos": ("description",),
    "os10": (),
    "sonic": (),
}
# Added by Stratum. The others get lines to paste.
VRF_PLATFORMS = ("iosxe", "ios", "nxos", "eos", "aoscx")
VRF_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,31}")
# Built in on one platform or another, or a keyword where a VRF name is expected.
VRF_RESERVED = ("default", "management", "mgmt", "mgmt-vrf", "mgmtvrf", "global", "all")
VRF_TEXT = 63
VRF_SHOW = {
    "ios": (
        "show running-config | section ^vrf definition |^ip vrf ",
        "show running-config | include ^interface |vrf forwarding ",
    ),
    "nxos": ("show running-config | section ^vrf", "show vrf interface"),
    "eos": ("show running-config section vrf",),
}
VRF_HEAD = {
    "ios": re.compile(r"(?:vrf definition|(ip) vrf) (\S+)"),
    "nxos": re.compile(r"(vrf) context (\S+)"),
    "eos": re.compile(r"(vrf) instance (\S+)"),
}


def rd_valid(platform, rd):
    """65000:10, 4200000000:10 or 192.0.2.1:10. NX-OS also takes auto."""
    if rd == "auto":
        return platform == "nxos"
    found = re.fullmatch(r"(\d{1,10}|\d{1,3}(?:\.\d{1,3}){3}):(\d{1,10})", str(rd))
    if not found:
        return False
    number = int(found[2])
    if "." in found[1]:
        with contextlib.suppress(ValueError):
            return bool(ipaddress.ip_address(found[1])) and number <= 65535
        return False
    asn = int(found[1])
    return 0 < asn <= 4294967295 and number <= (65535 if asn > 65535 else 4294967295)


def vrf_valid(platform, vrf):
    """True when every value is one Stratum sends to this platform."""
    fields = VRF_FIELDS.get(platform)
    if (
        fields is None
        or not isinstance(vrf, dict)
        or set(vrf) != {"name", "description", "rd", "ipv4", "ipv6"}
    ):
        return False
    name, about, rd = vrf["name"], vrf["description"], vrf["rd"]
    if (
        not isinstance(name, str)
        or not VRF_NAME.fullmatch(name)
        or name.lower() in VRF_RESERVED
        or platform == "sonic"
        and not (name.startswith("Vrf") and 3 < len(name) <= 15)
    ):
        return False
    if (
        not isinstance(about, str)
        or len(about) > VRF_TEXT
        or about != about.strip()
        or not PORT_TEXT.fullmatch(about)
        or about
        and "description" not in fields
    ):
        return False
    if rd != "" and ("rd" not in fields or not rd_valid(platform, rd)):
        return False
    families = (vrf["ipv4"], vrf["ipv6"])
    if "ipv4" in fields:
        return all(type(x) is bool for x in families) and any(families)
    return families == (None, None)


def vrf_lines(platform, vrf):
    """The configuration that adds a VRF, as an administrator would type it."""
    name, about, rd = vrf["name"], vrf["description"], vrf["rd"]
    inside = [f" description {about}"] if about else []
    if rd:
        inside.append(f" rd {rd}")
    if platform in ("iosxe", "ios"):
        for family in ("ipv4", "ipv6"):
            if vrf[family]:
                inside += [f" address-family {family}", " exit-address-family"]
        return [f"vrf definition {name}", *inside]
    if platform == "nxos":
        return [f"vrf context {name}", *inside]
    if platform == "eos":
        out = [f"vrf instance {name}", *inside, "exit"]
        if vrf["ipv4"]:
            out.append(f"ip routing vrf {name}")
        if vrf["ipv6"]:
            out.append(f"ipv6 unicast-routing vrf {name}")
        return out
    if platform == "aoscx":
        return [f"vrf {name}", *inside]
    if platform == "os10":
        return [f"ip vrf {name}"]
    if platform == "junos":
        # A virtual router keeps a table of its own and needs no route distinguisher.
        out = [f"set routing-instances {name} instance-type virtual-router"]
        if about:
            out.append(f'set routing-instances {name} description "{about}"')
        return [*out, "commit"]
    return [f"sudo config vrf add {name}", "sudo config save -y"]


def vrf_row(platform, name):
    families = False if "ipv4" in VRF_FIELDS[platform] else None
    return {
        "name": name,
        "description": "",
        "rd": "",
        "ipv4": families,
        "ipv6": families,
        "interfaces": None,
    }


def vrf_parse(platform, text, members=None):
    """The VRFs in a configuration. members is the second reply of IOS and NX-OS."""
    head = VRF_HEAD[platform]
    rows: dict[str, dict] = {}
    routed = set()
    row = None
    for raw in str(text).replace("\r", "").splitlines():
        line = raw.strip()
        if not raw[:1].isspace():
            found = head.fullmatch(line)
            row = None
            if found:
                row = rows.setdefault(found[2], vrf_row(platform, found[2]))
                if found[1] == "ip":
                    # The older form is for IPv4 only and names no address family.
                    row["ipv4"] = True
            found = re.fullmatch(r"(ip routing|ipv6 unicast-routing) vrf (\S+)", line)
            if found and platform == "eos":
                routed.add((found[2], "ipv4" if found[1] == "ip routing" else "ipv6"))
        elif row and line.startswith("description "):
            row["description"] = line[12:].strip()[:240]
        elif row and re.fullmatch(r"rd \S{1,40}", line):
            row["rd"] = line[3:]
        elif (
            row
            and platform == "ios"
            and line in ("address-family ipv4", "address-family ipv6")
        ):
            row[line[-4:]] = True
    for name, family in routed:
        if name in rows:
            rows[name][family] = True
    source = text if platform == "eos" else members
    if source is not None:
        for name, ports in _vrf_members(platform, source).items():
            if name in rows:
                rows[name]["interfaces"] = ports
        for item in rows.values():
            item["interfaces"] = item["interfaces"] or []
    return list(rows.values())


def _vrf_members(platform, text):
    found: dict[str, list[str]] = {}
    port = ""
    for raw in str(text).replace("\r", "").splitlines():
        line = raw.strip()
        if platform == "nxos":
            # Interface  VRF-Name  VRF-ID  Site-of-Origin
            row = re.match(r"(\S+)\s+(\S+)\s+\d+(?:\s|$)", line)
            if row:
                found.setdefault(row[2], []).append(row[1])
            continue
        if not raw[:1].isspace():
            name = re.fullmatch(r"interface (\S.*)", line)
            port = name[1].replace(" ", "") if name else ""
            continue
        row = re.fullmatch(r"(?:(?:ip )?vrf forwarding|vrf) (\S+)", line)
        if row and port:
            found.setdefault(row[1], []).append(port)
    return found


class _VrfCli:
    """VRFs over the command line of IOS, NX-OS and EOS."""

    def __init__(self, platform, shell):
        self.platform, self.shell = platform, shell

    async def read(self):
        replies = [await self.shell.show(line) for line in VRF_SHOW[self.platform]]
        if any(PORT_REFUSED.search(text) for text in replies):
            raise PortProblem("unreadable")
        return vrf_parse(self.platform, *replies)

    async def apply(self, vrf):
        lines = vrf_lines(self.platform, vrf)
        if self.platform == "eos":
            await self.shell.hold(lines)
        else:
            await self.shell.send(lines)

    async def remove(self, name):
        if self.platform == "eos":
            # Still held open by the commit timer.
            await self.shell.restore(None, None)
        else:
            word = "context" if self.platform == "nxos" else "definition"
            await self.shell.send([f"no vrf {word} {name}"])

    async def confirm(self):
        await self.shell.confirm()


class _VrfCatalyst:
    BASE = "/restconf/data/Cisco-IOS-XE-native:native/"
    MEMBERS = "/restconf/data/Cisco-IOS-XE-vrf-oper:vrf-oper-data"

    def __init__(self, client):
        self.client = client

    async def _get(self, path):
        r = await self.client.get(path, headers=YANG_JSON, timeout=15)
        if r.status_code in (204, 404):
            return None  # Nothing configured there.
        r.raise_for_status()
        return next(iter(r.json().values()))

    async def read(self):
        rows = {}
        found = await self._get(self.BASE + "vrf") or {}
        for item in found.get("definition", []):
            row = rows[item["name"]] = vrf_row("iosxe", str(item["name"]))
            row["description"] = str(item.get("description") or "")[:240]
            row["rd"] = str(item.get("rd") or "")[:40]
            for family in ("ipv4", "ipv6"):
                row[family] = family in _child(item, "address-family")
        older = await self._get(self.BASE + "ip/vrf")
        for item in older if isinstance(older, list) else [older] if older else []:
            row = rows.setdefault(item["name"], vrf_row("iosxe", str(item["name"])))
            row["ipv4"] = True
            row["rd"] = row["rd"] or str(item.get("rd") or "")[:40]
        # Which interfaces use them is shown when the release reports it.
        with contextlib.suppress(httpx.HTTPStatusError, ValueError, StopIteration):
            found = await self._get(self.MEMBERS) or {}
            for item in found.get("vrf-entry", []):
                row = rows.get(item.get("vrf-name"))
                if row:
                    row["interfaces"] = [str(x) for x in item.get("interface") or []]
        return list(rows.values())

    def _path(self, name):
        return f"{self.BASE}vrf/definition={quote(name, safe='')}"

    async def apply(self, vrf):
        entry = {"name": vrf["name"]}
        for field in ("description", "rd"):
            if vrf[field]:
                entry[field] = vrf[field]
        entry["address-family"] = {f: {} for f in ("ipv4", "ipv6") if vrf[f]}
        _http_port_problem(
            await self.client.put(
                self._path(vrf["name"]),
                headers=YANG_JSON,
                json={"Cisco-IOS-XE-native:definition": entry},
                timeout=30,
            )
        )

    async def remove(self, name):
        _http_port_problem(
            await self.client.delete(self._path(name), headers=YANG_JSON, timeout=30)
        )

    async def confirm(self):
        """The change is already in the running configuration."""


class _VrfAruba:
    PATH = ArubaCX.API + "/system/vrfs"

    def __init__(self, client):
        self.client = client

    async def read(self):
        r = await self.client.get(
            self.PATH, params={"selector": "writable", "depth": "2"}, timeout=15
        )
        r.raise_for_status()
        rows = {}
        for name, item in r.json().items():
            row = rows[name] = vrf_row("aoscx", name)
            row["rd"] = str(item.get("rd") or "")[:40]
        r = await self.client.get(
            ArubaCX.API + "/system/interfaces",
            params={"attributes": "name,vrf", "depth": "2"},
            timeout=15,
        )
        if r.status_code == 200:
            for row in rows.values():
                row["interfaces"] = []
            for port, item in r.json().items():
                row = rows.get(aruba_ref(item.get("vrf")))
                if row:
                    row["interfaces"].append(port)
        return list(rows.values())

    async def apply(self, vrf):
        body = {"name": vrf["name"]}
        if vrf["rd"]:
            body["rd"] = vrf["rd"]
        _http_port_problem(await self.client.post(self.PATH, json=body, timeout=30))

    async def remove(self, name):
        _http_port_problem(
            await self.client.delete(f"{self.PATH}/{quote(name, safe='')}", timeout=30)
        )

    async def confirm(self):
        """The change is already in the running configuration."""


@contextlib.asynccontextmanager
async def _vrf_adapter(platform, address, account, transport):
    if platform in VRF_SHOW:
        async with _port_adapter(
            platform, address, account, "", None, transport
        ) as shell:
            yield _VrfCli(platform, shell)
        return
    driver = ArubaCX(transport) if platform == "aoscx" else HttpsMonitor(transport)
    async with driver.client(address, *account) as client:
        yield _VrfAruba(client) if platform == "aoscx" else _VrfCatalyst(client)


async def vrf_job(platform, address, account, job, transport=None):
    """List a switch's VRFs, or add one.

    job: {"kind": "vrfs"|"vrf", "vrf": {name, description, rd, ipv4, ipv6}}. Returns the
    shape of port_job with "vrfs" beside it, and never raises."""

    def result(code, rows=None):
        rows = (
            sorted(rows, key=lambda r: r["name"].lower()) if rows is not None else None
        )
        return {"code": code, "config": None, "vrfs": rows}

    if platform not in VRF_PLATFORMS:
        return result("unsupported")
    if not permitted(address):
        return result("outside")
    adding, wanted = job.get("kind") == "vrf", job.get("vrf")
    if adding and not vrf_valid(platform, wanted):
        return result("unsupported")
    sent = False
    try:
        async with (
            asyncio.timeout(PORT_TIMEOUT),
            _vrf_adapter(platform, address, account, transport) as switch,
        ):
            rows = await switch.read()
            if not adding:
                return result("read", rows)
            name = wanted["name"]
            if any(r["name"].lower() == name.lower() for r in rows):
                return result("vrf_exists", rows)
            sent, problem = True, None
            try:
                await switch.apply(wanted)
            except PortProblem as exc:
                problem = exc.code
            rows = await switch.read()
            found = next((r for r in rows if r["name"] == name), None)
            if not problem and found and all(found[k] == wanted[k] for k in wanted):
                await switch.confirm()
                return result("applied", rows)
            if problem and not found:
                return result(problem, rows)
            with contextlib.suppress(PortProblem):
                await switch.remove(name)
            for wait in PORT_RETRY:
                rows = await switch.read()
                if not any(r["name"] == name for r in rows):
                    return result(problem or "reverted", rows)
                # IOS removes a VRF in the background.
                await asyncio.sleep(wait)
            return result("partial", rows)
    except Exception as exc:  # noqa: BLE001 - outcome codes only, no device replies
        return result("unconfirmed" if sent else _port_failure(exc))


# ---------------------------------------------------------------- configuring a switch
# VLANs, IP interfaces, static routes, port-channels, spanning tree and access lists of
# one switch, for an administrator who does not know its commands (switch_config.py).
#
# A read turns the running configuration into plain items and drops the text: nothing
# else of it leaves this module. A change names one item as it was and as it should be.
# The item is read again first, changed, and read back over a new connection, with the
# undo the switch holds by itself ("Safe undo" above) for everything that can cut it off.
#
# NX-OS and EOS take the lines over their APIs. IOS, IOS XE and AOS-CX take them over
# SSH, to a switch whose host key was confirmed.
#
# Vendor references (checked 2026-12-24):
# - Static routes: rm_templates/static_routes.py of cisco.ios and cisco.nxos, and
#   eos_static_routes of arista.eos. NX-OS keeps the routes of a VRF in its context.
# - LAGs: cisco.nxos nxos_lag_interfaces ("channel-group N force"), and netlab's
#   lag/eos.j2 and lag/arubacx.j2.
# - AOS-CX: "ip helper-address", "vrf attach" and "ip route" as in netlab's initial and
#   routing arubacx.j2. "no page" and the prompt as in the aoscx Ansible terminal plugin.
# - Spanning tree: "spanning-tree vlan-id N priority" on EOS as in netlab's stp/eos.j2.
SWITCH = "(Switch)"  # port_jobs.port of these jobs. No port has this name.
_LAYER3 = ("vlans", "interfaces", "routes")
SWITCH_TOPICS: dict[str, tuple[str, ...]] = {
    "iosxe": (*_LAYER3, "lags", "stp", "acls", "routing", "mirrors"),
    "ios": (*_LAYER3, "lags", "stp", "acls", "routing", "mirrors"),
    "nxos": (*_LAYER3, "lags", "stp", "acls", "mirrors", "networks", "tenants"),
    "eos": (*_LAYER3, "lags", "stp", "acls", "routing", "mirrors"),
    "aoscx": (*_LAYER3, "lags", "mirrors"),
    "junos": (*_LAYER3, "lags", "stp", "mirrors"),
    "os10": (*_LAYER3, "lags", "stp", "acls"),
    "cbs": (*_LAYER3, "lags", "stp", "routing", "mirrors"),
    "aoss": (*_LAYER3, "routing", "mirrors"),
    "sonic": _LAYER3,
    # Through their FortiGate or UniFi console: nothing but port mirrors here.
    "fortiswitch": ("mirrors",),
    "unifi-device": ("mirrors",),
}
SWITCH_SHOWS = {
    "ios": ("show running-config", "show vlan brief", "show ip access-lists"),
}
STP_MODES = {
    "ios": ("rapid-pvst", "mst", "pvst"),
    "nxos": ("rapid-pvst", "mst"),
    "eos": ("mstp", "rapid-pvst"),
    # OS10 runs Rapid PVST+ unless told otherwise.
    "os10": ("rapid-pvst", "mst", "rstp"),
    # Cisco Business runs RSTP unless told otherwise. Its trees for each VLAN hold
    # 126 VLANs at most and keep VLAN 1 apart: those are shown and left alone.
    "cbs": ("rstp", "mst"),
    # Junos keeps each protocol in a part of its own, with the ports below it: the
    # priority is set in the one the switch runs, and the protocol itself is left alone.
    "junos": ("rstp", "mstp"),
}
STP_WHOLE = (
    "mst",
    "mstp",
    "rstp",
)  # One priority for the switch, not one for each VLAN.
STP_DEFAULT = 32768
LAG_MAX = {
    "ios": 128,
    "nxos": 4096,
    "eos": 2000,
    "aoscx": 256,
    "os10": 128,
    # Cisco Business has its port-channels from the start: eight of them on a 350.
    "cbs": 8,
    # ae0 to ae127.
    "junos": 127,
}
LAG_FIRST = {"junos": 0}
LAG_MEMBERS = 8
RELAYS = 8
ACL_RULES = 60  # Each is a line of the undo that the switch holds.
ACL_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{0,62}")
ROUTE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,49}")
UNDO_LINES = 200
# Port names a switch prints in place of the number.
ACL_PORTS = {
    "ftp-data": 20,
    "ftp": 21,
    "ssh": 22,
    "telnet": 23,
    "smtp": 25,
    "tacacs": 49,
    "domain": 53,
    "bootps": 67,
    "bootpc": 68,
    "tftp": 69,
    "www": 80,
    "http": 80,
    "pop3": 110,
    "sunrpc": 111,
    "ntp": 123,
    "netbios-ns": 137,
    "netbios-dgm": 138,
    "netbios-ss": 139,
    "imap": 143,
    "imap4": 143,
    "snmp": 161,
    "snmptrap": 162,
    "bgp": 179,
    "ldap": 389,
    "https": 443,
    "isakmp": 500,
    "syslog": 514,
    "ldaps": 636,
}
_IFACE_KINDS = (
    ("management", r"mgmt\d*|management\d+(?:/\d+)?|(?:gigabit|fast)ethernet0(?:/0)?"),
    ("vlan", r"vlan ?\d+"),
    ("loopback", r"loopback ?\d+"),
    ("lag", r"(?:port-channel|lag) ?\d+"),
)


def _syntax(platform):
    return "ios" if platform == "iosxe" else platform


def _ip(text):
    return str(ipaddress.IPv4Address(text))


def _net(address, mask):
    return str(ipaddress.IPv4Network(f"{address}/{mask}"))


def switch_kind(platform, name):
    """vlan, loopback, lag, management or port. None for anything else."""
    if platform in SWITCH_GAPS:
        return _other_kind(platform, name)
    for kind, pattern in _IFACE_KINDS:
        if re.fullmatch(pattern, name.lower()):
            return kind
    return "port" if port_name(_syntax(platform), name) == name else None


def switch_name(platform, kind, number):
    """The name of an interface as this platform writes it in its configuration."""
    if platform in SWITCH_GAPS:
        return _OTHER_NAMES[platform][kind].format(number)
    if platform == "aoscx":
        return f"{kind} {number}"
    word = {
        "vlan": "Vlan",
        "loopback": "loopback" if platform == "nxos" else "Loopback",
        "lag": {"nxos": "port-channel", "eos": "Port-Channel"}.get(
            platform, "Port-channel"
        ),
    }[kind]
    return f"{word}{number}"


def _sections(text):
    """The configuration as (head, lines below it)."""
    out: list[tuple[str, list[str]]] = []
    for raw in str(text).replace("\r", "").splitlines():
        if not raw.strip() or raw.strip() == "!":
            continue
        if raw[:1].isspace() and out:
            out[-1][1].append(raw.strip())
        else:
            out.append((raw.strip(), []))
    return out


def _switch_iface(platform, name, kind, lines):
    """An IP interface, with the names of the settings Stratum leaves alone."""
    row = {
        "name": name,
        "kind": kind,
        "enabled": True,
        "description": "",
        "vrf": "",
        "address": "",
        "secondary": [],
        "relays": [],
        "acl_in": "",
        "acl_out": "",
        "other": [],
    }
    member = {"ios": "vrf forwarding", "nxos": "vrf member", "aoscx": "vrf attach"}
    vrf = member.get(platform, r"vrf(?: forwarding)?")
    relay = "ip dhcp relay address" if platform == "nxos" else "ip helper-address"
    other = set()
    for line in lines:
        if line.startswith("description "):
            row["description"] = line[12:].strip()[:240]
        elif found := re.fullmatch(rf"{vrf} (\S+)", line):
            row["vrf"] = "" if found[1] == "default" else found[1]
        elif found := re.fullmatch(r"ip vrf forwarding (\S+)", line):
            row["vrf"] = found[1]
            other.add("ip vrf")  # The older form, which Stratum does not write.
        elif found := re.fullmatch(
            r"ip address (\d[\d.]+)(?: |/)(\d[\d.]*)( secondary)?", line
        ):
            address = str(ipaddress.IPv4Interface(f"{found[1]}/{found[2]}"))
            if found[3]:
                row["secondary"].append(address)
            else:
                row["address"] = address
        elif found := re.fullmatch(rf"{relay} (\d+\.\d+\.\d+\.\d+)", line):
            row["relays"].append(found[1])
        elif platform != "aoscx" and (
            found := re.fullmatch(r"ip access-group (\S+) (in|out)", line)
        ):
            row["acl_" + found[2]] = found[1]
        elif not re.match(
            r"no |shutdown$|exit$|routing$|switchport$|(channel-group|lag|speed|duplex"
            r"|mtu|negotiation|load-interval|logging|snmp|switchport|spanning-tree|cdp|lldp) ?",
            line,
        ):
            # The words that name a setting. Its value can be a secret.
            other.add(" ".join(line.split()[:2])[:40])
    # New interfaces of these start shut, and say when they are not.
    shut = (platform == "nxos" and kind in ("vlan", "port")) or (
        platform == "aoscx" and kind == "port"
    )
    row["enabled"] = "no shutdown" in lines if shut else "shutdown" not in lines
    row["other"] = sorted(other)[:20]
    return row


def _switch_port(platform, name, lines):
    """The switch port settings of an interface section (a port or a LAG)."""
    if platform != "aoscx":
        body = "\n".join([f"interface {name}", *(" " + x for x in lines)])
        port = port_parse(platform, name, body)
        if platform == "nxos" and any(x.startswith("ip address ") for x in lines):
            port["mode"] = "routed"
        return port
    port = port_defaults(platform)
    port["enabled"] = "no shutdown" in lines
    if "no routing" not in lines and not any(
        x.startswith(("vlan ", "lag ")) for x in lines
    ):
        # A switch port always names its VLAN.
        port["mode"] = "routed"
    allowed: set[int] = set()
    for line in lines:
        if found := re.fullmatch(r"vlan access (\d+)", line):
            port["access_vlan"] = int(found[1])
        elif found := re.fullmatch(r"vlan trunk native (\d+)", line):
            port.update(mode="trunk", native_vlan=int(found[1]))
        elif found := re.fullmatch(r"vlan trunk allowed (\S+)", line):
            allowed |= vlan_members(found[1])
            port["mode"] = "trunk"
        elif line.startswith("vlan "):
            port["mode"] = "other"
        elif found := re.fullmatch(r"lag (\d+)", line):
            port["channel"] = int(found[1])
        elif line.startswith("description "):
            port["description"] = line[12:].strip()
    if port["mode"] == "trunk":
        port["allowed_vlans"] = vlan_text(allowed) if allowed else "all"
    return port


def _switch_routes(platform, vrf, lines):
    """The static routes among these lines. "ip route" also begins a few settings that
    are not routes."""
    out = []
    for line in lines:
        if line.startswith("ip route "):
            with contextlib.suppress(ValueError, IndexError):
                out.append(_switch_route(platform, vrf, line.split()[2:]))
    return out


def _switch_route(platform, vrf, words):
    """One "ip route" line. locked: it has settings Stratum does not carry over."""
    row = {
        "vrf": vrf,
        "prefix": "",
        "next_hop": "",
        "name": "",
        "distance": None,
        "locked": False,
    }
    words = list(words)
    if platform != "nxos" and words[:1] == ["vrf"]:
        row["vrf"], words = words[1], words[2:]
    first = words.pop(0)
    if "/" in first:
        row["prefix"] = str(ipaddress.IPv4Network(first))
    else:
        row["prefix"] = _net(first, words.pop(0))
    row["next_hop"] = words.pop(0)
    try:
        row["next_hop"] = _ip(row["next_hop"])
    except ValueError:
        row["locked"] = True  # Out of an interface, or dropped.
    while words:
        word = words.pop(0)
        if word.isdecimal():
            row["distance"] = int(word)
        elif word == "distance" and words:
            row["distance"] = int(words.pop(0))
        elif word == "name" and words:
            row["name"] = words.pop(0)[:50]
        elif word == "vrf" and words and platform == "aoscx":
            row["vrf"] = words.pop(0)
        else:
            row["locked"] = True
    if row["distance"] == 1:
        row["distance"] = None
    if row["vrf"] == "default":
        row["vrf"] = ""
    return row


def _acl_endpoint(words):
    word = words.pop(0)
    if word == "any":
        return "any"
    if word == "host":
        return _ip(words.pop(0)) + "/32"
    if "/" in word:
        found = str(ipaddress.IPv4Network(word))
        return "any" if found == "0.0.0.0/0" else found
    wild = ipaddress.IPv4Address(words.pop(0))
    # A wildcard with holes is not a network: ValueError.
    return _net(word, str(ipaddress.IPv4Address(int(wild) ^ 0xFFFFFFFF)))


def _acl_port(word):
    port = int(word) if word.isdecimal() else ACL_PORTS[word]
    if not 0 < port < 65536:
        raise ValueError("port")
    return str(port)


def acl_rule(line):
    """One rule of an access list. ValueError or KeyError when it says something the
    form has no field for: such a list is shown and not edited."""
    words = re.sub(r"\s*\((?:\d+|estimate)[^)]*match(?:es)?\)$", "", line).split()
    rule = {
        "seq": int(words.pop(0)),
        "action": words.pop(0),
        "protocol": words.pop(0),
        "source": _acl_endpoint(words),
        "destination": "any",
        "port": "",
        "established": False,
        "log": False,
    }
    if rule["action"] not in ("permit", "deny") or rule["protocol"] not in (
        "ip",
        "tcp",
        "udp",
        "icmp",
    ):
        raise ValueError("rule")
    rule["destination"] = _acl_endpoint(words)
    while words:
        word = words.pop(0)
        if word == "eq" and not rule["port"]:
            rule["port"] = _acl_port(words.pop(0))
        elif word == "range" and not rule["port"]:
            rule["port"] = f"{_acl_port(words.pop(0))}-{_acl_port(words.pop(0))}"
        elif word in ("established", "log") and not rule[word]:
            rule[word] = True
        else:
            raise ValueError("rule")
    return rule


def _switch_acl(name, lines, plain=True):
    rules: list[dict] | None = []
    if not plain:
        rules = None
    for line in lines if plain else ():
        try:
            assert rules is not None
            rules.append(acl_rule(line))
        except (ValueError, KeyError, IndexError):
            rules = None
            break
    if rules is not None and len(rules) > ACL_RULES:
        rules = None
    # None: Stratum shows the list and leaves it alone.
    return {"name": name, "rules": rules, "count": len(lines)}


def _natural(text):
    return [int(x) if x.isdecimal() else x.lower() for x in re.split(r"(\d+)", text)]


# ---- VXLAN and EVPN on Nexus switches
# A network is a VLAN with a VNI that the leaf switches carry between them, with the same
# gateway address on every leaf. A tenant is a VRF with a VNI of its own, through which
# its networks reach each other across the fabric. Both are topics of a Nexus and are
# managed from the page of the fabric (fabric.py), for several switches at once.
#
# What a tunnel endpoint is made of (the loopback, nve1, the BGP neighbors) is read and
# never written here.
#
# Vendor references (checked 2026-12-29):
# - Cisco Nexus 9000 VXLAN Configuration Guide 10.4(x), "Configuring VXLAN BGP EVPN":
#   vlan / vn-segment, vrf context / vni / rd auto / route-target both auto [evpn],
#   interface vlan / ip forward / fabric forwarding mode anycast-gateway, interface nve1 /
#   member vni [associate-vrf] / suppress-arp / ingress-replication protocol bgp /
#   mcast-group, evpn / vni N l2, router bgp / vrf / redistribute direct route-map.
# - "rd auto" and "route-target auto" apply without being entered, and a switch does not
#   show them then, so an item reads the same with and without them.
FABRIC_MAP = "STRATUM-FABRIC"  # The route map that shares the subnets of a tenant.
FABRIC_VLANS = 3967  # A Nexus keeps the VLANs above this for itself.
FABRIC_VNIS = 16777214
FABRIC_MTU = 9216
FABRIC_FEATURES = {
    "nv overlay evpn": "evpn",
    "feature nv overlay": "overlay",
    "feature vn-segment-vlan-based": "vn-segment",
    "feature fabric forwarding": "gateway",
    "feature interface-vlan": "interface-vlan",
    "feature bgp": "bgp",
}
ROUTE_TARGET = re.compile(r"\d{1,10}:\d{1,10}")


def _tree(text):
    """The configuration as nested [line, [lines below it]], from its indentation."""
    root: list = []
    stack = [(-1, root)]
    for raw in str(text).replace("\r", "").splitlines():
        line = raw.strip()
        if not line or line.startswith("!"):
            continue
        depth = len(raw) - len(raw.lstrip())
        while depth <= stack[-1][0]:
            stack.pop()
        node = [line, []]
        stack[-1][1].append(node)
        stack.append((depth, node[1]))
    return root


def _replay(nodes, pad=1):
    """The lines that enter these settings again, leaving each group behind it."""
    out = []
    for line, below in nodes:
        out.append(" " * pad + line)
        if below:
            out += [*_replay(below, pad + 1), " " * pad + "exit"]
    return out


def _words(line):
    """The words that name a setting. Its value can be a secret."""
    return " ".join(line.split()[:2])[:40]


def _targets(nodes):
    """{(import or export, evpn or "")}: route targets} of route-target lines."""
    out: dict[tuple[str, str], set[str]] = {}
    for line, _ in nodes:
        if found := re.fullmatch(
            r"route-target (both|import|export) (\S+)( evpn)?", line
        ):
            for way in ("import", "export") if found[1] == "both" else (found[1],):
                kind = "evpn" if found[3] else ""
                out.setdefault((way, kind), set()).add(found[2])
    return out


def _one_target(held, wanted):
    """ "" for automatic ones, the one that all of them name, or "other"."""
    values = set().union(*held.values()) if held else set()
    if values <= {"auto"}:
        return ""
    if len(values) == 1 and wanted <= held.keys():
        value = values.pop()
        return value if ROUTE_TARGET.fullmatch(value) else "other"
    return "other"


def _fabric_svi(nodes):
    """The VLAN interface of a network or a tenant."""
    row = {
        "enabled": False,
        "anycast": False,
        "forward": False,
        "vrf": "",
        "gateway": "",
        "mtu": 1500,
    }
    other = set()
    for line, _ in nodes:
        if line == "no shutdown":
            row["enabled"] = True
        elif line == "fabric forwarding mode anycast-gateway":
            row["anycast"] = True
        elif line == "ip forward":
            row["forward"] = True
        elif found := re.fullmatch(r"vrf member (\S+)", line):
            row["vrf"] = found[1]
        elif found := re.fullmatch(r"mtu (\d{2,5})", line):
            row["mtu"] = int(found[1])
        elif found := re.fullmatch(r"ip address (\d[\d.]+/\d+)(?: tag \d+)?", line):
            row["gateway"] = str(ipaddress.IPv4Interface(found[1]))
        elif not line.startswith("no "):
            other.add(_words(line))
    return row, other


def _fabric_member(line, nodes):
    row = {"flood": "", "arp": False, "l3": line.endswith("associate-vrf")}
    other = set()
    for text, _ in nodes:
        if text == "suppress-arp":
            row["arp"] = True
        elif text == "ingress-replication protocol bgp":
            row["flood"] = "bgp"
        elif found := re.fullmatch(r"mcast-group (\d[\d.]+)", text):
            row["flood"] = found[1]
        else:
            other.add("suppress-arp disable" if "disable" in text else _words(text))
    return row, other


def _fabric_vrf(nodes):
    """(VNI, route target, names of other settings) of a "vrf context"."""
    vni, targets, other = None, [], set()
    for line, below in nodes:
        if found := re.fullmatch(r"vni (\d+)(?: l3)?", line, re.IGNORECASE):
            vni = int(found[1])
        elif line == "address-family ipv4 unicast":
            for node in below:
                if node[0].startswith("route-target "):
                    targets.append(node)
                else:
                    other.add(_words(node[0]))
        elif line.startswith("address-family "):
            other.add("IPv6 routes" if "ipv6" in line else _words(line))
        elif line != "rd auto":
            other.add(_words(line))
    held = _targets(targets)
    return vni, _one_target(held, {("import", "evpn"), ("export", "evpn")}), other


def _fabric_bgp(nodes):
    """(route map that shares the subnets, names of other settings) of a BGP VRF."""
    shares, other = "", set()
    for line, below in nodes:
        if line != "address-family ipv4 unicast":
            other.add("BGP neighbors" if line.startswith("neighbor ") else _words(line))
            continue
        for text, _ in below:
            if found := re.fullmatch(r"redistribute direct route-map (\S+)", text):
                shares = found[1]
            elif text != "advertise l2vpn evpn":
                other.add(_words(text))
    return shares, other


def fabric_parse(text):
    """What the running configuration of a Nexus says about VXLAN and EVPN:
    ({"fabric", "networks", "tenants"}, the sections those are made of). The sections
    are for an undo and never leave this module."""
    top = _tree(text)
    vlans: dict[int, list] = {}
    svis, contexts, members, evpn, bgp = {}, {}, {}, {}, {}
    loops: dict[str, list] = {}
    nve: list | None = None
    raw: dict[str, list[str]] = {}
    fabric: dict = {
        "features": [],
        "asn": "",
        "gateway_mac": "",
        "nve": False,
        "enabled": False,
        "bgp": False,
        "source": "",
        "address": "",
        "shared": "",
        "flood": "",
        "arp": False,
        "vpc": None,
        "rewrite": False,
    }
    for head, below in top:
        if head in FABRIC_FEATURES:
            fabric["features"].append(FABRIC_FEATURES[head])
        elif found := re.fullmatch(r"vlan ([\d,-]+)", head):
            for number in vlan_members(found[1]):
                vlans.setdefault(number, [])
            if found[1].isdecimal():
                vlans[int(found[1])] = below
        elif found := re.fullmatch(r"interface Vlan(\d+)", head, re.IGNORECASE):
            svis[int(found[1])] = below
        elif re.fullmatch(r"interface nve ?1", head, re.IGNORECASE):
            nve = below
        elif found := re.fullmatch(r"interface (loopback ?\d+)", head, re.IGNORECASE):
            loops[found[1].lower().replace(" ", "")] = below
        elif found := re.fullmatch(r"vrf context (\S+)", head):
            contexts[found[1]] = below
        elif found := re.fullmatch(r"vpc domain (\d+)", head):
            fabric["vpc"] = int(found[1])
        elif found := re.fullmatch(
            r"fabric forwarding anycast-gateway-mac (\S+)", head
        ):
            fabric["gateway_mac"] = found[1].lower()[:20]
        elif head == "evpn":
            for node in below:
                if found := re.fullmatch(r"vni (\d+) l2", node[0], re.IGNORECASE):
                    evpn[int(found[1])] = node
        elif found := re.fullmatch(r"router bgp (\S+)", head):
            fabric["asn"] = found[1][:20]
            for node in below:
                if inner := re.fullmatch(r"vrf (\S+)", node[0]):
                    bgp[inner[1]] = node
                elif node[0].startswith("neighbor ") or node[0].startswith("template "):
                    fabric["rewrite"] |= "rewrite-evpn-rt-asn" in str(node[1])
        elif found := re.fullmatch(rf"route-map {FABRIC_MAP} permit 10", head):
            raw["map"] = [head, " exit"]
    for line, below in nve or ():
        if line == "no shutdown":
            fabric["enabled"] = True
        elif line == "host-reachability protocol bgp":
            fabric["bgp"] = True
        elif found := re.match(r"source-interface (loopback ?\d+)", line):
            fabric["source"] = found[1].replace(" ", "")
        elif line == "global suppress-arp":
            fabric["arp"] = True
        elif line == "global ingress-replication protocol bgp":
            fabric["flood"] = "bgp"
        elif found := re.fullmatch(r"global mcast-group (\d[\d.]+)(?: L2)?", line):
            fabric["flood"] = found[1]
        elif found := re.fullmatch(r"member vni ([\d,-]+)(?: associate-vrf)?", line):
            for number in _vni_list(found[1]):
                members[number] = (line, below)
    fabric["nve"] = nve is not None
    fabric["features"].sort()
    for line, _ in loops.get(fabric["source"], ()):
        if found := re.fullmatch(r"ip address (\d[\d.]+)/\d+( secondary)?.*", line):
            fabric["shared" if found[2] else "address"] = _ip(found[1])
    part = nve is not None or "evpn" in fabric["features"]

    # The sections, as they would be typed again.
    for number, below in vlans.items():
        raw[f"vlan {number}"] = [f"vlan {number}", *_replay(below), " exit"]
    for number, below in svis.items():
        raw[f"svi {number}"] = [f"interface Vlan{number}", *_replay(below)]
    for name, below in contexts.items():
        raw[f"vrf {name}"] = [f"vrf context {name}", *_replay(below), " exit"]
    for number, (line, below) in members.items():
        word = " associate-vrf" if line.endswith("associate-vrf") else ""
        node = [f"member vni {number}{word}", below]
        raw[f"nve {number}"] = ["interface nve1", *_replay([node]), " exit"]
    for number, node in evpn.items():
        raw[f"evpn {number}"] = ["evpn", *_replay([node]), " exit"]
    for name, node in bgp.items():
        raw[f"bgp {name}"] = [f"router bgp {fabric['asn']}", *_replay([node]), " exit"]

    segments: dict[int, int] = {}
    for number, below in vlans.items():
        for line, _ in below:
            if found := re.fullmatch(r"vn-segment (\d+)", line):
                segments[int(found[1])] = number
    tenants, routed = [], set()
    for name, below in contexts.items():
        vni, target, other = _fabric_vrf(below)
        if vni is None:
            continue
        routed.add(vni)
        vlan = segments.get(vni)
        svi, more = _fabric_svi(svis.get(vlan, ()))
        shares, extra = _fabric_bgp(bgp[name][1] if name in bgp else ())
        member, rest = _fabric_member(*members[vni]) if vni in members else (None, ())
        tenants.append(
            {
                "name": name,
                "vni": vni,
                "vlan": vlan,
                "rt": target,
                "member": bool(member and member["l3"]),
                "svi": vlan in svis,
                "enabled": svi["enabled"],
                "forward": svi["forward"] and svi["vrf"] == name,
                "mtu": svi["mtu"],
                "asn": fabric["asn"] if name in bgp else "",
                "map": shares,
                "other": sorted({*other, *more, *extra, *rest})[:20],
            }
        )
    networks = []
    plain = {n for n, (line, _) in members.items() if not line.endswith("-vrf")}
    for vni in sorted((segments.keys() | plain) - routed):
        vlan = segments.get(vni)
        svi, more = _fabric_svi(svis.get(vlan, ()))
        member, rest = _fabric_member(*members[vni]) if vni in members else (None, ())
        target, extra = "", set()
        if vni in evpn:
            lines = evpn[vni][1]
            target = _one_target(_targets(lines), {("import", ""), ("export", "")})
            target = target or "auto"
            extra = {
                _words(line)
                for line, _ in lines
                if line != "rd auto" and not line.startswith("route-target ")
            }
        name = next((x[5:] for x, _ in vlans.get(vlan, ()) if x[:5] == "name "), "")
        networks.append(
            {
                "vlan": vlan,
                "vni": vni,
                "name": name.strip().strip('"')[:128],
                "member": member is not None,
                "flood": member["flood"] if member else "",
                "arp": bool(member and member["arp"]),
                "rt": target,
                "svi": vlan in svis,
                "enabled": svi["enabled"],
                "anycast": svi["anycast"],
                "vrf": svi["vrf"],
                "gateway": svi["gateway"],
                "mtu": svi["mtu"],
                "other": sorted({*more, *extra, *rest})[:20],
            }
        )
    return {
        "fabric": fabric if part else None,
        "networks": networks[:4094] if part else [],
        "tenants": sorted(tenants, key=lambda r: _natural(r["name"]))[:4094]
        if part
        else [],
    }, raw


def _vni_list(text):
    out: list[int] = []
    for item in text.split(","):
        low, _, high = item.partition("-")
        if low.isdecimal() and (not high or high.isdecimal()):
            out += range(int(low), min(int(high or low), int(low) + 4094) + 1)
    return out


def _network_lines(platform, before, after):
    if not after:
        out = []
        if before["rt"]:
            out += ["evpn", f" no vni {before['vni']} l2"]
        if before["member"]:
            out += ["interface nve1", f" no member vni {before['vni']}"]
        if before["svi"]:
            out.append(f"no interface Vlan{before['vlan']}")
        if before["vlan"]:
            out += [f"vlan {before['vlan']}", " no vn-segment", " exit"]
        return out
    out = [
        f"vlan {after['vlan']}",
        *([f" name {after['name']}"] if after["name"] else []),
        f" vn-segment {after['vni']}",
        " exit",
    ]
    if after["svi"]:
        out += [
            f"interface Vlan{after['vlan']}",
            *([f" mtu {after['mtu']}"] if after["mtu"] != 1500 else []),
            *([f" vrf member {after['vrf']}"] if after["vrf"] else []),
            " no ip redirects",
            f" ip address {after['gateway']}",
            " fabric forwarding mode anycast-gateway",
            " no shutdown",
        ]
    out += ["interface nve1", f" member vni {after['vni']}"]
    if after["arp"]:
        out.append("  suppress-arp")
    if after["flood"] == "bgp":
        out.append("  ingress-replication protocol bgp")
    elif after["flood"]:
        out.append(f"  mcast-group {after['flood']}")
    if after["rt"]:
        out += [
            "evpn",
            f" vni {after['vni']} l2",
            "  rd auto",
            f"  route-target import {after['rt']}",
            f"  route-target export {after['rt']}",
        ]
    return out


def _tenant_lines(platform, before, after):
    if not after:
        out = []
        if before["asn"]:
            out += [f"router bgp {before['asn']}", f" no vrf {before['name']}"]
        if before["member"]:
            out += ["interface nve1", f" no member vni {before['vni']} associate-vrf"]
        if before["svi"]:
            out.append(f"no interface Vlan{before['vlan']}")
        out.append(f"no vrf context {before['name']}")
        if before["vlan"]:
            out.append(f"no vlan {before['vlan']}")
        return out
    target = after["rt"] or "auto"
    return [
        f"vlan {after['vlan']}",
        f" vn-segment {after['vni']}",
        " exit",
        f"vrf context {after['name']}",
        f" vni {after['vni']}",
        " rd auto",
        " address-family ipv4 unicast",
        f"  route-target both {target}",
        f"  route-target both {target} evpn",
        f"interface Vlan{after['vlan']}",
        *([f" mtu {after['mtu']}"] if after["mtu"] != 1500 else []),
        f" vrf member {after['name']}",
        " no ip redirects",
        " ip forward",
        " no shutdown",
        "interface nve1",
        f" member vni {after['vni']} associate-vrf",
        f"route-map {FABRIC_MAP} permit 10",
        " exit",
        f"router bgp {after['asn']}",
        f" vrf {after['name']}",
        "  address-family ipv4 unicast",
        f"   redistribute direct route-map {after['map']}",
    ]


def _fabric_parts(topic, item):
    """The sections an item is made of, {name: the line or lines that remove it}, in the
    order in which they go."""
    vlan, vni = item["vlan"], item["vni"]
    if topic == "networks":
        return {
            f"evpn {vni}": ["evpn", f" no vni {vni} l2"],
            f"nve {vni}": ["interface nve1", f" no member vni {vni}"],
            f"svi {vlan}": [f"no interface Vlan{vlan}"],
            f"vlan {vlan}": [f"no vlan {vlan}"],
        }
    name = item["name"]
    return {
        f"bgp {name}": [f"router bgp {item['asn']}", f" no vrf {name}"],
        f"nve {vni}": ["interface nve1", f" no member vni {vni} associate-vrf"],
        f"svi {vlan}": [f"no interface Vlan{vlan}"],
        f"vrf {name}": [f"no vrf context {name}"],
        f"vlan {vlan}": [f"no vlan {vlan}"],
        "map": [f"no route-map {FABRIC_MAP}"],
    }


def _fabric_expected(topic, before, after, raw):
    """The sections as the change will leave them. None: other than they are now."""
    now = dict(raw)
    item = before or after
    for name in _fabric_parts(topic, item):
        kind = name.split(" ")[0]
        if after:
            if kind == "svi" and not after["svi"]:
                continue
            if kind == "evpn" and not after["rt"]:
                continue
            if name != "map" or name not in raw:
                now[name] = None
        elif kind == "vlan" and topic == "networks":
            if name in raw:
                now[name] = None
        elif kind != "map":
            now.pop(name, None)
    return now


def _fabric_back(topic, item, was, now):
    """The lines that turn the sections of an item from `now` into `was`."""
    parts = _fabric_parts(topic, item)
    out: list[str] = []
    for name, gone in parts.items():
        if name in now and name not in was:
            out += gone
    order = ("vlan", "vrf", "svi", "nve", "evpn", "map", "bgp")
    for name in sorted(parts, key=lambda x: order.index(x.split(" ")[0])):
        if name not in was or now.get(name, "") == was[name]:
            continue
        if name.startswith("vlan ") and name in now:
            head, *rest = was[name]
            clear = [
                f" no {word}"
                for word in ("vn-segment", "name")
                if not any(x.startswith(f" {word} ") for x in rest)
            ]
            out += [head, *clear, *rest]
            continue
        if name in now:
            out += parts[name]
        out += was[name]
    return out


def _fabric_same(topic, before, after, was, now):
    return all(was.get(x) == now.get(x) for x in _fabric_parts(topic, before or after))


def _vni_ok(value):
    return type(value) is int and 1 <= value <= FABRIC_VNIS


def _group_ok(text):
    try:
        found = ipaddress.IPv4Address(text)
    except ValueError:
        return False
    return str(found) == text and found.is_multicast


def _segment_ok(value):
    return type(value) is int and (
        2 <= value <= FABRIC_VLANS and value not in range(1002, 1006)
    )


def _network_ok(x):
    return (
        set(x) == set(NETWORK_KEYS)
        and _segment_ok(x["vlan"])
        and _vni_ok(x["vni"])
        and (x["name"] == "" or bool(VLAN_LABEL.fullmatch(x["name"])))
        and x["member"] is True
        and (x["flood"] in ("", "bgp") or _group_ok(x["flood"]))
        and type(x["arp"]) is bool
        and (x["rt"] in ("", "auto") or bool(ROUTE_TARGET.fullmatch(x["rt"])))
        and x["svi"] is x["enabled"] is x["anycast"] is bool(x["gateway"])
        and _vrf_ok(x["vrf"])
        and (x["gateway"] == "" or _address_ok(x["gateway"]))
        and not (x["vrf"] and not x["gateway"])
        and type(x["mtu"]) is int
        and (1500 <= x["mtu"] <= FABRIC_MTU if x["gateway"] else x["mtu"] == 1500)
        and x["other"] == []
    )


def _tenant_ok(x):
    return (
        set(x) == set(TENANT_KEYS)
        and x["name"] not in ("", "default", "management")
        and _vrf_ok(x["name"])
        and _vni_ok(x["vni"])
        and _segment_ok(x["vlan"])
        and (x["rt"] == "" or bool(ROUTE_TARGET.fullmatch(x["rt"])))
        and all(x[k] is True for k in ("member", "svi", "enabled", "forward"))
        and type(x["mtu"]) is int
        and 1500 <= x["mtu"] <= FABRIC_MTU
        and bool(re.fullmatch(r"\d{1,10}(?:\.\d{1,5})?", x["asn"]))
        and x["map"] == FABRIC_MAP
        and x["other"] == []
    )


NETWORK_KEYS = (
    "vlan",
    "vni",
    "name",
    "member",
    "flood",
    "arp",
    "rt",
    "svi",
    "enabled",
    "anycast",
    "vrf",
    "gateway",
    "mtu",
    "other",
)
TENANT_KEYS = (
    "name",
    "vni",
    "vlan",
    "rt",
    "member",
    "svi",
    "enabled",
    "forward",
    "mtu",
    "asn",
    "map",
    "other",
)


def _fabric_valid(topic, before, after):
    """Items are added and removed, not changed. A removal names only what it removes."""
    if after:
        return not before and (_network_ok if topic == "networks" else _tenant_ok)(
            after
        )
    vlan = before["vlan"]
    return (
        set(before) == set(NETWORK_KEYS if topic == "networks" else TENANT_KEYS)
        and _vni_ok(before["vni"])
        and (vlan is None or _segment_ok(vlan))
        and (
            topic == "networks"
            or bool(VRF_NAME.fullmatch(before["name"]))
            and before["name"] not in ("default", "management")
            and bool(re.fullmatch(r"(?:\d{1,10}(?:\.\d{1,5})?)?", before["asn"]))
        )
    )


def switch_state(platform, replies):
    """The items of a switch, and the lines of its interfaces for an undo."""
    platform = _syntax(platform)
    if platform in SWITCH_GAPS:
        return _other_state(platform, replies[0]), {}
    parts = _sections(replies[0])
    if not any(
        re.match(r"(?:hostname|version|interface|!?Current configuration)\b", head)
        for head, _ in parts
    ):
        raise PortProblem("unreadable")
    raw: dict[str, list[str]] = {}
    vlans: dict[int, str] = {}
    state: dict = {
        "vlans": [],
        "interfaces": [],
        "routes": [],
        "lags": [],
        "ports": [],
        "stp": None,
        "acls": [],
        "vrfs": [],
        "routing": None,
        "gateway": False,
        "mirrors": mirror_state(platform, parts),
    }
    stp = {"mode": {"eos": "mstp", "nxos": "rapid-pvst"}.get(platform, "pvst")}
    whole, each = STP_DEFAULT, {}
    acls, channels = {}, {}
    if platform in ("ios", "eos"):
        state["routing"] = False
    for head, lines in parts:
        if found := re.fullmatch(r"interface (\S.*)", head):
            raw[found[1]] = lines
        elif found := re.fullmatch(r"vlan ([\d,-]+)", head):
            for number in vlan_members(found[1]):
                vlans.setdefault(number, "")
            name = next((x[5:].strip() for x in lines if x.startswith("name ")), "")
            if name and found[1].isdecimal():
                vlans[int(found[1])] = name.strip('"')
        elif found := re.fullmatch(
            r"(?:vrf (?:definition|context|instance)|vrf) (\S+)", head
        ):
            state["vrfs"].append(found[1])
            if platform == "nxos":
                state["routes"] += _switch_routes(platform, found[1], lines)
        elif head.startswith("ip route "):
            state["routes"] += _switch_routes(platform, "", [head])
        elif head == "ip routing":
            state["routing"] = True
        elif head.startswith("ip default-gateway "):
            state["gateway"] = True
        elif found := re.fullmatch(r"spanning-tree mode (\S+)", head):
            stp["mode"] = found[1]
        elif found := re.fullmatch(
            r"spanning-tree (vlan|vlan-id|mst) (\S+) priority (\d+)", head
        ):
            if found[1] != "mst":
                each.update(dict.fromkeys(vlan_members(found[2]), int(found[3])))
            elif found[2] == "0":
                whole = int(found[3])
        elif platform in ("nxos", "eos") and (
            found := re.fullmatch(r"ip access-list (standard )?(\S+)", head)
        ):
            acls[found[2]] = _switch_acl(found[2], lines, not found[1])
    if platform == "ios":
        vlans, table = {}, replies[1]
        # The switch also shows lists of its own, which are not in its configuration.
        named = {
            head.split()[3 if head.startswith("ip ") else 1]
            for head, _ in parts
            if re.match(
                r"(?:ip access-list (?:extended|standard)|access-list) \S", head
            )
        }
        for found in re.finditer(r"(?m)^(\d{1,4}) +(\S+) +(?:active|sus|act)", table):
            vlans[int(found[1])] = found[2]
        for head, lines in _sections(replies[2]):
            found = re.fullmatch(r"(Extended|Standard) IP access list (\S+)", head)
            if found and found[2] in named:
                # Numbered lists are written another way.
                plain = found[1] == "Extended" and bool(ACL_NAME.fullmatch(found[2]))
                acls[found[2]] = _switch_acl(found[2], lines, plain)
    if platform in STP_MODES:
        state["stp"] = {
            "mode": stp["mode"],
            "priority": whole,
            "vlans": stp_rows(each),
        }
    state["vlans"] = [
        {"id": n, "name": "" if name.upper() == f"VLAN{n:04d}" else name}
        for n, name in sorted(vlans.items())
        if n not in range(1002, 1006)
    ]
    for name, lines in raw.items():
        kind = switch_kind(platform, name)
        if kind in ("vlan", "loopback", "management"):
            state["interfaces"].append(_switch_iface(platform, name, kind, lines))
        elif kind in ("port", "lag"):
            port = channels[name] = _switch_port(platform, name, lines)
            if port["mode"] == "routed" and port["channel"] is None:
                state["interfaces"].append(_switch_iface(platform, name, "port", lines))
            if kind == "port":
                state["ports"].append(
                    {k: port[k] for k in ("mode", "channel", "enabled")}
                    | {"name": name}
                )
    for name, port in channels.items():
        if switch_kind(platform, name) != "lag":
            continue
        number = int(re.sub(r"\D", "", name))
        members = [p["name"] for p in state["ports"] if p["channel"] == number]
        state["lags"].append(
            {
                "id": number,
                "description": port["description"],
                # "" for a LAG without members: the mode is a setting of the members.
                "lacp": _lag_mode(platform, raw[name], raw, members),
                "members": sorted(members, key=_natural),
                **{k: port[k] for k in LAG_VLANS},
            }
        )
    state["interfaces"].sort(key=lambda r: _natural(r["name"]))
    state["lags"].sort(key=lambda r: r["id"])
    state["ports"].sort(key=lambda r: _natural(r["name"]))
    state["routes"].sort(key=lambda r: (r["vrf"], ipaddress.ip_network(r["prefix"])))
    state["acls"] = sorted(acls.values(), key=lambda r: _natural(r["name"]))
    if platform == "nxos":
        found, sections = fabric_parse(replies[0])
        state.update(found)
        raw.update(sections)
    return state, raw


LAG_VLANS = ("mode", "access_vlan", "native_vlan", "allowed_vlans")


def _lag_mode(platform, lines, raw, members):
    """active, passive or on (without LACP). mixed: the members do not agree."""
    if platform == "aoscx":
        found = {x.split()[-1] for x in lines if x.startswith("lacp mode ")}
    else:
        found = set()
        for name in members:
            line = next((x for x in raw[name] if x.startswith("channel-group ")), "")
            mode = re.search(r" mode (\S+)", line)
            found.add(mode[1] if mode else "on")
    return (
        found.pop()
        if len(found) == 1
        else "mixed"
        if found
        else "on"
        if platform == "aoscx"
        else ""
    )


def stp_rows(each):
    """{VLAN: priority} as rows, without the VLANs on the default priority."""
    groups: dict[int, set[int]] = {}
    for vlan, priority in each.items():
        if priority != STP_DEFAULT:
            groups.setdefault(priority, set()).add(vlan)
    return [
        {"vlans": vlan_text(v) if len(v) < 4094 else "1-4094", "priority": p}
        for p, v in sorted(groups.items())
    ]


def _stp_each(rows):
    return {v: row["priority"] for row in rows for v in vlan_members(row["vlans"])}


def switch_key(topic, item):
    """What names an item of a topic. {} (no item) has no name."""
    if not item or topic in ("stp", "routing"):
        return ""
    if topic == "routes":
        return "|".join((item["vrf"], item["prefix"], item["next_hop"]))
    if topic == "networks":
        return str(item["vni"])
    return str(item["id"] if topic in ("vlans", "lags") else item["name"])


def switch_item(state, topic, key):
    """The item with this name as the switch has it, or {}."""
    if topic == "routing":
        return {"enabled": state["routing"]}
    if topic == "stp":
        return state["stp"] or {}
    found = [x for x in state[topic] if switch_key(topic, x) == key]
    # Two routes that differ only in their distance are not one item.
    return found[0] if len(found) == 1 else {"twice": True} if found else {}


def switch_now(state, topic, before, after):
    """The item a change is about, as the switch has it now."""
    old, new = switch_key(topic, before), switch_key(topic, after)
    found = switch_item(state, topic, old or new)
    if old and new and old != new:
        # A route that moves: the old one gone and the new one there.
        moved = switch_item(state, topic, new)
        if moved:
            return {"twice": True} if found else moved
    return found


# ---- lines


def _list_lines(start, end, text):
    """A VLAN list on lines short enough for IOS (254 characters)."""
    lines, part = [], ""
    for item in text.split(","):
        if part and len(part) + len(item) > 180:
            lines.append(f"{start} {part}{end}")
            part = ""
        part += ("," if part else "") + item
    return [*lines, f"{start} {part}{end}"]


def _vlan_lines(platform, before, after):
    if not after:
        return [f"no vlan {before['id']}"]
    return [
        f"vlan {after['id']}",
        *([f" name {after['name']}"] if after["name"] else [" no name"] * bool(before)),
        "exit",
    ]


def _iface_lines(platform, before, after):
    was = before or {**after, "vrf": "", "address": "", "secondary": []}
    name, kind = was["name"], was["kind"]
    if not after:
        if kind != "port":
            return [f"no interface {name}"]
        # Back to a switch port, shut until somebody chose its VLAN.
        back = ["no routing"] if platform == "aoscx" else ["switchport"]
        clear = _iface_lines(
            platform,
            before,
            {
                **before,
                "vrf": "",
                "address": "",
                "secondary": [],
                "relays": [],
                "acl_in": "",
                "acl_out": "",
                "enabled": False,
            },
        )
        return [*(clear or [f"interface {name}"]), *(" " + x for x in back)]
    if not before:
        was.update(description="", relays=[], acl_in="", acl_out="", enabled=None)
    out = []
    if not before and kind == "port":
        out.append("routing" if platform == "aoscx" else "no switchport")
    relay = "ip dhcp relay address" if platform == "nxos" else "ip helper-address"
    # Taken away before the VRF changes: most platforms drop them with the address.
    out += [f"no {relay} {x}" for x in was["relays"] if x not in after["relays"]]
    out += [
        f"no ip access-group {was['acl_' + way]} {way}"
        for way in ("in", "out")
        if was["acl_" + way] and not after["acl_" + way]
    ]
    moved = was["vrf"] != after["vrf"]
    if moved:
        word = {"ios": "vrf forwarding", "nxos": "vrf member", "aoscx": "vrf attach"}
        word = word.get(platform, "vrf")
        old = f" {was['vrf']}" if platform in ("nxos", "aoscx") else ""
        out.append(f"{word} {after['vrf']}" if after["vrf"] else f"no {word}{old}")
    if was["description"] != after["description"]:
        text = after["description"]
        out.append(f"description {text}" if text else "no description")

    def address(text):
        if platform != "ios":
            return "ip address " + text
        found = ipaddress.IPv4Interface(text)
        return f"ip address {found.ip} {found.netmask}"

    # Changing the VRF takes the addresses off the interface.
    if after["address"] and (moved or was["address"] != after["address"]):
        out.append(address(after["address"]))
    elif was["address"] and not after["address"] and not moved:
        out.append(
            "no ip address" if platform != "aoscx" else "no " + address(was["address"])
        )
    if moved:
        out += [address(x) + " secondary" for x in after["secondary"]]
    out += [f"{relay} {x}" for x in after["relays"] if moved or x not in was["relays"]]
    for way in ("in", "out"):
        old, new = was["acl_" + way], after["acl_" + way]
        if new and (moved or old != new):
            out.append(f"ip access-group {new} {way}")
    if was["enabled"] != after["enabled"]:
        out.append("no shutdown" if after["enabled"] else "shutdown")
    if not out:
        return []
    top = []
    if platform == "nxos":
        if not before and kind == "vlan":
            top.append("feature interface-vlan")
        if after["relays"] and not was["relays"]:
            top.append("feature dhcp")
    return [*top, f"interface {name}", *(" " + x for x in out)]


def _route_line(platform, r):
    distance = f" {r['distance']}" if r["distance"] else ""
    name = f" name {r['name']}" if r["name"] else ""
    vrf = f"vrf {r['vrf']} " if r["vrf"] else ""
    if platform == "nxos":
        return f"ip route {r['prefix']} {r['next_hop']}{name}{distance}"
    if platform == "aoscx":
        distance = distance and " distance" + distance
        return f"ip route {r['prefix']} {r['next_hop']}{distance} {vrf}".strip()
    where = r["prefix"]
    if platform == "ios":
        net = ipaddress.IPv4Network(where)
        where = f"{net.network_address} {net.netmask}"
    return f"ip route {vrf}{where} {r['next_hop']}{distance}{name}"


def _same_route(before, after):
    return switch_key("routes", before) == switch_key("routes", after)


def _route_lines(platform, before, after):
    out = []
    # The new route comes first, so its destination is never without one. A route with
    # the same destination and next hop is replaced in place.
    if after:
        out.append((after["vrf"], _route_line(platform, after)))
    if before and (platform == "eos" or not _same_route(before, after)):
        # EOS can hold a route twice, with two distances. It takes both lines together.
        old = "no " + _route_line(platform, {**before, "name": ""})
        out.insert(0 if platform == "eos" else len(out), (before["vrf"], old))
    if platform != "nxos":
        return [line for _, line in out]
    lines = []
    for vrf, line in out:
        lines += [f"vrf context {vrf}", " " + line, " exit"] if vrf else [line]
    return lines


def _lag_lines(platform, before, after):
    number = (before or after)["id"]
    name = switch_name(platform, "lag", number)
    leave = "no lag " + str(number) if platform == "aoscx" else "no channel-group"
    old = before.get("members", [])
    new = after.get("members", [])
    out = []
    for port in old:
        if port not in new:
            # Shut first: two live cables without a LAG are a loop.
            out += [f"interface {port}", " shutdown", " " + leave]
    if not after:
        return [*out, f"no interface {name}"]
    body = []
    if before.get("description", "") != after["description"]:
        text = after["description"]
        body.append(f"description {text}" if text else "no description")
    if platform == "nxos" and after["lacp"] in ("active", "passive"):
        out[:0] = [] if before.get("lacp") else ["feature lacp"]
    if not before:
        body.append("no routing" if platform == "aoscx" else "switchport")
        blank = dict(port_defaults(platform), mode="other", allowed_vlans="none")
        blank.update(access_vlan=None, native_vlan=None)
        wanted = {**blank, **{k: after[k] for k in LAG_VLANS}}
        for key in ("native_vlan", "allowed_vlans"):
            if after["mode"] == "access":
                wanted[key] = blank[key]
        if after["mode"] == "trunk":
            wanted["access_vlan"] = blank["access_vlan"]
        body += [x.strip() for x in port_lines(platform, name, blank, wanted)[1:]]
        if platform == "aoscx" and after["lacp"] != "on":
            body.append("lacp mode " + after["lacp"])
        body.append("no shutdown")
    if body:
        out += [f"interface {name}", *(" " + x for x in body)]
    for port in new:
        if port in old:
            continue
        lines = []
        if platform == "ios":
            # IOS keeps a member out of the LAG when its VLANs differ.
            lines.append("switchport")
            if after["mode"] == "trunk":
                lines += [
                    f"switchport trunk native vlan {after['native_vlan']}",
                    *_list_vlans(after["allowed_vlans"]),
                    "switchport mode trunk",
                ]
            else:
                lines += [
                    f"switchport access vlan {after['access_vlan']}",
                    "switchport mode access",
                ]
        if platform == "aoscx":
            lines.append(f"lag {number}")
        else:
            force = " force" if platform == "nxos" else ""
            mode = "" if force and after["lacp"] == "on" else f" mode {after['lacp']}"
            lines.append(f"channel-group {number}{force}{mode}")
        lines.append("no shutdown")
        out += [f"interface {port}", *(" " + x for x in lines)]
    return out


def _list_vlans(text):
    first, *rest = _list_lines("", "", text)
    word = "switchport trunk allowed vlan"
    return [word + first, *(f"{word} add{x}" for x in rest)]


def _stp_lines(platform, before, after):
    out = []
    if before["mode"] != after["mode"]:
        out.append(f"spanning-tree mode {after['mode']}")
    if before["priority"] != after["priority"]:
        value = after["priority"]
        out.append(
            f"spanning-tree mst 0 priority {value}"
            if value != STP_DEFAULT
            else "no spanning-tree mst 0 priority"
        )
    old, new = _stp_each(before["vlans"]), _stp_each(after["vlans"])
    word = "spanning-tree " + ("vlan-id" if platform == "eos" else "vlan")
    groups: dict[int | None, set[int]] = {}
    for vlan in old.keys() | new.keys():
        if old.get(vlan) != new.get(vlan):
            groups.setdefault(new.get(vlan), set()).add(vlan)
    for priority, vlans in groups.items():
        text = vlan_text(vlans) if len(vlans) < 4094 else "1-4094"
        out += (
            _list_lines(word, f" priority {priority}", text)
            if priority is not None
            else _list_lines("no " + word, " priority", text)
        )
    return out


def acl_line(platform, rule):
    """A rule as an administrator would type it."""

    def place(text):
        if text == "any":
            return "any"
        net = ipaddress.IPv4Network(text)
        if net.prefixlen == 32:
            return f"host {net.network_address}"
        if platform == "ios":
            return f"{net.network_address} {net.hostmask}"
        return text

    words = [
        str(rule["seq"]),
        rule["action"],
        rule["protocol"],
        place(rule["source"]),
        place(rule["destination"]),
    ]
    if rule["port"]:
        low, _, high = rule["port"].partition("-")
        words.append(f"range {low} {high}" if high else f"eq {low}")
    words += [x for x in ("established", "log") if rule[x]]
    return " ".join(words)


def _acl_lines(platform, before, after):
    head = "ip access-list " + ("extended " if platform == "ios" else "")
    if not after:
        return [f"no {head}{before['name']}"]
    new = [acl_line(platform, r) for r in after["rules"]]
    if not before:
        return [head + after["name"], *(" " + x for x in new)]
    same = {acl_line(platform, r) for r in before["rules"]} & set(new)
    gone = [
        f"no {r['seq']}" for r in before["rules"] if acl_line(platform, r) not in same
    ]
    body = [*gone, *(x for x in new if x not in same)]
    if body and platform != "eos":
        # These take one line at a time. Without these two rules, which let everything
        # through, a list in use could cut off the connection that is changing it. They
        # are two because IOS ignores a rule that repeats another, such as "permit ip any
        # any" at the end. EOS takes all lines together.
        half = " 127.255.255.255" if platform == "ios" else "/1"
        body = [
            f"1 permit ip 0.0.0.0{half} any",
            f"2 permit ip 128.0.0.0{half} any",
            *body,
            "no 1",
            "no 2",
        ]
    return [head + after["name"], *(" " + x for x in body)] if body else []


def _routing_lines(platform, before, after):
    if before == after:
        return []
    return ["ip routing" if after["enabled"] else "no ip routing"]


_SWITCH_LINES = {
    "vlans": _vlan_lines,
    "interfaces": _iface_lines,
    "routes": _route_lines,
    "lags": _lag_lines,
    "stp": _stp_lines,
    "acls": _acl_lines,
    "routing": _routing_lines,
    "networks": _network_lines,
    "tenants": _tenant_lines,
}


def switch_lines(platform, topic, before, after):
    """The configuration lines that turn `before` into `after`. {} is no item."""
    if topic == "mirrors":
        return mirror_lines(_syntax(platform), before, after)
    if platform in SWITCH_GAPS:
        return _other_lines(platform, topic, before, after)
    return _SWITCH_LINES[topic](_syntax(platform), before, after)


def switch_undo(platform, topic, before, after, raw):
    """The lines that put `before` back, from the interface sections read before the
    change where the items do not say everything. None when Stratum has none."""
    platform = _syntax(platform)
    if topic == "mirrors":
        return mirror_lines(platform, after, before) or None
    if platform in SWITCH_GAPS:
        return _other_lines(platform, topic, after, before) or None
    lines: list[str] = []
    if topic in ("networks", "tenants"):
        now = _fabric_expected(topic, before, after, raw)
        lines = _fabric_back(topic, before or after, raw, now)

    def section(name, *reset):
        """An interface as it was. reset: a switch port, from its defaults, or on AOS-CX
        after the lines given here."""
        held = raw.get(name, [])
        if reset and platform != "aoscx":
            lines.append(f"default interface {name}")
        lines.append(f"interface {name}")
        if reset and platform == "aoscx":
            lines.extend(f" {x}" for x in reset if x)
        lines.extend(" " + x for x in held)
        if reset and "shutdown" not in held and "no shutdown" not in held:
            lines.append(" shutdown" if platform == "aoscx" else " no shutdown")

    if topic in ("networks", "tenants"):
        pass
    elif topic == "lags":
        name = switch_name(platform, "lag", (before or after)["id"])
        old, new = before.get("members", []), after.get("members", [])
        if before:
            section(name)
            if not before["description"]:
                lines.append(" no description")
        for port in new:
            if port not in old:
                section(port, f"no lag {after['id']}")
        for port in old:
            if port not in new:
                section(port, "")
        if not before:
            lines.append(f"no interface {name}")
    elif topic == "interfaces" and (before or after)["kind"] == "port":
        if before and after:
            lines += switch_lines(platform, topic, after, before)
        else:
            name = (before or after)["name"]
            section(name, "no description", "routing" if before else "no routing")
    elif topic == "interfaces" and not after:
        section(before["name"])
    else:
        lines += switch_lines(platform, topic, after, before)
    # These have a meaning of their own in the undo a switch holds.
    if len(lines) > UNDO_LINES or any(re.search(r'["?;|$\\]', x) for x in lines):
        return None
    return lines or None


# ---- what may be sent


def _address_ok(text, host=True):
    """10.0.0.1/24, an address a switch can have."""
    try:
        found = ipaddress.IPv4Interface(text)
    except ValueError:
        return False
    size = found.network.prefixlen
    ends = (found.network.network_address, found.network.broadcast_address)
    return (
        str(found) == text
        and size >= 8
        and not (found.is_multicast or found.is_loopback or found.is_unspecified)
        and (size >= 31 or found.ip not in ends)
    )


def _host_ok(text):
    try:
        found = ipaddress.IPv4Address(text)
    except ValueError:
        return False
    return str(found) == text and not (
        found.is_multicast or found.is_unspecified or found.is_loopback
    )


def _net_ok(text):
    try:
        return str(ipaddress.IPv4Network(text)) == text
    except ValueError:
        return False


def _vlan_ok(value):
    return type(value) is int and 1 <= value <= 4094


def _list_ok(text):
    try:
        return isinstance(text, str) and vlan_text(vlan_members(text)) == text
    except ValueError:
        return False


def _text_ok(text, limit=64):
    return (
        isinstance(text, str)
        and len(text) <= limit
        and text == text.strip()
        and bool(PORT_TEXT.fullmatch(text))
    )


def _vrf_ok(name):
    return name == "" or isinstance(name, str) and bool(VRF_NAME.fullmatch(name))


def _port_ok(text):
    found = re.fullmatch(r"([1-9]\d{0,4})(?:-([1-9]\d{0,4}))?", text)
    if not found:
        return False
    low, high = int(found[1]), int(found[2] or 65535)
    return low <= 65535 and high <= 65535 and (not found[2] or low < high)


def _rule_ok(r):
    return (
        set(r)
        == {
            "seq",
            "action",
            "protocol",
            "source",
            "destination",
            "port",
            "established",
            "log",
        }
        and type(r["seq"]) is int
        and 2 < r["seq"] <= 2147483647
        and r["action"] in ("permit", "deny")
        and r["protocol"] in ("ip", "tcp", "udp", "icmp")
        and all(r[k] == "any" or _net_ok(r[k]) for k in ("source", "destination"))
        and isinstance(r["port"], str)
        and (r["port"] == "" or r["protocol"] in ("tcp", "udp") and _port_ok(r["port"]))
        and type(r["established"]) is bool
        and type(r["log"]) is bool
        and not (r["established"] and r["protocol"] != "tcp")
    )


def _item_ok(platform, topic, x):
    kind = lambda name: switch_kind(platform, name)
    if topic == "vlans":
        return (
            set(x) == {"id", "name"}
            and _vlan_ok(x["id"])
            and x["id"] not in (1, *range(1002, 1006))
            and (x["name"] == "" or bool(VLAN_LABEL.fullmatch(x["name"])))
        )
    if topic == "interfaces":
        return (
            set(x) == set(_switch_iface(platform, "", "", []))
            and x["kind"] in ("vlan", "loopback", "port")
            and kind(x["name"]) in (x["kind"], "lag" if x["kind"] == "port" else "")
            and type(x["enabled"]) is bool
            and _text_ok(x["description"])
            and _vrf_ok(x["vrf"])
            and (x["address"] == "" or _address_ok(x["address"]))
            and all(map(_address_ok, x["secondary"]))
            and not (x["secondary"] and not x["address"])
            and len(x["relays"]) <= RELAYS
            and len(set(x["relays"])) == len(x["relays"])
            and all(map(_host_ok, x["relays"]))
            and all(
                x[k] == ""
                or "acls" in SWITCH_TOPICS.get(platform, ())
                and bool(re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", x[k]))
                for k in ("acl_in", "acl_out")
            )
        )
    if topic == "routes":
        return (
            set(x) == {"vrf", "prefix", "next_hop", "name", "distance", "locked"}
            and x["locked"] is False
            and _vrf_ok(x["vrf"])
            and _net_ok(x["prefix"])
            and _host_ok(x["next_hop"])
            and (
                x["name"] == ""
                or platform != "aoscx"
                and bool(ROUTE_NAME.fullmatch(x["name"]))
            )
            and (
                x["distance"] is None
                or type(x["distance"]) is int
                and 2 <= x["distance"] <= 255
            )
        )
    if topic == "lags":
        return (
            set(x) == {"id", "description", "lacp", "members", *LAG_VLANS}
            and type(x["id"]) is int
            and LAG_FIRST.get(platform, 1) <= x["id"] <= LAG_MAX[platform]
            and _text_ok(x["description"])
            and x["lacp"]
            in (
                ("active", "passive", "on")
                if x["members"] or platform == "aoscx"
                else ("",)
            )
            and len(x["members"]) <= LAG_MEMBERS
            and x["members"] == sorted(set(x["members"]), key=_natural)
            and all(kind(p) == "port" for p in x["members"])
            and x["mode"] in ("access", "trunk")
            and _vlan_ok(x["access_vlan"])
            and _vlan_ok(x["native_vlan"])
            and _list_ok(x["allowed_vlans"])
        )
    if topic == "stp":
        rows = x["vlans"]
        fits = lambda p: type(p) is int and p in range(0, 61441, 4096)
        return (
            set(x) == {"mode", "priority", "vlans"}
            and x["mode"] in STP_MODES[platform]
            and fits(x["priority"])
            and all(
                set(r) == {"vlans", "priority"}
                and fits(r["priority"])
                and bool(vlan_members(r["vlans"]))
                for r in rows
            )
            and stp_rows(_stp_each(rows)) == rows
        )
    if topic == "acls":
        rules = x["rules"]
        return (
            set(x) == {"name", "rules", "count"}
            and bool(ACL_NAME.fullmatch(x["name"]))
            and isinstance(rules, list)
            and 0 < len(rules) <= ACL_RULES
            and x["count"] == len(rules)
            and all(map(_rule_ok, rules))
            and [r["seq"] for r in rules] == sorted({r["seq"] for r in rules})
        )
    if topic == "mirrors":
        return mirror_ok(platform, x)
    if topic in ("networks", "tenants"):
        return (_network_ok if topic == "networks" else _tenant_ok)(x)
    return set(x) == {"enabled"} and type(x["enabled"]) is bool


def switch_valid(platform, topic, before, after):
    """True when this is a change Stratum makes: every value that becomes part of a
    command is checked here, on the side that sends it."""
    platform = _syntax(platform)
    try:
        if topic not in SWITCH_TOPICS.get(platform, ()) or before == after:
            return False
        if not isinstance(before, dict) or not isinstance(after, dict):
            return False
        if topic in ("networks", "tenants"):
            return _fabric_valid(topic, before, after)
        # The switch wrote these texts. A change that keeps them does not send them.
        texts = {"interfaces": "description", "lags": "description", "vlans": "name"}
        plain = {texts[topic]: ""} if topic in texts else {}
        if before and not after:
            if topic in ("stp", "routing"):
                return False
            if platform in SWITCH_GAPS and topic == "interfaces":
                # Its addresses and relays are part of the lines that take them away.
                return _other_ok(platform, topic, before) and _item_ok(
                    platform, topic, {**before, **plain}
                )
            if platform == "junos" and topic == "vlans":
                return _other_ok(platform, topic, before)
            if topic == "interfaces" and before["kind"] != "port":
                # Removed by its name. What it holds is not sent.
                return before["kind"] in ("vlan", "loopback") and (
                    switch_kind(platform, before["name"]) == before["kind"]
                )
            if topic == "acls":
                return bool(ACL_NAME.fullmatch(before["name"]))
            if topic == "lags":
                blank = {**port_defaults(platform), "mode": "access"}
                plain.update({k: blank[k] for k in LAG_VLANS})
                plain["lacp"] = "on" if before["members"] else ""
                if platform == "aoscx":
                    plain["lacp"] = "on"
            return _item_ok(platform, topic, {**before, **plain})
        kept = plain if before and all(before[k] == after[k] for k in plain) else {}
        if not _item_ok(platform, topic, {**after, **kept}):
            return False
        if platform in SWITCH_GAPS and not _other_ok(
            platform, topic, {**after, **kept}
        ):
            return False
        if not before:
            return topic not in ("stp", "routing")
        same = {
            "vlans": ("id",),
            "interfaces": ("name", "kind", "secondary", "other"),
            "lags": ("id", *LAG_VLANS),
            "acls": ("name",),
            "mirrors": ("name",),
        }.get(topic, ())
        if any(before[k] != after[k] for k in same):
            return False
        if topic == "lags" and len({before["lacp"], after["lacp"]} - {""}) > 1:
            return False
        if topic == "stp" and platform == "junos" and before["mode"] != after["mode"]:
            return False  # Its ports are listed below the protocol.
        # The old values are part of "no ..." lines and of the undo.
        return topic == "routing" or _item_ok(platform, topic, {**before, **plain})
    except (KeyError, TypeError, ValueError, AttributeError):
        return False


# ---- Junos, OS10, Cisco Business, ArubaOS-Switch and SONiC
# These have VLANs, IP interfaces and static routes here. Only Junos can undo a change by
# itself; on the others the review says so before anything is sent.
#
# Vendor references (checked 2026-12-24):
# - Junos LAGs: "Configuring Aggregated Ethernet Links (CLI Procedure)" (chassis
#   aggregated-devices ethernet device-count, interfaces <port> ether-options 802.3ad
#   aeN) and "Configuring Aggregated Ethernet LACP" (aggregated-ether-options lacp
#   active|passive; without it the LAG is static).
# - Junos: CLI user guide, "Commit the Configuration" (commit confirmed <minutes>, then
#   commit) and "Overview of the Configure Command" (configure private); routing options
#   static route next-hop and preference (default 5); vlans l3-interface irb.<unit> (ELS).
# - OS10: templates of the dellemc.os10 Ansible roles os10_vlan, os10_interface,
#   os10_vrf and os10_lag (interface port-channel<id>, channel-group <id> mode
#   on|active|passive, no channel-group, no interface port-channel <id>; "no mtu").
#   A VLAN is "interface vlan<id>", named by its description. Spanning tree from the
#   role os10_xstp (spanning-tree mode, rstp priority, mst <n> priority, vlan <list>
#   priority and their "no" forms) and Dell KB 000317735 (modes rapid-pvst, rstp and
#   mst; Rapid PVST+ by default). Access lists from the role os10_acl (ip access-list
#   <name>, seq <n> permit|deny ..., no seq <n>, no ip access-list <name>, and on an
#   interface ip access-group <name> in|out).
# - Cisco Business: 350 series CLI guide, VLAN, IP Addressing and IP Routing
#   Protocol-Independent Commands (ip route <prefix> /<length> <hop> metric <1-255>,
#   default 4). DHCP relay servers are one list for the whole switch there.
# - ArubaOS-Switch: "vlan <id>" with name, ip address and ip helper-address. The AnyCLI
#   resource /cli keeps the context between calls (REST API guide 16.09, AnyCLI RestAPIs).
# - SONiC: sonic-utilities doc/Command-Reference.md (config vlan, interface ip, interface
#   vrf, loopback, route) and config/main.py for the STATIC_ROUTE entries.

SWITCH_GAPS: dict[str, dict[str, tuple[str, ...]]] = {
    # The fields a platform does not take, by topic.
    "junos": {"interfaces": ("relays",), "routes": ("name",)},
    "os10": {
        "interfaces": ("description",),
        "routes": ("name",),
        # No Dell page read here shows the words for these two in a rule.
        "acls": ("established", "log"),
    },
    "cbs": {
        "interfaces": ("description", "relays", "vrf", "enabled"),
        "routes": ("name", "vrf"),
    },
    "aoss": {
        "interfaces": ("description", "vrf", "enabled"),
        "routes": ("name", "vrf"),
    },
    "sonic": {
        "vlans": ("name",),
        "interfaces": ("description", "relays", "enabled"),
        "routes": ("name", "distance"),
    },
}
SWITCH_KINDS = {
    "junos": ("vlan", "loopback"),
    "os10": ("vlan", "loopback"),
    "cbs": ("vlan",),
    "aoss": ("vlan",),
    "sonic": ("vlan", "loopback"),
}
# What a route without a distance gets. The others use 1.
ROUTE_DEFAULT = {"junos": 5, "cbs": 4}
# The switch keeps a change through a restart only after this. config_save.py has the rest.
SWITCH_SAVES = {"os10": "write memory", "sonic": "sudo config save -y"}
SWITCH_UNDOES = ("iosxe", "ios", "nxos", "eos", "aoscx", "junos")
JUNOS_CONFIRM = 3  # Minutes, as UNDO_SECONDS.
_OTHER_NAMES = {
    "junos": {"vlan": "irb.{}", "loopback": "lo0.{}", "lag": "ae{}"},
    "os10": {"vlan": "vlan{}", "loopback": "loopback{}", "lag": "port-channel{}"},
    "cbs": {"vlan": "vlan {}"},
    "aoss": {"vlan": "vlan {}"},
    "sonic": {"vlan": "Vlan{}", "loopback": "Loopback{}"},
}
_OTHER_MANAGEMENT = {
    "junos": r"(?:fxp0|me0|vme|em\d+)\.\d+",
    "os10": r"mgmt\d+(?:/\d+)*",
    "sonic": r"eth0",
}


def _other_kind(platform, name):
    for kind, form in _OTHER_NAMES[platform].items():
        if re.fullmatch(re.escape(form).replace(r"\{\}", r"\d+"), name):
            return kind
    if re.fullmatch(_OTHER_MANAGEMENT.get(platform, r"(?!)"), name):
        return "management"
    return "port"


def _plain_row(platform, name, **values):
    return {
        "name": name,
        "kind": _other_kind(platform, name),
        "enabled": True,
        "description": "",
        "vrf": "",
        "address": "",
        "secondary": [],
        "relays": [],
        "acl_in": "",
        "acl_out": "",
        "other": [],
        **values,
    }


def _plain_state(vlans, interfaces, routes, vrfs, routing=None, gateway=False):
    return {
        "vlans": sorted(vlans, key=lambda v: v["id"]),
        "interfaces": sorted(interfaces, key=lambda r: _natural(r["name"])),
        "routes": sorted(
            routes, key=lambda r: (r["vrf"], ipaddress.ip_network(r["prefix"]))
        ),
        "lags": [],
        "ports": [],
        "stp": None,
        "acls": [],
        "vrfs": sorted(set(vrfs)),
        "routing": routing,
        "gateway": gateway,
        "mirrors": [],
    }


def _add_address(row, text):
    text = str(ipaddress.IPv4Interface(text))
    if row["address"]:
        row["secondary"].append(text)
    else:
        row["address"] = text


def _route_row(platform, vrf, prefix, hop, distance=None, locked=False):
    try:
        hop = _ip(hop)
    except ValueError:
        locked = True
    if distance == ROUTE_DEFAULT.get(platform, 1):
        distance = None
    return {
        "vrf": vrf,
        "prefix": str(ipaddress.IPv4Network(prefix)),
        "next_hop": hop,
        "name": "",
        "distance": distance,
        "locked": locked,
    }


def _state_junos(text):
    """From "show configuration | display set"."""
    vlans: dict[str, dict] = {}
    rows: dict[str, dict] = {}
    routes: dict[tuple[str, str], dict] = {}
    vrfs: list[str] = []
    off: set[str] = set()
    seen = False
    for raw in text.replace("\r", "").splitlines():
        line = raw.strip()
        if not line.startswith(("set ", "deactivate ")):
            continue
        verb, *w = (
            found[1] if found[1] is not None else found[2]
            for found in re.finditer(r'"((?:[^"\\]|\\.)*)"|([^\s"]+)', line)
        )
        seen = True
        vrf = ""
        if w[:1] == ["routing-instances"] and len(w) > 2:
            vrf, w = w[1], w[2:]
            vrfs.append(vrf)
            if w[:1] == ["interface"] and len(w) == 2:
                rows.setdefault(w[1], _plain_row("junos", w[1]))["vrf"] = vrf
                continue
        if w[:1] == ["vlans"] and len(w) >= 4 and verb == "set":
            if w[2] == "vlan-id" and w[3].isdecimal():
                vlans.setdefault(w[1], {})["id"] = int(w[3])
            elif w[2] == "l3-interface":
                vlans.setdefault(w[1], {})["l3"] = w[3]
        elif w[:1] == ["interfaces"] and len(w) >= 4 and w[2] == "unit":
            name, rest = f"{w[1]}.{w[3]}", w[4:]
            row = rows.setdefault(name, _plain_row("junos", name))
            if verb == "deactivate":
                off.add(name)
            elif rest[:1] == ["description"] and len(rest) == 2:
                row["description"] = rest[1][:240]
            elif rest == ["disable"]:
                row["enabled"] = False
            elif rest[:3] == ["family", "inet", "address"] and len(rest) >= 4:
                if rest[3] not in (row["address"], *row["secondary"]):
                    _add_address(row, rest[3])
                if len(rest) > 4:
                    row["other"].append(rest[4][:40])
            elif rest and rest != ["family", "inet"]:
                row["other"].append(" ".join(rest[:2])[:40])
        elif w[:3] == ["routing-options", "static", "route"] and len(w) >= 4:
            if ":" in w[3]:
                continue
            route = routes.setdefault((vrf, w[3]), {"hops": [], "locked": False})
            if verb == "set" and w[4:5] == ["next-hop"] and len(w) == 6:
                route["hops"].append(w[5])
            elif verb == "set" and w[4:5] == ["preference"] and len(w) == 6:
                route["distance"] = int(w[5])
            elif len(w) > 4 or verb != "set":
                route["locked"] = True
    if not seen:
        raise PortProblem("unreadable")
    for name, vlan in vlans.items():
        if row := rows.get(vlan.get("l3", "")):
            row["other"].append(f"VLAN {name}"[:40])
    for name in off:
        rows[name]["other"].append("inactive")
    for row in rows.values():
        row["other"] = sorted(set(row["other"]))[:20]
    found = []
    for (vrf, prefix), route in routes.items():
        for hop in route["hops"] or ["discard"]:
            found.append(
                _route_row(
                    "junos",
                    vrf,
                    prefix,
                    hop,
                    route.get("distance"),
                    route["locked"] or len(route["hops"]) != 1,
                )
            )
    state = _plain_state(
        [{"id": v["id"], "name": name} for name, v in vlans.items() if "id" in v],
        [
            r
            for r in rows.values()
            if r["address"] or r["vrf"] or r["kind"] in ("vlan", "loopback")
        ],
        found,
        vrfs,
    )
    state["lags"], state["ports"], state["lag_count"] = _junos_lags(text)
    return state


def _junos_lags(text):
    """The aggregated interfaces of Junos, its ports, and how many aeN it has room for."""
    names: list[str] = []
    lacp: dict[int, str] = {}
    count = 0
    for line in text.replace("\r", "").splitlines():
        w = line.split()
        if w[:2] == ["set", "interfaces"] and len(w) > 3:
            if port_name("junos", w[2]) == w[2] and w[2] not in names:
                names.append(w[2])
            if (
                w[3:5] == ["aggregated-ether-options", "lacp"]
                and len(w) == 6
                and re.fullmatch(r"ae\d+", w[2])
                and w[5] in ("active", "passive")
            ):
                lacp[int(w[2][2:])] = w[5]
        elif w[:5] == [
            "set",
            "chassis",
            "aggregated-devices",
            "ethernet",
            "device-count",
        ]:
            count = int(w[5]) if len(w) == 6 and w[5].isdecimal() else 0
    ports, lags = [], []
    read = {name: _port_junos(name, text) for name in names}
    channel = lambda c: (
        int(c[2:]) if isinstance(c, str) and re.fullmatch(r"ae\d+", c) else None
    )
    for name, port in read.items():
        if not name.startswith("ae"):
            ports.append(
                {
                    "name": name,
                    "mode": port["mode"],
                    "channel": channel(port["channel"]),
                    "enabled": port["enabled"],
                }
            )
    for name, port in read.items():
        if not name.startswith("ae"):
            continue
        number = int(name[2:])
        members = [p["name"] for p in ports if p["channel"] == number]
        lags.append(
            {
                "id": number,
                "description": port["description"][:240],
                "lacp": lacp.get(number, "on") if members else "",
                "members": sorted(members, key=_natural),
                **{k: port[k] for k in LAG_VLANS},
            }
        )
    return (
        sorted(lags, key=lambda r: r["id"]),
        sorted(ports, key=lambda r: _natural(r["name"])),
        count,
    )


def switch_room(platform, state, topic, before, after):
    """Lines that go first because of what else the switch holds. Junos has only as many
    aeN as its device-count says, and lowering that number takes others away."""
    if (
        platform == "junos"
        and topic == "lags"
        and after
        and not before
        and after["id"] >= (state.get("lag_count") or 0)
    ):
        return [
            "set chassis aggregated-devices ethernet device-count "
            + str(after["id"] + 1)
        ]
    return []


def _state_cli(platform, text):
    """From the running configuration of OS10, Cisco Business or ArubaOS-Switch."""
    parts = _sections(text)
    if not any(
        re.match(r"(?:hostname|version|interface|vlan|config-file-header)\b", head)
        for head, _ in parts
    ):
        raise PortProblem("unreadable")
    vlans: dict[int, str] = {}
    rows: list[dict] = []
    routes, vrfs, acls = [], [], []
    routing = {"cbs": True, "aoss": False}.get(platform)
    gateway = False
    if platform == "cbs":
        vlans[1] = ""
    for head, lines in parts:
        if found := re.fullmatch(r"(?:interface )?vlan ?(\d+)", head):
            name = _OTHER_NAMES[platform]["vlan"].format(found[1])
            if platform != "cbs" or head.startswith("interface"):
                vlans.setdefault(int(found[1]), "")
        elif platform == "cbs" and (found := re.fullmatch(r"vlan ([\d,-]+)", head)):
            for number in vlan_members(found[1]):
                vlans.setdefault(number, "")
            continue
        elif found := re.fullmatch(r"interface (\S.*)", head):
            name = found[1]
        else:
            if platform == "os10" and (
                found := re.fullmatch(r"ip access-list (\S+)", head)
            ):
                rules = [x.removeprefix("seq ") for x in lines]
                plain = bool(ACL_NAME.fullmatch(found[1])) and all(
                    x.startswith("seq ") for x in lines
                )
                acls.append(_switch_acl(found[1], rules, plain))
                if acls[-1]["rules"] is not None and not _other_ok(
                    "os10", "acls", acls[-1]
                ):
                    acls[-1]["rules"] = None
            if found := re.fullmatch(r"ip vrf (\S+)", head):
                vrfs.append(found[1])
            elif head in ("ip routing", "no ip routing"):
                routing = None if platform == "os10" else head == "ip routing"
            elif head.startswith("ip default-gateway "):
                gateway = True
            elif head.startswith("ip route "):
                with contextlib.suppress(ValueError, IndexError):
                    routes.append(_cli_route(platform, head.split()[2:]))
            continue
        row = _plain_row(platform, name)
        for line in lines:
            if found := re.fullmatch(
                r"ip address (\d[\d.]+)(?: ?/| )(\d[\d.]*)( secondary)?", line
            ):
                _add_address(row, f"{found[1]}/{found[2]}")
            elif found := re.fullmatch(r"ip helper-address (\d[\d.]+)", line):
                row["relays"].append(found[1])
            elif found := re.fullmatch(r"ip vrf forwarding (\S+)", line):
                row["vrf"] = found[1]
            elif platform == "os10" and (
                found := re.fullmatch(r"ip access-group (\S+) (in|out)", line)
            ):
                row["acl_" + found[2]] = found[1]
            elif found := re.fullmatch(r"(name|description) (.*)", line):
                if row["kind"] == "vlan":
                    vlans[int(name.removeprefix("vlan"))] = found[2].strip('"')[:128]
            elif line == "shutdown":
                row["enabled"] = False
            elif re.match(r"(?:ip|ipv6|vrrp|vrrp-group) ", line):
                row["other"].append(" ".join(line.split()[:2])[:40])
        row["other"] = sorted(set(row["other"]))[:20]
        if (
            row["address"]
            or row["vrf"]
            or row["relays"]
            or row["kind"] == "loopback"
            or (row["kind"] == "vlan" and (row["acl_in"] or row["acl_out"]))
        ):
            rows.append(row)
    if platform in ("cbs", "aoss"):
        for row in rows:
            row["enabled"] = True
    state = _plain_state(
        [{"id": n, "name": name} for n, name in vlans.items()],
        rows,
        routes,
        vrfs,
        routing,
        gateway,
    )
    if platform == "os10":
        state["lags"], state["ports"] = _os10_lags(text)
        state["stp"] = _os10_stp(parts)
        state["acls"] = sorted(acls, key=lambda a: a["name"])
    if platform == "cbs":
        state["stp"] = _cbs_stp(parts)
        state["lags"], state["ports"] = _cbs_lags(text)
    return state


def _os10_stp(parts):
    """Mode and bridge priorities. The one priority of the switch is that of the mode it
    runs: "rstp priority" or "mst 0 priority"."""
    mode, whole, each = "rapid-pvst", {}, {}
    for head, _ in parts:
        if found := re.fullmatch(r"spanning-tree mode (\S+)", head):
            mode = found[1]
        elif head == "spanning-tree disable":
            mode = "disabled"  # Not one of STP_MODES: shown and left alone.
        elif found := re.fullmatch(r"spanning-tree (rstp|mst 0) priority (\d+)", head):
            whole[found[1].split()[0]] = int(found[2])
        elif found := re.fullmatch(r"spanning-tree vlan (\S+) priority (\d+)", head):
            with contextlib.suppress(ValueError):
                each.update(dict.fromkeys(vlan_members(found[1]), int(found[2])))
    return {
        "mode": mode,
        "priority": whole.get(mode, STP_DEFAULT),
        "vlans": stp_rows(each),
    }


def _os10_stp_lines(before, after):
    out = []
    turned = before["mode"] != after["mode"]
    if turned:
        out.append(f"spanning-tree mode {after['mode']}")
    if after["mode"] in ("rstp", "mst") and (
        turned or before["priority"] != after["priority"]
    ):
        # Each mode keeps its own: said again when the mode changes.
        word = "rstp" if after["mode"] == "rstp" else "mst 0"
        value = after["priority"]
        out.append(
            f"spanning-tree {word} priority {value}"
            if value != STP_DEFAULT
            else f"no spanning-tree {word} priority"
        )
    same = {"mode": after["mode"], "priority": after["priority"]}
    return out + _stp_lines("os10", {**before, **same}, after)


def _cbs_stp(parts):
    """Cisco Business (CLI guide, "Spanning Tree Commands"): "spanning-tree mode
    stp|rstp|mst|pvst|rapid-pvst", RSTP when unsaid, and one bridge priority,
    "spanning-tree priority <0-61440>", for RSTP and for the common tree of MST."""
    mode, priority = "rstp", STP_DEFAULT
    for head, _ in parts:
        if found := re.fullmatch(r"spanning-tree mode (\S+)", head):
            mode = found[1]
        elif head == "no spanning-tree":
            mode = "disabled"  # Not one of STP_MODES: shown and left alone.
        elif found := re.fullmatch(r"spanning-tree priority (\d+)", head):
            priority = int(found[1])
    return {"mode": mode, "priority": priority, "vlans": []}


def _cbs_stp_lines(before, after):
    out = []
    if before["mode"] != after["mode"]:
        out.append(f"spanning-tree mode {after['mode']}")
    if before["priority"] != after["priority"]:
        value = after["priority"]
        out.append(
            f"spanning-tree priority {value}"
            if value != STP_DEFAULT
            else "no spanning-tree priority"
        )
    return out


def _os10_lags(text):
    """The port-channels of OS10, and its ports with the one each belongs to."""
    ports, channels, modes = [], {}, {}
    for head, lines in _sections(text):
        found = re.fullmatch(r"interface (ethernet\S+|port-channel ?\d+)", head)
        if not found:
            continue
        name = found[1].replace(" ", "")
        try:
            port = _port_os10(name, text)
        except (ValueError, PortProblem):
            continue
        if name.startswith("port-channel"):
            channels[int(name.removeprefix("port-channel"))] = port
            continue
        ports.append(
            {k: port[k] for k in ("mode", "channel", "enabled")} | {"name": name}
        )
        for line in lines:
            if joined := re.fullmatch(r"channel-group (\d+)(?: mode (\S+))?", line):
                modes.setdefault(int(joined[1]), set()).add(joined[2] or "on")
    lags = []
    for number, port in channels.items():
        members = [p["name"] for p in ports if p["channel"] == number]
        found = modes.get(number, set())
        lags.append(
            {
                "id": number,
                "description": port["description"],
                "lacp": ""
                if not members
                else found.pop()
                if len(found) == 1
                else "mixed",
                "members": sorted(members, key=_natural),
                **{k: port[k] for k in LAG_VLANS},
            }
        )
    return sorted(lags, key=lambda r: r["id"]), sorted(
        ports, key=lambda r: _natural(r["name"])
    )


def _cbs_lags(text):
    """The port-channels of Cisco Business, and its ports with the one each belongs to.

    CLI guide, "Port Channel Commands" and "Ethernet Configuration Commands": the
    port-channels are there from the start, "interface po<n>" opens one, and a port
    joins with "channel-group <n> mode on|auto" (auto is LACP) and leaves with "no
    channel-group". A port-channel is listed here once it has a port."""
    ports, channels, modes = [], {}, {}
    for head, lines in _sections(text):
        found = re.fullmatch(
            r"(?i)interface (\S*Ethernet ?[\d/]+|(?:Port-Channel|po) ?\d+)", head
        )
        if not found:
            continue
        name = found[1].replace(" ", "")
        try:
            port = port_parse("cbs", name, text.replace(head, "interface " + name))
        except ValueError:
            continue
        if number := re.fullmatch(r"(?i)(?:Port-Channel|po)(\d+)", name):
            channels[int(number[1])] = port
            continue
        ports.append(
            {k: port[k] for k in ("mode", "channel", "enabled")} | {"name": name}
        )
        for line in lines:
            if joined := re.fullmatch(r"channel-group (\d+)(?: mode (\S+))?", line):
                mode = {"auto": "active", "on": "on"}.get(joined[2] or "on", "mixed")
                modes.setdefault(int(joined[1]), set()).add(mode)
    lags = []
    for number in sorted(modes):
        port = channels.get(number) or port_defaults("cbs")
        found = modes[number]
        lags.append(
            {
                "id": number,
                "description": port["description"] or "",
                "lacp": found.pop() if len(found) == 1 else "mixed",
                "members": sorted(
                    (p["name"] for p in ports if p["channel"] == number), key=_natural
                ),
                **{k: port[k] for k in LAG_VLANS},
            }
        )
    return lags, sorted(ports, key=lambda r: _natural(r["name"]))


def _cbs_lag_lines(before, after):
    number = (before or after)["id"]
    old, new = before.get("members", []), after.get("members", [])
    blank = {**port_defaults("cbs"), "mode": "access"}
    held = lambda item: {**blank, **{k: item[k] for k in (*LAG_VLANS, "description")}}
    out = []
    for port in old:
        if port not in new:
            # Shut first: two live cables without a LAG are a loop.
            out += [f"interface {port}", " shutdown", " no channel-group", "exit"]
    # The port-channel stays when its last port leaves: it goes back to how it began.
    was = held(before) if before else blank
    now = held(after) if after else blank
    if before and after:
        now = {**was, "description": after["description"]}
    lines = port_lines("cbs", f"po{number}", was, now)
    if lines:
        out += [*lines, "exit"]
    word = {"active": "auto", "on": "on"}.get(after.get("lacp"), "on")
    for port in new:
        if port not in old:
            out += [
                f"interface {port}",
                f" channel-group {number} mode {word}",
                " no shutdown",
                "exit",
            ]
    return out


def _os10_lag_lines(before, after):
    number = (before or after)["id"]
    old, new = before.get("members", []), after.get("members", [])
    out = []
    for port in old:
        if port not in new:
            # Shut first: two live cables without a LAG are a loop.
            out += [f"interface {port}", " shutdown", " no channel-group", "exit"]
    if not after:
        return [*out, f"no interface port-channel {number}"]
    body = []
    if before.get("description", "") != after["description"]:
        text = after["description"]
        body.append(f"description {text}" if text else "no description")
    if not before:
        # A new port-channel is an access port in VLAN 1.
        blank = other_settled(
            {**port_defaults("os10"), "mode": "access", "access_vlan": 1}
        )
        wanted = other_settled({**blank, **{k: after[k] for k in LAG_VLANS}})
        lines = other_port_lines("os10", f"port-channel{number}", blank, wanted)
        body += [x.strip() for x in lines[1:]]
        body.append("no shutdown")
    if body:
        out += [f"interface port-channel{number}", *(" " + x for x in body), "exit"]
    for port in new:
        if port not in old:
            out += [
                f"interface {port}",
                f" channel-group {number} mode {after['lacp']}",
                " no shutdown",
                "exit",
            ]
    return out


def _cli_route(platform, words):
    """One "ip route" line, after those two words."""
    words, vrf = list(words), ""
    if words[0] == "vrf":
        vrf, words = words[1], words[2:]
    first = words.pop(0)
    if "/" not in first:
        # "10.0.0.0 255.0.0.0", or "10.0.0.0 /8" on Cisco Business.
        first += "/" + words.pop(0).lstrip("/")
    hop, distance, locked = words.pop(0), None, False
    while words:
        word = words.pop(0)
        if word in ("metric", "distance") and words and platform != "os10":
            # On ArubaOS-Switch the metric is another setting.
            if word == ("distance" if platform == "aoss" else "metric"):
                distance = int(words.pop(0))
                continue
            locked = True
            words.pop(0)
        elif platform == "os10" and word.isdecimal():
            distance = int(word)
        else:
            locked = True
    return _route_row(platform, vrf, first, hop, distance, locked)


def _state_sonic(text):
    """From the JSON of "show runningconfiguration all"."""
    data = json.loads(text)
    if not isinstance(data, dict) or "DEVICE_METADATA" not in data:
        raise PortProblem("unreadable")
    table = lambda name: data[name] if isinstance(data.get(name), dict) else {}
    rows: dict[str, dict] = {}
    for name in (
        "VLAN_INTERFACE",
        "LOOPBACK_INTERFACE",
        "INTERFACE",
        "PORTCHANNEL_INTERFACE",
        "MGMT_INTERFACE",
    ):
        for key, value in table(name).items():
            port, _, address = key.partition("|")
            row = rows.setdefault(port, _plain_row("sonic", port))
            if address and ":" not in address:
                _add_address(row, address)
            elif isinstance(value, dict) and value.get("vrf_name"):
                row["vrf"] = str(value["vrf_name"])
    routes = []
    for key, value in table("STATIC_ROUTE").items():
        vrf, _, prefix = key.rpartition("|")
        vrf = "" if vrf == "default" else vrf
        if ":" in prefix or not isinstance(value, dict):
            continue
        hop = str(value.get("nexthop", ""))
        locked = (
            str(value.get("ifname") or "") != ""
            or "true" in str(value.get("blackhole", "")).lower()
            or str(value.get("nexthop-vrf") or vrf) not in (vrf, "default")
            or str(value.get("distance") or "0") not in ("0", "1")
        )
        routes.append(_route_row("sonic", vrf, prefix, hop or "none", None, locked))
    return _plain_state(
        [
            {"id": int(name[4:]), "name": ""}
            for name in table("VLAN")
            if re.fullmatch(r"Vlan\d+", name)
        ],
        [
            r
            for r in rows.values()
            if r["address"] or r["vrf"] or r["kind"] == "loopback"
        ],
        routes,
        list(table("VRF")),
    )


def _junos_lag_lines(before, after):
    number = (before or after)["id"]
    ae = f"interfaces ae{number}"
    family = f"{ae} unit 0 family ethernet-switching"
    old, new = before.get("members", []), after.get("members", [])
    out = []
    for port in old:
        if port not in new:
            # Off as it leaves: two live cables without a LAG are a loop.
            out += [
                f"delete interfaces {port} ether-options 802.3ad",
                f"set interfaces {port} disable",
            ]
    if not after:
        return [*out, f"delete {ae}"]
    if before.get("description", "") != after["description"]:
        text = after["description"]
        out.append(
            f'set {ae} description "{text}"' if text else f"delete {ae} description"
        )
    if not before:
        if after["lacp"] in ("active", "passive"):
            out.append(f"set {ae} aggregated-ether-options lacp {after['lacp']}")
        out.append(f"set {family} interface-mode {after['mode']}")
        untagged, tagged = _port_tags(after)
        if after["mode"] == "trunk" and untagged is not None:
            out.append(f"set {ae} native-vlan-id {untagged}")
        if tagged == "all":
            out.append(f"set {family} vlan members all")
        else:
            listed = sorted(tagged | ({untagged} - {None}))
            out += [f"set {family} vlan members {v}" for v in listed]
    for port in new:
        if port not in old:
            out += [
                # A member has no unit of its own.
                f"delete interfaces {port} unit 0",
                f"set interfaces {port} ether-options 802.3ad ae{number}",
            ]
    return out


def _stp_junos(text):
    """Junos (Spanning-Tree Protocols User Guide): "set protocols rstp|mstp
    bridge-priority 16k", in steps of 4k up to 60k; 32k when unsaid."""
    seen, each, off = set(), {}, set()
    for raw in text.replace("\r", "").splitlines():
        w = raw.split()
        if len(w) < 3 or w[1] != "protocols":
            continue
        if w[2] not in ("rstp", "mstp", "vstp", "stp"):
            continue
        if w[0] == "deactivate" and len(w) == 3:
            off.add(w[2])
        elif w[0] == "set":
            seen.add(w[2])
            if w[3:4] == ["bridge-priority"] and len(w) == 5:
                found = re.fullmatch(r"(\d+)(k?)", w[4])
                each[w[2]] = (
                    int(found[1]) * (1024 if found[2] else 1) if found else None
                )
    seen -= off
    # None, or more than one: shown and left alone, as is a priority that is no step.
    mode = seen.pop() if len(seen) == 1 else "mixed" if seen else "disabled"
    priority = each.get(mode, STP_DEFAULT)
    if priority is None or priority % 4096:
        mode, priority = "other", STP_DEFAULT
    return {"mode": mode, "priority": priority, "vlans": []}


def _junos_stp_lines(before, after):
    if before["priority"] == after["priority"]:
        return []
    base, value = f"protocols {after['mode']} bridge-priority", after["priority"]
    if value == STP_DEFAULT:
        return [f"delete {base}"]
    return [f"set {base} {f'{value // 1024}k' if value else '0'}"]


def _junos_lines(topic, before, after):
    if topic == "lags":
        return _junos_lag_lines(before, after)
    if topic == "stp":
        return _junos_stp_lines(before, after)
    if topic == "vlans":
        if not after:
            return [f"delete vlans {before['name']}"]
        return [f"set vlans {after['name']} vlan-id {after['id']}"]
    if topic == "routes":
        path = lambda r: (
            (f"routing-instances {r['vrf']} " if r["vrf"] else "")
            + f"routing-options static route {r['prefix']}"
        )
        out = [f"delete {path(before)}"] if before else []
        if after:
            out.append(f"set {path(after)} next-hop {after['next_hop']}")
            if after["distance"]:
                out.append(f"set {path(after)} preference {after['distance']}")
        return out
    item = after or before
    port, unit = item["name"].split(".")
    base = f"interfaces {port} unit {unit}"
    vlan = next((x[5:] for x in item["other"] if x.startswith("VLAN ")), "")
    bind = lambda vrf: f"routing-instances {vrf} interface {item['name']}"
    out = []
    if not after:
        out.append(f"delete {base}")
        if vlan:
            out.append(f"delete vlans {vlan} l3-interface")
        return out + ([f"delete {bind(before['vrf'])}"] if before["vrf"] else [])
    was = before or _plain_row("junos", item["name"])
    if was["address"] != after["address"]:
        if was["address"]:
            out.append(f"delete {base} family inet address {was['address']}")
        if after["address"]:
            out.append(f"set {base} family inet address {after['address']}")
    if was["description"] != after["description"]:
        out.append(
            f'set {base} description "{after["description"]}"'
            if after["description"]
            else f"delete {base} description"
        )
    if was["enabled"] != after["enabled"]:
        out.append(f"{'delete' if after['enabled'] else 'set'} {base} disable")
    if was["vrf"] != after["vrf"]:
        out += [f"delete {bind(was['vrf'])}"] if was["vrf"] else []
        out += [f"set {bind(after['vrf'])}"] if after["vrf"] else []
    if vlan and not before:
        out.append(f"set vlans {vlan} l3-interface {item['name']}")
    return out


def _sonic_lines(topic, before, after):
    if topic == "vlans":
        return [
            f"sudo config vlan {'add' if after else 'del'} {(after or before)['id']}"
        ]
    if topic == "routes":
        line = lambda verb, r: (
            f"sudo config route {verb} prefix"
            + (f" vrf {r['vrf']}" if r["vrf"] else "")
            + f" {r['prefix']} nexthop {r['next_hop']}"
        )
        return ([line("del", before)] if before else []) + (
            [line("add", after)] if after else []
        )
    name = (after or before)["name"]
    was, new = before or _plain_row("sonic", name), after or _plain_row("sonic", name)
    if before and after and all(was[k] == new[k] for k in ("address", "vrf")):
        return []
    config = "sudo config interface"
    if new["kind"] == "loopback":
        # Taking the last address off one removes it. It is made again.
        out = [f"sudo config loopback del {name}"] if before else []
        if after:
            out.append(f"sudo config loopback add {name}")
        was = _plain_row("sonic", name)
    else:
        out = []
        if was["address"]:
            out.append(f"{config} ip remove {name} {was['address']}")
    # Moving it to another VRF takes the addresses off.
    if was["vrf"] and was["vrf"] != new["vrf"]:
        out.append(f"{config} vrf unbind {name}")
    if new["vrf"] and was["vrf"] != new["vrf"]:
        out.append(f"{config} vrf bind {name} {new['vrf']}")
    if new["address"]:
        out.append(f"{config} ip add {name} {new['address']}")
    return out


def _cli_lines(platform, topic, before, after):
    """OS10, Cisco Business and ArubaOS-Switch."""
    item = after or before
    if topic == "lags":
        return (
            _cbs_lag_lines(before, after)
            if platform == "cbs"
            else _os10_lag_lines(before, after)
        )
    if topic == "stp":
        return (
            _cbs_stp_lines(before, after)
            if platform == "cbs"
            else _os10_stp_lines(before, after)
        )
    if topic == "acls":
        # As the others write a list, with "seq" before each number.
        lines = _acl_lines("os10", before, after)
        seq = lambda x: " " + re.sub(r"^(no )?(?=\d)", r"\1seq ", x.strip())
        return (
            [lines[0], *map(seq, lines[1:]), *(["exit"] if after else [])]
            if lines
            else []
        )
    if topic == "routing":
        return ["ip routing" if after["enabled"] else "no ip routing"]
    if topic == "routes":
        return [
            line
            for line in (
                before and "no " + _cli_route_line(platform, before, False),
                after and _cli_route_line(platform, after),
            )
            if line
        ]
    if topic == "vlans":
        number = item["id"]
        word = {"os10": f"interface vlan{number}", "cbs": f"interface vlan {number}"}
        section = word.get(platform, f"vlan {number}")
        name = item["name"]
        if platform != "cbs":
            if not after:
                return ["no " + section]
        elif not after or not before:
            verb = "vlan" if after else "no vlan"
            base = ["vlan database", f" {verb} {number}", "exit"]
            if not after or not name:
                return base
        else:
            base = []
        label = "description" if platform == "os10" else "name"
        quoted = f'"{name}"' if platform == "aoss" or " " in name else name
        inner = [f" {label} {quoted}"] if name else [f" no {label}"] * bool(before)
        return [*(base if platform == "cbs" else ()), section, *inner, "exit"]
    was = before or _plain_row(platform, item["name"])
    new = after or _plain_row(platform, item["name"])
    if platform == "os10" and item["kind"] == "loopback" and not after:
        return [f"no interface {item['name']}"]
    out = [f"no ip helper-address {x}" for x in was["relays"] if x not in new["relays"]]
    moved = was["vrf"] != new["vrf"]

    def address(text):
        if platform == "os10":
            return "ip address " + text
        found = ipaddress.IPv4Interface(text)
        return f"ip address {found.ip} {found.netmask}"

    if was["address"] and (moved or was["address"] != new["address"]):
        if platform == "aoss":
            out.append("no " + address(was["address"]))
        elif moved or not new["address"]:
            out.append("no ip address")
    if moved:
        # OS10 wants the address gone before the VRF changes.
        out.append(
            f"ip vrf forwarding {new['vrf']}" if new["vrf"] else "no ip vrf forwarding"
        )
    if new["address"] and (moved or was["address"] != new["address"]):
        out.append(address(new["address"]))
    out += [f"ip helper-address {x}" for x in new["relays"] if x not in was["relays"]]
    if platform == "os10":
        for way in ("in", "out"):
            old, name = was["acl_" + way], new["acl_" + way]
            if old and old != name:
                out.append(f"no ip access-group {old} {way}")
            if name and old != name:
                out.append(f"ip access-group {name} {way}")
    if (
        platform == "os10"
        and after
        and (not before or was["enabled"] != new["enabled"])
    ):
        out.append("no shutdown" if new["enabled"] else "shutdown")
    if not out:
        return []
    head = item["name"] if platform == "aoss" else f"interface {item['name']}"
    return [head, *(" " + x for x in out), "exit"]


def _cli_route_line(platform, r, whole=True):
    net = ipaddress.IPv4Network(r["prefix"])
    where = str(net) if platform == "os10" else f"{net.network_address} {net.netmask}"
    vrf = f"vrf {r['vrf']} " if r["vrf"] else ""
    word = {"cbs": "metric ", "aoss": "distance "}.get(platform, "")
    distance = f" {word}{r['distance']}" if r["distance"] and whole else ""
    return f"ip route {vrf}{where} {r['next_hop']}{distance}"


def _other_lines(platform, topic, before, after):
    if platform == "junos":
        return _junos_lines(topic, before, after)
    if platform == "sonic":
        return _sonic_lines(topic, before, after)
    return _cli_lines(platform, topic, before, after)


def _other_state(platform, text):
    if platform == "junos":
        return {
            **_state_junos(text),
            "mirrors": _mirrors_junos(text),
            "stp": _stp_junos(text),
        }
    if platform == "sonic":
        return _state_sonic(text)
    state = _state_cli(platform, text)
    if "mirrors" in SWITCH_TOPICS[platform]:
        state["mirrors"] = mirror_state(platform, _sections(text))
    return state


def _other_ok(platform, topic, x):
    """What these platforms ask of an item beyond _item_ok."""
    empty = {"enabled": True, "relays": [], "distance": None}
    if any(
        x[f] != empty.get(f, "") for f in SWITCH_GAPS[platform].get(topic, ()) if f in x
    ):
        return False
    if topic == "stp" and platform in ("cbs", "junos"):
        return not x["vlans"]  # One tree, one priority.
    if topic == "vlans" and platform == "junos":
        # Names its VLANs, and only by a word that is no number.
        return bool(re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,31}", x["name"]))
    if topic == "acls":
        return not any(
            r[f] for r in x["rules"] for f in SWITCH_GAPS[platform].get("acls", ())
        )
    if topic == "lags":
        if platform == "cbs" and (not x["members"] or x["lacp"] == "passive"):
            # One exists here by its ports, and LACP is "auto": there is no passive.
            return False
        # _other_kind calls every other name a port: a member is named as one here.
        return all(
            port_name(platform, p) == p
            and not p.lower().startswith(("port-channel", "ae"))
            for p in x["members"]
        )
    if topic == "interfaces":
        if x["kind"] not in SWITCH_KINDS[platform] or x["secondary"]:
            return False
        if platform == "junos":
            return all(
                re.fullmatch(r"VLAN [A-Za-z][A-Za-z0-9_-]*", o) for o in x["other"]
            )
    return True


class _Shell:
    """Shows and sends lines for _SwitchAdapter on one of these platforms."""

    async def show(self, line) -> str:
        raise NotImplementedError

    async def send(self, lines):
        raise NotImplementedError

    async def confirm(self):
        """The change is already in effect."""

    async def save(self):
        """Keep the change through a restart, where that is a command of its own."""


class _JunosShell(_Shell):
    PROMPT = re.compile(r"(?:^|\n)[\w.@:-]*[\w-][>#%] ?$")
    REFUSED = re.compile(
        r"(?im)^\s*(?:error:|syntax error|unknown command|missing argument|invalid )"
        r"|^\s+\^\s*$"
    )
    ROOM = 8 * 1024 * 1024

    def __init__(self, proc):
        self.proc = proc
        self.ready = False

    async def _until(self, seconds):
        parts, size, tail = [], 0, ""
        async with asyncio.timeout(seconds):
            while not self.PROMPT.search(tail):
                block = await self.proc.stdout.read(65536)
                size += len(block)
                if not block or size > self.ROOM:
                    raise ConnectionError()
                block = _SwitchShell.ANSI.sub("", block).replace("\r", "")
                parts.append(block)
                tail = (tail + block)[-400:]
        return "".join(parts)

    async def _line(self, line, seconds=20):
        self.proc.stdin.write(line + "\n")
        text = (await self._until(seconds)).partition("\n")[2]
        if PORT_DENIED.search(text):
            raise PortProblem("refused")
        return text

    async def _open(self):
        if self.ready:
            return
        if (await self._until(20)).rstrip().endswith("%"):
            await self._line("cli")  # root starts in the UNIX shell.
        # Otherwise a space completes the word before it.
        await self._line("set cli complete-on-space off")
        await self._line("set cli screen-width 0")
        await self._line("set cli screen-length 0")
        self.ready = True

    async def show(self, line):
        await self._open()
        self.proc.stdin.write(line + "\n")
        return (await self._until(45)).partition("\n")[2]

    async def _commit(self, lines, commit):
        """Lines in a private candidate, so nobody else's unfinished work goes along."""
        await self._open()
        if self.REFUSED.search(await self._line("configure private")):
            raise PortProblem("refused")
        done = False
        try:
            for line in lines:
                if self.REFUSED.search(await self._line(line)):
                    raise PortProblem("rejected")
            text = await self._line(commit, 60)
            done = "commit complete" in text
            if not done:
                raise PortProblem("rejected")
        finally:
            if not done:
                with contextlib.suppress(PortProblem):
                    await self._line("rollback 0")
            await self._line("exit")

    async def send(self, lines):
        await self._commit(lines, "commit")

    async def hold(self, lines):
        await self._commit(lines, f"commit confirmed {JUNOS_CONFIRM}")

    async def confirm(self):
        await self._commit([], "commit")
        # Its first line is the newest commit, with the time left when it is not final.
        if "rollback in" in await self.show("show system commit"):
            raise PortProblem("no_undo")


class _Os10Shell(_Shell):
    def __init__(self, proc):
        self.shell = _Os10Line("os10", proc)

    async def show(self, line):
        return await self.shell.show(line)

    async def send(self, lines):
        await self.shell.send(lines)

    async def save(self):
        text = await self.shell.show("write memory")
        if PORT_REFUSED.search(text):
            raise ValueError("Not saved")


class _BusinessLines(_Shell):
    # An address change asks whether the port in use belongs to the interface.
    SURE = re.compile(r"(?i)\(y/n\)[^\n]*$")

    def __init__(self, shell):
        self.shell = shell

    async def show(self, line):
        if not self.shell.privileged:
            raise PortProblem("refused")
        return await self.shell.show(line, 45)

    async def send(self, lines):
        shell = self.shell
        await shell.run("configure terminal")
        try:
            for line in lines:
                shell.proc.stdin.write(line.strip() + "\n")
                text, found = await shell.until(self.SURE, shell.PROMPT, seconds=20)
                if found is self.SURE:
                    shell.proc.stdin.write("Y\n")
                    more, _ = await shell.until(shell.PROMPT, seconds=20)
                    text += more
                if shell.REFUSED.search(text):
                    raise PortProblem("rejected")
        finally:
            await shell.run("end")


class _ArubaLines(_Shell):
    """ArubaOS-Switch over its REST API, which keeps the context between commands."""

    def __init__(self, driver, client):
        self.driver, self.client = driver, client

    async def show(self, line):
        return await self.driver.cli(self.client, line)

    async def send(self, lines):
        for line in lines:
            try:
                text = await self.driver.cli(self.client, line.strip())
            except ValueError:
                raise PortProblem("rejected") from None
            if re.search(
                r"(?im)^\s*(?:invalid input|incomplete input|ambiguous|error)", text
            ):
                raise PortProblem("rejected")


class _SonicShell(_Shell):
    def __init__(self, session):
        self.session = session

    async def _run(self, line, seconds):
        # Every value was checked. This is a shell, so nothing but plain words gets there.
        if not re.fullmatch(r"[\w./: -]+", line, re.ASCII):
            raise PortProblem("unsupported")
        return await self.session.run(
            line, check=False, timeout=seconds, encoding="utf-8"
        )

    async def show(self, line):
        found = await self._run(line, 45)
        if found.exit_status != 0:
            raise PortProblem("refused")
        return found.stdout

    async def send(self, lines):
        for line in lines:
            if (await self._run(line, 30)).exit_status != 0:
                raise PortProblem("rejected")

    async def save(self):
        await self.send([SWITCH_SAVES["sonic"]])


OTHER_SHOW = {
    "junos": "show configuration | display set | no-more",
    "os10": "show running-configuration",
    "cbs": "show running-config",
    "aoss": "show running-config",
    "sonic": "show runningconfiguration all",
}


# ---- port mirrors
# One port's traffic copied to another, for the box that inspects it (port_mirror.py).
# A mirror Stratum cannot write back as it is (VLANs as the source, a remote or a
# filtered session) is shown as locked and left alone.
#
# Vendor references (checked 2026-12-26):
# - IOS and IOS XE: "Verify SPAN and ERSPAN on Catalyst 9000" (218111): monitor session
#   <n> source interface <port> [both|rx|tx], monitor session <n> destination interface
#   <port>. A destination port carries nothing but the copy (10570).
# - NX-OS: "Configuring SPAN" (113038): switchport monitor on the destination, then
#   monitor session <n> with source interface, destination interface and no shut.
# - EOS: user manual, Data Transfer, Port Mirroring: monitor session <name> source
#   <port> both, monitor session <name> destination <port>.
# - AOS-CX: Monitoring Guide 10.13: mirror session <1-4>, source interface <port>
#   both, destination interface <port>, enable.
# - Junos (ELS): forwarding-options analyzer <name> input ingress|egress interface,
#   output interface. The output belongs to the ethernet-switching family.
# - ArubaOS-Switch: mirror <1-4> port <port>, and in each source "monitor all both
#   mirror <n>".
# - Cisco Business: 350 series CLI guide, SPAN and RSPAN Commands, sessions 1 to 7.
# - FortiSwitch: FortiLink guide, "Configuring FortiSwitch port mirroring": mirror below
#   managed-switch with status, dst, src-ingress and src-egress.
# - UniFi: port_overrides op_mode "mirror" and mirror_port_idx on the destination, as in
#   the device schema of ubiquiti-community/go-unifi.
MIRROR_MAX = {"ios": 66, "nxos": 18, "aoscx": 4, "cbs": 7, "aoss": 4}
MIRROR_SOURCES = 4
MIRROR_WAYS = ("both", "rx", "tx")
_MIRROR_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,30}")


def mirror_name(platform, state, target):
    """A name for one more mirror, or None when the switch has no number left."""
    platform = _syntax(platform)
    used = {m["name"] for m in state["mirrors"]}
    if platform == "unifi-device":
        return target
    if platform in MIRROR_MAX:
        free = (str(n) for n in range(1, MIRROR_MAX[platform] + 1))
    else:
        free = ("stratum", *(f"stratum-{n}" for n in range(2, 10)))
    return next((x for x in free if x not in used), None)


def _mirror(name):
    return {"name": name, "sources": [], "way": "both", "target": "", "locked": False}


def _mirror_ports(platform, text):
    """The full names in "Gi1/0/1 - 3 , Gi1/0/7". ValueError for anything else."""
    names = []
    for part in text.split(","):
        part = part.strip()
        span = re.fullmatch(r"(.*?)(\d+) ?- ?(\d+)", part)
        if span and platform != "aoscx":
            first, last = int(span[2]), int(span[3])
            if not first <= last < first + 64:
                raise ValueError("ports")
            parts = [f"{span[1]}{n}" for n in range(first, last + 1)]
        else:
            parts = [part]
        for one in parts:
            name = port_name(platform, one)
            if not name:
                raise ValueError("ports")
            names.append(name)
    return names


def _mirror_line(platform, item, text):
    """One statement of a session: what it copies, where to, or something else."""
    text = " ".join(text.split())
    # NX-OS and EOS name the port without the word before it.
    word = "(?:interface )?" if platform == "eos" else "interface "
    found = re.fullmatch(rf"source {word}(.+?)(?: (both|rx|tx))?", text)
    if found:
        way = found[2] or "both"
        if item["sources"] and way != item["way"]:
            raise ValueError("ways")
        item["sources"] += _mirror_ports(platform, found[1])
        item["way"] = way
        return
    found = re.fullmatch(rf"destination {word}(.+)", text)
    if not found or item["target"]:
        raise ValueError("line")
    port, _, more = found[1].partition(" ")
    (item["target"],) = _mirror_ports(platform, port)
    if more:  # Keeps VLAN tags, or lets the port take traffic as well.
        raise ValueError("line")


def _mirrored(items):
    """The mirrors that were found. One that says too little is locked as well."""
    for item in items.values():
        item["sources"] = sorted(set(item["sources"]), key=_natural)
        if not item["sources"] or not item["target"]:
            item["locked"] = True
    return sorted(items.values(), key=lambda m: _natural(m["name"]))


def mirror_state(platform, parts):
    """The mirrors in a configuration that _sections() took apart."""
    items: dict[str, dict] = {}
    named = lambda name: items.setdefault(name[:64], _mirror(name[:64]))
    for head, lines in parts:
        if platform == "aoss":
            _mirror_aoss(head, lines, named)
            continue
        word = "mirror" if platform == "aoscx" else "monitor"
        found = re.fullmatch(rf"{word} session (\S+)(?: (.+))?", head)
        if not found or found[1] in ("limit",):
            continue
        item = named(found[1])
        if platform in ("aoscx", "nxos"):
            on = "enable" if platform == "aoscx" else "no shut"
            body = [x for x in lines if x != on]
            item["locked"] |= bool(found[2]) or on not in lines
        else:
            body = [*([found[2]] if found[2] else []), *lines]
        for line in body:
            try:
                _mirror_line(platform, item, line)
            except ValueError:
                item["locked"] = True
    return _mirrored(items)


def _mirror_aoss(head, lines, named):
    if found := re.fullmatch(r"mirror (\d+) port (\S+)", head):
        named(found[1])["target"] = found[2]
    elif found := re.match(r"mirror(?:-port| (\d+)) ", head + " "):
        named(found[1] or "mirror-port")["locked"] = True
    elif re.match(r"(?:vlan|interface) ", head):
        for line in lines:
            if not line.startswith("monitor"):
                continue
            found = re.fullmatch(r"monitor all (both|in|out) mirror (\d+)", line)
            item = named(found[2] if found else "mirror-port")
            way = {"in": "rx", "out": "tx"}.get(found[1], "both") if found else ""
            if (
                not found
                or not head.startswith("interface ")
                or item["sources"]
                and item["way"] != way
            ):
                item["locked"] = True
                continue
            item["sources"].append(head[10:])
            item["way"] = way


def _mirrors_junos(text):
    items: dict[str, dict] = {}
    ways: dict[str, dict[str, set]] = {}
    for raw in text.replace("\r", "").splitlines():
        found = re.fullmatch(
            r"(set|deactivate) forwarding-options analyzer (\S+)(?: (.+))?", raw.strip()
        )
        if not found:
            continue
        name = found[2].strip('"')[:64]
        item = items.setdefault(name, _mirror(name))
        side = ways.setdefault(name, {"ingress": set(), "egress": set()})
        line = re.fullmatch(
            r"(?:input (ingress|egress)|output) interface (\S+?)\.0", found[3] or ""
        )
        port = line and port_name("junos", line[2])
        if found[1] != "set" or not port:
            item["locked"] = True
        elif line[1]:
            side[line[1]].add(port)
        else:
            item["target"] = port
    for name, side in ways.items():
        into, out = side["ingress"], side["egress"]
        items[name]["sources"] = list(into | out)
        items[name]["way"] = "both" if into and out else "rx" if into else "tx"
        if into and out and into != out:
            items[name]["locked"] = True
    return _mirrored(items)


def mirror_ok(platform, x):
    """Whether these are the values of a mirror that Stratum writes."""
    platform = _syntax(platform)
    known = lambda p: isinstance(p, str) and port_name(platform, p) == p
    name, top = x["name"], MIRROR_MAX.get(platform)
    if platform == "unifi-device":
        fits = name == x["target"] and len(x["sources"]) == 1 and x["way"] == "both"
    elif top:
        # A number somebody chose beyond what Stratum would choose is fine as well.
        fits = bool(re.fullmatch(r"[1-9]\d{0,2}", name))
    else:
        fits = bool(_MIRROR_NAME.fullmatch(name))
    return (
        fits
        and set(x) == {"name", "sources", "way", "target", "locked"}
        and x["locked"] is False
        and x["way"] in MIRROR_WAYS
        and 0 < len(x["sources"]) <= MIRROR_SOURCES
        and len(set(x["sources"])) == len(x["sources"])
        and all(map(known, x["sources"]))
        and known(x["target"])
        and x["target"] not in x["sources"]
        and not port_group(x["target"])
    )


def mirror_lines(platform, before, after):
    """The lines that turn one mirror into another. A session is written anew: a switch
    adds to one that exists. None of this touches the ports that are copied."""
    out: list[str] = []
    old, new = before or {}, after or {}
    name = (after or before)["name"]
    moved = old.get("target") != new.get("target")
    if platform in ("ios", "cbs", "eos"):
        word = "" if platform == "eos" else "interface "
        base = f"monitor session {name}"
        if old:
            out.append(f"no {base}")
        if new:
            out += [f"{base} source {word}{p} {new['way']}" for p in new["sources"]]
            out.append(f"{base} destination {word}{new['target']}")
    elif platform == "nxos":
        if old:
            out.append(f"no monitor session {name}")
            if moved:
                out += [f"interface {old['target']}", " no switchport monitor"]
        if new:
            if moved:
                out += [f"interface {new['target']}", " switchport monitor"]
            out.append(f"monitor session {name}")
            out += [f" source interface {p} {new['way']}" for p in new["sources"]]
            out += [f" destination interface {new['target']}", " no shut"]
    elif platform == "aoscx":
        if old:
            out.append(f"no mirror session {name}")
        if new:
            out.append(f"mirror session {name}")
            out += [f" source interface {p} {new['way']}" for p in new["sources"]]
            out += [f" destination interface {new['target']}", " enable"]
    elif platform == "junos":
        base = f"forwarding-options analyzer {name}"
        if old:
            out.append(f"delete {base}")
        if new:
            sides = {"rx": ("ingress",), "tx": ("egress",)}.get(
                new["way"], ("ingress", "egress")
            )
            out += [
                f"set {base} input {side} interface {p}.0"
                for side in sides
                for p in new["sources"]
            ]
            out.append(f"set {base} output interface {new['target']}.0")
    elif platform == "aoss":
        words = {"rx": "in", "tx": "out", "both": "both"}
        line = lambda x: f"monitor all {words[x['way']]} mirror {name}"
        for p in old.get("sources", ()):
            out += [f"interface {p}", f" no {line(old)}", "exit"]
        if old:
            out.append(f"no mirror {name}")
        if new:
            out.append(f"mirror {name} port {new['target']}")
        for p in new.get("sources", ()):
            out += [f"interface {p}", f" {line(new)}", "exit"]
    return out


def mirror_back(platform, before, wanted, now):
    """The lines that put `before` back after a change that the switch took in part."""
    target = wanted.get("target")
    lines = []
    if now:
        # A session without its port: the switch refused that line.
        now = {**now, "target": now["target"] or target}
    elif platform == "nxos" and target and target != before.get("target"):
        lines = [f"interface {target}", " no switchport monitor"]
    return lines + mirror_lines(platform, now, before)


class _FortiMirrors(_Undo):
    """The mirrors of one FortiSwitch, kept in its FortiGate's configuration."""

    def __init__(self, api, job):
        self.api, self.member = api, job.get("member")
        self.before, self.wanted = job.get("before"), job.get("after")
        self.topic = "mirrors"
        self.state: dict = {}
        self.path, self.vdom = "", None

    async def load(self):
        row, _, _ = await forti_find(self.api, self.member)
        self.vdom = row.get("_vdom")
        mkey = quote(str(row.get("switch-id")), safe="")
        self.path = f"cmdb/switch-controller/managed-switch/{mkey}/mirror"
        ports = [p for p in row.get("ports") or [] if isinstance(p, dict)]
        found = {}
        names = lambda rows: {
            str(r["name"]) for r in rows or [] if isinstance(r, dict) and r.get("name")
        }
        for m in row.get("mirror") or []:
            if not isinstance(m, dict) or not m.get("name"):
                continue
            item = found[str(m["name"])[:64]] = _mirror(str(m["name"])[:64])
            into, out = names(m.get("src-ingress")), names(m.get("src-egress"))
            item["sources"] = list(into | out)
            item["way"] = "both" if into and out else "rx" if into else "tx"
            item["target"] = str(m.get("dst") or "")[:64]
            item["locked"] = (
                bool(into and out and into != out)
                or m.get("status") != "active"
                # The port that gets the copy is a network port as well then.
                or m.get("switching-packet") == "enable"
            )
        self.state = {
            **_plain_state([], [], [], []),
            "mirrors": _mirrored(found),
            "ports": [
                {
                    "name": str(p["port-name"])[:64],
                    "mode": "",
                    "channel": None,
                    "enabled": p.get("status") != "down",
                }
                for p in ports
                if p.get("port-name")
            ],
        }

    async def read(self):
        await self.load()
        return switch_now(self.state, self.topic, self.before, self.wanted)

    async def apply(self, before, after):
        if after:
            ports = {p["name"] for p in self.state["ports"]}
            if not {after["target"], *after["sources"]} <= ports:
                raise PortProblem("changed")
        name = quote((after or before)["name"], safe="")
        if not after:
            reply = await self.api.send(
                "DELETE", f"{self.path}/{name}", self.vdom, None
            )
        else:
            rows = [{"name": p} for p in after["sources"]]
            body = {
                "name": after["name"],
                "status": "active",
                "switching-packet": "disable",
                "dst": after["target"],
                "src-ingress": rows if after["way"] != "tx" else [],
                "src-egress": rows if after["way"] != "rx" else [],
            }
            reply = await self.api.send(
                "PUT" if before else "POST",
                f"{self.path}/{name}" if before else self.path,
                self.vdom,
                body,
            )
        _http_port_problem(reply)

    async def restore(self, before, after):
        await self.apply(after, before)

    async def confirm(self):
        """FortiOS saved the change already."""


# ---- the connection


class _SwitchShell(_PortIos):
    """An SSH command line for whole configurations (IOS, IOS XE, AOS-CX)."""

    ROOM = 4 * 1024 * 1024
    SURE = re.compile(r"[(\[]y/n[)\]]\?? ?$", re.IGNORECASE)
    ANSWER = re.compile(rf"{_PortIos.PROMPT.pattern}|(?i:{SURE.pattern})")
    ANSI = re.compile(r"\x1b(?:\[[0-9;?]*[A-Za-z]|[=>78HMDE])")

    def __init__(self, platform, proc):
        super().__init__(platform, "", proc)
        self.host = None

    async def _until(self, prompt, seconds):
        text = ""
        async with asyncio.timeout(seconds):
            while True:
                block = await self.proc.stdout.read(65536)
                if not block or len(text) > self.ROOM:
                    raise ConnectionError()
                text += block
                # Only the end can hold the prompt.
                tail = self.ANSI.sub("", text[-400:]).replace("\r", "")
                if prompt.search(tail):
                    return self.ANSI.sub("", text).replace("\r", "")

    async def _line(self, line=None):
        if line is not None:
            self.proc.stdin.write(line + "\n")
        text = await self._until(self.ANSWER, 20)
        if self.SURE.search(text):
            # AOS-CX asks this for some lines. The administrator reviewed them.
            self.proc.stdin.write("y\n")
            text += await self._until(self.PROMPT, 20)
        if line is not None:
            text = text.partition("\n")[2]  # The line itself comes back first.
        if PORT_DENIED.search(text):
            raise PortProblem("refused")
        return text

    async def show(self, line):
        if not self.host:
            last = (await self._line()).rstrip().rsplit("\n", 1)[-1].strip()
            if not last.endswith("#"):
                raise PortProblem("refused")
            self.host = re.compile(rf"(?:^|\n){re.escape(last)} ?$")
            await self._line(
                "no page" if self.platform == "aoscx" else "terminal length 0"
            )
        self.proc.stdin.write(line + "\n")
        return await self._until(self.host, 45)


class _Os10Line(_SwitchShell):
    # In a port it prompts "OS10(conf-if-eth1/1/5)#", and "1/1/5:1" on a breakout.
    PROMPT = re.compile(r"(?:^|\n)[\w.:/-]+(?:\([\w/:.-]+\))?[#>] ?$")
    ANSWER = re.compile(rf"{PROMPT.pattern}|(?i:{_SwitchShell.SURE.pattern})")


class _SwitchAdapter(_Undo):
    """One item of a switch, as port_job's guarded change reads and writes it."""

    def __init__(self, platform, job, shell, rest=None):
        self.platform, self.shell, self.rest = platform, shell, rest
        self.topic = job.get("topic")
        self.before, self.wanted = job.get("before"), job.get("after")
        self.state: dict = {}
        self.raw: dict = {}  # The interface sections before the change.
        self.now: dict = {}

    async def load(self):
        syntax = _syntax(self.platform)
        shows = SWITCH_SHOWS.get(
            syntax, (OTHER_SHOW.get(self.platform, "show running-config"),)
        )
        replies = [await self.shell.show(line) for line in shows]
        self.state, self.now = switch_state(syntax, replies)
        self.raw = self.raw or self.now

    def untouched(self):
        """The ports that join or leave a LAG are not part of it, nor is the mode that a
        Nexus port has while it gets a copy."""
        if self.topic == "mirrors":
            ports = [x.get("target") for x in (self.before, self.wanted)]
            return all(self.raw.get(p, []) == self.now.get(p, []) for p in ports)
        if self.topic in ("networks", "tenants"):
            # A VLAN without its VNI would not show in the item.
            return _fabric_same(
                self.topic, self.before, self.wanted, self.raw, self.now
            )
        if self.topic != "lags":
            return True
        plain = lambda raw, name: set(raw.get(name, [])) - {"no shutdown"}
        return all(
            plain(self.raw, name) == plain(self.now, name)
            for item in (self.before, self.wanted)
            for name in item.get("members", [])
        )

    async def read(self):
        await self.load()
        found = switch_now(self.state, self.topic, self.before, self.wanted)
        if (
            self.topic in ("networks", "tenants")
            and not found
            and not self.wanted
            and self.now is not self.raw
            and any(
                name in self.now
                for name in _fabric_parts(self.topic, self.before)
                if name != "map"
                and not (self.topic == "networks" and name.startswith("vlan "))
            )
        ):
            # Gone from the fabric, but a part of it is still there.
            return {"left": True}
        return found

    async def apply(self, before, after):
        if self.topic == "lags":
            free = {p["name"]: p for p in self.state["ports"]}
            for name in after.get("members", []):
                port = free.get(name)
                if name not in before.get("members", []) and (
                    not port or port["channel"] is not None or port["mode"] == "routed"
                ):
                    raise PortProblem("changed")
        lines = switch_room(self.platform, self.state, self.topic, before, after)
        lines += switch_lines(self.platform, self.topic, before, after)
        if self.platform in ("eos", "junos"):
            await self.shell.hold(lines)
        else:
            await self.shell.send(lines)

    def undo(self, before, after):
        return switch_undo(self.platform, self.topic, before, after, self.raw)

    async def arm(self, before, after):
        if self.platform == "junos":
            return  # Every change is committed with a timer.
        if self.rest:
            return await self.rest.arm(before, after)
        self.shell.undo = self.undo
        await self.shell.arm(before, after)

    async def disarm(self):
        if self.platform not in SWITCH_GAPS:
            await (self.rest or self.shell).disarm()

    async def tidy(self):
        if self.platform not in SWITCH_GAPS:
            await (self.rest or self.shell).tidy()

    def follow(self, earlier):
        self.raw = earlier.raw
        if self.platform in SWITCH_GAPS:
            return
        if self.rest:
            self.rest.armed = earlier.rest.armed
        else:
            self.shell.follow(earlier.shell)

    async def restore(self, before, after):
        if self.platform == "eos":
            return await self.shell.restore(before, after)
        if self.topic == "lags" or "twice" in after:
            after = self.wanted
        if self.topic == "mirrors":
            lines = mirror_back(_syntax(self.platform), before, self.wanted, after)
        elif self.topic in ("networks", "tenants"):
            # From what the switch has now: a change can stop halfway.
            item = self.before or self.wanted
            lines = _fabric_back(self.topic, item, self.raw, self.now)
        else:
            lines = self.undo(before, after)
        if lines:
            await self.shell.send(lines)

    async def confirm(self):
        await self.shell.confirm()


@contextlib.asynccontextmanager
async def _switch_adapter(platform, address, account, job, transport):
    if platform == "fortiswitch":
        async with forti_login(address, account, transport) as api:
            yield _FortiMirrors(api, job)
        return
    if platform == "unifi-device":
        import unifi_config

        async with unifi_config.member_site(
            address, account, job.get("member"), transport
        ) as (site, mac):
            yield unifi_config.Mirrors(site, mac, job)
        return
    if platform == "cbs":
        async with business_shell(address, *account) as shell:
            yield _SwitchAdapter(platform, job, _BusinessLines(shell))
        return
    if platform == "aoss":
        driver = ArubaOS(transport)
        async with driver.client(address, *account) as client:
            yield _SwitchAdapter(platform, job, _ArubaLines(driver, client))
        return
    if platform in ("nxos", "eos"):
        async with _port_adapter(
            platform, address, account, "", None, transport
        ) as shell:
            yield _SwitchAdapter(platform, job, shell)
        return
    username, password = account
    trusted = ssh_trust(job.get("host_key"))
    if trusted is None:
        hosts = device_hosts()
        trusted = hosts if hosts and Path(hosts).is_file() else None
    if trusted is None:
        raise PortProblem("ssh_key")
    async with ssh_connect(
        address,
        # Junos, OS10 and SONiC are polled over HTTPS, where a pin may follow the name.
        username=ACCOUNT_PIN.sub("", username),
        password=password,
        known_hosts=trusted,
        config=None,
        agent_path=None,
        client_keys=None,
        preferred_auth="password,keyboard-interactive",
        connect_timeout=8,
        login_timeout=8,
    ) as session:
        if platform == "sonic":
            yield _SwitchAdapter(platform, job, _SonicShell(session))
            return
        async with session.create_process(
            term_type="vt100", term_size=(250, 48), encoding="utf-8"
        ) as proc:
            if platform in ("junos", "os10"):
                kind = _JunosShell if platform == "junos" else _Os10Shell
                yield _SwitchAdapter(platform, job, kind(proc))
                return
            async with _switch_shell(
                platform, address, account, job, proc, transport
            ) as at:
                yield at


@contextlib.asynccontextmanager
async def _switch_shell(platform, address, account, job, proc, transport):
    """IOS, IOS XE and AOS-CX, in a shell that is open."""
    username, password = account
    shell = _SwitchShell(_syntax(platform), proc)
    if platform != "aoscx":
        yield _SwitchAdapter(platform, job, shell)
        return
    # The undo of AOS-CX, "checkpoint auto", belongs to the session that set it on the
    # command line. Over REST it does not.
    async with ArubaCX(transport).client(address, username, password) as client:
        yield _SwitchAdapter(platform, job, shell, _PortAruba("", client))


async def switch_job(platform, address, account, job, transport=None, alive=None):
    """Read what a switch has configured, or change one item of it.

    job: {"op": "read"|"apply", "topic", "before", "after", "undo", "host_key"}.
    Returns the shape of port_job, with every item of the switch under "settings" and
    the host key to confirm under "offer", and never raises."""
    before, after = job.get("before"), job.get("after")
    last: list[_SwitchAdapter] = []

    @contextlib.asynccontextmanager
    async def connect():
        async with _switch_adapter(platform, address, account, job, transport) as at:
            last.append(at)
            yield at

    async def finish(result):
        state = next((x.state for x in reversed(last) if x.state), None)
        # The last read counts only when it came after the change.
        if result["code"] in ("unconfirmed", "undoing", "refused", "unreachable"):
            state = None
        out = {**result, "config": None, "settings": state}
        if out["code"] == "ssh_key":
            out["offer"] = await ssh_offer(address)
            if not out["offer"]:
                out["code"] = "unreachable"
        return out

    if platform not in SWITCH_TOPICS:
        return await finish({"code": "unsupported"})
    # The hub reads hosted UniFi controllers itself. Their addresses are public names.
    hosted = platform == "unifi-device" and UniFiHosted.applies(address)
    if not hosted and not permitted(address):
        return await finish({"code": "outside"})
    if job.get("op") == "apply" and job.get("kind") != "check":
        if not switch_valid(platform, job.get("topic"), before, after):
            return await finish({"code": "unsupported"})
        return await finish(
            await _port_guarded(
                platform,
                connect,
                job,
                before,
                after,
                alive,
                valid=switch_valid_item(job["topic"]),
                whole=platform in ("eos", "junos", "fortiswitch", "unifi-device"),
            )
        )
    try:
        async with asyncio.timeout(PORT_TIMEOUT), connect() as at:
            await at.load()
            if job.get("kind") == "check":
                with contextlib.suppress(Exception):
                    await at.tidy()
            return await finish({"code": "read"})
    except Exception as exc:  # noqa: BLE001 - outcome codes only, no device replies
        return await finish({"code": _port_failure(exc)})


async def switch_save(platform, address, account, job):
    """Save to startup where only the shell of the Configure page can do it."""
    try:
        async with (
            asyncio.timeout(SAVE_TIMEOUT),
            _switch_adapter(platform, address, account, job, None) as at,
        ):
            await at.shell.save()
        return "saved"
    except Exception:  # noqa: BLE001 - outcome codes only, no device replies
        return "unconfirmed"


def switch_valid_item(topic):
    return lambda platform, before, after: switch_valid(platform, topic, before, after)


# ---------------------------------------------------------------- ports of Junos, OS10, SONiC and ArubaOS-Switch
# These keep, for a port, one untagged VLAN and the VLANs it carries tagged. Stratum
# shows the untagged one as the access VLAN, or as the native VLAN of a trunk, and
# the tagged ones as the allowed VLANs. Commands, as the vendors document them:
# - Junos (Ethernet Switching User Guide): "set interfaces <name> unit 0 family
#   ethernet-switching interface-mode access|trunk", "... vlan members <id>|all",
#   "set interfaces <name> native-vlan-id <id>". All in one commit with a timer.
# - OS10 (User Guide, "Trunk mode"): "switchport mode access|trunk", "switchport access
#   vlan <id>" for the untagged VLAN in both modes, "[no] switchport trunk allowed vlan".
#   Its "EdgePort" and "BPDU extensions": "[no] spanning-tree port type edge" and
#   "spanning-tree bpduguard enable|disable", which is off until it is enabled.
# - SONiC (Command Reference): "config interface startup|shutdown", "config switchport
#   mode access|trunk", "config vlan member add|del [-u] <id> <port>".
# - ArubaOS-Switch (Advanced Traffic Management Guide): "vlan <id>" with "untagged
#   <port>", "tagged <port>" and their "no" forms; "interface <port>" with "name",
#   "enable" and "disable". A port is a trunk here when it carries a tagged VLAN.
#   "Configuring per-port spanning tree": "[no] spanning-tree <port-list>
#   admin-edge-port" and "[no] spanning-tree <port-list> bpdu-protection", both off
#   until they are set.
PORT_OTHERS = ("junos", "os10", "sonic", "aoss")
_OTHER_PORTS = {
    "junos": r"(?:ge|xe|et|mge|fe)-\d+/\d+/\d+(?::\d+)?|ae\d+",
    "os10": r"ethernet\d+/\d+/\d+(?::\d+)?|port-channel\d+",
    "sonic": r"Ethernet\d+",
    "aoss": r"(?:\d+/)?[A-Za-z]?\d+",
}
# The most tagged VLANs written one by one (Junos, SONiC, ArubaOS-Switch).
PORT_TAGS = 128


def _port_tags(config):
    """(untagged VLAN or None, tagged VLANs, or "all") of normalized settings."""
    if config.get("mode") != "trunk":
        return config.get("access_vlan"), set()
    listed = config.get("allowed_vlans")
    if listed == "all":
        return config.get("native_vlan"), "all"
    return config.get("native_vlan"), vlan_members(listed or "none") - {
        config.get("native_vlan")
    }


def other_settled(config):
    """The fields of the mode a port is not in follow the one untagged VLAN."""
    config = dict(config)
    if config.get("mode") == "trunk":
        untagged, tagged = _port_tags(config)
        config["access_vlan"] = untagged or 1
        config["allowed_vlans"] = tagged if tagged == "all" else vlan_text(tagged)
    elif config.get("mode") == "access":
        config["native_vlan"] = config.get("access_vlan")
        config["allowed_vlans"] = "none"
    return config


def _other_filled(platform, values, mode, untagged, tagged):
    """Normalized settings from what a platform keeps."""
    c = {**port_defaults(platform), **values, "mode": mode}
    if mode == "trunk":
        c["native_vlan"] = untagged
        c["allowed_vlans"] = tagged if tagged == "all" else vlan_text(tagged)
    elif mode == "access":
        c["access_vlan"] = untagged
    else:
        c["access_vlan"] = c["native_vlan"] = None
        c["allowed_vlans"] = "none"
    return other_settled(c)


def _port_junos(name, text):
    """One port from "show configuration | display set"."""
    names: dict[str, int] = {}
    mine: list[list[str]] = []
    other = seen = False
    for raw in text.replace("\r", "").splitlines():
        line = raw.strip()
        if not line.startswith(("set ", "deactivate ")):
            continue
        verb, *w = (
            found[1] if found[1] is not None else found[2]
            for found in re.finditer(r'"((?:[^"\\]|\\.)*)"|([^\s"]+)', line)
        )
        seen = True
        if w[:1] == ["vlans"] and len(w) == 4 and w[2] == "vlan-id":
            if w[3].isdecimal():
                names[w[1]] = int(w[3])
        elif w[:1] == ["groups"] and "interfaces" in w[2:3]:
            other = True  # Settings a group gives to ports do not show per port.
        elif w[:2] == ["interfaces", "interface-range"]:
            if name in w[3:] and w[3:4] in (["member"], ["member-range"]):
                other = True
            elif w[3:4] == ["member-range"] and len(w) == 7:
                key = lambda x: [int(n) for n in re.findall(r"\d+", x)]
                same = lambda x: x.split("-")[0] == name.split("-")[0]
                if same(w[4]) and same(w[6]) and (key(w[4]) <= key(name) <= key(w[6])):
                    other = True
        elif w[:2] == ["interfaces", name]:
            if verb != "set":
                other = True
            mine.append(w[2:])
    if not seen:
        raise PortProblem("unreadable")
    values: dict = {"description": "", "enabled": True}
    switching = routed = False
    mode, native, members = "access", None, []
    family = ["unit", "0", "family", "ethernet-switching"]
    for w in mine:
        if w[:1] == ["description"] and len(w) == 2:
            values["description"] = w[1]
        elif w == ["disable"]:
            values["enabled"] = False
        elif w[:1] == ["mtu"] and len(w) == 2 and w[1].isdecimal():
            values["mtu"] = int(w[1])
        elif w[:1] == ["native-vlan-id"] and len(w) == 2 and w[1].isdecimal():
            native = int(w[1])
        elif w[:1] in (["ether-options"], ["gigether-options"]) and (
            w[1:2] == ["802.3ad"] and len(w) == 3
        ):
            values["channel"] = w[2][:15]
        elif w[:4] == family:
            switching = True
            rest = w[4:]
            if rest[:1] == ["interface-mode"] and len(rest) == 2:
                mode = rest[1] if rest[1] in ("access", "trunk") else "other"
            elif rest[:2] == ["vlan", "members"] and len(rest) == 3:
                members.append(rest[2])
            elif rest[:1] in (["port-mode"], ["vlan"]):
                other = True
        elif w[:3] == ["unit", "0", "family"]:
            routed = True
        elif w[:1] in (
            ["unit"],
            ["vlan-tagging"],
            ["flexible-vlan-tagging"],
            ["encapsulation"],
            ["native-vlan-id"],
        ):
            other = True
    tagged: set | str = set()
    for word in members:
        if word == "all":
            tagged = "all"
        elif tagged == "all":
            continue
        elif re.fullmatch(r"\d+(?:-\d+)?", word):
            try:
                tagged |= vlan_members(word)
            except ValueError:
                other = True
        elif word in names:
            tagged.add(names[word])
        else:
            other = True
    if routed and not switching:
        return _other_filled("junos", values, "routed", None, set())
    if other or not switching or mode == "other":
        return _other_filled("junos", values, "other", None, set())
    if mode == "access":
        if tagged == "all" or len(tagged) > 1 or native is not None:
            return _other_filled("junos", values, "other", None, set())
        return _other_filled(
            "junos", values, "access", min(tagged, default=None), set()
        )
    if tagged != "all":
        tagged -= {native}
    return _other_filled("junos", values, "trunk", native, tagged)


def _port_os10(name, text):
    c = port_parse("os10", name, text)
    mode = c["mode"] if c["mode"] in ("access", "trunk", "routed") else "other"
    tagged = set() if c["allowed_vlans"] == "all" else vlan_members(c["allowed_vlans"])
    values = {k: c[k] for k in ("description", "enabled", "channel", "mtu", "edge")}
    values["bpdu_guard"] = "on" if c["bpdu_guard"] == "on" else "off"
    return _other_filled("os10", values, mode, c["access_vlan"], tagged)


def _port_sonic(name, text):
    """One port from the JSON of "show runningconfiguration all"."""
    data = json.loads(text)
    if not isinstance(data, dict) or "DEVICE_METADATA" not in data:
        raise PortProblem("unreadable")
    table = lambda key: data[key] if isinstance(data.get(key), dict) else {}
    row = table("PORT").get(name)
    if not isinstance(row, dict):
        raise PortProblem("unreadable")
    values: dict = {"enabled": row.get("admin_status") == "up"}
    if str(row.get("mtu", "")).isdecimal():
        values["mtu"] = int(row["mtu"])
    untagged, tagged = None, set()
    for key, member in table("VLAN_MEMBER").items():
        found = re.fullmatch(r"Vlan(\d+)\|(.+)", key)
        if not found or found[2] != name or not isinstance(member, dict):
            continue
        if member.get("tagging_mode") == "untagged":
            untagged = int(found[1])
        else:
            tagged.add(int(found[1]))
    for key in table("PORTCHANNEL_MEMBER"):
        lag, _, port = key.partition("|")
        if port == name:
            values["channel"] = lag[:15]
    mode = row.get("mode")
    if any(key.split("|")[0] == name for key in table("INTERFACE")):
        mode = "routed"
    if mode == "access" and tagged or mode not in ("access", "trunk", "routed"):
        # Before "config switchport mode" (202311) a port has no mode to set.
        mode = "other"
    return _other_filled("sonic", values, mode, untagged, tagged)


def _aoss_lists(name, words):
    """Whether a port is in "1-24,A1,1/A2-1/A4,Trk1"."""
    split = lambda x: re.fullmatch(r"(.*?)(\d+)", x)
    mine = split(name)
    for item in words.split(","):
        first, _, last = item.strip().partition("-")
        a, b = split(first), split(last or first)
        if not a or not b or not mine:
            if first == name:
                return True
            continue
        if a[1].lower() == b[1].lower() == mine[1].lower() and int(a[2]) <= int(
            mine[2]
        ) <= int(b[2]):
            return True
    return False


def _port_aoss(name, text):
    parts = _sections(text)
    if not any(re.match(r"(?:hostname|vlan|interface)\b", head) for head, _ in parts):
        raise PortProblem("unreadable")
    values: dict = {
        "description": "",
        "enabled": True,
        "edge": False,
        "bpdu_guard": "off",
    }
    untagged, tagged = None, set()
    for head, lines in parts:
        if found := re.fullmatch(r"vlan (\d+)", head):
            for line in lines:
                kind, _, words = line.partition(" ")
                if kind in ("untagged", "tagged") and _aoss_lists(name, words):
                    if kind == "untagged":
                        untagged = int(found[1])
                    else:
                        tagged.add(int(found[1]))
        elif head == f"interface {name}":
            for line in lines:
                if found := re.fullmatch(r'name "?(.*?)"?', line):
                    values["description"] = found[1]
                elif line == "disable":
                    values["enabled"] = False
        elif (found := re.fullmatch(r"spanning-tree (\S+) (.+)", head)) and _aoss_lists(
            name, found[1]
        ):
            # One line holds every setting of the ports it lists.
            words = found[2].split()
            values["edge"] = values["edge"] or "admin-edge-port" in words
            if "bpdu-protection" in words:
                values["bpdu_guard"] = "on"
        elif (
            found := re.fullmatch(r"trunk (\S+) (\S+)(?: .*)?", head)
        ) and _aoss_lists(name, found[1]):
            values["channel"] = found[2][:15]
    return _other_filled(
        "aoss", values, "trunk" if tagged else "access", untagged, tagged
    )


def other_port(platform, name, text):
    return {
        "junos": _port_junos,
        "os10": _port_os10,
        "sonic": _port_sonic,
        "aoss": _port_aoss,
    }[platform](name, text)


def other_port_valid(platform, before, after):
    """Beyond port_valid: what these platforms can hold."""
    if not port_valid(platform, before, after):
        return False
    plain = ("access", "trunk")
    if before.get("mode") not in plain or after.get("mode") not in plain:
        # A port Stratum cannot read in full keeps its VLANs.
        return not set(port_diff(platform, before, after)) - {
            "description",
            "enabled",
            "mtu",
        }
    untagged, tagged = _port_tags(after)
    if tagged == "all":
        return platform == "junos"
    if after["mode"] == "trunk" and not tagged:
        return False
    if len(tagged) > PORT_TAGS and platform != "os10":
        return False
    # Only SONiC and Junos keep a port without an untagged VLAN.
    return untagged is not None or platform in ("sonic", "junos")


def other_port_lines(platform, name, before, after):
    """The lines that turn `before` into `after`."""
    changed = port_diff(platform, before, after)
    was, new = _port_tags(before), _port_tags(after)
    moved = was != new or before.get("mode") != after.get("mode")
    if before.get("mode") not in ("access", "trunk") or after.get("mode") not in (
        "access",
        "trunk",
    ):
        moved = False
    text = after.get("description")
    out: list[str] = []
    if platform == "junos":
        base = f"interfaces {name}"
        family = f"{base} unit 0 family ethernet-switching"
        if "description" in changed:
            out.append(
                f'set {base} description "{text}"'
                if text
                else f"delete {base} description"
            )
        if moved:
            # The whole list again, by number: what was there may be written by name.
            out.append(f"delete {family} vlan members")
            out.append(f"set {family} interface-mode {after['mode']}")
            if (
                before["mode"] == "trunk"
                and was[0] is not None
                and (new[0] != was[0] or after["mode"] != "trunk")
            ):
                out.append(f"delete {base} native-vlan-id")
            if after["mode"] == "trunk" and new[0] is not None:
                out.append(f"set {base} native-vlan-id {new[0]}")
            if new[1] == "all":
                out.append(f"set {family} vlan members all")
            else:
                listed = sorted(new[1] | ({new[0]} - {None}))
                out += [f"set {family} vlan members {v}" for v in listed]
        if "mtu" in changed:
            out.append(
                f"delete {base} mtu"
                if after["mtu"] == "default"
                else f"set {base} mtu {after['mtu']}"
            )
        if "enabled" in changed:
            out.append(f"{'delete' if after['enabled'] else 'set'} {base} disable")
        return out
    gone = set() if not moved else was[1] - new[1]
    more = set() if not moved else new[1] - was[1]
    turn = moved and before["mode"] != after["mode"]
    if platform == "sonic":
        vlan = "sudo config vlan member"
        if moved:
            out += [f"{vlan} del {v} {name}" for v in sorted(gone)]
            if was[0] != new[0] and was[0] is not None:
                out.append(f"{vlan} del {was[0]} {name}")
            if turn:
                out.append(f"sudo config switchport mode {after['mode']} {name}")
            if was[0] != new[0] and new[0] is not None:
                out.append(f"{vlan} add -u {new[0]} {name}")
            out += [f"{vlan} add {v} {name}" for v in sorted(more)]
        if "mtu" in changed:
            out.append(f"sudo config interface mtu {name} {after['mtu']}")
        if "enabled" in changed:
            verb = "startup" if after["enabled"] else "shutdown"
            out.append(f"sudo config interface {verb} {name}")
        return out
    if platform == "aoss":
        if "description" in changed or "enabled" in changed:
            out.append(f"interface {name}")
            if "description" in changed:
                out.append(f' name "{text}"' if text else " no name")
            if "enabled" in changed:
                out.append(" enable" if after["enabled"] else " disable")
            out.append("exit")
        if moved:
            steps = []
            if was[0] != new[0] and new[0] is not None:
                steps.append((new[0], f"untagged {name}"))
            steps += [(v, f"no tagged {name}") for v in sorted(gone - {new[0]})]
            steps += [(v, f"tagged {name}") for v in sorted(more)]
            for number, line in steps:
                out += [f"vlan {number}", " " + line, "exit"]
        for field, word in (
            ("edge", "admin-edge-port"),
            ("bpdu_guard", "bpdu-protection"),
        ):
            if field in changed:
                on = after[field] in (True, "on")
                out.append(f"{'' if on else 'no '}spanning-tree {name} {word}")
        return out
    lines = []
    if "description" in changed:
        lines.append(f"description {text}" if text else "no description")
    if gone:
        lines.append("no switchport trunk allowed vlan " + vlan_text(gone))
    if turn:
        lines.append(f"switchport mode {after['mode']}")
    if moved and was[0] != new[0]:
        lines.append(f"switchport access vlan {new[0]}")
    if more:
        lines.append("switchport trunk allowed vlan " + vlan_text(more))
    if "edge" in changed:
        lines.append(("" if after["edge"] else "no ") + "spanning-tree port type edge")
    if "bpdu_guard" in changed:
        word = "enable" if after["bpdu_guard"] == "on" else "disable"
        lines.append(f"spanning-tree bpduguard {word}")
    if "mtu" in changed:
        lines.append("no mtu" if after["mtu"] == "default" else f"mtu {after['mtu']}")
    if "enabled" in changed:
        lines.append("no shutdown" if after["enabled"] else "shutdown")
    return ["interface " + name, *(" " + x for x in lines)] if lines else []


class _PortOther(_Undo):
    """One port, over the connection that configures the whole switch."""

    def __init__(self, platform, name, shell):
        self.platform, self.name, self.shell = platform, name, shell

    async def read(self):
        text = await self.shell.show(OTHER_SHOW[self.platform])
        return other_port(self.platform, self.name, text)

    async def apply(self, before, after):
        lines = other_port_lines(self.platform, self.name, before, after)
        if self.platform == "junos":
            await self.shell.hold(lines)
        else:
            await self.shell.send(lines)

    async def restore(self, before, after):
        lines = other_port_lines(self.platform, self.name, after, before)
        if lines:
            await self.shell.send(lines)

    async def confirm(self):
        await self.shell.confirm()

    async def arm(self, before, after):
        if self.platform != "junos":
            raise PortProblem("no_undo")
        # Every change is committed with a timer.


async def port_job(platform, address, account, job, transport=None, alive=None):
    """Read a port, or apply reviewed settings to it.

    job: {"kind": "read"|"apply"|"bounce"|"check", "port", "release", "before", "after",
    "undo"}. "check" reads the port after an undo and clears what it left behind.
    Returns {"code": one of PORT_CODES, "config": normalized settings or None} and never
    raises. "config" is what the port holds at the end, when that could be read.
    A FortiSwitch is reached through its FortiGate: address and account are the
    FortiGate's and job["member"] is the switch's serial number. A UniFi device is
    changed at its controller in the same way, never on the device itself."""
    if job.get("kind") == "block":
        return await client_block(platform, address, account, job, transport)
    if job.get("kind") == "ban":
        try:
            import firewall_ban
        except ImportError:  # An install that has not taken this release yet.
            return {"code": "unsupported", "config": None}
        return await firewall_ban.run_job(platform, address, account, job, transport)
    if job.get("kind") == "vlans":
        return await vlans_job(platform, address, account, job, transport)
    if job.get("kind") in ("vrfs", "vrf"):
        return await vrf_job(platform, address, account, job, transport)
    if job.get("port") == "(Firewall)":
        try:
            import firewall_device
        except ImportError:  # An install that has not taken this release yet.
            return {"code": "unsupported", "config": None}
        return await firewall_device.run_job(
            platform, address, account, job, transport, alive
        )
    if job.get("port") == WIFI:
        return await wifi_job(platform, address, account, job, transport)
    if job.get("port") == SWITCH:
        return await switch_job(platform, address, account, job, transport, alive)
    if job.get("port") == "(UniFi)" or platform == "unifi-device":
        try:
            import unifi_config
        except ImportError:  # An install that has not taken this release yet.
            return {"code": "unsupported", "config": None}
        if job.get("port") == "(UniFi)":
            return await unifi_config.run_job(
                platform, address, account, job, transport, alive
            )
    if platform not in PORT_FEATURES:
        return {"code": "unsupported", "config": None}
    if job.get("kind") == "vlan":
        return await _forti_vlan_job(address, account, job, transport)
    name = port_name(platform, job.get("port"))
    if not name:
        return {"code": "unsupported", "config": None}
    # The hub reads hosted controllers itself. Their addresses are public names.
    hosted = platform == "unifi-device" and UniFiHosted.applies(address)
    if not hosted and not permitted(address):
        return {"code": "outside", "config": None}
    if job.get("kind") == "bounce" and platform == "unifi-device":
        return await unifi_config.cycle(address, account, job, transport)
    if job.get("kind") == "bounce":
        return await _port_bounce(platform, address, account, name, job, transport)
    before, after = job.get("before"), port_settled(platform, job.get("after"))
    valid = other_port_valid if platform in PORT_OTHERS else port_valid
    # Junos commits all of a change or nothing.
    whole = platform == "junos"

    def connect():
        return _port_adapter(
            platform,
            address,
            account,
            name,
            job.get("release"),
            transport,
            job.get("member"),
            job.get("host_key"),
        )

    if (
        job.get("kind") == "apply"
        and job.get("undo") in ("must", "try", "skip")
        and isinstance(before, dict)
        and isinstance(after, dict)
        and set(port_diff(platform, before, after)) & set(UNDO_FIELDS)
    ):
        if platform == "unifi-device" and job["undo"] == "skip":
            alive = unifi_config.stays(address, account, job, transport, alive)
        return await _port_guarded(
            platform, connect, job, before, after, alive, valid, whole or None
        )
    sent = False
    config = None
    try:
        async with asyncio.timeout(PORT_TIMEOUT):
            async with connect() as adapter:
                config = await adapter.read()
                if job.get("kind") == "check":
                    with contextlib.suppress(Exception):
                        await adapter.tidy()
                if job.get("kind") != "apply":
                    return {"code": "read", "config": config}
                if config != before:
                    return {"code": "changed", "config": config}
                if not valid(platform, before, after):
                    return {"code": "unsupported", "config": config}
                if not port_diff(platform, before, after):
                    return {"code": "unchanged", "config": config}
                sent = True
                problem = None
                try:
                    await adapter.apply(before, after)
                except PortProblem as exc:
                    problem = exc.code
                    if whole or platform in PORT_WHOLE:
                        # The switch checks the whole change before taking any of it.
                        return {"code": problem, "config": config}
                for wait in PORT_RETRY:
                    # The change itself can interrupt the path to the switch.
                    await asyncio.sleep(wait)
                    try:
                        config = await adapter.read()
                        break
                    except (httpx.TransportError, httpx.HTTPStatusError):
                        config = None
                if config is None:
                    return {"code": "unconfirmed", "config": None}
                if not problem and config == after:
                    await adapter.confirm()
                    return {"code": "applied", "config": config}
                if config == before:
                    return {"code": problem or "rejected", "config": config}
                with contextlib.suppress(PortProblem):
                    await adapter.restore(before, config)
                config = await adapter.read()
                code = "reverted" if config == before else "partial"
                return {"code": code, "config": config}
    except Exception as exc:  # noqa: BLE001 - outcome codes only, no device replies
        if sent:
            return {"code": "unconfirmed", "config": None}
        return {"code": _port_failure(exc), "config": None}


async def _port_bounce(platform, address, account, name, job, transport=None):
    """Shut a port, wait, and turn it back on. Settings are never changed.

    Once the shutdown may have reached the switch, nothing but time stops the attempts
    to undo it: a lost connection is opened again. On EOS the switch does it by itself
    when its commit timer ends."""

    def adapter():
        return _port_adapter(
            platform,
            address,
            account,
            name,
            job.get("release"),
            transport,
            job.get("member"),
            job.get("host_key"),
        )

    shut = armed = False
    config = None

    def result(code, config=None):
        found = {"code": code, "config": config}
        if job.get("undo"):
            found["undo"] = "armed" if armed else "none"
            if armed and code == "unconfirmed":
                found["code"] = "undoing"
        return found

    try:
        async with asyncio.timeout(BOUNCE_TIMEOUT):
            session = None
            try:
                async with adapter() as port:
                    before = await port.read()
                    if not before["enabled"]:
                        return {"code": "unchanged", "config": before}
                    down = {**before, "enabled": False}
                    if not port_valid(platform, before, down):
                        return {"code": "unsupported", "config": before}
                    if job.get("undo"):
                        # The switch turns the port on by itself if Stratum cannot.
                        try:
                            await port.arm(before, down)
                            armed = True
                        except Exception:  # noqa: BLE001 - bounces without it
                            with contextlib.suppress(Exception):
                                await port.disarm()
                    shut = True
                    try:
                        await port.apply(before, down)
                    except PortProblem as exc:
                        # The switch answered and refused. Trust only what it shows.
                        config = await port.read()
                        if config["enabled"]:
                            with contextlib.suppress(Exception):
                                await port.disarm()
                            return result(exc.code, config)
                    session = getattr(port, "session", None)
                    await asyncio.sleep(BOUNCE_WAIT)
                    await port.restore(before, down)
                    config = await port.read()
                    if config["enabled"]:
                        # Left alone, the undo would only turn the port on again.
                        with contextlib.suppress(Exception):
                            await port.disarm()
                        return result("applied", config)
            except Exception:  # tried again below once the port is shut
                if not shut:
                    raise
            for wait in PORT_RETRY:
                await asyncio.sleep(wait)
                try:
                    async with adapter() as port:
                        config = await port.read()
                        if not config["enabled"]:
                            up = {**config, "enabled": True}
                            if platform == "eos" and session:
                                port.session = session
                                await port.restore(up, config)
                            else:
                                await port.apply(config, up)
                                await port.confirm()
                            config = await port.read()
                        if config["enabled"]:
                            with contextlib.suppress(Exception):
                                await port.tidy()
                            return result("applied", config)
                except Exception:  # noqa: BLE001 - the next attempt may get through
                    config = None
            # Known to be shut, or out of reach.
            return result("partial" if config else "unconfirmed", config)
    except Exception as exc:  # noqa: BLE001 - outcome codes only, no device replies
        if shut:
            return result("unconfirmed")
        return {"code": _port_failure(exc), "config": None}


async def port_run(platform, address, account, job, transport=None, alive=None):
    """port_job, then the save to startup the administrator asked for. The save is
    only sent after the change was read back from the switch."""
    if job.get("kind") in ("login", "snmp", "account"):
        return await login_job(platform, address, account, job, transport)
    limit = BOUNCE_TIMEOUT if job.get("kind") == "bounce" else PORT_TIMEOUT
    if job.get("undo"):
        limit = UNDO_TIMEOUT
    if job.get("port") == WIFI:
        limit = WIFI_TIMEOUT
    try:
        async with asyncio.timeout(limit + 5):
            result = await port_job(platform, address, account, job, transport, alive)
    except TimeoutError:
        return {"code": "unconfirmed", "config": None}
    if result["code"] == "applied" and job.get("save") is True:
        if job.get("port") == SWITCH and platform in SWITCH_SAVES:
            result["saved"] = await switch_save(platform, address, account, job)
        else:
            result["saved"] = await save_startup(platform, address, account, transport)
    return result


# ---------------------------------------------------------------- changing a login
# Stratum's own login on a switch gets a new password, or a site's SNMPv3 user gets new
# secrets (credential_rotation.py). The way back is proven before the old one is given up:
#
# - IOS XE, NX-OS, AOS-CX: every request signs in again, so the old password is of no use
#   once it is replaced. A temporary administrator account with a random password is added
#   first and has to sign in. Only then the password changes; if the new one does not
#   work, the temporary account puts the old one back. It is removed at the end.
# - EOS: the change is a configuration session with a commit timer, and only a login with
#   the new password confirms it. Otherwise the switch goes back by itself.
# - IOS: the SSH session that makes the change stays open until a second one has signed in
#   with the new password.
#
# A switch that sends sign-ins to RADIUS or TACACS+ refuses the temporary account, so it
# stops before anything changes.
#
# References (checked 2026-12-23):
# - IOS XE: Cisco-IOS-XE-native "username" {name, privilege, password | secret
#   {encryption 0, ...}} and Cisco-IOS-XE-snmp "snmp-server user names" {username, grpname,
#   v3 auth-config} (YangModels vendor/cisco/xe 17121 and 2611).
# - NX-OS: "username NAME password ..." keeps the roles (cisco.nxos nxos_user module). The
#   CLI password and the SNMP passphrases of a user with the same name follow each other
#   (Nexus 9000 System Management guide, "CLI and SNMP User Synchronization").
# - EOS: "username NAME secret ..." keeps role and privilege (arista.eos eos_user module);
#   "configure session NAME commit timer" (EOS manual, Session Management Commands).
# - AOS-CX: POST /system/users {name, password, user_group, origin}, PUT and DELETE
#   /system/users/{name}; current_password is wanted when password complexity is on
#   (AOS-CX REST v10.13 reference).
# - Cisco Business is left out: it asks for the current password in a dialog
#   (CBS350 CLI guide, "username").
#
# An account of Stratum's own ("account", service_accounts.py) never changes a password.
# It adds a new administrator account with a random password, signs in with it, saves the
# configuration, and only then removes the account Stratum made before. Whatever goes
# wrong, the login in use until now still works. So it also fits switches that cannot
# change a password safely:
#
# - Cisco Business: "username NAME password PASSWORD privilege 15" (CBS350 CLI guide).
# - OS10: "username NAME password PASSWORD role sysadmin priv-lvl 15" (OS10 user guide,
#   User and role-based access control).
# - Junos: system login user NAME class super-user authentication encrypted-password, a
#   SHA-512 crypt hash ("$6$", Junos user access guide). The password is not sent.
# - Classic IOS asks before "no username" ("This operation will remove all username
#   related configurations with same name. Do you want to continue? [confirm]").
LOGIN_CODES = (
    "applied",
    "reverted",
    "rejected",
    "refused",
    "unreachable",
    "outside",
    "unreadable",
    "unsupported",
    "not_local",
    "unproven",
    "unconfirmed",
    "locked",
    "snmp_silent",
    "snmp_missing",
    "partial",
    "old_password",
    "unsaved",
    "ssh_key",
)
# Where Stratum can make an account of its own.
ACCOUNT_PLATFORMS = (
    "iosxe",
    "c9800",
    "ios",
    "nxos",
    "eos",
    "aoscx",
    "cbs",
    "os10",
    "junos",
)
LOGIN_PLATFORMS = ("iosxe", "ios", "nxos", "eos", "aoscx")
LOGIN_SPARE = ("iosxe", "nxos", "aoscx")
LOGIN_SNMP = {
    "iosxe": {"sha": "sha", "sha256": "256", "sha384": "384", "sha512": "512"},
    "ios": {"sha": "sha"},
    "nxos": {"sha": "sha", "sha256": "sha-256"},
    "eos": {"sha": "sha", "sha224": "sha224", "sha256": "sha256"}
    | {"sha384": "sha384", "sha512": "sha512"},
}
LOGIN_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.@-]{0,31}")
# No spaces, quotes, "?", ";", "$" or "\": a password is one word on every CLI.
LOGIN_PASSWORD = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+=@:/!-]{7,127}")
# With the save after it, inside site_jobs.LIMITS["port"].
LOGIN_TIMEOUT = 70
ACCOUNT_TIMEOUT = 120
# The password in use now may be typed again on a CLI to put it back.
LOGIN_OLD = re.compile(r"[!-~]{1,128}")
LOGIN_UNTYPED = re.compile(r'["?;\\|$]')
LOGIN_RETRY = (1, 3, 8)
LOGIN_TIMER = "00:02:00"


class _LoginXe:
    ROOT = "/restconf/data/Cisco-IOS-XE-native:native"
    USER = "Cisco-IOS-XE-native:username"

    def __init__(self, client):
        self.client = client

    async def _get(self, path):
        r = await self.client.get(self.ROOT + path, headers=YANG_JSON, timeout=15)
        if r.status_code in (401, 403):
            raise PortProblem("refused")
        if r.status_code in (204, 404):
            return None
        r.raise_for_status()
        return r.json()

    async def entry(self, name):
        body = await self._get(f"/username={quote(name, safe='')}")
        row = body and body[self.USER]
        row = row[0] if isinstance(row, list) else row
        if not row:
            return None
        return {
            "admin": row.get("privilege") == 15,
            "style": "password" if row.get("password") else "secret",
        }

    async def _patch(self, content):
        _http_port_problem(
            await self.client.patch(
                self.ROOT,
                headers=YANG_JSON,
                json={"Cisco-IOS-XE-native:native": content},
                timeout=20,
            )
        )

    async def set(self, name, password, entry):
        style = entry["style"]
        word = {"encryption": "0", style: password}
        await self._patch({"username": [{"name": name, style: word}]})

    async def add(self, name, password):
        word = {"encryption": "0", "secret": password}
        await self._patch(
            {"username": [{"name": name, "privilege": 15, "secret": word}]}
        )

    async def remove(self, name):
        r = await self.client.delete(
            f"{self.ROOT}/username={quote(name, safe='')}",
            headers=YANG_JSON,
            timeout=20,
        )
        if r.status_code != 404:
            _http_port_problem(r)

    async def snmp_group(self, name):
        body = await self._get("/snmp-server") or {}
        server = body.get("Cisco-IOS-XE-native:snmp-server") or {}
        users = _child(server, "Cisco-IOS-XE-snmp:user").get("names") or []
        for row in users:
            if row.get("username") == name:
                return row.get("grpname")
        # IOS keeps users out of the configuration. Switch setup puts them in this group.
        groups = server.get("Cisco-IOS-XE-snmp:group") or []
        return "STRATUM" if any(g.get("id") == "STRATUM" for g in groups) else None

    async def snmp_set(self, name, group, auth, secrets):
        kind = LOGIN_SNMP["iosxe"][auth]
        config = {
            **({"algorithm": "sha"} if kind == "sha" else {"sha-2": kind}),
            "password": secrets["auth_password"],
            "priv-config": {
                "aes": {"algorithm": "128", "password": secrets["priv_password"]}
            },
        }
        row = {"username": name, "grpname": group, "v3": {"auth-config": config}}
        await self._patch({"snmp-server": {"Cisco-IOS-XE-snmp:user": {"names": [row]}}})


class _LoginNexus:
    def __init__(self, client):
        self.cli = _PortNexus("nxos", "", client)

    async def _show(self, command):
        rows = await self.cli._call("cli_show_ascii", command)
        return str(rows[0].get("body") or "")

    async def entry(self, name):
        text = await self._show("show running-config | section ^username")
        lines = [x.split() for x in text.splitlines()]
        mine = [x for x in lines if x[:2] == ["username", name]]
        if not mine:
            return None
        return {"admin": any(x[-2:] == ["role", "network-admin"] for x in mine)}

    async def set(self, name, password, entry):
        await self.cli.send([f"username {name} password {password}"])

    async def add(self, name, password):
        await self.cli.send([f"username {name} password {password} role network-admin"])

    async def remove(self, name):
        await self.cli.send([f"no username {name}"])

    async def snmp_group(self, name):
        text = await self._show("show running-config | section ^snmp-server")
        found = re.search(rf"(?m)^\s*snmp-server user {re.escape(name)} (\S+)", text)
        return found and found[1]

    async def snmp_set(self, name, group, auth, secrets):
        # Without a group the user keeps the ones it has.
        await self.cli.send(
            [
                (
                    f"snmp-server user {name} auth {LOGIN_SNMP['nxos'][auth]} "
                    f"{secrets['auth_password']} priv aes-128 {secrets['priv_password']}"
                )
            ]
        )


class _LoginArista:
    def __init__(self, client):
        self.cli = _PortArista("eos", "", client)

    async def entry(self, name):
        result = await self.cli._call("show running-config section username")
        found = re.search(
            rf"(?m)^username {re.escape(name)} (.+)$",
            str(result[-1].get("output") or ""),
        )
        if not found:
            return None
        words = found[1].split()
        return {
            "admin": "network-admin" in words or " ".join(words[:2]) == "privilege 15"
        }

    async def set(self, name, password, entry):
        enter = f"configure session {entry['session']}"
        try:
            await self.cli._call(enter, f"username {name} secret {password}")
            await self.cli._call(f"{enter} commit timer {LOGIN_TIMER}")
        except PortProblem:
            with contextlib.suppress(PortProblem):
                await self.cli._call(f"{enter} abort")
            raise

    async def confirm(self, session):
        await self.cli._call(f"configure session {session} commit")

    async def add(self, name, password):
        await self.cli._call(
            "configure",
            f"username {name} privilege 15 role network-admin secret {password}",
        )

    async def remove(self, name):
        await self.cli._call("configure", f"no username {name}")

    async def snmp_group(self, name):
        result = await self.cli._call("show running-config section snmp-server")
        found = re.search(
            rf"(?m)^snmp-server user {re.escape(name)} (\S+) v3\b",
            str(result[-1].get("output") or ""),
        )
        return found and found[1]

    async def snmp_set(self, name, group, auth, secrets):
        await self.cli._call(
            "configure",
            f"snmp-server user {name} {group} v3 auth {LOGIN_SNMP['eos'][auth]} "
            f"{secrets['auth_password']} priv aes {secrets['priv_password']}",
        )


class _LoginIos:
    def __init__(self, proc):
        self.cli = _PortIos("ios", "", proc)

    async def _show(self, command):
        if not self.cli.ready:
            if not (await self.cli._line()).rstrip().endswith("#"):
                raise PortProblem("refused")
            await self.cli._line("terminal length 0")
            # A user name line with its hash is longer than most terminals are wide.
            await self.cli._line("terminal width 0")
            self.cli.ready = True
        return await self.cli._line(command)

    async def entry(self, name):
        text = await self._show(f"show running-config | include ^username {name} ")
        found = re.search(rf"(?m)^username {re.escape(name)} (.+)$", text)
        if not found:
            return None
        words = found[1].split()
        return {
            # The shell opened in privileged mode, or _show had refused.
            "admin": True,
            "style": "password" if "password" in words else "secret",
        }

    async def set(self, name, password, entry):
        await self.cli.send([f"username {name} {entry['style']} {password}"])

    async def add(self, name, password):
        await self._show("show privilege")
        await self.cli.send([f"username {name} privilege 15 secret {password}"])

    async def remove(self, name):
        await self._show("show privilege")
        proc, text = self.cli.proc, ""
        await self.cli._line("configure terminal")
        try:
            proc.stdin.write(f"no username {name}\n")
            async with asyncio.timeout(15):
                while not self.cli.PROMPT.search(text.replace("\r", "")):
                    block = await proc.stdout.read(4096)
                    if not block or len(text) > 131072:
                        raise ConnectionError()
                    text += block
                    if text.rstrip().endswith("[confirm]"):
                        text = ""
                        proc.stdin.write("\n")
            if PORT_REFUSED.search(text):
                raise PortProblem("rejected")
        finally:
            await self.cli._line("end")

    async def snmp_group(self, name):
        text = await self._show(f"show snmp user {name}")
        found = re.search(r"(?mi)^\s*group-?name:\s*(\S+)", text)
        return found and found[1]

    async def snmp_set(self, name, group, auth, secrets):
        await self.cli.send(
            [
                (
                    f"snmp-server user {name} {group} v3 auth sha "
                    f"{secrets['auth_password']} priv aes 128 {secrets['priv_password']}"
                )
            ]
        )


class _LoginAruba:
    USERS = ArubaCX.API + "/system/users"

    def __init__(self, client, password):
        self.client, self.password = client, password

    def _path(self, name):
        return f"{self.USERS}/{quote(name, safe='')}"

    async def _row(self, name, **query):
        r = await self.client.get(self._path(name), params=query, timeout=15)
        if r.status_code in (401, 403):
            raise PortProblem("refused")
        if r.status_code == 404:
            return None
        r.raise_for_status()
        return r.json()

    async def entry(self, name):
        row = await self._row(name)
        if not row:
            return None
        return {"admin": "administrators" in json.dumps(row.get("user_group"))}

    async def set(self, name, password, entry):
        row = dict(await self._row(name, selector="writable") or {})
        row.pop("current_password", None)
        row["password"] = password
        r = await self.client.put(self._path(name), json=row, timeout=20)
        if r.status_code == 400:
            # Wanted when password complexity is on, unknown to older releases.
            row["current_password"] = entry.get("current") or self.password
            r = await self.client.put(self._path(name), json=row, timeout=20)
        _http_port_problem(r)

    async def add(self, name, password):
        group = f"{ArubaCX.API}/system/user_groups/administrators"
        row = {"name": name, "password": password, "user_group": group}
        r = await self.client.post(
            self.USERS, json=row | {"origin": "configuration"}, timeout=20
        )
        _http_port_problem(r)

    async def remove(self, name):
        r = await self.client.delete(self._path(name), timeout=20)
        if r.status_code != 404:
            _http_port_problem(r)


def sha512_crypt(password, salt):
    """The "$6$" hash of a password (Drepper's SHA-crypt, 5000 rounds)."""
    import hashlib

    key, salt = password.encode(), salt.encode()[:16]
    sha = lambda data: hashlib.sha512(data).digest()
    fill = lambda block, size: (block * (size // 64 + 1))[:size]
    text, size = key + salt + fill(sha(key + salt + key), len(key)), len(key)
    other = sha(key + salt + key)
    while size:
        text += other if size & 1 else key
        size >>= 1
    now = sha(text)
    p = fill(sha(key * len(key)), len(key))
    s = fill(sha(salt * (16 + now[0])), len(salt))
    for n in range(5000):
        text = (p if n & 1 else now) + (s if n % 3 else b"") + (p if n % 7 else b"")
        now = sha(text + (now if n & 1 else p))
    letters = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
    out, a, b, c = "", 0, 21, 42
    for _ in range(21):
        value = now[a] << 16 | now[b] << 8 | now[c]
        out += "".join(letters[value >> 6 * i & 63] for i in range(4))
        a, b, c = b + 1, c + 1, a + 1
    out += letters[now[63] & 63] + letters[now[63] >> 6]
    return f"$6${salt.decode()}${out}"


class _LoginLines:
    """Accounts on a switch whose configuration is typed: Cisco Business, OS10, Junos."""

    SHOW: ClassVar[dict[str, str]] = {
        "cbs": "show running-config",
        "os10": "show running-configuration",
        "junos": "show configuration system login | display set | no-more",
    }

    def __init__(self, platform, shell):
        self.platform, self.shell = platform, shell

    async def entry(self, name):
        text = (await self.shell.show(self.SHOW[self.platform])).replace("\r", "")
        word = re.escape(name)
        if self.platform == "junos":
            kind = re.search(rf"(?m)^set system login user {word} class (\S+)", text)
            # Another class may be one of their own: the change itself shows its rights.
            weak = ("read-only", "operator", "unauthorized")
            return {"admin": kind[1] not in weak} if kind else None
        found = re.search(rf"(?m)^\s*username {word} (.+)$", text)
        if not found:
            return None
        if self.platform == "os10":
            return {"admin": bool(re.search(r"\brole sysadmin\b", found[1]))}
        return {"admin": bool(re.search(r"\bprivilege 15\b", found[1]))}

    async def add(self, name, password):
        if self.platform == "junos":
            import secrets

            hashed = sha512_crypt(password, secrets.token_hex(8))
            user = f"set system login user {name}"
            lines = [
                f"{user} class super-user",
                f'{user} authentication encrypted-password "{hashed}"',
            ]
        elif self.platform == "os10":
            lines = [
                f"username {name} password {password} role sysadmin priv-lvl 15",
            ]
        else:
            lines = [f"username {name} password {password} privilege 15"]
        await self.shell.send(lines)

    async def remove(self, name):
        junos = self.platform == "junos"
        await self.shell.send(
            [f"delete system login user {name}" if junos else f"no username {name}"]
        )


@contextlib.asynccontextmanager
async def _login_door(platform, address, account, transport=None, host_key=None):
    """The switch, signed in with one login."""
    if platform in ("iosxe", "c9800"):
        async with HttpsMonitor(transport).client(address, *account) as client:
            yield _LoginXe(client)
        return
    if platform in _LoginLines.SHOW:
        async with _switch_adapter(
            platform, address, account, {"host_key": host_key}, transport
        ) as whole:
            yield _LoginLines(platform, whole.shell)
        return
    async with _port_adapter(platform, address, account, "", None, transport) as port:
        if platform == "ios":
            yield _LoginIos(port.proc)
        elif platform == "nxos":
            yield _LoginNexus(port.client)
        elif platform == "eos":
            yield _LoginArista(port.client)
        else:
            yield _LoginAruba(port.client, account[1])


def _login_name(username):
    return account(username)[0]


def _login_refused(exc):
    return _port_failure(exc) == "refused"


async def _login_works(door, account, name, member=True):
    """Whether a login signs in and administers the switch. Raises when the switch does
    not answer. A refusal is asked once more: some switches take a moment. member=False:
    an account the switch does not list (root, or one on a RADIUS server) counts too."""
    refused = 0
    for wait in (0, *LOGIN_RETRY):
        await asyncio.sleep(wait)
        try:
            async with door(account) as at:
                entry = await at.entry(name)
                return bool(entry["admin"] if entry else not member)
        except Exception as exc:
            if _login_refused(exc):
                refused += 1
                if refused == 2:
                    return False
            elif wait == LOGIN_RETRY[-1] or _port_failure(exc) != "unreachable":
                raise
    return False


async def _login_tidy(at, spare):
    """Remove the temporary account. True when it is still there."""
    try:
        if await at.entry(spare["name"]):
            await at.remove(spare["name"])
            return bool(await at.entry(spare["name"]))
        return False
    except Exception:  # noqa: BLE001 - reported as left behind
        return True


async def _login_change(platform, door, account, job, sent):
    user, old = account
    name, new, spare = _login_name(user), job["password"], job["spare"]
    changed, back = [user, new], [spare["name"], spare["password"]]
    result = lambda code, left=False: {"code": code, "leftover": left}
    async with door(account) as at:
        entry = await at.entry(name)
        if not entry:
            return result("not_local")
        if not entry["admin"]:
            return result("refused")
        if platform in LOGIN_SPARE:
            if await at.entry(spare["name"]):
                return result("unproven", True)
            sent.append(1)
            try:
                await at.add(spare["name"], spare["password"])
            except PortProblem as exc:
                return result(exc.code, await _login_tidy(at, spare))
            if not await _login_works(door, back, spare["name"]):
                return result("unproven", await _login_tidy(at, spare))
        elif platform == "eos":
            import secrets

            entry["session"] = "stratum-" + secrets.token_hex(4)
        sent.append(1)
        problem = None
        try:
            await at.set(name, new, entry)
        except PortProblem as exc:
            problem = exc.code
            if platform == "eos":
                # Nothing left the configuration session.
                return result(problem)
        if platform == "ios":
            if not problem and await _login_works(door, changed, name):
                return result("applied")
            # This session is still signed in.
            await at.set(name, old, entry)
            works = await _login_works(door, account, name)
            return result((problem or "reverted") if works else "unconfirmed")
    if platform == "eos":
        if await _login_works(door, changed, name):
            async with door(changed) as at:
                await at.confirm(entry["session"])
            return result("applied")
        # The commit timer brings the old password back. Looked at after it ended.
        return result("unconfirmed")
    if not problem and await _login_works(door, changed, name):
        async with door(changed) as at:
            return result("applied", await _login_tidy(at, spare))
    if problem and await _login_works(door, account, name):
        async with door(account) as at:
            return result(problem, await _login_tidy(at, spare))
    return await _login_back(door, account, name, new, spare, entry)


async def _login_back(door, account, name, current, spare, entry):
    """Put the old password back with the temporary account."""
    async with door([spare["name"], spare["password"]]) as at:
        await at.set(name, account[1], {**entry, "current": current})
    if not await _login_works(door, account, name):
        return {"code": "unconfirmed", "leftover": True}
    async with door(account) as at:
        return {"code": "reverted", "leftover": await _login_tidy(at, spare)}


async def _login_check(platform, door, account, job):
    """After a change nobody saw the end of: which password works now? The new one is
    tried first. Neither: the temporary account puts the old one back, if it exists."""
    user, _ = account
    name, spare = _login_name(user), job["spare"]
    for login, code in (([user, job["password"]], "applied"), (account, "reverted")):
        if await _login_works(door, login, name):
            left = False
            if platform in LOGIN_SPARE:
                async with door(login) as at:
                    left = await _login_tidy(at, spare)
            return {"code": code, "leftover": left}
    if platform in LOGIN_SPARE and await _login_works(
        door, [spare["name"], spare["password"]], spare["name"]
    ):
        async with door([spare["name"], spare["password"]]) as at:
            entry = await at.entry(name)
        if entry:
            return await _login_back(door, account, name, job["password"], spare, entry)
        return {"code": "locked", "leftover": True}
    return {"code": "locked", "leftover": False}


async def _account_gone(door, login, name):
    """Remove an account that is not needed. True when it may still be there."""
    try:
        async with door(login) as at:
            return await _login_tidy(at, {"name": name})
    except Exception:  # noqa: BLE001 - reported as left behind
        return True


async def _account_keep(door, account, made, drop, save):
    """The new account signs in. Keep it through a restart, then remove the one before."""
    name = _login_name(made[0])
    saved = await save(made)
    # After a restart only the old login would be there. Give up the new one, but never
    # without having seen that the old one still works.
    if saved not in ("saved", "not_needed") and await _login_works(
        door, account, _login_name(account[0]), member=False
    ):
        left = await _account_gone(door, account, name)
        return {"code": "unsaved", "leftover": left, "saved": saved}
    left = bool(drop) and await _account_gone(door, made, drop)
    if drop and not left:
        # If this one fails, a restart brings back an account nobody uses any more.
        saved = await save(made)
    return {"code": "applied", "leftover": left, "saved": saved}


async def _account_change(door, account, job, sent, save):
    """An administrator account of Stratum's own, and the one before it removed.
    job["check"] finds out how an earlier try ended."""
    old = _login_name(account[0])
    name, drop = job["name"], job.get("drop")
    made = [name + account[0][len(old) :], job["password"]]
    result = lambda code, left=False: {"code": code, "leftover": left}
    if job.get("check"):
        if await _login_works(door, made, name):
            return await _account_keep(door, account, made, drop, save)
        if await _login_works(door, account, old, member=False):
            return result("reverted", await _account_gone(door, account, name))
        return result("locked")
    async with door(account) as at:
        entry = await at.entry(old)
        if entry and not entry["admin"]:
            return result("refused")
        if await at.entry(name):
            return result("rejected")
        sent.append(1)
        try:
            await at.add(name, job["password"])
        except PortProblem as exc:
            return result(exc.code, await _login_tidy(at, {"name": name}))
    if not await _login_works(door, made, name):
        return result("unproven", await _account_gone(door, account, name))
    return await _account_keep(door, account, made, drop, save)


async def _account_job(platform, address, account, job, transport):
    """{"kind": "account", "name", "password", "drop", "check", "host_key"}"""
    failed = lambda code: {"code": code, "leftover": False}
    try:
        names = [job["name"], *([job["drop"]] if job.get("drop") else [])]
        if (
            platform not in ACCOUNT_PLATFORMS
            or not all(LOGIN_NAME.fullmatch(n) for n in names)
            # Only an account Stratum made is ever removed.
            or not all(n.startswith("stratum-") for n in names)
            or not LOGIN_NAME.fullmatch(_login_name(account[0]))
            or not LOGIN_PASSWORD.fullmatch(job["password"])
        ):
            return failed("unsupported")
    except (KeyError, TypeError, AttributeError):
        return failed("unsupported")
    if not permitted(address):
        return failed("outside")
    door = lambda login: _login_door(
        platform, address, login, transport, job.get("host_key")
    )

    async def save(login):
        if platform != "os10":
            return await save_startup(platform, address, login, transport)
        try:
            async with door(login) as at:
                await at.shell.save()
        except Exception:  # noqa: BLE001 - outcome codes only, no device replies
            return "unconfirmed"
        return "saved"

    sent: list = []
    try:
        async with asyncio.timeout(ACCOUNT_TIMEOUT):
            return await _account_change(door, account, job, sent, save)
    except Exception as exc:  # noqa: BLE001 - outcome codes only, no device replies
        return failed("unconfirmed" if sent or job.get("check") else _port_failure(exc))


async def _snmp_answers(address, job, secrets, waits=(0,)):
    """Whether the switch answers an encrypted SNMPv3 query with these secrets."""
    credentials = _st.Credentials.load(
        {"username": job["username"], "auth": job["auth"], "priv": "aes", **secrets}
    )
    for wait in waits:
        await asyncio.sleep(wait)
        query = await Query.open(address, credentials=credentials)
        try:
            if await query.get(["1.3.6.1.2.1.1.3.0"]):
                return True
        except (QueryError, OSError):
            pass
        finally:
            query.close()
    return False


async def _snmp_change(platform, address, door, account, job, sent):
    """New secrets for one SNMPv3 user. Stratum's own login is not touched, so it can
    always put the old secrets back. job["check"] finishes an interrupted change."""
    name, old, new = job["username"], job["old"], job["new"]
    result = lambda code: {"code": code, "leftover": False}
    if job.get("check"):
        if await _snmp_answers(address, job, new, (0, 2)):
            return result("applied")
        if await _snmp_answers(address, job, old, (0, 2)):
            return result("reverted")
    elif not await _snmp_answers(address, job, old, (0, 1)):
        return result("snmp_silent")
    async with door(account) as at:
        group = await at.snmp_group(name)
        if not group:
            return result("snmp_missing")
        sent.append(1)
        problem = None
        if not job.get("check"):
            try:
                await at.snmp_set(name, group, job["auth"], new)
            except PortProblem as exc:
                problem = exc.code
            if not problem and await _snmp_answers(address, job, new, (1, 3, 8)):
                return result("applied")
            if problem and await _snmp_answers(address, job, old):
                return result(problem)
        with contextlib.suppress(PortProblem):
            await at.snmp_set(name, group, job["auth"], old)
        works = await _snmp_answers(address, job, old, (1, 3, 8))
        return result("reverted" if works else "partial")


async def login_job(platform, address, account, job, transport=None):
    """Change a switch's login or SNMPv3 user, or find out how an earlier try ended.

    job: {"kind": "login", "password", "spare": {"name", "password"}, "check"} or
    {"kind": "snmp", "username", "auth", "old", "new", "check"}. Returns {"code": one of
    LOGIN_CODES, "leftover": the temporary account is still there, "saved"} and never
    raises. "unconfirmed" means nobody knows which password works. An account of
    Stratum's own ("account"): _account_job."""
    if job.get("kind") == "account":
        return await _account_job(platform, address, account, job, transport)
    failed = lambda code: {"code": code, "leftover": False}
    snmp = job.get("kind") == "snmp"
    try:
        if snmp:
            old = [job["old"][k] for k in ("auth_password", "priv_password")]
            words = [job["new"][k] for k in ("auth_password", "priv_password")]
            name = job["username"]
            known = job["auth"] in LOGIN_SNMP.get(platform, ())
        else:
            old = [account[1]]
            words = [job["password"], job["spare"]["password"]]
            name = _login_name(account[0])
            known = platform in LOGIN_PLATFORMS and bool(
                LOGIN_NAME.fullmatch(job["spare"]["name"])
            )
        if (
            not known
            or not LOGIN_NAME.fullmatch(name)
            or not all(LOGIN_PASSWORD.fullmatch(w) for w in words)
        ):
            return failed("unsupported")
        if any(
            not LOGIN_OLD.fullmatch(w)
            or (platform in ("ios", "nxos", "eos") and LOGIN_UNTYPED.search(w))
            for w in old
        ):
            return failed("old_password")
    except (KeyError, TypeError, AttributeError):
        return failed("unsupported")
    if not permitted(address):
        return failed("outside")
    door = lambda login: _login_door(platform, address, login, transport)
    sent: list = []
    try:
        async with asyncio.timeout(LOGIN_TIMEOUT):
            if snmp:
                result = await _snmp_change(platform, address, door, account, job, sent)
            elif job.get("check"):
                result = await _login_check(platform, door, account, job)
            else:
                result = await _login_change(platform, door, account, job, sent)
    except Exception as exc:  # noqa: BLE001 - outcome codes only, no device replies
        if sent or job.get("check"):
            return failed("unconfirmed")
        return failed(_port_failure(exc))
    if result["code"] == "applied":
        login = account if snmp else [account[0], job["password"]]
        result["saved"] = await save_startup(platform, address, login, transport)
    return result


# ---------------------------------------------------------------- IOS XE software install
# Catalyst 9000 switches in install mode. The image is copied to the switch and added
# ahead of time ("staged"), so the maintenance window only has to activate it. Activation
# uses the install auto-abort timer: if Stratum cannot confirm the new release in time
# (for example because the switch lost its uplink), the switch rolls back to the release
# it ran before on its own. Stratum commits only after the switch is back on the new
# release.
#
# References (checked 2026-12-19 against YangModels vendor/cisco/xe 17121 to 2621):
# - Cisco-IOS-XE-install-rpc: install {uuid, path} (= install add), activate {uuid, path,
#   auto-abort-timer-val 30..1200 min}, install-commit {uuid}, abort {uuid} (= install
#   abort: an activated, uncommitted switch reloads into its last committed release).
# - Cisco-IOS-XE-install-oper: install-oper-data/install-oper and install-oper-hist keyed by
#   op-uuid with op-status (install-op-succ, install-op-fail, ...); install-location-information
#   oper-state boot-mode and sys-activity, install-version-state-info.
# - Cisco-IOS-XE-platform-software-oper: cisco-platform-software/q-filesystem partitions
#   (total-size, used-size in kilobytes) and image-files (full-path, file-size in bytes).
# - The image travels by SCP over the switch's SSH (ip scp server enable), pinned to the
#   host key the administrator confirmed, and is checked with "verify /md5".
XE_INSTALL_INFO = "/restconf/data/Cisco-IOS-XE-install-oper:install-oper-data/install-location-information"
XE_INSTALL_OPS = "/restconf/data/Cisco-IOS-XE-install-oper:install-oper-data"
XE_FILESYSTEM = "/restconf/data/Cisco-IOS-XE-platform-software-oper:cisco-platform-software/q-filesystem"
XE_INSTALL = "/restconf/operations/Cisco-IOS-XE-install-rpc:"
INSTALL_FAILED = (
    "install-op-fail",
    "install-op-fail-revert",
    "install-op-dep-fail",
    "install-op-timeout",
    "install-op-sts-cancel",
)
# Free flash needed: the image itself plus room for install add to expand its packages.
INSTALL_SPACE = 1.2
INSTALL_MARGIN = 100 * 1024 * 1024
STAGE_CODES = (
    "staged",
    "bundle",
    "busy",
    "space",
    "ssh_key",
    "scp",
    "copy",
    "verify",
    "add",
    "refused",
    "unreachable",
    "failed",
)
ACTIVATE_CODES = (*RESTART_CODES, "busy", "missing")
COMMIT_CODES = ("committed", "refused", "unreachable", "failed")
ABORT_CODES = ("sent", "refused", "unreachable", "failed")
IMAGE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,120}\.bin$")


def release_numbers(value):
    """(17, 12, 4) from "17.12.04", "17.12.4a" or "Version 17.12.04.0.1234"."""
    found = re.search(r"(\d{1,2})\.(\d{1,2})\.(\d{1,2})", str(value or ""))
    return tuple(int(n) for n in found.groups()) if found else None


async def _yang_get(client, path, timeout=20):
    r = await client.get(path, headers=YANG_JSON, timeout=timeout)
    if r.status_code in (204, 404):
        return {}
    r.raise_for_status()
    return r.json() if r.content else {}


async def xe_software(client):
    """Install mode, activity, free flash and image files of an IOS XE switch."""
    info = await _yang_get(client, XE_INSTALL_INFO)
    places = info.get("Cisco-IOS-XE-install-oper:install-location-information") or []
    modes, busy, versions = set(), False, []
    for place in places:
        state = place.get("oper-state") or {}
        mode = str(state.get("boot-mode") or "")
        if mode:
            modes.add(mode.replace("install-boot-mode-", ""))
        if str(state.get("sys-activity") or "install-no-activity") != (
            "install-no-activity"
        ):
            busy = True
        for item in place.get("install-version-state-info") or []:
            versions.append(
                {
                    "version": str(item.get("version") or ""),
                    "state": str(item.get("version-state") or "").replace(
                        "install-version-state-", ""
                    ),
                }
            )
    data = await _yang_get(client, XE_FILESYSTEM)
    members = data.get("Cisco-IOS-XE-platform-software-oper:q-filesystem") or []
    free, total, files = None, None, {}
    for member in members:
        for part in member.get("partitions") or []:
            if str(part.get("name") or "").rstrip(":") not in ("flash", "bootflash"):
                continue
            size = int(part.get("total-size") or 0) * 1024
            left = size - int(part.get("used-size") or 0) * 1024
            free = left if free is None else min(free, left)
            total = size if total is None else min(total, size)
        for image in member.get("image-files") or []:
            name = str(image.get("full-path") or "").split(":")[-1].lstrip("/")
            if name:
                files[name] = int(image.get("file-size") or 0)
    return {
        "mode": "install"
        if modes == {"install"}
        else "bundle"
        if "bundle" in modes
        else "unknown",
        "busy": busy,
        "free": free,
        "total": total,
        "files": files,
        "versions": versions,
    }


def needed_space(size, present):
    """Bytes of free flash a stage needs."""
    return int(size * INSTALL_SPACE + INSTALL_MARGIN + (0 if present else size))


async def _install_op(client, uid, deadline, settle=None):
    """Wait for an install operation by uuid: "ok", "failed", or None at the deadline.
    With settle, return None as soon as that many seconds pass with the op still running."""
    loop = asyncio.get_running_loop()
    started = loop.time()
    while loop.time() < deadline:
        try:
            data = await _yang_get(client, XE_INSTALL_OPS, timeout=30)
        except (httpx.HTTPStatusError, ValueError):
            data = {}
        root = data.get("Cisco-IOS-XE-install-oper:install-oper-data") or {}
        for op in [
            *(root.get("install-oper") or []),
            *(root.get("install-oper-hist") or []),
        ]:
            if op.get("op-uuid") != uid:
                continue
            status = str(op.get("op-status") or "")
            if status == "install-op-succ":
                return "ok"
            if status in INSTALL_FAILED:
                return "failed"
        if settle is not None and loop.time() - started >= settle:
            return None
        await asyncio.sleep(10)
    return None


async def _install_rpc(client, name, body):
    r = await client.post(
        XE_INSTALL + name,
        headers=YANG_JSON,
        json={"Cisco-IOS-XE-install-rpc:input": body},
        timeout=60,
    )
    if r.status_code in (401, 403):
        raise PermissionError()
    r.raise_for_status()


def _xe_ssh(address, username, password, host_key):
    trusted = ssh_trust(host_key)
    if trusted is None:
        raise LookupError("ssh_key")
    return ssh_connect(
        address,
        port=22,
        username=username,
        password=password,
        known_hosts=trusted,
        config=None,
        agent_path=None,
        client_keys=None,
        preferred_auth="password",
        login_timeout=15,
        keepalive_interval=30,
    )


async def _md5_on_switch(session, filename, md5):
    command = f"verify /md5 flash:{filename} {md5}"
    async with asyncio.timeout(30 * 60):
        result = await session.run(command, check=False, encoding="utf-8")
    text = str(result.stdout or "")
    return bool(re.search(r"(?i)verified", text)) and md5.lower() in text.lower()


def _stage_done(code, **extra):
    return dict(extra, code=code)


async def xe_stage(address, account, job, path, progress=None, transport=None):
    """Copy the image to flash, check its MD5 and add it with install add.

    job: {"filename", "md5", "size", "version", "host_key"}. progress(step, done, total)
    is called as work proceeds. Returns {"code": one of STAGE_CODES, ...}. Never raises."""
    report = progress or (lambda *a: None)
    filename, md5, size = job["filename"], job["md5"].lower(), int(job["size"])
    if not IMAGE_NAME.match(filename) or not re.fullmatch(r"[0-9a-f]{32}", md5):
        return _stage_done("failed")
    if not permitted(address):
        return _stage_done("unreachable")
    username, password = account
    try:
        async with Catalyst(transport).client(address, username, password) as client:
            report("check", 0, 1)
            software = await xe_software(client)
            if software["mode"] == "bundle":
                return _stage_done("bundle")
            if software["busy"]:
                return _stage_done("busy")
            present = software["files"].get(filename) == size
            need = needed_space(size, present)
            if software["free"] is not None and software["free"] < need:
                return _stage_done("space", free=software["free"], need=need)
            if not present:
                report("copy", 0, size)
                try:
                    async with _xe_ssh(
                        address, username, password, job.get("host_key")
                    ) as session:
                        await asyncssh.scp(
                            str(path),
                            (session, "flash:" + filename),
                            block_size=256 * 1024,
                            progress_handler=lambda _s, _d, done, total: report(
                                "copy", done, total
                            ),
                        )
                except LookupError:
                    return _stage_done("ssh_key")
                except (asyncssh.SFTPError, asyncssh.ChannelOpenError) as exc:
                    text = str(getattr(exc, "reason", "") or exc)
                    if re.search(r"(?i)space|full", text):
                        return _stage_done("space", free=software["free"], need=need)
                    return _stage_done("scp")
                except asyncssh.PermissionDenied:
                    return _stage_done("refused")
                except asyncssh.HostKeyNotVerifiable:
                    return _stage_done("ssh_key")
            report("verify", 0, 1)
            try:
                async with _xe_ssh(
                    address, username, password, job.get("host_key")
                ) as session:
                    if not await _md5_on_switch(session, filename, md5):
                        return _stage_done("verify")
            except LookupError:
                return _stage_done("ssh_key")
            except asyncssh.PermissionDenied:
                return _stage_done("refused")
            except asyncssh.HostKeyNotVerifiable:
                return _stage_done("ssh_key")
            target = release_numbers(job.get("version"))
            if any(
                release_numbers(v["version"]) == target
                and v["state"] not in ("invalid", "unknown")
                for v in software["versions"]
            ):
                report("add", 1, 1)
                return _stage_done("staged", already=True)
            report("add", 0, 1)
            uid = "stratum-add-" + job.get("id", "")[:24]
            await _install_rpc(
                client, "install", {"uuid": uid, "path": "flash:" + filename}
            )
            loop = asyncio.get_running_loop()
            outcome = await _install_op(client, uid, loop.time() + 45 * 60)
            if outcome != "ok":
                return _stage_done("add")
            report("add", 1, 1)
            return _stage_done("staged")
    except PermissionError:
        return _stage_done("refused")
    except httpx.HTTPStatusError as exc:
        return _stage_done(
            "refused" if exc.response.status_code in (401, 403) else "failed"
        )
    except (httpx.ConnectError, httpx.ConnectTimeout, OSError, TimeoutError):
        return _stage_done("unreachable")
    except Exception:  # noqa: BLE001 - fixed outcomes only
        return _stage_done("failed")


async def xe_activate(address, account, job, transport=None):
    """Check the clock, save the configuration and activate the staged image with the
    auto-abort timer. The switch reloads. Returns {"code", "clock"}. Never raises."""
    if not permitted(address):
        return {"code": "unreachable", "clock": {}}
    username, password = account
    clock: dict = {}
    try:
        async with Catalyst(transport).client(address, username, password) as client:
            clock = _clock_report(*await _clock_xe(client), job)
            if clock["verdict"] != "ok":
                return {"code": clock["verdict"], "clock": clock}
            software = await xe_software(client)
            if software["busy"]:
                return {"code": "busy", "clock": clock}
            if software["files"].get(job["filename"]) != int(job["size"]):
                return {"code": "missing", "clock": clock}
            if not await _save_before_restart("iosxe", client):
                return {"code": "save_failed", "clock": clock}
            uid = "stratum-activate-" + job.get("id", "")[:24]
            minutes = min(1200, max(30, int(job.get("abort_minutes") or 60)))
            try:
                await _install_rpc(
                    client,
                    "activate",
                    {
                        "uuid": uid,
                        "path": "flash:" + job["filename"],
                        "auto-abort-timer-val": minutes,
                    },
                )
            except (httpx.ReadTimeout, httpx.RemoteProtocolError, httpx.ReadError):
                return {"code": "sent", "clock": clock}
            loop = asyncio.get_running_loop()
            try:
                outcome = await _install_op(client, uid, loop.time() + 90, settle=60)
            except (httpx.HTTPError, OSError):
                # The switch went down to reload.
                return {"code": "sent", "clock": clock}
            return {"code": "failed" if outcome == "failed" else "sent", "clock": clock}
    except PermissionError:
        return {"code": "refused", "clock": clock}
    except httpx.HTTPStatusError as exc:
        code = exc.response.status_code
        return {"code": "refused" if code in (401, 403) else "failed", "clock": clock}
    except (httpx.ConnectError, httpx.ConnectTimeout, OSError, TimeoutError):
        return {"code": "unreachable", "clock": clock}
    except Exception:  # noqa: BLE001 - fixed outcomes only
        return {"code": "failed", "clock": clock}


async def xe_commit(address, account, job, transport=None):
    """Commit the activated release so the auto-abort timer stops. {"code"}."""
    if not permitted(address):
        return {"code": "unreachable"}
    username, password = account
    try:
        async with Catalyst(transport).client(address, username, password) as client:
            uid = "stratum-commit-" + job.get("id", "")[:24]
            await _install_rpc(client, "install-commit", {"uuid": uid})
            loop = asyncio.get_running_loop()
            outcome = await _install_op(client, uid, loop.time() + 10 * 60)
            return {"code": "committed" if outcome == "ok" else "failed"}
    except PermissionError:
        return {"code": "refused"}
    except httpx.HTTPStatusError as exc:
        return {
            "code": "refused" if exc.response.status_code in (401, 403) else "failed"
        }
    except (httpx.ConnectError, httpx.ConnectTimeout, OSError, TimeoutError):
        return {"code": "unreachable"}
    except Exception:  # noqa: BLE001 - fixed outcomes only
        return {"code": "failed"}


async def xe_abort(address, account, job, transport=None):
    """Return an activated, uncommitted switch to its previous release now, instead of
    when its auto-abort timer ends. The switch reloads. {"code"}. Never raises."""
    if not permitted(address):
        return {"code": "unreachable"}
    username, password = account
    try:
        async with Catalyst(transport).client(address, username, password) as client:
            uid = "stratum-abort-" + job.get("id", "")[:24]
            try:
                await _install_rpc(client, "abort", {"uuid": uid})
            except (httpx.ReadTimeout, httpx.RemoteProtocolError, httpx.ReadError):
                return {"code": "sent"}
            loop = asyncio.get_running_loop()
            try:
                outcome = await _install_op(client, uid, loop.time() + 60, settle=30)
            except (httpx.HTTPError, OSError):
                # The switch went down to reload.
                return {"code": "sent"}
            return {"code": "failed" if outcome == "failed" else "sent"}
    except PermissionError:
        return {"code": "refused"}
    except httpx.HTTPStatusError as exc:
        return {
            "code": "refused" if exc.response.status_code in (401, 403) else "failed"
        }
    except (httpx.ConnectError, httpx.ConnectTimeout, OSError, TimeoutError):
        return {"code": "unreachable"}
    except Exception:  # noqa: BLE001 - fixed outcomes only
        return {"code": "failed"}


async def firmware_step(job, path=None, progress=None, transport=None):
    """Run one software install step handed out by the server (central or connector)."""
    account = [job["username"], job["password"]]
    step = job.get("step")
    if step == "stage":
        return await xe_stage(job["address"], account, job, path, progress, transport)
    if step == "activate":
        return await xe_activate(job["address"], account, job, transport)
    if step == "commit":
        return await xe_commit(job["address"], account, job, transport)
    if step == "abort":
        return await xe_abort(job["address"], account, job, transport)
    return {"code": "failed"}
