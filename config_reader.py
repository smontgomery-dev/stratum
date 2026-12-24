"""Fixed read-only commands for qualified device families. No arbitrary CLI input."""

import asyncio
import json
import os
import re

import asyncssh
import httpx

from drivers import (
    EOS_TABLES,
    NXOS_TABLES,
    OS10_TABLES,
    SONIC_TABLES,
    XE_TABLES,
    ArubaCX,
    ArubaOS,
    HttpsMonitor,
    Junos,
    PinMismatch,
    PortProblem,
    UniFi,
    UniFiTarget,
    business_shell,
    forti_login,
    permitted,
    ssh_connect,
    unifi_version,
    untrusted,
)

# Qualified releases for configuration reads. This module also runs in site connectors,
# which ship a fixed module set (connector_runtime.MODULES), so it cannot import the
# platform registry; test_platforms checks these against platforms.REGISTRY.
RELEASES = {
    "nxos": NXOS_TABLES,
    "iosxe": XE_TABLES,
    "c9800": r"17\.(?:9|1[0-8])\b",
    "ios": r"15\.[0-2]\b",
    # Cisco Business 250 and 350 firmware.
    "cbs": r"3\.\d+\.\d+",
    "eos": EOS_TABLES,
    "junos": r"(?:2[1-4])\.[1-4]",
    "sonic": SONIC_TABLES,
    "os10": OS10_TABLES,
    "aoscx": ArubaCX.RELEASE.pattern,
    "aoss": ArubaOS.RELEASE.pattern,
    # FortiOS over its REST API. The release comes from SNMP ("v7.4.3,build2573,...").
    "fortigate": r"v?(?:6\.4|7\.\d+)\b",
}
# Platforms whose backup is CLI text (platforms.Platform.config == "cli").
CLI = ("nxos", "eos", "ios", "cbs", "aoscx", "aoss", "fortigate")
# A stack or chassis read as JSON has one long line per setting.
LIMIT = 4 * 1024 * 1024
LINES = 60000
# One capture, on top of the poll. Both ends give a poll with a backup the longer
# lease (connector.LONG_POLL).
TIMEOUT = 45
# Why a capture failed. Only these codes leave this module, never device text.
REASONS = (
    "offline",
    "timeout",
    "denied",
    "too_large",
    "release",
    "token",
    "certificate",
    "incomplete",
    "unreadable",
)
SENSITIVE = re.compile(
    r"password|secret|community|credential|pre.shared|private[-_ ]key|authentication|passphrase|key|string-key|token|certificate|username|snmp.user|radius.server|tacacs|encrypted|shared.secret|passwd|hash|(^|\s)psk\b",
    re.IGNORECASE,
)


# Secrets that no keyword on their line gives away.
HIDDEN = re.compile(
    # The community follows the address: snmp-server host 10.0.0.1 version 2c public
    r"^\s*(?:no )?snmp-server (?:host|user)\b"
    # Stored hashes and FortiOS ciphertext, whatever the setting is called.
    # AOS-CX: snmpv3 user NAME auth sha auth-pass ciphertext ... priv-pass ciphertext ...
    r"|\b(?:auth|priv)-pass\b"
    r"|\bENC \S|\$(?:1|5|6|8|9|14|sha512)\$",
    re.IGNORECASE,
)
# ftp://user:password@host, in archive and boot commands.
LOGIN_URL = re.compile(r"(\b[a-z][a-z0-9+.-]*://)[^/\s\"'@]+@", re.IGNORECASE)
# What a redacted line may still say: fixed command words, never a value.
LABEL = re.compile(
    r"^\s*(?:no )?(?:username\b|enable (?:secret|password)\b"
    r"|snmp-server (?:community|user|host)\b|snmpv3 user\b"
    r"|config system snmp (?:community|user)\b|(?:radius|tacacs)-server\b"
    r"|neighbor(?= \S+ password)|key chain\b|key-string\b"
    r"|set (?:password|passwd|psksecret|private-key|key|secret)\b)",
    re.IGNORECASE,
)
# A setting's path in a flattened JSON document names the schema, not the value.
SETTING = re.compile(r"^/[^=\s]+ = ")
REDACTED = "[redacted]"
# "ntp server 192.0.2.1 key 7" names a key by its number. The key itself is elsewhere.
KEY_NUMBER = re.compile(r"^(\s*(?:s?ntp) (?:server|peer) .*?) key \d+\b")
# Lines a device rewrites by itself. They would make every capture a new version.
VOLATILE = re.compile(
    r"^(?:!|Building configuration|Current configuration|Last configuration change"
    r"|ntp clock-period \d"
    # FortiOS puts a file version, build and the signed-in user in # lines.
    r"|#(?:config-version|conf_file_ver|buildno|global_vdom|private-encryption-key))"
)
# The body of a certificate in a Cisco configuration, and its shorter last line.
HEX = re.compile(r"^\s+(?:[0-9A-F]{8} ){3,}[0-9A-F ]*$|^\s+[0-9A-F]{16,}$")
HEX_END = re.compile(r"^\s+[0-9A-F ]+$")


class Failed(ValueError):
    """A capture that cannot be kept. The code is one of REASONS."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


def redact(line):
    found = SETTING.match(line) or LABEL.match(line)
    if not found:
        return REDACTED
    return found[0].rstrip() + " " + REDACTED


def sanitize(text):
    """The configuration without secrets. Safe to run again on its own output."""
    if not isinstance(text, str):
        raise Failed("unreadable")
    if len(text.encode()) > LIMIT:
        raise Failed("too_large")
    if "--More--" in text:
        raise Failed("incomplete")
    lines = []
    block = body = False
    for line in text.splitlines():
        line = line.rstrip()
        if "-----BEGIN " in line:
            block = True
        if block:
            if "-----END " in line:
                block = False
            continue
        body = bool((HEX_END if body else HEX).match(line))
        if not line or body or VOLATILE.match(line):
            continue
        if not line.endswith(REDACTED) and (
            SENSITIVE.search(KEY_NUMBER.sub(r"\1", line)) or HIDDEN.search(line)
        ):
            line = redact(line)
        lines.append(LOGIN_URL.sub(r"\1" + REDACTED + "@", line))
    if not lines or block:
        raise Failed("incomplete")
    if len(lines) > LINES:
        raise Failed("too_large")
    return "\n".join(lines)


def business(text):
    """A Cisco Business configuration without its file header and SSH2 key blocks."""
    text = re.sub(r"(?ms)^config-file-header$.*?^ssd-control-end\b[^\n]*\n", "", text)
    text = re.sub(
        r"(?ms)^---- BEGIN [^\n]*?----[^\n]*\n.*?^---- END [^\n]*\n?", "", text
    )
    if "---- BEGIN SSH2" in text:
        raise ValueError()
    return text


def flatten(node, path=""):
    if node == {} and path:
        # An empty container is a setting too: "switchport mode access" is one.
        yield path + " = {}"
    elif isinstance(node, dict):
        for k, v in sorted(node.items()):
            yield from flatten(v, path + "/" + k)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from flatten(v, path + f"[{i}]")
    else:
        yield path + " = " + json.dumps(node)


# Rendering a whole configuration takes a loaded switch longer than a status read.
READ_TIMEOUT = httpx.Timeout(30, connect=8)


async def fortigate(addr, account, transport):
    """The global configuration of a FortiGate, with every VDOM and what it manages.

    GET up to FortiOS 7.4 and POST from 7.6, which answers GET with 405. FortiOS lets
    a token download the configuration only with read and write access to System.
    """
    try:
        api = forti_login(addr, account, transport)
    except PortProblem:
        raise Failed("token") from None
    async with api:
        path = "/api/v2/monitor/system/config/backup"
        query = {"scope": "global"}
        api.client.timeout = READ_TIMEOUT
        r = await api.client.get(path, params=query)
        if r.status_code == 405:
            r = await api.client.post(path, params=query)
        r.raise_for_status()
        text = r.text
    if not re.search(r"(?m)^config system global\s*$", text):
        raise Failed("incomplete")
    return text


async def read(platform, addr, account, transport):
    if not permitted(addr):
        raise PermissionError()
    username, password = account
    if platform == "ios":
        async with ssh_connect(
            addr,
            username=username,
            password=password,
            known_hosts=os.environ["DEVICE_KNOWN_HOSTS"],
            config=None,
            agent_path=None,
            client_keys=None,
            preferred_auth="password",
        ) as session:
            output = await session.run(
                "show running-config", check=True, timeout=30, encoding="utf-8"
            )
            return output.stdout
    if platform == "cbs":
        async with business_shell(addr, username, password) as shell:
            return business(await shell.show("show running-config", 30))
    if platform in ("aoscx", "aoss"):
        # Each Aruba read holds one REST session and logs out when done.
        aruba = (ArubaCX if platform == "aoscx" else ArubaOS)(transport)
        async with aruba.client(addr, username, password) as client:
            client.timeout = READ_TIMEOUT
            return await aruba.configuration(client)
    if platform == "fortigate":
        return await fortigate(addr, account, transport)
    driver = Junos(transport) if platform == "junos" else HttpsMonitor(transport)
    async with driver.client(addr, username, password) as client:
        client.timeout = READ_TIMEOUT
        if platform == "nxos":
            r = await client.post(
                "/ins",
                json={
                    "ins_api": {
                        "version": "1.0",
                        "type": "cli_show_ascii",
                        "chunk": "0",
                        "sid": "1",
                        "input": "show running-config",
                        "output_format": "json",
                    }
                },
            )
            out = r.raise_for_status().json()["ins_api"]["outputs"]["output"]
            if str(out["code"]) != "200":
                raise ValueError()
            return out["body"]
        if platform == "eos":
            r = await client.post(
                "/command-api",
                json={
                    "jsonrpc": "2.0",
                    "method": "runCmds",
                    "id": 1,
                    "params": {
                        "version": 1,
                        "cmds": ["show running-config"],
                        "format": "text",
                    },
                },
            )
            return r.raise_for_status().json()["result"][0]["output"]
        if platform == "junos":
            r = await client.get(
                "/rpc/get-configuration?database=committed",
                headers={"Accept": "application/json"},
            )
            data = r.raise_for_status().json()["configuration"]
        else:
            path = "/restconf/data" + (
                "/Cisco-IOS-XE-native:native" if platform in ("iosxe", "c9800") else ""
            )
            r = await client.get(
                path + "?content=config",
                headers={
                    "Accept": "application/json"
                    if platform == "os10"
                    else "application/yang-data+json"
                },
            )
            data = r.raise_for_status().json()
            if not isinstance(data, dict) or any("errors" in k for k in data):
                raise ValueError()
        return "\n".join(flatten(data))


async def unifi_settings(addr, account, transport, release=None):
    """A UniFi settings snapshot: networks, Wi-Fi broadcasts and device inventory.

    The Integration API has no configuration export. These fixed GETs are the parts
    of a UniFi site's settings it exposes. Secrets are redacted by sanitize().
    """
    username, key = account
    driver = UniFi(transport)
    snapshot = {}
    async with driver.client(addr, key, UniFiTarget(username)) as client:
        # Reuse this poll's Network release. Never infer support from a failed GET.
        version = unifi_version(release) or unifi_version(await driver.info(client))
        resources = {
            "networks": (10, 0),
            "wifi/broadcasts": (10, 0),
            "acl-rules": (10, 0),
            "firewall/policies": (10, 1),
        }
        for site in driver.pick(await driver.page(client, "/v1/sites") or [], username):
            root = f"/v1/sites/{site['id']}"
            entry: dict = {}
            for name, minimum in resources.items():
                if version is None or version < minimum:
                    entry[name] = None
                    continue
                try:
                    entry[name] = await driver.page(client, f"{root}/{name}")
                except httpx.HTTPStatusError as exc:
                    if exc.response.status_code in (401, 403, 429):
                        raise
                    entry[name] = None
            entry["devices"] = [
                {
                    k: d.get(k)
                    for k in ("name", "model", "macAddress", "firmwareVersion")
                }
                for d in await driver.page(client, root + "/devices") or []
            ]
            snapshot[driver.text(site.get("name")) or site["id"]] = entry
    if not snapshot:
        raise ValueError()
    return "\n".join(flatten(snapshot))


def failure(exc):
    """The REASONS code of a failed read. Never the message, which may hold device text."""
    if isinstance(exc, Failed):
        return exc.code
    if isinstance(exc, (TimeoutError, httpx.TimeoutException)):
        return "timeout"
    if isinstance(exc, httpx.HTTPStatusError):
        return "denied" if exc.response.status_code in (401, 403) else "unreadable"
    if isinstance(exc, (asyncssh.PermissionDenied, asyncssh.ProcessError)):
        # IOS refuses the command itself to an account without the privilege level.
        return "denied"
    if isinstance(exc, (PinMismatch, asyncssh.HostKeyNotVerifiable)) or untrusted(exc):
        return "certificate"
    if isinstance(exc, (OSError, httpx.RequestError)):
        return "offline"
    return "unreadable"


async def capture(platform, addr, account, result, transport=None):
    """Add "_config" to a poll result, or None with "_config_error" saying why."""
    result["_config"] = None
    result["_config_error"] = None
    if result.get("status") == "error":
        result["_config_error"] = "offline"
        return
    if platform != "unifi" and (
        platform not in RELEASES
        or not re.match(RELEASES[platform], str(result.get("release")))
    ):
        result["_config_error"] = "release"
        return
    try:
        if platform == "unifi":
            text = await asyncio.wait_for(
                unifi_settings(addr, account, transport, result.get("release")), TIMEOUT
            )
        else:
            text = await asyncio.wait_for(
                read(platform, addr, account, transport), TIMEOUT
            )
            if platform in CLI and not re.search(
                r"(?m)^(?:hostname|version|interface|config) ", text
            ):
                raise Failed("incomplete")
        result["_config"] = sanitize(text)
    except Exception as exc:  # noqa: BLE001 - no remote diagnostics or raw configuration on errors
        result["_config_error"] = failure(exc)
