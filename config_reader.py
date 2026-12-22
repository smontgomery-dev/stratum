"""Fixed read-only commands for qualified device families. No arbitrary CLI input."""

import asyncio
import json
import os
import re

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
    UniFi,
    UniFiTarget,
    business_shell,
    permitted,
    ssh_connect,
    unifi_version,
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
}
# Platforms whose backup is CLI text (platforms.Platform.config == "cli").
CLI = ("nxos", "eos", "ios", "cbs", "aoscx", "aoss")
LIMIT = 512 * 1024
SENSITIVE = re.compile(
    r"password|secret|community|credential|pre.shared|private[-_ ]key|authentication|passphrase|key|string-key|token|certificate|username|snmp.user|radius.server|tacacs|encrypted|shared.secret|passwd|hash|(^|\s)psk\b",
    re.IGNORECASE,
)


def sanitize(text):
    if not isinstance(text, str) or len(text.encode()) > LIMIT or "--More--" in text:
        raise ValueError()
    lines = []
    block = False
    for line in text.splitlines():
        line = line.rstrip()
        if "-----BEGIN " in line:
            block = True
        if block:
            if "-----END " in line:
                block = False
            continue
        if not line or line.startswith(
            (
                "!",
                "Building configuration",
                "Current configuration",
                "Last configuration change",
            )
        ):
            continue
        lines.append("[redacted]" if SENSITIVE.search(line) else line)
    if not lines or block or len(lines) > 15000:
        raise ValueError()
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
    if isinstance(node, dict):
        for k, v in sorted(node.items()):
            yield from flatten(v, path + "/" + k)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from flatten(v, path + f"[{i}]")
    else:
        yield path + " = " + json.dumps(node)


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
                "show running-config", check=True, timeout=8, encoding="utf-8"
            )
            return output.stdout
    if platform == "cbs":
        async with business_shell(addr, username, password) as shell:
            return business(await shell.show("show running-config"))
    if platform in ("aoscx", "aoss"):
        # Each Aruba read holds one REST session and logs out when done.
        aruba = (ArubaCX if platform == "aoscx" else ArubaOS)(transport)
        async with aruba.client(addr, username, password) as client:
            return await aruba.configuration(client)
    driver = Junos(transport) if platform == "junos" else HttpsMonitor(transport)
    async with driver.client(addr, username, password) as client:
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


async def capture(platform, addr, account, result, transport=None):
    result["_config"] = None
    if platform == "unifi" and result.get("status") != "error":
        try:
            text = await asyncio.wait_for(
                unifi_settings(addr, account, transport, result.get("release")), 10
            )
            result["_config"] = sanitize(text)
        except Exception:  # noqa: BLE001 - no remote diagnostics or raw settings on errors
            return
        return
    if (
        result.get("status") == "error"
        or platform not in RELEASES
        or not re.match(RELEASES[platform], str(result.get("release")))
    ):
        return
    try:
        text = await asyncio.wait_for(read(platform, addr, account, transport), 10)
        if platform in CLI and not re.search(
            r"(?m)^(?:hostname|version|interface) ", text
        ):
            return
        result["_config"] = sanitize(text)
    except Exception:  # noqa: BLE001 - no remote diagnostics or raw configuration on errors
        return
