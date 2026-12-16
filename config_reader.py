"""Fixed read-only commands for qualified device families. No arbitrary CLI input."""

import asyncio
import json
import os
import re

import asyncssh

from drivers import HttpsMonitor, Junos, permitted

RELEASES = {
    "nxos": r"10\.3\b",
    "iosxe": r"17\.12\b",
    "c9800": r"17\.12\b",
    "ios": r"15\.2\b",
    "eos": r"4\.3[0-5]\.",
    "junos": r"(?:2[1-4])\.[1-4]",
    "sonic": r"(?:SONiC[.-])?202405",
    "os10": r"10\.5\.",
}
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
        async with asyncssh.connect(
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


async def capture(platform, addr, account, result, transport=None):
    result["_config"] = None
    if (
        result.get("status") == "error"
        or platform not in RELEASES
        or not re.match(RELEASES[platform], str(result.get("release")))
    ):
        return
    try:
        text = await asyncio.wait_for(read(platform, addr, account, transport), 10)
        if platform in ("nxos", "eos", "ios") and not re.search(
            r"(?m)^(?:hostname|version|interface) ", text
        ):
            return
        result["_config"] = sanitize(text)
    except Exception:  # noqa: BLE001 - no remote diagnostics or raw configuration on errors
        return
