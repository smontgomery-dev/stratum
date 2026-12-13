import ipaddress
import os
import ssl
from typing import Protocol

import httpx


class Monitor(Protocol):
    async def collect(self, address: str, username: str, password: str) -> dict: ...


def permitted(address):
    ip = ipaddress.IPv4Address(address)
    return not (
        ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified
    ) and any(
        ip in ipaddress.ip_network(s.strip())
        for s in os.getenv("MANAGEMENT_CIDRS", "").split(",")
        if s.strip()
    )


def body(data):
    output = data["ins_api"]["outputs"]["output"]
    if isinstance(output, list):
        output = output[0]
    if str(output["code"]) != "200" or not isinstance(output["body"], dict):
        raise ValueError("Command unavailable")
    return output["body"]


class Nexus:
    def __init__(self, transport=None):
        self.transport = transport

    async def collect(self, address: str, username: str, password: str) -> dict:
        if not permitted(address):
            raise PermissionError()
        async with httpx.AsyncClient(
            verify=ssl.create_default_context(cafile=os.getenv("NX_CA")),
            auth=(username, password),
            trust_env=False,
            timeout=8,
            transport=self.transport,
        ) as client:

            async def show(command):
                payload = {
                    "version": "1.0",
                    "type": "cli_show",
                    "chunk": "0",
                    "sid": "1",
                    "input": command,
                    "output_format": "json",
                }
                response = await client.post(
                    f"https://{address}/ins", json={"ins_api": payload}
                )
                response.raise_for_status()
                return body(response.json())

            v = await show("show version")
            result: dict = {
                "status": "online",
                "model": v.get("chassis_id") or v.get("chassis_id_str"),
                "release": v.get("kickstart_ver_str") or v.get("sys_ver_str"),
                "serial": v.get("proc_board_id"),
                "hostname": v.get("host_name"),
                "ports": None,
            }
            try:
                rows = (await show("show interface status"))["TABLE_interface"][
                    "ROW_interface"
                ]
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
