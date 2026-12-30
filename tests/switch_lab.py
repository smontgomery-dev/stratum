"""A console with one simulated switch of every platform that has Configure, for
clicking through and for tests/switch_config.cjs. Run in the repository root:

    TEST_PASSWORD=... python tests/switch_lab.py

It prints its port. Sign in as "operator". Nothing here reaches a real switch: the
switches are the simulators of test_switch_config.py, test_switch_vendors.py and
test_port_vendors.py, each at its own address.
"""

import asyncio
import os
import socket
import sys
import tempfile
from contextlib import asynccontextmanager
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

# One row for each platform: name, address, model, and how its ports are written.
SWITCHES = (
    ("iosxe", "floor-2", "C9300-24P", "GigabitEthernet1/0/{}", 24),
    ("ios", "closet-ios", "WS-C2960X-24PS-L", "GigabitEthernet1/0/{}", 24),
    ("nxos", "core-nexus", "N9K-C93180YC-FX", "Ethernet1/{}", 24),
    ("eos", "leaf-arista", "DCS-7050SX3-48YC8", "Ethernet{}", 24),
    ("aoscx", "access-cx", "6300M 24G", "1/1/{}", 24),
    ("junos", "sw-junos", "EX4300-24P", "ge-0/0/{}", 24),
    ("os10", "sw-os10", "S4128F-ON", "ethernet1/1/{}", 24),
    ("sonic", "sw-sonic", "DellEMC-S5232f", "Ethernet{}", 8),
    ("aoss", "sw-aoss", "2930F-24G", "{}", 24),
    ("cbs", "sw-cbs", "CBS350-24P-4G", "gi{}", 24),
)


def _ports(platform, pattern, count):
    """What a poll would report: a few ports up, one off, one blocked, one uplink."""
    rows = []
    for n in range(1, count + 1):
        number = (n - 1) * 4 if platform == "sonic" else n - (platform == "junos")
        row = {"port": pattern.format(number), "vlan": "10", "state": "notconnect"}
        if n in (1, 2, 3, 7):
            row.update(state="connected", speed="1G")
        if n == 3:
            row.update(speed="100M", vlan="20")
        if n == 5:
            row.update(state="disabled", description="Spare")
        if n == 6:
            row.update(state="err-disabled", vlan="30", description="Meeting room")
        if n == 8:
            row.update(
                state="connected", speed="10G", vlan="trunk", description="Uplink"
            )
        rows.append(row)
    return rows


def build(state):
    os.environ.update(
        STATE=state,
        LOCAL_HTTP="1",
        DATABASE_URL="sqlite:///" + state + "/lab.db",
        MANAGEMENT_CIDRS="192.0.2.0/24",
        STRATUM_KEY="",
        STRATUM_PUBLIC_URL="",
        STRATUM_REQUIRE_MFA="off",
        STRATUM_ACCESS_TEAM="",
        COLLECTOR="local",
        DEVICE_KNOWN_HOSTS=state + "/known_hosts",
    )
    import httpx
    import uvicorn
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    import api
    import db
    import drivers
    import poll
    import test_port_vendors as ports
    import test_switch_config as cisco
    import test_switch_vendors as others
    from test_app import device

    db.init()
    drivers.UNDO_SETTLE = 0
    password = os.environ.pop("TEST_PASSWORD")
    with db.engine.begin() as c:
        for name in ("operator", "second"):
            db.run(
                c,
                "INSERT INTO users(name,digest,role) VALUES (:n,:pw,'admin')",
                n=name,
                pw=db.digest(password),
            )
    setup = TestClient(api.app, base_url="http://127.0.0.1", headers={"X-Stratum": "1"})
    assert setup.post("/login", json={"username": "operator", "password": password})
    import json
    import re
    from urllib.parse import unquote

    import test_port_config as one

    class Cisco(cisco.Switch):
        """The switch of test_switch_config.py, which also answers for one port."""

        def __init__(self, platform):
            super().__init__(platform)
            self.rest = {}  # IOS XE and AOS-CX keep a port as a document.

        def show(self, line):
            found = re.fullmatch(
                r"show running-config interfaces? (\S+)(?: all)?", line
            )
            if not found:
                return super().show(line)
            name = next(
                (n for n in self.ifaces if n.lower() == found[1].lower()), found[1]
            )
            lines = self.ifaces.get(name, [])
            body = "".join(f"  {x}\n" for x in lines)
            if self.syntax == "ios":
                head = (
                    "Building configuration...\n\nCurrent configuration : 99 bytes\n!\n"
                )
                return f"{head}interface {name}\n{body}end\n"
            return f"!Running configuration\n\ninterface {name}\n{body}!\nend\n"

        def __call__(self, request):
            path = unquote(request.url.path)
            if self.platform == "iosxe":
                name = path.rsplit("=", 1)[-1]
                if "Cisco-IOS-XE-eem" in path:
                    name = "(undo)"
                box = self.rest.setdefault(name, one.Catalyst({"name": name}))
                return box(request)
            if self.platform == "aoscx" and "/system/" in path:
                if path.endswith("/system/vlans"):
                    return httpx.Response(
                        200,
                        json={
                            str(v): f"/rest/v10.08/system/vlans/{v}" for v in self.vlans
                        },
                    )
                if "/system/interfaces/" in path:
                    name = path.rsplit("/system/interfaces/", 1)[-1]
                    if request.method == "GET":
                        return httpx.Response(
                            200, json=self.rest.setdefault(name, dict(one.CX))
                        )
                    self.rest[name] = json.loads(request.content)
                    return httpx.Response(204)
            return super().__call__(request)

    class Business(others.Business):
        """With the ports of a CBS350, which it prints one at a time."""

        HEAD = r"interface (vlan \d+|GigabitEthernet\d+)$"

        def take(self, line):
            found = re.fullmatch(r"show running-config interface (\S+)", line)
            if found:
                lines = self.sections.get("interface " + found[1], [])
                return "\n".join(
                    [f"interface {found[1]}", *(" " + x for x in lines), "!"]
                )
            if line.startswith("show "):
                return super().take(line) if line == "show running-config" else ""
            return super().take(line)

    class Sonic(ports.SonicPorts):
        def __init__(self):
            super().__init__()
            for n in range(0, 32, 4):
                self.data["PORT"].setdefault(
                    f"Ethernet{n}",
                    {"admin_status": "up", "mode": "access", "mtu": "9100"},
                )
                if n not in (4, 8, 12, 16):
                    self.data["VLAN_MEMBER"][f"Vlan10|Ethernet{n}"] = {
                        "tagging_mode": "untagged"
                    }

    made = {
        "junos": ports.JunosPorts,
        "os10": ports.OS10Ports,
        "sonic": Sonic,
        "aoss": ports.ArubaPorts,
        "cbs": Business,
    }
    boxes, ids = {}, {}
    for at, (platform, name, model, pattern, count) in enumerate(SWITCHES):
        address = f"192.0.2.{20 + at}"
        box = made[platform]() if platform in made else Cisco(platform)
        boxes[address] = box
        r = setup.post(
            "/devices",
            json=dict(device, platform=platform, name=name, address=address),
        )
        assert r.is_success, r.text
        ids[platform] = r.json()["id"]
        d = poll.claim()
        poll.record(
            d,
            {
                "status": "online",
                "release": "lab",
                "model": model,
                "ports": _ports(platform, pattern, count),
            },
        )
    with db.engine.begin() as c:
        db.run(
            c,
            "UPDATE devices SET due=:t, ssh_key=:k",
            t=db.now() + 86400,
            k=cisco.HOST_KEY,
        )

    def over_ssh(address, *a, **k):
        return boxes[address]

    drivers.ssh_connect = over_ssh

    def over_http(request):
        return boxes[request.url.host](request)

    @asynccontextmanager
    async def lifespan(app):
        async def work():
            while True:
                try:
                    if not await poll.port_once(httpx.MockTransport(over_http)):
                        await asyncio.sleep(0.1)
                except Exception as e:  # noqa: BLE001 - the lab goes on, the page shows it
                    print("lab:", repr(e), file=sys.stderr, flush=True)

        task = asyncio.create_task(work())
        yield
        task.cancel()

    app = FastAPI(lifespan=lifespan)
    app.mount("/console", api.app)

    @app.get("/lab")
    def lab():
        return {"ids": ids, "sent": {a: len(b.sent) for a, b in boxes.items()}}

    @app.post("/approvals")
    def approvals():
        setup.post("/login", json={"username": "operator", "password": password})
        assert setup.post("/approvals/policy", json={"required": True}).is_success

    sock = socket.socket()
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", int(os.getenv("LAB_PORT", "0"))))
    service = uvicorn.Server(uvicorn.Config(app, log_level="error"))

    @app.post("/quit")
    def stop():
        service.should_exit = True

    print(sock.getsockname()[1], flush=True)
    service.run(sockets=[sock])
    db.engine.dispose()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        build(tmp)
