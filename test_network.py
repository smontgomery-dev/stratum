"""Sanitized routing fixtures and isolated console gateway checks."""

import asyncio
import json
from contextlib import asynccontextmanager
from types import SimpleNamespace

import httpx
import pytest
from starlette.websockets import WebSocketDisconnect

import routing
from test_app import device, login


def test_normalization():
    assert routing.profile("nxos", "9.2(4)") == {}
    assert routing.profile("nxos", "9.3(8)") == routing.NX
    assert routing.profile("iosxe", "16.9.4") == {}
    assert routing.profile("iosxe", "17.9.4a") == routing.XE
    assert routing.profile("iosxe", "17.12.1") == routing.XE
    # IOS XE 26.x (after 17.18) keeps the 17.x exec output, as on a C9200 on 26.2.
    for release in ("17.18.1", "26.1.1", "26.2", "26.2.1"):
        assert routing.profile("iosxe", release) == routing.XE
    for release in ("17.19", "26.3", "18.1", "260.2"):
        assert routing.profile("iosxe", release) == {}
    assert routing.normalize("BGP", "% Invalid command") is None
    assert (
        routing.normalize("OSPF", "Neighbor ID Pri State Dead Time Address Interface")
        == []
    )
    assert routing.normalize("IPv4", "not a table") is None
    assert routing.normalize("IPv4", "S 192.0.2.0/24 via 203.0.113.1\n--More--") is None
    assert routing.normalize("IPv4", "200 entries") is None
    assert (
        routing.normalize("BGP", "192.0.2.18 4 64513 0 0 0 0 00:00:14 Idle 0 0")[0][
            "state"
        ]
        == "Idle"
    )
    fixtures = {
        "OSPF": "192.0.2.1 1 FULL/DR 00:00:39 192.0.2.2 Gi1/0/1",
        "OSPFv3": "192.0.2.1 1 FULL/DR 00:00:39 24 Ethernet1/2",
        "IS-IS": "edge-1 Ethernet1/3 L2 UP 23",
        "EIGRP": "0 192.0.2.15 Vl10 14 01:30:04 12 250 0 42",
        "PIM": "192.0.2.16 Ethernet1/3 00:32:15",
        "RIP": "192.0.2.17 Ethernet1/3 00:01:00",
        "BGP": "192.0.2.18 4 64513 0 0 0 0 0 00:00:14 Active",
    }
    for key, line in fixtures.items():
        assert routing.normalize(key, line)[0]["protocol"] == key
    assert routing.normalize("OSPF", fixtures["OSPF"])[0]["peer"] == "192.0.2.2"
    assert routing.normalize("BGP", fixtures["BGP"])[0]["state"] == "Active"
    assert (
        routing.normalize(
            "IPv6", "O   2001:db8::/64 [110/2]\n via fe80::3, GigabitEthernet1/0/1"
        )[0]["protocol"]
        == "OSPFv3"
    )
    paths = routing.normalize(
        "IPv4",
        "O IA 198.51.100.0/24 [110/20] via 192.0.2.1, Gi1/0/1\n [110/20] via 192.0.2.2, Gi1/0/2",
    )
    assert [p["next_hop"] for p in paths] == ["192.0.2.1", "192.0.2.2"]


def test_other_routing_transports(monkeypatch, tmp_path):
    import drivers

    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    monkeypatch.delenv("DEVICE_CA", raising=False)
    seen = []

    def reply(request):
        assert request.url.path == "/command-api"
        (command,) = json.loads(request.content)["params"]["cmds"]
        seen.append(command)
        output = (
            "B E 198.51.100.0/24 [20/0] via 192.0.2.1, Ethernet2"
            if command == "show ip route"
            else "% Invalid command"
        )
        return httpx.Response(200, json={"result": [{"output": output}]})

    eos = drivers.RoutingMonitor("eos", "4.30.1", httpx.MockTransport(reply))
    args = (device["address"], device["username"], device["password"])
    data = asyncio.run(eos.collect(*args))
    assert seen == list(routing.EOS.values())
    assert data["IPv4"][0]["protocol"] == "BGP"
    assert data["BGP"] is None
    monkeypatch.delenv("DEVICE_KNOWN_HOSTS", raising=False)
    pins = tmp_path / "ssh-pins"
    calls = []

    @asynccontextmanager
    async def connect(address, **kwargs):
        assert kwargs["known_hosts"] == str(pins)

        @asynccontextmanager
        async def process(command, **opts):
            calls.append(command)
            outputs = iter(["O 203.0.113.0/24 [110/2] via 192.0.2.1, Gi1/0/5", ""])

            async def read(limit):
                return next(outputs)

            yield SimpleNamespace(
                stdout=SimpleNamespace(read=read),
                wait_closed=lambda: asyncio.sleep(0),
                exit_status=0 if command == "show ip route" else 1,
            )

        yield SimpleNamespace(create_process=process)

    monkeypatch.setattr(drivers.asyncssh, "connect", connect)
    xe = drivers.RoutingMonitor("iosxe", "17.12.1")
    assert all(v is None for v in asyncio.run(xe.collect(*args)).values())
    assert not calls
    pins.write_text("mock")
    monkeypatch.setenv("DEVICE_KNOWN_HOSTS", str(pins))
    for driver in (
        xe,
        drivers.RoutingMonitor("sonic", None),
        drivers.RoutingMonitor("ios", "15.2(7)E"),
    ):
        calls.clear()
        result = asyncio.run(driver.collect(*args))
        assert calls == list(driver.commands.values())
        assert result["IPv4"][0]["interface"] == "Gi1/0/5"
        assert result.get("OSPF") is None


def test_snapshot(client, monkeypatch):
    import db
    import poll
    from drivers import Nexus, RoutingMonitor

    login(client)
    uid = client.post("/devices", json=device).json()["id"]
    path = f"/devices/{uid}/routing"
    commands = []

    def reply(req):
        command = json.loads(req.content)["ins_api"]["input"]
        commands.append(command)
        output = {
            "show version": {
                "chassis_id": "N9K-C93180YC-EX",
                "kickstart_ver_str": "10.3(4)",
            },
            "show interface status": {
                "TABLE_interface": {
                    "ROW_interface": {
                        "interface": "Ethernet1/1",
                        "state": "connected",
                        "speed": "10G",
                        "vlan": "1",
                    }
                }
            },
            "show ip route": 'IP Route Table for VRF "default"\n198.51.100.0/24, ubest/mbest: 1/0\n *via 192.0.2.2, Ethernet1/1, [20/0], 00:12:34, bgp-64512\nprivate-marker',
            "show bgp summary": "192.0.2.2 4 64512 501 500 145 0 0 00:12:34 30",
        }.get(command, "% Unavailable")
        return httpx.Response(
            200,
            json={"ins_api": {"outputs": {"output": {"body": output, "code": "200"}}}},
        )

    transport = httpx.MockTransport(reply)
    monkeypatch.setattr(
        "drivers.RoutingMonitor",
        lambda p, v, host_key=None: RoutingMonitor(p, v, transport, host_key),
    )
    driver = Nexus(transport)
    assert asyncio.run(poll.once(driver))
    inventory = [
        "show version",
        "show interface status",
        "show lldp neighbors detail",
        "show cdp neighbors detail",
        "show mac address-table",
        "show ip arp",
        "show port-security address",
        "show interface status err-disabled",
    ]
    # Only with the first of these polls (drivers.LinkMonitor).
    cables = ["show interface", "show interface transceiver details"]
    # Whether it is part of a VXLAN fabric (drivers.FabricMonitor).
    fabric = ["show nve interface nve 1", "show bgp l2vpn evpn summary"]
    assert commands == inventory + cables + fabric
    assert client.get(path).json()["stamp"] is None
    monkeypatch.setenv("STRATUM_ROUTING", "1")
    for _ in range(2):
        with db.engine.begin() as c:
            db.run(c, "UPDATE devices SET due=0")
        assert asyncio.run(poll.once(driver))
    once = inventory + cables + fabric
    assert commands == once + (inventory + list(routing.NX.values())) * 2
    data = client.get(path).json()
    assert data["tables"]["IPv4"][0]["protocol"] == "BGP"
    assert data["previous"]["BGP"][0]["prefixes"] == 30
    assert data["tables"]["OSPF"] is None
    assert "private-marker" not in json.dumps(data)
    assert "198.51.100" not in client.get("/inventory").text
    assert "198.51.100" not in client.get(f"/devices/{uid}/history").text
    assert (
        client.get(path, headers={"X-Stratum-Organization": "elsewhere"}).status_code
        == 403
    )
    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET due=1")
    assert client.get(path).status_code == 409


def test_scoped_terminal(client, monkeypatch, tmp_path):
    import db
    import gateway

    login(client)
    uid = client.post("/devices", json=device).json()["id"]
    path = f"/devices/{uid}/console"
    ws = "wss://test" + path
    access = f"/devices/{uid}/access"
    purpose = {"purpose": "configure"}
    assert client.get(access).json()["access"] is None
    assert client.post(path, json=purpose).status_code == 403
    pins = tmp_path / "known_hosts"
    pins.write_text("mock")
    policy = tmp_path / "policy.json"
    grant = {
        "tenant": "default",
        "actor": "admin",
        "device": uid,
        "address": device["address"],
        "site": device["site"],
        "access": "configure",
        "expires": db.now() + 360,
        "username": "lab",
        "password": "private-token",
        "known_hosts": str(pins),
    }
    monkeypatch.setenv("STRATUM_CONSOLE_GRANTS", str(policy))
    policy.write_text(json.dumps([dict(grant, site="elsewhere")]))
    assert client.post(path, json=purpose).status_code == 403
    policy.write_text(json.dumps([dict(grant, expires=db.now() - 1)]))
    assert client.post(path, json=purpose).status_code == 403
    policy.write_text(json.dumps([grant]))
    assert client.get(access).json()["access"] == "configure"
    assert client.post(path, json={"purpose": "observe"}).status_code == 403
    ticket = client.post(path, json=purpose).json()
    assert list(ticket) == ["ticket"]
    assert client.post(path, json=purpose).status_code == 409
    sent = []

    @asynccontextmanager
    async def connect(host, **options):
        assert host == device["address"] and options["known_hosts"] == str(pins)

        @asynccontextmanager
        async def process(**kwargs):
            queue = asyncio.Queue()

            async def read(n):
                return await queue.get()

            def write(block):
                sent.append(block)
                queue.put_nowait("switch# ")

            yield SimpleNamespace(
                stdin=SimpleNamespace(write=write, drain=lambda: asyncio.sleep(0)),
                stdout=SimpleNamespace(read=read),
                change_terminal_size=lambda x, y: None,
            )

        yield SimpleNamespace(create_process=process)

    monkeypatch.setattr(gateway.asyncssh, "connect", connect)
    with (
        pytest.raises(WebSocketDisconnect),
        client.websocket_connect(ws, headers={"origin": "https://other.invalid"}),
    ):
        pass
    with client.websocket_connect(ws, headers={"origin": "https://test"}) as stream:
        stream.send_json(ticket)
        assert stream.receive_json()["ready"] is True
        stream.send_json({"resize": [85, 30]})
        stream.send_json({"data": "show version\r"})
        assert stream.receive_json()["data"] == "switch# "
        with client.websocket_connect(ws, headers={"origin": "https://test"}) as replay:
            replay.send_json(ticket)
            with pytest.raises(WebSocketDisconnect):
                replay.receive_json()
        policy.write_text("[]")
        stream.send_json({"data": "blocked"})
        # Refused before it reaches the switch, and the browser is told why.
        assert stream.receive_json() == {"ended": "revoked"}
        with pytest.raises(WebSocketDisconnect):
            stream.receive_json()
    assert sent == ["show version\r"]
    log = client.get("/audit").text
    assert "console closed" in log and all(
        secret not in log
        for secret in ("show version", "private-token", ticket["ticket"])
    )
    client.post("/logout")
    login(client, "viewer")
    assert client.post(path, json=purpose).status_code == 403
    assert client.get(access).status_code == 403
