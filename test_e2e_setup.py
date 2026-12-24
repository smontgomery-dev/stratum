"""Switch setup end to end through a live site connector, with no stubs.

A real hub and connector talk over mutual TLS on loopback. The connector reports its
LAN address, Switch setup aims syslog and SNMP at it and has the syslog intake create
the site's SNMPv3 user, the hub delivers that user over the live channel, and an
SNMPv3 authPriv trap and a syslog line from the switch come back into Stratum.
Devices are simulated with httpx.MockTransport; nothing leaves the machine.
"""

import asyncio
import json
import socket
import subprocess

import httpx
import pytest

import hub_traffic
from conftest import NET_SNMP_TRAP
from test_app import device
from test_connectors import STATUS, prepare

LAN = "192.0.2.10"
LINK_DOWN = [
    ("1.3.6.1.2.1.2.2.1.1.7", 0x02, b"\x07"),
    ("1.3.6.1.2.1.2.2.1.8.7", 0x02, b"\x02"),
    ("1.3.6.1.2.1.31.1.1.1.1.7", 0x04, b"Ethernet1/7"),
]


def free_udp():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_switch_setup_snmpv3_through_live_connector(client, monkeypatch, tmp_path):
    import connector
    import connector_hub
    import connector_lab
    import db
    import drivers
    import site_receiver
    import snmp_trap

    pairing = prepare(client)
    host = "127.0.0.1"
    root = tmp_path / "pki"
    connector_lab.generate(root, host, 1)
    site = root / "site"
    (site / "pairing-code").write_text(pairing["code"])
    monkeypatch.setattr(connector, "PERIOD", 0.08)
    # The site host's LAN address, as install-site sets it on a Docker bridge.
    monkeypatch.setenv("CONNECTOR_LAN_ADDRESS", LAN)
    monkeypatch.setenv("CONNECTOR_INTAKE", "udp,snmp")
    ports = {"udp": free_udp(), "snmp": free_udp()}
    boxes = []

    class Box(site_receiver.Intake):
        def __init__(self):
            # Loopback senders stand in for the switch, which sits inside MANAGEMENT_CIDRS.
            super().__init__(tmp_path / "intake", accept=lambda address: True)
            boxes.append(self)

        async def start(self, kinds=None, host="0.0.0.0", ports_=None):
            return await super().start({"udp", "snmp"}, "127.0.0.1", ports)

    monkeypatch.setattr(site_receiver, "Intake", Box)

    def responder(request):
        command = json.loads(request.content)["ins_api"]["input"]
        body = {
            "show version": {
                "chassis_id": "Lab-N9K",
                "proc_board_id": "SIM-20",
                "kickstart_ver_str": "10.3(4)",
            },
            "show interface status": {
                "TABLE_interface": {
                    "ROW_interface": {
                        "interface": "Eth1/7",
                        "state": "connected",
                        "vlan": "10",
                        "speed": "10G",
                    }
                }
            },
        }.get(command, {})
        return httpx.Response(
            200,
            json={"ins_api": {"outputs": {"output": {"body": body, "code": "200"}}}},
        )

    transport = httpx.MockTransport(responder)
    monkeypatch.setitem(drivers.DRIVERS, "nxos", lambda: drivers.Nexus(transport))

    async def wait_for(fn, seconds=45):  # generous: shared CI runners are slow
        async with asyncio.timeout(seconds):
            while not fn():
                await asyncio.sleep(0.05)

    def lab_id():
        with db.engine.connect() as c:
            return db.run(
                c, "SELECT id FROM devices WHERE name=:n", n=device["name"]
            ).scalar_one()

    def polled():
        with db.engine.connect() as c:
            latest = db.run(
                c, "SELECT latest FROM devices WHERE name=:n", n=device["name"]
            ).scalar()
        return bool(latest) and '"online"' in latest

    async def exercise():
        async with connector_hub.listener(host, 0, root / "hub") as server:
            bound = server.sockets[0].getsockname()[1]
            monkeypatch.setattr(connector, "PORT", bound)
            await connector.probe(host, site)
            agent = asyncio.create_task(connector.run(host, site, port=bound))
            try:
                # The connector polls the switch and reports its LAN address.
                await wait_for(polled)
                await wait_for(
                    lambda: (
                        client.get(STATUS).json()["connectors"][0]["state"]
                        == "connected"
                    )
                )
                request = {
                    "site": device["site"],
                    "kind": "setup",
                    "fields": {
                        "protocols": "LLDP and CDP",
                        "snmp": "SNMPv3 read-only",
                        "ntp": "192.0.2.123",
                        "vrf": "management",
                    },
                    "members": {lab_id(): []},
                }

                def plan():
                    return client.post("/change-plans", json=request)

                def planned():
                    # Ready once the connector has reported the ports it listens on.
                    return (
                        plan().status_code == 200 and str(ports["udp"]) in plan().text
                    )

                await wait_for(planned)
                p = plan().json()
                ref = p["devices"][0]["reference"]
                assert ref[:3] == ["feature nxapi", "feature lldp", "cdp enable"]
                # The listeners are not on 514 and 162, so the commands name them.
                log, traps = ports["udp"], ports["snmp"]
                assert f"logging server {LAN} 6 port {log} use-vrf management" in ref
                trap = f"snmp-server host {LAN} traps version 3 priv stratum"
                assert f"{trap} udp-port {traps}" in ref
                assert "<AUTH-SECRET>" in "\n".join(ref)
                # The real intake created the site's user; only an admin read shows it.
                cred = client.get(f"/sites/{device['site']}/snmp").json()
                assert cred["username"] == "stratum" and cred["connectors"] == [LAN]
                assert cred["auth_password"] not in str(p)
                # The site's connector never gets that user: the hub reads the traps.
                await wait_for(lambda: boxes)
                box = boxes[0]
                creds = snmp_trap.Credentials.load(
                    {
                        k: cred[k]
                        for k in (
                            "username",
                            "auth",
                            "priv",
                            "auth_password",
                            "priv_password",
                        )
                    }
                )
                if NET_SNMP_TRAP:
                    # A real net-snmp authPriv trap, as the switch would send it.
                    command = [NET_SNMP_TRAP, "-v3", "-l", "authPriv", "-u", "stratum"]
                    command += ["-a", "SHA", "-A", cred["auth_password"]]
                    command += ["-x", "AES", "-X", cred["priv_password"]]
                    command += ["-e", "0x8000000903000102030405", "-M", "/dev/null"]
                    command += ["-m", "", f"udp:127.0.0.1:{ports['snmp']}", ""]
                    command += ["1.3.6.1.6.3.1.1.5.3", "1.3.6.1.2.1.2.2.1.1.7"]
                    command += ["i", "7"]
                    await asyncio.to_thread(
                        subprocess.run, command, check=True, timeout=10
                    )
                    await wait_for(lambda: box.counts["snmp"] >= 1)
                    assert not any(k.startswith("SNMP") for k in box.refused)
                    await wait_for(lambda: not box.buffer)
                    assert not any(
                        t.reasons("snmp") for t in hub_traffic.TALLY.values()
                    )
                # Attributed to the switch's own address (a test cannot send from it).
                box.trap(
                    snmp_trap.encode_trap(
                        creds,
                        # Another switch's engine; the one above already set its clock.
                        bytes.fromhex("80000009030001020304aa"),
                        1,
                        10,
                        "1.3.6.1.6.3.1.1.5.3",
                        LINK_DOWN,
                    ),
                    device["address"],
                )
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                    s.sendto(
                        b"<189>%ETHPORT-5-IF_DOWN_LINK_FAILURE: Interface Ethernet1/9 is down (Link failure)",
                        ("127.0.0.1", ports["udp"]),
                    )
                box.syslog(
                    b"<189>%ETHPORT-5-IF_DOWN_LINK_FAILURE: Interface Ethernet1/9 is down (Link failure)",
                    device["address"],
                    "udp",
                )

                def stored():
                    rows = client.get(
                        "/syslog/messages", params={"site": device["site"]}
                    ).json()
                    return {
                        (r["kind"], r["subject"], r["transport"])
                        for r in rows["messages"]
                        if r["device_name"] == device["name"]
                    }

                await wait_for(lambda: len(stored()) >= 2)
                assert stored() == {
                    ("link_down", "Eth1/9", "udp"),
                    ("link_down", "Eth1/7", "snmp"),
                }
                # The connector clears its buffer after the hub answers.
                await wait_for(lambda: not box.buffer)
                assert box.counts["udp"] >= 2
                # An err-disable line from the switch opens an issue on Monitoring.
                box.syslog(
                    b"<189>%ETHPORT-2-IF_DOWN_ERROR_DISABLED: Interface Ethernet1/7 is down (Error disabled. Reason:BPDUGuard)",
                    device["address"],
                    "udp",
                )

                def issues():
                    data = client.get("/issues", params={"site": device["site"]}).json()
                    return {(i["kind"], i["subject"]) for i in data["issues"]}

                await wait_for(lambda: ("err_disabled", "Eth1/7") in issues())
            finally:
                agent.cancel()
                await asyncio.gather(agent, return_exceptions=True)

    asyncio.run(exercise())


@pytest.mark.parametrize("platform", ["iosxe", "eos", "junos", "os10", "aoscx"])
def test_setup_trap_lines_name_the_connector(platform):
    import wizard_reference as reference

    s = reference.setup_intent(
        {"protocols": "LLDP only", "snmp": "SNMPv3 read-only", "ntp": "", "vrf": ""},
        [LAN],
    )
    text = "\n".join(reference.setup(platform, s)[0])
    assert LAN in text and "stratum" in text
