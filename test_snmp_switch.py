"""Switches polled over SNMP: standard MIBs through the same read-only manager."""

import asyncio

import drivers
import remote_results
import test_snmp_query as lab
from snmp_trap import _enc_oid

SYS = "1.3.6.1.2.1.1."
IF = "1.3.6.1.2.1.2.2.1."
IFX = "1.3.6.1.2.1.31.1.1.1."
ENT = "1.3.6.1.2.1.47.1.1.1.1."
QB = "1.3.6.1.2.1.17.7.1."
LLDP = "1.0.8802.1.1.2.1."


def raw(value):
    return 0x04, value


def switch_tree():
    text, number = lab.text, lab.number
    data = {
        SYS + "1.0": text(
            "Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.2(7)E4, RELEASE SOFTWARE (fc2)"
        ),
        SYS + "2.0": (0x06, _enc_oid("1.3.6.1.4.1.9.1.1208")[2:]),
        SYS + "3.0": number(360000, 0x43),
        SYS + "5.0": text("access-sw-01"),
        # A module first, the chassis second: the chassis is the one with class 3.
        ENT + "5.1": number(9),
        ENT + "5.1001": number(3),
        ENT + "13.1": text("C2960X-STACK"),
        ENT + "13.1001": text("WS-C2960X-48FPD-L"),
        ENT + "11.1001": text("FOC0000X000"),
        ENT + "10.1001": text(""),
        ENT + "2.1001": text("WS-C2960X-48FPD-L chassis"),
        # Bridge ports 1, 2 and 49 are ifIndex 10101, 10102 and 10149.
        "1.3.6.1.2.1.17.1.4.1.2.1": number(10101),
        "1.3.6.1.2.1.17.1.4.1.2.2": number(10102),
        "1.3.6.1.2.1.17.1.4.1.2.49": number(10149),
        # VLAN 10 on port 1 untagged, VLAN 20 on port 2 untagged, both tagged on 49.
        QB + "4.3.1.2.10": raw(bytes([0x80]) + bytes(5) + bytes([0x80])),
        QB + "4.3.1.4.10": raw(bytes([0x80]) + bytes(6)),
        QB + "4.3.1.2.20": raw(bytes([0x40]) + bytes(5) + bytes([0x80])),
        QB + "4.3.1.4.20": raw(bytes([0x40]) + bytes(6)),
        QB + "4.5.1.1.1": number(10),
        QB + "4.5.1.1.2": number(20),
        QB + "4.5.1.1.49": number(1),
        # Learned MACs: a client on port 1, a multicast entry and the switch itself.
        QB + "2.2.1.2.10.0.17.34.51.68.85": number(1),
        QB + "2.2.1.3.10.0.17.34.51.68.85": number(3),
        QB + "2.2.1.2.20.1.0.94.0.0.1": number(2),
        QB + "2.2.1.3.20.1.0.94.0.0.1": number(3),
        QB + "2.2.1.2.20.170.187.204.0.0.1": number(49),
        QB + "2.2.1.3.20.170.187.204.0.0.1": number(4),
        # An LLDP neighbor on the uplink, numbered by bridge port.
        LLDP + "3.7.1.3.49": text("Te1/0/1"),
        LLDP + "3.7.1.4.49": text("TenGigabitEthernet1/0/1"),
        LLDP + "4.1.1.7.0.49.1": raw(b"\x00\x11\x22\x33\x44\x66"),
        LLDP + "4.1.1.8.0.49.1": text("Ethernet1/1"),
        LLDP + "4.1.1.9.0.49.1": text("core-sw-01"),
        LLDP + "4.1.1.10.0.49.1": text("Cisco Nexus Operating System (NX-OS) Software"),
        LLDP + "4.1.1.12.0.49.1": raw(b"\x28\x00"),
        LLDP + "4.2.1.3.0.49.1.1.4.10.0.0.1": number(2),
    }
    ports = (
        (1, "Vl1", 53, 1, 1, 0, "", "Vlan1"),
        (10101, "Gi1/0/1", 6, 1, 1, 1000, "Printer", "GigabitEthernet1/0/1"),
        (10102, "Gi1/0/2", 6, 2, 1, 0, "", "GigabitEthernet1/0/2"),
        (10149, "Te1/0/1", 6, 1, 1, 10000, "Uplink core", "TenGigabitEthernet1/0/1"),
        (10150, "Te1/0/2", 6, 2, 2, 0, "", "TenGigabitEthernet1/0/2"),
    )
    for i, name, kind, up, admin, mbps, alias, descr in ports:
        data[f"{IF}2.{i}"] = text(descr)
        data[f"{IF}3.{i}"] = number(kind)
        data[f"{IF}7.{i}"] = number(admin)
        data[f"{IF}8.{i}"] = number(up)
        data[f"{IFX}1.{i}"] = text(name)
        data[f"{IFX}6.{i}"] = number(1_000_000, 0x46)
        data[f"{IFX}10.{i}"] = number(2_000_000, 0x46)
        data[f"{IFX}15.{i}"] = number(mbps, 0x42)
        data[f"{IFX}18.{i}"] = text(alias)
    return data


def poll(monkeypatch, data, slow=False):
    monkeypatch.setattr(drivers, "permitted", lambda address: True)
    if not slow:
        monkeypatch.setattr(drivers.asyncio, "sleep", _no_wait)

    async def main():
        loop = asyncio.get_running_loop()
        transport, agent = await loop.create_datagram_endpoint(
            lambda: lab.Agent(data, credentials=lab.credentials()),
            local_addr=("127.0.0.1", 0),
        )
        port = transport.get_extra_info("sockname")[1]
        try:
            return await drivers.observe(
                "snmp",
                "127.0.0.1",
                (f"stratum;port={port}", "authentication-pw\nprivacy-password"),
                True,
            ), agent
        finally:
            transport.close()

    return asyncio.run(main())


_sleep = asyncio.sleep


async def _no_wait(seconds):
    await _sleep(0.05)


def test_switch_over_snmp(monkeypatch):
    sample, agent = poll(monkeypatch, switch_tree())
    clean = remote_results.normalize(sample, "snmp")
    assert set(agent.seen) <= {0xA0, 0xA5}  # GET and GETBULK only
    assert clean["status"] == "online" and "_routing" not in sample
    assert clean["hostname"] == "access-sw-01"
    assert clean["model"] == "WS-C2960X-48FPD-L" and clean["serial"] == "FOC0000X000"
    # An empty entPhysicalSoftwareRev falls back to the version in sysDescr.
    assert clean["release"] == "15.2(7)E4"
    assert clean["uptime_seconds"] == 3600
    ports = {p["port"]: p for p in clean["ports"]}
    assert list(ports) == ["Gi1/0/1", "Gi1/0/2", "Te1/0/1", "Te1/0/2"]  # no Vlan1
    assert ports["Gi1/0/1"]["vlan"] == 10 and ports["Gi1/0/1"]["state"] == "connected"
    assert (
        ports["Gi1/0/1"]["speed"] == "1G"
        and ports["Gi1/0/1"]["description"] == "Printer"
    )
    assert ports["Gi1/0/2"]["vlan"] == 20 and ports["Gi1/0/2"]["state"] == "notconnect"
    assert ports["Te1/0/1"]["vlan"] == "trunk" and ports["Te1/0/1"]["speed"] == "10G"
    assert ports["Te1/0/2"]["state"] == "disabled" and ports["Te1/0/2"]["vlan"] is None
    assert ports["Gi1/0/1"]["rx_bps"] is not None
    assert clean["_learned"] == [
        {
            "port": "Gi1/0/1",
            "mac": "00:11:22:33:44:55",
            "vlan": 10,
            "ip": None,
            "name": None,
        }
    ]
    assert clean["neighbors"] == [
        {
            "port": "Te1/0/1",
            "remote_name": "core-sw-01",
            "remote_address": "10.0.0.1",
            "remote_port": "Ethernet1/1",
            "protocol": "LLDP",
            "platform": "Cisco Nexus Operating System (NX-OS) Software",
            "capabilities": ["bridge", "router"],
        }
    ]


def test_switch_power_budget(monkeypatch):
    # POWER-ETHERNET-MIB: one row per stack member, a member without PoE has no budget.
    data = switch_tree()
    for unit, budget, used in ((1, 740, 412), (2, 0, 0)):
        data[f"{drivers.SnmpSwitch.POE_BUDGET}.{unit}"] = lab.number(budget, 0x42)
        data[f"{drivers.SnmpSwitch.POE_USED}.{unit}"] = lab.number(used, 0x42)
    sample, _ = poll(monkeypatch, data)
    clean = remote_results.normalize(sample, "snmp")
    assert clean["poe"] == [{"unit": "1", "used": 412.0, "budget": 740.0}]


def test_switch_without_optional_mibs(monkeypatch):
    # Only system and IF-MIB: ports without VLANs, neighbors and MACs unavailable.
    data = {k: v for k, v in switch_tree().items() if k.startswith((SYS, IF, IFX))}
    data[SYS + "1.0"] = lab.text(
        "ProCurve J9773A Switch 2530-24G-PoEP, revision YA.16.10.0009, ROM YA.15.20"
    )
    sample, _ = poll(monkeypatch, data)
    clean = remote_results.normalize(sample, "snmp")
    assert clean["status"] == "online"
    assert clean["model"] == "ProCurve J9773A Switch 2530-24G-PoEP"
    assert clean["release"] == "YA.16.10.0009"
    assert all(p["vlan"] is None for p in clean["ports"])
    assert sample["neighbors"] is None and sample["_learned"] is None


class Session:
    """GET and walk over a plain {oid: value} map, values already decoded."""

    def __init__(self, data):
        self.data = data

    async def get(self, oids):
        return {o: self.data[o] for o in oids if o in self.data}

    async def walk(self, prefix, limit=2048):
        out = {}
        for oid in sorted(self.data, key=lab.key):
            if oid.startswith(prefix + "."):
                out[oid[len(prefix) + 1 :]] = self.data[oid]
        return dict(list(out.items())[:limit])


def test_catalyst_trunks_and_access_vlans():
    # Catalyst keeps port VLANs out of Q-BRIDGE: VTP and VLAN membership say them.
    by_index = {
        "10101": {"port": "Gi1/0/1", "vlan": None},
        "10149": {"port": "Te1/0/1", "vlan": None},
    }
    session = Session(
        {
            "1.3.6.1.2.1.17.1.4.1.2.1": 10101,
            "1.3.6.1.2.1.17.1.4.1.2.49": 10149,
            "1.3.6.1.4.1.9.9.46.1.6.1.1.14.10101": 2,
            "1.3.6.1.4.1.9.9.46.1.6.1.1.14.10149": 1,
            "1.3.6.1.4.1.9.9.68.1.2.2.1.2.10101": 30,
        }
    )
    asyncio.run(drivers.SnmpSwitch().vlans(session, by_index))
    assert by_index["10101"]["vlan"] == 30 and by_index["10149"]["vlan"] == "trunk"


def test_release_from_description():
    release = drivers.SnmpSwitch.release_from
    assert (
        release(
            "Juniper Networks, Inc. ex2300-24p Ethernet Switch, kernel JUNOS 21.4R3-S5.4"
        )
        == "21.4R3-S5.4"
    )
    assert release("Cisco IOS Software, Version 15.2(7)E4, RELEASE") == "15.2(7)E4"
    assert release("Linux switch 5.10") is None


def test_snmp_switch_is_registered():
    import platforms

    p = platforms.get("snmp")
    assert p.role == "switch" and p.port == 161
    assert p.has(platforms.POLL) and p.has(platforms.DISCOVERY)
    assert not p.has(platforms.BACKUP) and not p.has(platforms.CHECK)
    assert "snmp" in platforms.ENROLLABLE
