"""Switch compatibility matrix: every vendor driver against several OS releases.

No device or network access. Each case replays a release's responses through
httpx.MockTransport (or a fake SSH session) and runs the same paths a worker or
site connector runs: the driver poll, the supplemental LLDP/MAC/ARP tables
(drivers.observe), the identity check behind "Test connection", the release
gates for routing reads and configuration backups, and a full poll through the
API into /inventory and /wired.

Sources of the response shapes (see docs/compatibility-matrix.md):
- recorded: real device output published by NAPALM and ntc-templates (Apache
  2.0), copied unchanged into tests/compat/recorded/.
- reference: vendor API references or published YANG for that release.
- synthetic: shapes inferred from the driver and vendor guides; marked so.
"""

import asyncio
import base64
import json
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

from test_app import device, login

RECORDED = Path(__file__).parent / "tests" / "compat" / "recorded"
ADDRESS = "192.0.2.20"
TEST_PASS = "only-for-testing"
MAC1 = "0200.0000.0a01"
MAC2 = "0200.0000.0a02"
PEER_MAC = "0200.0000.0f01"
HOST_IP = "192.0.2.61"


def recorded(path):
    text = (RECORDED / path).read_text()
    return json.loads(text) if path.endswith(".json") else text


@dataclass
class Case:
    platform: str
    release: str
    source: str
    responses: dict
    expect: dict
    cli: dict = field(default_factory=dict)

    @property
    def id(self):
        return f"{self.platform}-{self.release}"


# --------------------------------------------------------------------- NX-OS


def nxos_status(rows):
    return {"TABLE_interface": {"ROW_interface": rows}}


def nxos_case(release, version, *, source, tables=True, expect=None):
    ports = [
        {
            "interface": "Ethernet1/1",
            "name": "server-a",
            "state": "connected",
            "vlan": "10",
            "duplex": "full",
            "speed": "10G",
            "type": "10Gbase-SR",
        },
        {
            "interface": "Ethernet1/2",
            "state": "notconnect",
            "vlan": "1",
            "duplex": "auto",
            "speed": "auto",
        },
        {
            "interface": "Ethernet1/49",
            "name": "spine-1",
            "state": "connected",
            "vlan": "routed",
            "duplex": "full",
            "speed": "100G",
        },
        {
            "interface": "port-channel10",
            "state": "connected",
            "vlan": "trunk",
            "duplex": "full",
            "speed": "10G",
        },
    ]
    responses = {
        "show version": version,
        "show interface status": nxos_status(ports),
        # NX-API CLI reference 9.3(x): show lldp neighbors detail.
        "show lldp neighbors detail": {
            "neigh_hdr": "neigh_hdr",
            "TABLE_nbor_detail": {
                "ROW_nbor_detail": [
                    {
                        "chassis_type": "Mac Address",
                        "chassis_id": "0200.0000.0f01",
                        "port_type": "Interface Name",
                        "port_id": "Ethernet1/1",
                        "l_port_id": "Eth1/49",
                        "port_desc": "leaf-1",
                        "sys_name": "spine-1",
                        "sys_desc": "Cisco Nexus Operating System (NX-OS) Software",
                        "ttl": "103",
                        "system_capability": "B, R",
                        "enabled_capability": "B, R",
                        "mgmt_addr_type": "IPV4",
                        "mgmt_addr": "192.0.2.1",
                        "vlan_id": "not advertised",
                    }
                ]
            },
            "neigh_count": "1",
        },
        # NX-API CLI reference 9.3(x): show cdp neighbors interface ... detail.
        "show cdp neighbors detail": {
            "TABLE_cdp_neighbor_detail_info": {
                "ROW_cdp_neighbor_detail_info": [
                    {
                        "ifindex": "436207616",
                        "device_id": "spine-1(FDO0000000A)",
                        "sysname": "spine-1",
                        "numaddr": "1",
                        "v4addr": "192.0.2.1",
                        "platform_id": "N9K-C9336C-FX2",
                        "capability": ["router", "switch"],
                        "intf_id": "Ethernet1/49",
                        "port_id": "Ethernet1/1",
                    }
                ]
            }
        },
        # Row keys as in the reference (disp_type holds the * / G / + flag).
        "show mac address-table": {
            "TABLE_mac_address": {
                "ROW_mac_address": [
                    {
                        "disp_mac_addr": MAC1,
                        "disp_type": "*",
                        "disp_vlan": "10",
                        "disp_is_static": "disabled",
                        "disp_age": "0",
                        "disp_is_secure": "disabled",
                        "disp_is_ntfy": "disabled",
                        "disp_port": "Ethernet1/1",
                    },
                    {
                        "disp_mac_addr": MAC2,
                        "disp_type": "+",
                        "disp_vlan": "10",
                        "disp_is_static": "disabled",
                        "disp_age": "30",
                        "disp_is_secure": "disabled",
                        "disp_is_ntfy": "disabled",
                        "disp_port": "port-channel10",
                    },
                    {
                        "disp_mac_addr": "0200.0000.0a09",
                        "disp_type": "G",
                        "disp_vlan": "10",
                        "disp_is_static": "enabled",
                        "disp_age": "0",
                        "disp_is_secure": "disabled",
                        "disp_is_ntfy": "disabled",
                        "disp_port": "sup-eth1(R)",
                    },
                ]
            }
        },
        "show ip arp": {
            "TABLE_vrf": {
                "ROW_vrf": {
                    "vrf-name-out": "default",
                    "TABLE_adj": {
                        "ROW_adj": [
                            {
                                "intf-out": "Vlan10",
                                "ip-addr-out": HOST_IP,
                                "time-stamp": "00:01:02",
                                "mac": MAC1,
                            }
                        ]
                    },
                }
            }
        },
        "show port-security address": {},
        "show interface status err-disabled": {},
        "show running-config": "!Command: show running-config\nversion "
        + release
        + "\nhostname leaf-1\ninterface Ethernet1/1\n  description server-a\n",
    }
    base = {
        "release": release,
        "ports": 4,
        "neighbors": 1 if tables else None,
        "learned": 2 if tables else None,
        "host_ip": tables,
        "routing": tables,
        "config": tables,
        "status": "online",
    }
    return Case("nxos", release, source, responses, base | (expect or {}))


def nxos_version(release, *, modern=True):
    v = {
        "chassis_id": "Nexus9000 C93180YC-FX Chassis",
        "proc_board_id": "SIM0000NX01",
        "host_name": "leaf-1",
        "kickstart_ver_str": release,
    }
    if modern:
        v["nxos_ver_str"] = release
    return v


NXOS = [
    nxos_case(
        "7.3(1)D1(1)",
        recorded("nxos/version-7.3-nxosv.json"),
        source="recorded show version (NX-OSv); tables reference",
        tables=False,
        expect={"hostname": "nxos-spine1", "model": "NX-OSv Chassis"},
    ),
    nxos_case(
        "9.2(4)",
        nxos_version("9.2(4)"),
        source="reference 9.3(x) NX-API CLI",
        tables=False,
    ),
    nxos_case("9.3(8)", nxos_version("9.3(8)"), source="reference 9.3(x) NX-API CLI"),
    nxos_case("10.2(7)", nxos_version("10.2(7)"), source="reference 9.3(x) schema"),
    nxos_case("10.3(4)", nxos_version("10.3(4)"), source="reference 9.3(x) schema"),
    nxos_case("10.4(3)", nxos_version("10.4(3)"), source="reference 9.3(x) schema"),
    nxos_case("10.5(1)", nxos_version("10.5(1)"), source="reference 9.3(x) schema"),
]


# ----------------------------------------------------------------------- EOS


def eos_case(release, version, *, source, tables=True, expect=None):
    lldp = recorded("eos/lldp.json")
    for row in lldp["lldpNeighbors"]:
        row["neighborDevice"] = "spine-1"
    responses = {
        "show version": version,
        "show interfaces status": {
            "interfaceStatuses": {
                "Ethernet1": {
                    "linkStatus": "connected",
                    "bandwidth": 10000000000,
                    "description": "server-a",
                    "vlanInformation": {
                        "interfaceMode": "bridged",
                        "vlanId": 10,
                        "interfaceForwardingModel": "bridged",
                    },
                    "interfaceType": "10GBASE-SR",
                    "duplex": "duplexFull",
                },
                "Ethernet2": {
                    "linkStatus": "notconnect",
                    "bandwidth": 0,
                    "description": "",
                    "vlanInformation": {
                        "interfaceMode": "trunk",
                        "interfaceForwardingModel": "bridged",
                    },
                },
                "Ethernet44": {
                    "linkStatus": "connected",
                    "bandwidth": 1000000000,
                    "description": "",
                    "vlanInformation": {"interfaceMode": "bridged", "vlanId": 10},
                },
                "Ethernet45": {
                    "linkStatus": "errdisabled",
                    "bandwidth": 0,
                    "description": "",
                    "vlanInformation": {"interfaceMode": "routed"},
                },
            }
        },
        "show lldp neighbors": lldp,
        "show mac address-table": recorded("eos/mac.json"),
        "show ip arp": {
            "vrfs": {
                "default": {
                    "ipV4Neighbors": [
                        # SVI entries name the VLAN, then the port (EOS user manual).
                        {
                            "hwAddress": "000f.5327.0c21",
                            "address": HOST_IP,
                            "interface": "Vlan10, Ethernet44",
                            "age": 0,
                        }
                    ]
                }
            }
        },
        "show running-config": "! device: leaf-1 (vEOS, EOS-"
        + release
        + ")\nhostname leaf-1\ninterface Ethernet1\n   description server-a\n",
    }
    base = {
        "release": release,
        "ports": 4,
        "neighbors": 2 if tables else None,
        "learned": 2 if tables else None,
        "host_ip": tables,
        "routing": tables,
        "config": tables,
        "status": "online",
    }
    return Case("eos", release, source, responses, base | (expect or {}))


def eos_version(release):
    return {
        "modelName": "DCS-7050SX3-48YC8",
        "version": release,
        "serialNumber": "SIM0000EOS1",
    }


EOS = [
    eos_case(
        "4.15.5M",
        recorded("eos/version-4.15-veos.json"),
        source="recorded show version (vEOS), MAC and LLDP tables",
        tables=False,
        expect={"model": "vEOS", "serial": None},
    ),
    eos_case("4.24.2F", eos_version("4.24.2F"), source="recorded table shapes"),
    eos_case("4.28.3M", eos_version("4.28.3M"), source="recorded table shapes"),
    eos_case(
        "4.30.0F-31408673.4300F (engineering build)",
        recorded("eos/version-4.30-ceoslab.json"),
        source="recorded show version (cEOS-lab), MAC and LLDP tables",
        expect={"model": "cEOSLab"},
    ),
    eos_case("4.32.2F", eos_version("4.32.2F"), source="recorded table shapes"),
]
# The mac fixture has two dynamic entries on interfaces the port poll reported.
for case in EOS:
    case.responses["show mac address-table"]["unicastTable"]["tableEntries"] = [
        e
        for e in case.responses["show mac address-table"]["unicastTable"][
            "tableEntries"
        ]
        if e["interface"] in ("Ethernet44", "Ethernet1")
    ][:2]


# -------------------------------------------------------------------- IOS XE


def xe_case(release, *, psecure, lldp_mac, arp_key, tables=True, expect=None):
    """Leaf presence per release checked against YangModels vendor/cisco/xe."""
    native = "Cisco-IOS-XE-native:"
    hardware = "Cisco-IOS-XE-device-hardware-oper:"
    intf = "Cisco-IOS-XE-interfaces-oper:interfaces"
    lldp_detail = {
        "if-name": "TenGigabitEthernet1/1/1",
        "lldp-neighbor-details": [
            {
                "identifier": "1",
                "chassis-id": "0200.0000.0f01",
                "port-id": "Ethernet1/7",
                "system-name": "dist-1",
                "mgmt-addrs": [{"mgmt-addr": "192.0.2.1"}],
                "enabled-capabilities": {"bridge": [None], "router": [None]},
            }
        ],
    }
    if lldp_mac:
        lldp_detail["lldp-neighbor-details"][0]["peer-src-mac"] = "02:00:00:00:0f:01"
    arp_rows = [
        {"address": HOST_IP, "hardware": "02:00:00:00:0a:01", "interface": "Vlan10"}
    ]
    psecure_body = None
    if psecure:
        psecure_body = {
            "psecure-state": [
                {
                    "if-name": "GigabitEthernet1/0/1",
                    psecure: [
                        {
                            "mac": "02:00:00:00:0a:01",
                            "vlan": 10,
                            "type": "psecure-sticky",
                        }
                    ],
                }
            ]
        }
    responses = {
        native + "native/hostname": {native + "hostname": "idf-1"},
        native + "native/version": {native + "version": release.rsplit(".", 1)[0]},
        hardware + "device-hardware-data/device-hardware/device-inventory": {
            hardware + "device-inventory": [
                {
                    "hw-type": "hw-type-chassis",
                    "part-number": "C9300-48P",
                    "serial-number": "SIM0000XE01",
                },
                {"hw-type": "hw-type-psu", "part-number": "PWR-C1-715WAC"},
            ]
        },
        intf: {
            intf: {
                "interface": [
                    {
                        "name": "GigabitEthernet1/0/1",
                        "oper-status": "if-oper-state-ready",
                        "speed": "1000000000",
                        "description": "desk-101",
                        "statistics": {"rx-kbps": "125", "tx-kbps": "980"},
                    },
                    {
                        "name": "GigabitEthernet1/0/2",
                        "oper-status": "if-oper-state-down",
                        "speed": "1000000000",
                        "description": "",
                    },
                    {
                        "name": "TenGigabitEthernet1/1/1",
                        "oper-status": "if-oper-state-ready",
                        "speed": "10000000000",
                        "description": "uplink",
                    },
                    {
                        "name": "Vlan10",
                        "oper-status": "if-oper-state-ready",
                        "speed": "1000000000",
                    },
                ]
            }
        },
        "Cisco-IOS-XE-matm-oper:matm-oper-data": {
            "Cisco-IOS-XE-matm-oper:matm-oper-data": {
                "matm-table": [
                    {
                        "table-type": "mat-vlan",
                        "vlan-id-number": 10,
                        "matm-mac-entry": [
                            {
                                "mac": "02:00:00:00:0a:01",
                                "mat-addr-type": "dynamic",
                                "port": "Gi1/0/1",
                            },
                            {
                                "mac": "02:00:00:00:0a:02",
                                "mat-addr-type": "static",
                                "port": "Gi1/0/1",
                            },
                        ],
                    }
                ]
            }
        },
        "Cisco-IOS-XE-lldp-oper:lldp-entries": {
            "Cisco-IOS-XE-lldp-oper:lldp-entries": {"lldp-intf-details": [lldp_detail]}
        },
        "Cisco-IOS-XE-cdp-oper:cdp-neighbor-details": {
            "Cisco-IOS-XE-cdp-oper:cdp-neighbor-details": {
                "cdp-neighbor-detail": [
                    {
                        "device-id": 1,
                        "device-name": "dist-1",
                        "local-intf-name": "TenGigabitEthernet1/1/1",
                        "port-id": "Ethernet1/7",
                        "platform-name": "N9K-C93180YC-FX",
                        "mgmt-address": "192.0.2.1",
                    }
                ]
            }
        },
        "Cisco-IOS-XE-arp-oper:arp-data": {
            "Cisco-IOS-XE-arp-oper:arp-data": {
                "arp-vrf": [{"vrf": "", arp_key: arp_rows}]
            }
        },
        "Cisco-IOS-XE-native:native": {
            "Cisco-IOS-XE-native:native": {
                "version": release,
                "hostname": "idf-1",
                "interface": {"GigabitEthernet": [{"name": "1/0/1"}]},
            }
        },
    }
    # switchport-config/switchport per CiscoDevNet terraform-provider-iosxe interface_switchport.
    responses["Cisco-IOS-XE-native:native/interface"] = {
        "Cisco-IOS-XE-native:interface": {
            "GigabitEthernet": [
                {
                    "name": "1/0/1",
                    "switchport-config": {
                        "switchport": {
                            "Cisco-IOS-XE-switch:mode": {"access": {}},
                            "Cisco-IOS-XE-switch:access": {"vlan": {"vlan": 10}},
                        }
                    },
                },
                {"name": "1/0/2"},
            ],
            "TenGigabitEthernet": [
                {
                    "name": "1/1/1",
                    "switchport-config": {
                        "switchport": {"Cisco-IOS-XE-switch:mode": {"trunk": {}}}
                    },
                }
            ],
        }
    }
    if psecure_body:
        responses["Cisco-IOS-XE-psecure-oper:psecure-oper-data"] = {
            "Cisco-IOS-XE-psecure-oper:psecure-oper-data": psecure_body
        }
    base = {
        "release": release.rsplit(".", 1)[0],
        "hostname": "idf-1",
        "model": "C9300-48P",
        "serial": "SIM0000XE01",
        "ports": 4,
        "neighbors": 1 if tables else None,
        "learned": 1 if tables else None,
        "host_ip": tables,
        "secure": (1 if psecure else None) if tables else None,
        "switchports": {
            "GigabitEthernet1/0/1": "10",
            "TenGigabitEthernet1/1/1": "trunk",
        }
        if tables
        else {},
        "routing": tables,
        "config": tables,
        "status": "online",
    }
    return Case(
        "iosxe",
        release,
        "reference: YangModels vendor/cisco/xe leaf presence",
        responses,
        base | (expect or {}),
    )


IOSXE = [
    xe_case("16.9.4.x", psecure=None, lldp_mac=False, arp_key="arp-oper", tables=False),
    xe_case("16.12.4.x", psecure=None, lldp_mac=False, arp_key="arp-oper"),
    xe_case("17.3.8.x", psecure=None, lldp_mac=False, arp_key="arp-oper"),
    xe_case("17.6.6.x", psecure="psecure-param", lldp_mac=False, arp_key="arp-entry"),
    xe_case("17.9.5.x", psecure="psecure-entry", lldp_mac=True, arp_key="arp-entry"),
    xe_case("17.12.4.x", psecure="psecure-entry", lldp_mac=True, arp_key="arp-entry"),
    xe_case("17.15.1.x", psecure="psecure-entry", lldp_mac=True, arp_key="arp-entry"),
]


# ---------------------------------------------------------------------- Junos


def junos_json(element):
    """Junos REST JSON: every element a list of objects, every leaf {"data": text}."""
    children = list(element)
    if not children:
        return [{"data": (element.text or "").strip()}]
    node: dict = {}
    for child in children:
        tag = child.tag.split("}")[-1]
        node.setdefault(tag, []).extend(junos_json(child))
    return [node]


def junos_doc(name):
    root = ET.fromstring(recorded(name))
    return {root.tag: junos_json(root)}


def jv(value):
    return [{"data": value}]


def junos_case(release, *, style, members=1, tables=True, expect=None):
    software = {
        "host-name": jv("access-1"),
        "product-model": jv("ex4400-48p"),
        "junos-version": jv(release),
    }
    if members == 1:
        version = {"software-information": [software]}
    else:
        version = {
            "multi-routing-engine-results": [
                {
                    "multi-routing-engine-item": [
                        {"re-name": jv(f"fpc{i}"), "software-information": [software]}
                        for i in range(members)
                    ]
                }
            ]
        }
    lldp = junos_doc("junos/lldp.xml")
    arp = junos_doc("junos/arp.xml")
    if style == "extensive":
        mac = junos_doc("junos/mac-els-extensive.xml")
        # 120 recorded dynamic addresses, all learned on ge-0/0/0.
        learned = 120
    else:
        # Brief ELS layout: entries nested under the VLAN with D / S flags.
        mac = {
            "l2ng-l2ald-rtb-macdb": [
                {
                    "l2ng-l2ald-mac-entry-vlan": [
                        {
                            "l2ng-l2-mac-routing-instance": jv("default-switch"),
                            "l2ng-l2-vlan-id": jv("610"),
                            "l2ng-mac-entry": [
                                {
                                    "l2ng-l2-mac-vlan-name": jv("AP-BRS"),
                                    "l2ng-l2-mac-address": jv("00:0c:e6:18:ea:07"),
                                    "l2ng-l2-mac-flags": jv("D"),
                                    "l2ng-l2-mac-logical-interface": jv("ge-0/0/0.0"),
                                },
                                {
                                    "l2ng-l2-mac-vlan-name": jv("AP-BRS"),
                                    "l2ng-l2-mac-address": jv("00:0c:e6:1c:25:77"),
                                    "l2ng-l2-mac-flags": jv("S"),
                                    "l2ng-l2-mac-logical-interface": jv("ge-0/0/0.0"),
                                },
                            ],
                        }
                    ]
                }
            ]
        }
        learned = 1
    responses = {
        "get-software-information": version,
        "get-chassis-inventory": {
            "chassis-inventory": [
                {
                    "chassis": [
                        {
                            "name": jv("Chassis"),
                            "serial-number": jv("SIM0000JN01"),
                            "description": jv("EX4400-48P"),
                        }
                    ]
                }
            ]
        },
        "get-interface-information": {
            "interface-information": [
                {
                    "physical-interface": [
                        {
                            "name": jv("ge-0/0/0"),
                            "admin-status": jv("up"),
                            "oper-status": jv("up"),
                            "speed": jv("1000mbps"),
                        },
                        {
                            "name": jv("xe-4/3/6"),
                            "admin-status": jv("up"),
                            "oper-status": jv("up"),
                            "speed": jv("10Gbps"),
                        },
                        {
                            "name": jv("xe-0/1/0"),
                            "admin-status": jv("down"),
                            "oper-status": jv("down"),
                            "speed": jv("10Gbps"),
                        },
                        {"name": jv("me0"), "oper-status": jv("up")},
                    ]
                }
            ]
        },
        "get-lldp-neighbors-information": lldp,
        "get-ethernet-switching-table-information": mac,
        "get-arp-table-information": arp,
        "get-configuration?database=committed": {
            "configuration": {
                "version": release,
                "system": {"host-name": "access-1"},
            }
        },
    }
    base = {
        "release": release,
        "hostname": "access-1",
        "model": "EX4400-48P",
        "serial": "SIM0000JN01",
        "ports": 3,
        "neighbors": 3 if tables else None,
        "learned": learned if tables else None,
        "routing": False,
        "config": tables,
        "status": "online",
    }
    return Case(
        "junos",
        release,
        "recorded LLDP, ARP and ELS MAC tables (NAPALM), REST JSON conversion",
        responses,
        base | (expect or {}),
    )


JUNOS = [
    junos_case("19.4R3-S9", style="brief", tables=False),
    junos_case("21.4R3-S5", style="brief"),
    junos_case("22.4R3", style="extensive"),
    junos_case("23.4R2-S3", style="brief", members=2),
    junos_case("24.2R1", style="brief"),
]


# ---------------------------------------------------------------- Dell OS10


def os10_case(release, *, nmda, tables=True, expect=None):
    rows = [
        {
            "name": "ethernet1/1/1",
            "admin-status": "up",
            "oper-status": "up",
            "speed": "25000000000",
            "description": "server-a",
        },
        {"name": "ethernet1/1/2", "admin-status": "down", "oper-status": "down"},
        {
            "name": "ethernet1/1/49:1",
            "admin-status": "up",
            "oper-status": "up",
            "speed": 100000000000,
        },
        {"name": "mgmt1/1/1", "admin-status": "up", "oper-status": "up"},
    ]
    responses = {
        "dell-system-software:system-sw-state/sw-version": {
            "dell-system-software:sw-version": {
                "sw-version": release,
                "sw-name": "Dell SmartFabric OS10 Enterprise",
                "sw-platform": "S5248F-ON",
            }
        },
        "dell-system:system/hostname": {"dell-system:hostname": "leaf-dell-1"},
        "ietf-interfaces:interfaces-state": None
        if nmda
        else {"ietf-interfaces:interfaces-state": {"interface": rows}},
        "ietf-interfaces:interfaces": {
            "ietf-interfaces:interfaces": {
                "interface": [{**r, "enabled": r["admin-status"] == "up"} for r in rows]
            }
        },
        "": {"dell-system:system": {"hostname": "leaf-dell-1"}},
    }
    cli = {
        "show lldp neighbors": "Loc PortID          Rem Host Name        Rem Port Id                    Rem Chassis Id\n"
        "--------------------------------------------------------------------------------------\n"
        "ethernet1/1/49:1    spine-1              ethernet1/1/1                  02:00:00:00:0f:01\n",
        "show mac address-table": "VlanId        Mac Address           Type          Interface\n"
        "10            02:00:00:00:0a:01     dynamic       ethernet1/1/1\n"
        "10            02:00:00:00:0a:02     static        ethernet1/1/1\n",
        "show ip arp": "Address          Hardware address     Interface        Egress Interface\n"
        "------------------------------------------------------------------------\n"
        f"{HOST_IP}      02:00:00:00:0a:01    vlan10           ethernet1/1/1\n",
    }
    base = {
        "release": release,
        "hostname": "leaf-dell-1",
        "model": "S5248F-ON",
        "serial": None,
        "ports": 3,
        "neighbors": 1 if tables else None,
        "learned": 1 if tables else None,
        "host_ip": tables,
        "routing": False,
        "config": tables,
        "status": "online",
    }
    return Case(
        "os10",
        release,
        "synthetic from the OS10 user guide (RESTCONF paths, CLI tables)",
        responses,
        base | (expect or {}),
        cli,
    )


OS10 = [
    os10_case("10.4.3.4", nmda=False),
    os10_case("10.5.4.4", nmda=False),
    os10_case("10.5.6.2", nmda=True),
    os10_case("10.6.0.2", nmda=True),
    os10_case("10.3.0E", nmda=False, tables=False),
]


# --------------------------------------------------------------------- SONiC


def sonic_case(release, *, tables=True, expect=None):
    system = "openconfig-system:"
    intf = "openconfig-interfaces:interfaces"
    responses = {
        system + "system/config/hostname": {system + "hostname": "sonic-leaf-1"},
        system + "system/state/software-version": {
            system + "software-version": release
        },
        "openconfig-platform:components/component": {
            "openconfig-platform:component": [
                {
                    "state": {
                        "type": "openconfig-platform-types:CHASSIS",
                        "part-no": "S5248F-ON",
                        "serial-no": "SIM0000SN01",
                    }
                }
            ]
        },
        intf: {
            intf: {
                "interface": [
                    {
                        "name": "Ethernet0",
                        "state": {"oper-status": "UP", "description": "server-a"},
                        "openconfig-if-ethernet:ethernet": {
                            "state": {"port-speed": "openconfig-if-ethernet:SPEED_25GB"}
                        },
                    },
                    {
                        "name": "Ethernet4",
                        "state": {"oper-status": "DOWN"},
                        "openconfig-if-ethernet:ethernet": {
                            "config": {
                                "port-speed": "openconfig-if-ethernet:SPEED_25GB"
                            }
                        },
                    },
                ]
            }
        },
        "": {
            "sonic-device-metadata:sonic-device-metadata": {"hostname": "sonic-leaf-1"}
        },
    }
    cli = {
        # SONiC command reference: show lldp table, show mac, show arp.
        "show lldp table": "Capability codes: (R) Router, (B) Bridge, (O) Other\n"
        "LocalPort    RemoteDevice    RemotePortID    Capability    RemotePortDescr\n"
        "-----------  --------------  --------------  ------------  -----------------\n"
        "Ethernet0    spine-1         Ethernet1       BR            Ethernet1\n"
        "--------------------------------------------------\nTotal entries displayed:  1\n",
        "show mac": "  No.    Vlan  MacAddress         Port       Type\n"
        "-----  ------  -----------------  ---------  -------\n"
        "    1      10  02:00:00:00:0A:01  Ethernet0  dynamic\n"
        "    2      10  02:00:00:00:0A:02  Ethernet0  static\n"
        "Total number of entries 2\n",
        "show arp": "Address       MacAddress         Iface      Vlan\n"
        "------------  -----------------  ---------  ------\n"
        f"{HOST_IP}   02:00:00:00:0a:01  Ethernet0  10\n"
        "Total number of entries 1\n",
    }
    base = {
        "release": release,
        "hostname": "sonic-leaf-1",
        "model": "S5248F-ON",
        "serial": "SIM0000SN01",
        "ports": 2,
        "neighbors": 1 if tables else None,
        "learned": 1 if tables else None,
        "host_ip": tables,
        "routing": True,
        "config": tables,
        "status": "online",
    }
    return Case(
        "sonic",
        release,
        "synthetic from the SONiC command reference and OpenConfig models",
        responses,
        base | (expect or {}),
        cli,
    )


SONIC = [
    sonic_case("SONiC.202311.0-sim"),
    sonic_case("SONiC.202405.1-sim"),
    sonic_case("SONiC.202411.2-sim"),
    sonic_case("SONiC.202505.0-sim"),
    # Enterprise SONiC reports its own numbering; tables stay unknown.
    sonic_case("SONiC-OS-4.2.0-Enterprise_Base", tables=False),
]


# -------------------------------------------------------------- Aruba AOS-CX


def cx_case(release, *, tables=True, expect=None):
    from test_aruba import cx_fixtures

    responses = cx_fixtures()
    responses["/system"] = dict(responses["/system"], software_version=release)
    base = {
        "release": release,
        "hostname": "campus-cx-01",
        "model": "6300M 48G CL4 PoE 4SFP56 Switch",
        "serial": "SIM-CX-0001",
        "ports": 4,
        "neighbors": 1 if tables else None,
        "learned": 1 if tables else None,
        "host_ip": tables,
        "ip": "192.0.2.50",
        "routing": False,
        "config": tables,
        "status": "online",
    }
    return Case(
        "aoscx",
        release,
        "synthetic from the AOS-CX REST v10.08 schema",
        responses,
        base | (expect or {}),
    )


AOSCX = [
    cx_case("FL.10.06.0120", tables=False),
    cx_case("FL.10.08.1010"),
    cx_case("GL.10.10.1030"),
    cx_case("FL.10.13.1050"),
    cx_case("LL.10.16.1001"),
]


# --------------------------------------------------------------- Aruba AOS-S


def aoss_case(release, *, arp_file, tables=True, expect=None):
    from test_aruba import aoss_fixtures

    responses = aoss_fixtures()
    responses["/system/status"] = dict(
        responses["/system/status"], firmware_version=release
    )
    responses["show arp"] = recorded(f"aoss/{arp_file}")
    # The recorded ARP rows point at 0015b2-a45078; learn it on port 3.
    responses["/mac-table"] = {
        "mac_table_entry_element": [
            {"mac_address": "0015b2-a45078", "port_id": "3", "vlan_id": 20}
        ]
    }
    base = {
        "release": release,
        "ports": len(
            [
                p
                for p in responses["/ports"]["port_element"]
                if re.fullmatch(r"(?:\d+/)?[A-Z]?\d+|Trk\d+", p["id"])
            ]
        ),
        "neighbors": 1 if tables else None,
        "learned": 1 if tables else None,
        "host_ip": tables,
        "ip": "10.11.12.11",
        "routing": False,
        "config": tables,
        "status": "online",
    }
    return Case(
        "aoss",
        release,
        "synthetic REST v7; recorded show arp (ntc-templates)",
        responses,
        base | (expect or {}),
    )


AOSS = [
    aoss_case("KB.16.04.0016", arp_file="hp_procurve_show_arp.raw", tables=False),
    aoss_case("WC.16.08.0001", arp_file="hp_procurve_show_arp.raw"),
    aoss_case("KB.16.10.0012", arp_file="hp_procurve_show_arp_1.raw"),
    aoss_case("YA.16.11.0015", arp_file="hp_procurve_show_arp_2.raw"),
]


CASES = NXOS + EOS + IOSXE + JUNOS + OS10 + SONIC + AOSCX + AOSS


# ------------------------------------------------------------------ transport


def transport_for(case, calls):
    platform, responses = case.platform, case.responses

    def reply(request):
        assert request.url.host == ADDRESS and request.url.scheme == "https"
        assert TEST_PASS not in str(request.url)
        if platform == "nxos":
            payload = json.loads(request.content)["ins_api"]
            command = payload["input"]
            calls.append(command)
            if command not in responses:
                body, code = "", "400"
            else:
                body, code = responses[command], "200"
                if payload["type"] == "cli_show_ascii" and not isinstance(body, str):
                    body = ""
            return httpx.Response(
                200,
                json={
                    "ins_api": {
                        "outputs": {"output": {"code": code, "msg": "", "body": body}}
                    }
                },
            )
        if platform == "eos":
            payload = json.loads(request.content)
            (command,) = payload["params"]["cmds"]
            calls.append(command)
            if command not in responses:
                return httpx.Response(200, json={"id": 1, "error": {"code": 1002}})
            body = responses[command]
            if payload["params"]["format"] == "text":
                body = {"output": body if isinstance(body, str) else ""}
            return httpx.Response(200, json={"id": 1, "result": [body]})
        if platform == "junos":
            assert request.url.port == 3443
            name = request.url.path.removeprefix("/rpc/")
            if request.url.query:
                name += "?" + request.url.query.decode()
            calls.append(name)
            body = responses.get(name)
            return httpx.Response(200, json=body) if body else httpx.Response(404)
        if platform in ("iosxe", "os10", "sonic"):
            path = request.url.path.removeprefix("/restconf/data").lstrip("/")
            calls.append(path)
            body = responses.get(path)
            return httpx.Response(200, json=body) if body else httpx.Response(404)
        if platform == "aoscx":
            path = request.url.path.removeprefix("/rest/v10.08")
            calls.append(path)
            if path == "/login":
                return httpx.Response(200, headers={"Set-Cookie": "id=fixture; Secure"})
            if path == "/logout":
                return httpx.Response(200)
            if path not in responses:
                return httpx.Response(404)
            body = responses[path]
            if isinstance(body, str):
                return httpx.Response(200, text=body)
            return httpx.Response(200, json=body)
        if platform == "aoss":
            path = request.url.path.removeprefix("/rest/v7")
            calls.append(path)
            if path == "/login-sessions":
                if request.method == "POST":
                    return httpx.Response(
                        201, json={"cookie": "sessionId=fixture0123456789"}
                    )
                return httpx.Response(204)
            if path == "/cli":
                cmd = json.loads(request.content)["cmd"]
                out = base64.b64encode(responses[cmd].encode()).decode()
                return httpx.Response(
                    200,
                    json={
                        "cmd": cmd,
                        "status": "CCS_SUCCESS",
                        "result_base64_encoded": out,
                    },
                )
            if path not in responses:
                return httpx.Response(404)
            return httpx.Response(200, json=responses[path])
        raise AssertionError(platform)

    return httpx.MockTransport(reply)


class FakeProcess:
    def __init__(self, text):
        self.stdout = SimpleNamespace(read=self.read)
        self.exit_status = 0 if text is not None else 1
        self.text = text or ""

    async def read(self, size):
        text, self.text = self.text, ""
        return text

    async def wait_closed(self):
        return None

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False


class FakeSession:
    def __init__(self, cli, calls):
        self.cli = cli
        self.calls = calls

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False

    def create_process(self, command, **options):
        self.calls.append(command)
        return FakeProcess(self.cli.get(command))

    async def run(self, command, **options):
        self.calls.append(command)
        return SimpleNamespace(stdout=self.cli[command])


@pytest.fixture
def ssh(monkeypatch, tmp_path):
    import drivers

    hosts = tmp_path / "known_hosts"
    hosts.touch()
    monkeypatch.setenv("DEVICE_KNOWN_HOSTS", str(hosts))
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    state = {"cli": {}, "calls": []}
    monkeypatch.setattr(
        drivers.asyncssh,
        "connect",
        lambda *a, **k: FakeSession(state["cli"], state["calls"]),
    )
    return state


def check_sample(case, result):
    expect = case.expect
    assert result["status"] == expect["status"], result.get("reason")
    assert result["release"] == expect["release"]
    for key in ("hostname", "model", "serial"):
        if key in expect:
            assert result[key] == expect[key], key
    assert len(result["ports"]) == expect["ports"]
    for p in result["ports"]:
        assert p["state"] in {
            "connected",
            "notconnect",
            "down",
            "disabled",
            "errdisabled",
            "err-disabled",
            "sfpabsent",
            "suspended",
        }, p
    if expect["neighbors"] is None:
        assert result.get("neighbors") is None
    else:
        assert len(result["neighbors"]) == expect["neighbors"], result["neighbors"]
        assert all(n["remote_name"] or n["remote_address"] for n in result["neighbors"])
    if expect["learned"] is None:
        assert result.get("_learned") is None
    else:
        assert len(result["_learned"]) == expect["learned"], result["_learned"]
        if expect.get("host_ip"):
            assert expect.get("ip", HOST_IP) in {r["ip"] for r in result["_learned"]}, (
                result["_learned"]
            )
    if "switchports" in expect:
        assert {
            p["port"]: p["vlan"] for p in result["ports"] if p.get("vlan")
        } == expect["switchports"]
    if "secure" in expect:
        secure = result.get("_secure")
        assert (len(secure) if secure is not None else None) == expect["secure"]


@pytest.mark.parametrize("case", CASES, ids=lambda c: c.id)
def test_observe(case, ssh, monkeypatch):
    """Driver poll plus the supplemental tables, as a worker or connector runs it."""
    import drivers

    calls: list = []
    ssh["cli"] = case.cli
    transport = transport_for(case, calls)
    driver = drivers.DRIVERS[case.platform](transport)
    result = asyncio.run(
        drivers.observe(case.platform, ADDRESS, ("mock", TEST_PASS), False, driver)
    )
    check_sample(case, result)
    # Credentials never land in the sample.
    assert TEST_PASS not in json.dumps(result, default=str)


@pytest.mark.parametrize("case", CASES, ids=lambda c: c.id)
def test_connection_check(case, ssh):
    """The identity read behind Add switch → Test connection."""
    import drivers

    monitor = drivers.ConnectionMonitor(case.platform, transport_for(case, []))
    result = asyncio.run(monitor.collect(ADDRESS, "mock", TEST_PASS))
    assert result["status"] in ("online", "partial"), result
    assert result["release"] == case.expect["release"]


@pytest.mark.parametrize("case", CASES, ids=lambda c: c.id)
def test_release_gates(case):
    """Routing reads and configuration backups follow the same qualified releases."""
    import config_reader
    import routing

    release = case.expect["release"]
    assert bool(routing.profile(case.platform, release)) == case.expect["routing"]
    qualified = bool(re.match(config_reader.RELEASES[case.platform], release))
    assert qualified == case.expect["config"]


@pytest.mark.parametrize(
    "case", [c for c in CASES if c.expect["config"]], ids=lambda c: c.id
)
def test_config_capture(case, ssh):
    """Saved configurations (backups, ACL review) on every qualified release."""
    import config_reader

    result = {"status": "online", "release": case.expect["release"]}
    asyncio.run(
        config_reader.capture(
            case.platform,
            ADDRESS,
            ("mock", TEST_PASS),
            result,
            transport_for(case, []),
        )
    )
    assert result["_config"], case.id
    assert TEST_PASS not in result["_config"]


@pytest.mark.parametrize(
    "case",
    [
        c
        for c in CASES
        if c.release
        in {
            "10.3(4)",
            "4.32.2F",
            "17.9.5.x",
            "24.2R1",
            "10.5.6.2",
            "SONiC.202405.1-sim",
            "FL.10.13.1050",
            "YA.16.11.0015",
        }
    ],
    ids=lambda c: c.id,
)
def test_full_poll(case, client, ssh, monkeypatch):
    """One release per vendor end to end: API → worker → /inventory and /wired."""
    import poll

    login(client)
    uid = client.post("/devices", json=dict(device, platform=case.platform)).json()[
        "id"
    ]
    ssh["cli"] = case.cli
    implementation = poll.DRIVERS[case.platform]
    monkeypatch.setitem(
        poll.DRIVERS,
        case.platform,
        lambda: implementation(transport_for(case, [])),
    )
    assert asyncio.run(poll.once())
    latest = client.get("/inventory").json()["devices"][0]["latest"]
    assert latest["status"] == "online" and latest["release"] == case.expect["release"]
    assert len(latest["ports"]) == case.expect["ports"]
    wired = client.get(f"/wired?device={uid}")
    assert wired.status_code == 200


def test_ios_recorded_versions():
    """Real `show version` output from several IOS and IOS XE trains."""
    import drivers

    expected = {
        "version-12.2-cat4948e.txt": (
            "12.2(54)SG1",
            "WS-C4948E",
            "CAT1451S15C",
            "router1",
        ),
        # A stack: one model shared by every member, serials differ.
        "version-03.06-cat3850-stack.txt": (
            "03.06.05E",
            "WS-C3850-48U",
            None,
            "city-building-4-sw",
        ),
        "version-15.2-iosv.txt": ("15.2(4.0.55)E", "IOSv", "9RYX5605M6M", "Switch5"),
        "version-16.9-cat9500.txt": ("16.9.3", "C9500-40X", None, "AKBTESTW01"),
        "version-16.12-cat9500.txt": (
            "16.12.4",
            "C9500-48Y4C",
            "CAT23XXXXXX",
            "Switch-Hostname",
        ),
    }
    for name, (release, model, serial, hostname) in expected.items():
        got = drivers.ClassicCatalyst.identity(recorded("ios/" + name))
        assert (got["release"], got["model"], got["serial"], got["hostname"]) == (
            release,
            model,
            serial,
            hostname,
        ), name


def test_ios_recorded_port_tables():
    """Real `show interfaces status` tables, including shifted and multi-word cells."""
    import drivers

    rows = drivers.ClassicCatalyst.interfaces(recorded("ios/status-mixed.txt"))
    by = {r["port"]: r for r in rows}
    assert len(rows) == 25
    assert by["Gi1/0/16"]["state"] == "err-disabled"
    assert by["Gi1/0/21"]["vlan"] == "unassigned"
    assert by["Gi1/0/22"]["state"] == "notconnect" and by["Gi1/0/22"]["vlan"] == "1"
    assert by["Gi1/0/7"]["vlan"] == "trunk" and by["Gi1/0/7"]["state"] == "suspended"
    assert by["Fa1/6"]["description"] == "test" and by["Fa1/6"]["vlan"] == "1"
    assert by["Po1"]["speed"] == "1000M"
    pvlan = {
        r["port"]: r
        for r in drivers.ClassicCatalyst.interfaces(recorded("ios/status-pvlan.txt"))
    }
    assert (
        pvlan["Twe1/0/17"]["vlan"] == "pvlan prom"
        and pvlan["Twe1/0/17"]["speed"] == "10G"
    )
    assert pvlan["Twe1/0/4"]["description"] == "* Device 3 *"
    assert pvlan["Twe2/0/32"]["description"] == ""
    keywords = drivers.ClassicCatalyst.interfaces(recorded("ios/status-keywords.txt"))
    assert len(keywords) == 6


@pytest.mark.parametrize(
    "name,release",
    [
        ("version-12.2-cat4948e.txt", "12.2(54)SG1"),
        ("version-15.2-iosv.txt", "15.2(4.0.55)E"),
        ("version-16.12-cat9500.txt", "16.12.4"),
    ],
)
def test_ios_poll(name, release, ssh):
    """Classic IOS over SSH exec with recorded version output."""
    import drivers

    ssh["cli"] = {
        "show version": recorded("ios/" + name),
        "show interfaces status": recorded("ios/status-keywords.txt"),
    }
    result = asyncio.run(drivers.ClassicCatalyst().collect(ADDRESS, "mock", TEST_PASS))
    assert result["status"] == "online" and result["release"] == release
    assert len(result["ports"]) == 6


WIZARD_RELEASES = {}
for _case in CASES:
    WIZARD_RELEASES.setdefault(_case.platform, _case.expect["release"])


@pytest.mark.parametrize("platform", sorted(WIZARD_RELEASES))
def test_reference_wizards(platform, client):
    """Every reference wizard renders for a polled switch of each vendor."""
    import poll

    login(client)
    uid = client.post("/devices", json=dict(device, platform=platform)).json()["id"]
    d = poll.claim()
    assert d["id"] == uid
    poll.record(
        d,
        {
            "status": "online",
            "release": WIZARD_RELEASES[platform],
            "model": "SIM",
            "ports": [{"port": "1/1/1", "speed": "1G", "vlan": "10"}],
        },
    )

    def plan(kind, fields):
        response = client.post(
            "/change-plans",
            json={
                "site": "sandbox",
                "kind": kind,
                "fields": fields,
                "members": {uid: []},
            },
        )
        assert response.status_code == 200, (kind, response.text)
        (entry,) = response.json()["devices"]
        lines = entry["reference"]
        assert all(isinstance(line, str) and line.isprintable() for line in lines)
        assert TEST_PASS not in json.dumps(entry)
        return entry

    static = plan(
        "static",
        {"prefix": "10.40.0.0/16", "nexthop": "192.0.2.254", "vrf": "", "label": "b"},
    )
    assert static["reference"]
    mgmt = plan("management", {"ntp": "192.0.2.123", "syslog": "192.0.2.50", "vrf": ""})
    assert mgmt["reference"]
    fabric = plan(
        "vxlan",
        {
            "stage": "New fabric",
            "vlan": "100",
            "vni": "10100",
            "name": "users",
            "asn": "65000",
            "loopbacks": "10.255.0.0/24",
            "peers": "10.255.255.1",
            "vrf": "",
            "l3vni": "",
            "l3vlan": "",
            "gateway": "",
        },
    )
    # EVPN runs where the platform supports it; otherwise the plan says why.
    assert fabric["reference"] or fabric["notes"]
