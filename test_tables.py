import asyncio
import json

import httpx
import pytest

from drivers import DiscoveryMonitor
from remote_results import normalize

MAC = "02:00:00:00:00:01"
IP = "192.0.2.99"


def jun(**data):
    return {k.replace("_", "-"): [{"data": v}] for k, v in data.items()}


@pytest.mark.parametrize(
    ("platform", "release", "port", "tables"),
    [
        (
            "nxos",
            "10.3(4)",
            "Eth1/1",
            {
                "secure": {
                    "TABLE_eth_port_sec_mac_addrs": {
                        "ROW_eth_port_sec_mac_addrs": {
                            "if_index": "Ethernet1/1",
                            "mac_addr": "0211.2233.4455",
                            "vlan_id": "10",
                            "type": "Static_Mac",
                        }
                    }
                },
                "disabled": {
                    "TABLE_interface": {
                        "ROW_interface": {
                            "interface": "Ethernet1/1",
                            "reason": "psecure-violation",
                        }
                    }
                },
                "lldp": {
                    "TABLE_nbor": {
                        "ROW_nbor": {
                            "l_port_id": "Ethernet1/1",
                            "sys_name": "peer",
                            "port_id": "Eth2",
                            "chassis_id": MAC,
                        }
                    }
                },
                "cdp": {
                    "TABLE_cdp_neighbor_detail_info": {
                        "ROW_cdp_neighbor_detail_info": {
                            "intf_id": "Eth1/1",
                            "device_id": "peer",
                            "port_id": "Eth2",
                            "v4addr": IP,
                        }
                    }
                },
                "mac": {
                    "TABLE_mac_address": {
                        "ROW_mac_address": {
                            "disp_port": "Eth1/1",
                            "disp_mac_addr": "0200.0000.0001",
                            "disp_vlan": "10",
                            "disp_type": "dynamic",
                        }
                    }
                },
                "arp": {
                    "TABLE_vrf": {
                        "ROW_vrf": {
                            "TABLE_adj": {
                                "ROW_adj": {
                                    "mac": MAC,
                                    "intf-out": "Vlan10",
                                    "ip-addr-out": IP,
                                }
                            }
                        }
                    }
                },
            },
        ),
        (
            "eos",
            "4.30.5M",
            "Ethernet1",
            {
                "lldp": {
                    "lldpNeighbors": [
                        {
                            "port": "Ethernet1",
                            "neighborDevice": "peer",
                            "neighborPort": "Eth2",
                        }
                    ]
                },
                "mac": {
                    "unicastTable": {
                        "unicastTableEntries": [
                            {
                                "interface": "Ethernet1",
                                "macAddress": MAC,
                                "vlanId": 10,
                                "entryType": "DYNAMIC",
                            }
                        ]
                    }
                },
                "arp": {
                    "ipV4Neighbors": [
                        {"hwAddress": MAC, "address": IP, "interface": "Vlan10"}
                    ]
                },
            },
        ),
        (
            "junos",
            "23.4R2",
            "ge-0/0/1",
            {
                "lldp": {
                    "lldp-neighbors-information": [
                        {
                            "lldp-neighbor-information": [
                                jun(
                                    lldp_local_port_id="ge-0/0/1",
                                    lldp_remote_system_name="peer",
                                    lldp_remote_port_id="Eth2",
                                )
                            ]
                        }
                    ]
                },
                "mac": {
                    "l2ng-l2ald-rtb-macdb": [
                        {
                            "l2ng-l2ald-mac-entry-vlan": [
                                jun(
                                    l2ng_l2_mac_logical_interface="ge-0/0/1.0",
                                    l2ng_l2_mac_address=MAC,
                                    l2ng_l2_vlan_id="10",
                                    l2ng_l2_mac_entry_flags="D",
                                )
                            ]
                        }
                    ]
                },
                "arp": {
                    "arp-table-entry": [
                        jun(mac_address=MAC, interface_name="irb.10", ip_address=IP)
                    ]
                },
            },
        ),
        (
            "os10",
            "10.5.5",
            "ethernet1/1/1",
            {
                "lldp": "Loc PortID Rem Host Name Rem Port Id\nethernet1/1/1 peer Eth2",
                "mac": f"Vlan Mac Address Type Port\n10 {MAC} dynamic ethernet1/1/1",
                "arp": f"Address Hardware\n{IP} {MAC} vlan10 ethernet1/1/1",
            },
        ),
        (
            "sonic",
            "202405.1",
            "Ethernet0",
            {
                "lldp": "LocalPort RemoteDevice RemotePortID\nEthernet0 peer Eth2",
                "mac": f"No. Vlan MacAddress Port Type\n1 10 {MAC} Ethernet0 Dynamic",
                "arp": f"Address MacAddress Iface Vlan\n{IP} {MAC} Ethernet0 10",
            },
        ),
    ],
)
def test_discovery(monkeypatch, platform, release, port, tables):
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")

    def reply(request):
        if platform == "junos":
            cmd = request.url.path.split("/")[-1]
        else:
            body = json.loads(request.content)
            cmd = (
                body["ins_api"]["input"]
                if platform == "nxos"
                else body["params"]["cmds"][0]
            )
        data = tables[next(k for k, v in driver.commands.items() if v == cmd)]
        if platform == "nxos":
            data = {"ins_api": {"outputs": {"output": {"code": "200", "body": data}}}}
        elif platform == "eos":
            data = {"result": [data], "id": 1}
        return httpx.Response(200, json=data)

    device = {"release": release, "ports": [{"port": port}]}
    if platform == "nxos":
        device["ports"][0].update(
            state="err-disabled", description=None, vlan=10, speed="10G"
        )
    driver = DiscoveryMonitor(platform, device, httpx.MockTransport(reply))
    assert driver.commands
    assert not DiscoveryMonitor(platform, dict(device, release="unknown")).commands
    result = (
        driver.normalize(tables)
        if platform in ("sonic", "os10")
        else asyncio.run(driver.collect("192.0.2.5", "mock", "fixture"))
    )
    result = normalize({"status": "online", **result}, platform)
    assert result["neighbors"][0]["remote_name"] == "peer"
    assert result["_learned"][0]["ip"] == IP
    assert result["_learned"][0]["port"] == port and result["_learned"][0]["mac"] == MAC
    assert driver.normalize({}) == {"neighbors": None, "_learned": None}
    if platform == "nxos":
        assert result["neighbors"][0]["protocol"] == "LLDP + CDP"
        assert result["ports"][0]["security_locked"]
        assert result["_secure"] == [
            {"port": port, "vlan": 10, "type": "static", "mac": "02:11:22:33:44:55"}
        ]


def test_wired_site_isolation(client):
    import db
    import poll
    from test_app import login
    from test_backups import capture
    from test_delegation import grant
    from test_workflows import enroll

    login(client)
    uid = enroll(client, "nxos")
    base = f"/devices/{uid}/backups"
    vid = capture(client, uid, "hostname local")[0]["id"]

    def learn(items):
        with db.engine.begin() as c:
            db.run(c, "UPDATE devices SET due=0")
        poll.record(poll.claim(), {"status": "online", "_learned": items})

    learn([{"port": "Eth1/1", "mac": MAC, "vlan": 10, "ip": IP, "name": None}])
    assert uid in client.get("/wired").json()
    assert client.post("/sites", json={"name": "West"}).is_success
    assert grant(client, "west-admin", "admin", "West").is_success
    login(client, "west-admin")
    assert not client.get("/wired").json()
    assert client.get(base + "/" + vid).status_code == 404
    assert (
        client.get(f"/devices/{uid}/comparison?left={vid}&right={vid}").status_code
        == 404
    )
    assert client.get("/firmware").json()["devices"] == []
    assert client.get("/compliance").json()["devices"] == []
    assert (
        client.post(
            "/alerts", json={"site": "sandbox", "kind": "config", "channels": ["teams"]}
        ).status_code
        == 404
    )
    assert (
        client.post(
            "/change-plans",
            json={"site": "sandbox", "kind": "vlan", "fields": {"vlan": "10"}},
        ).status_code
        == 404
    )
    login(client)
    learn(None)
    assert uid not in client.get("/wired").json()
