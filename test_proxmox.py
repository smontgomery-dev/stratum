"""Proxmox VE hosts (Infrastructure › Virtual hosts), 2026-12-22.

A simulated node answers the REST API the way pve-manager 9 does, with invented
names and documentation addresses.
"""

import asyncio
import json

import httpx
import pytest

import db
import drivers
import platforms
import poll
import remote_results
import virtual
from test_app import device, login
from test_esxi import START
from test_issues import Clock, active, poll_with

TOKEN = "stratum@pve!monitor"
SECRET = "5f0c1a52-1111-4222-8333-444455556666"
NODE = "pve-01"
WEB, FILES = "bc:24:11:00:00:01", "bc:24:11:00:00:02"


class Node:
    """A Proxmox VE node for httpx.MockTransport."""

    def __init__(self):
        self.calls = []
        self.headers = {}
        self.refuse = {}  # path: HTTP status
        self.sent = {"100/0": [1000, 5000], "101/0": [10, 20], "200/0": [7, 9]}
        self.enabled = {"eno1", "eno2", "eno3"}
        self.answers = {
            "/cluster/status": [
                {"type": "cluster", "name": "lab", "nodes": 2, "quorate": 1},
                {"type": "node", "name": "pve-02", "local": 0, "online": 1},
                {"type": "node", "name": NODE, "local": 1, "online": 1},
            ],
            f"/nodes/{NODE}/status": {
                "uptime": 864000,
                "cpu": 0.25,
                "cpuinfo": {
                    "model": "AMD EPYC 7313P 16-Core Processor",
                    "cores": 16,
                    "cpus": 32,
                    "mhz": "3000.000",
                },
                "memory": {"total": 2**37, "used": 2**36, "free": 2**36},
                "pveversion": "pve-manager/9.3.1/2a4b6c8d",
            },
            "/cluster/sdn/zones?running=1": [
                {"zone": "office", "type": "vlan", "bridge": "vmbr0"},
                {"zone": "overlay", "type": "vxlan", "mtu": 1450},
                {"zone": "far", "type": "simple", "nodes": "pve-02"},
            ],
            "/cluster/sdn/vnets?running=1": [
                {"vnet": "phones", "zone": "office", "tag": 30, "type": "vnet"},
                {"vnet": "lab", "zone": "overlay", "tag": 10010, "type": "vnet"},
                {"vnet": "away", "zone": "far", "type": "vnet"},
            ],
            f"/nodes/{NODE}/qemu": [
                self.guest(101, "files", cpus=2),
                self.guest(100, "web-01", cpus=4, cpu=0.5),
                self.guest(102, "old", status="stopped"),
                self.guest(103, "asleep", status="stopped", lock="suspended"),
                self.guest(900, "golden", status="stopped", template=1),
            ],
            f"/nodes/{NODE}/lxc": [self.guest(200, "dns", cpus=0.5)],
            f"/nodes/{NODE}/qemu/100/config?current=1": {
                "ostype": "l26",
                "agent": "1,fstrim_cloned_disks=1",
                "net0": f"virtio={WEB.upper()},bridge=vmbr0,firewall=1,tag=20",
                "net1": "e1000=BC:24:11:00:00:11,bridge=lab,link_down=1",
            },
            f"/nodes/{NODE}/qemu/101/config?current=1": {
                "ostype": "win11",
                "net0": f"virtio={FILES.upper()},bridge=vmbr0,trunks=10;20-30",
                "net1": "virtio=BC:24:11:00:00:12,bridge=phones",
                "net2": "virtio=BC:24:11:00:00:13,bridge=vmbr50",
            },
            f"/nodes/{NODE}/qemu/102/config?current=1": {
                "net0": "model=rtl8139,macaddr=BC:24:11:00:00:14,bridge=vmbr0"
            },
            f"/nodes/{NODE}/qemu/103/config?current=1": {},
            f"/nodes/{NODE}/lxc/200/config": {
                "ostype": "debian",
                "hostname": "dns",
                "net0": "name=eth0,bridge=vmbr0,hwaddr=BC:24:11:00:00:20,ip=dhcp,type=veth",
            },
            f"/nodes/{NODE}/qemu/100/agent/network-get-interfaces": {
                "result": [
                    {
                        "name": "lo",
                        "hardware-address": "00:00:00:00:00:00",
                        "ip-addresses": [{"ip-address": "127.0.0.1"}],
                    },
                    {
                        "name": "ens18",
                        "hardware-address": WEB,
                        "ip-addresses": [
                            {"ip-address": "fe80::1", "ip-address-type": "ipv6"},
                            {"ip-address": "2001:db8::11", "ip-address-type": "ipv6"},
                            {"ip-address": "198.51.100.11", "ip-address-type": "ipv4"},
                        ],
                    },
                ]
            },
            f"/nodes/{NODE}/lxc/200/interfaces": [
                {
                    "name": "eth0",
                    "hwaddr": "bc:24:11:00:00:20",
                    "inet": "198.51.100.53/24",
                }
            ],
            "/access/permissions?path=/vms": {"/vms": {"VM.Audit": 1}},
        }

    @staticmethod
    def guest(vmid, name, status="running", **more):
        return {
            "vmid": vmid,
            "name": name,
            "status": status,
            "cpu": 0,
            "cpus": 1,
            "mem": 2**30,
            "maxmem": 2**32,
            "uptime": 3600,
        } | more

    def network(self):
        rows = [
            {
                "iface": "vmbr0",
                "type": "bridge",
                "bridge_ports": "bond0",
                "bridge_vlan_aware": 1,
                "cidr": "192.0.2.20/24",
                "address": "192.0.2.20",
                "mtu": "9000",
                "active": 1,
            },
            {"iface": "vmbr50", "type": "bridge", "bridge_ports": "enp5s0.50"},
            {"iface": "vmbr9", "type": "bridge", "bridge_ports": ""},
            {
                "iface": "bond0",
                "type": "bond",
                "slaves": "eno1 eno2",
                "bond_mode": "active-backup",
                "bond-primary": "eno2",
            },
            {
                "iface": "vmbr0.40",
                "type": "vlan",
                "cidr": "198.51.100.140/28",
                "vlan-raw-device": "vmbr0",
                "vlan-id": 40,
            },
        ]
        for name in ("eno1", "eno2", "eno3", "eno4"):
            row = {"iface": name, "type": "eth", "exists": 1}
            if name == "eno3":
                row["altnames"] = ["enp5s0"]
            if name in self.enabled:
                row["active"] = 1
            rows.append(row)
        return rows

    def __call__(self, request):
        assert request.method == "GET" and request.url.port == 8006
        self.headers = dict(request.headers)
        if request.headers.get("authorization") != f"PVEAPIToken={TOKEN}={SECRET}":
            return httpx.Response(401, text="private words: no such token")
        path = request.url.raw_path.decode().removeprefix("/api2/json")
        self.calls.append(path)
        if path in self.refuse:
            return httpx.Response(self.refuse[path], text="private words")
        if path == f"/nodes/{NODE}/network":
            found = self.network()
        elif path == f"/nodes/{NODE}/netstat":
            found = [
                # Older releases send the counters as text.
                {"vmid": k.split("/")[0], "dev": "net0", "in": str(v[0]), "out": v[1]}
                for k, v in self.sent.items()
            ] + [{"vmid": "999", "dev": "net0", "in": 1, "out": 1}]
        elif path in self.answers:
            found = self.answers[path]
        else:
            return httpx.Response(500, text="private words")
        return httpx.Response(200, json={"data": found})


@pytest.fixture(autouse=True)
def network(monkeypatch):
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")


def read(node, username=TOKEN, password=SECRET):
    driver = drivers.ProxmoxHost(httpx.MockTransport(node))
    return asyncio.run(
        drivers.observe("proxmox", "192.0.2.20", (username, password), True, driver)
    )


def test_reads_bridges_sdn_and_guests():
    node = Node()
    result = read(node)
    assert result["status"] == "online", result
    assert (result["hostname"], result["release"]) == (NODE, "9.3.1")
    assert result["model"] == "Proxmox VE" and result["uptime_seconds"] == 864000
    report = result["_esxi"]
    assert (report["cpu_pct"], report["memory_pct"], report["cores"]) == (25, 50, 16)
    assert report["cluster"] == "lab"
    switches = {s["name"]: s for s in report["switches"]}
    # A zone of another node is not here.
    assert list(switches) == ["vmbr0", "vmbr50", "vmbr9", "office", "overlay"]
    main = switches["vmbr0"]
    assert (main["kind"], main["detail"], main["mtu"]) == ("bridge", "VLAN aware", 9000)
    assert main["uplinks"] == ["eno1", "eno2"]
    assert (main["active"], main["standby"]) == (["eno2"], ["eno1"])
    assert main["teaming"] == "Bond active-backup"
    # enp5s0.50 is a VLAN on another name of eno3.
    assert switches["vmbr50"]["uplinks"] == ["eno3"]
    assert switches["vmbr9"]["uplinks"] == []
    assert switches["office"]["uplinks"] == ["eno1", "eno2"]
    assert switches["overlay"]["uplinks"] == []
    assert "tunnelled" in switches["overlay"]["detail"]
    assert {(g["switch"], g["name"], g["vlan"]) for g in report["portgroups"]} == {
        ("vmbr0", "Untagged", 0),
        ("vmbr0", "VLAN 20", 20),
        ("vmbr0", "VLAN 40", 40),
        ("vmbr0", "Trunk 10,20-30", None),
        ("vmbr50", "VLAN 50", 50),
        ("office", "phones", 30),
        ("overlay", "lab (VNI 10010)", None),
    }
    assert [(k["name"], k["switch"], k["portgroup"]) for k in report["kernel"]] == [
        ("vmbr0", "vmbr0", "Untagged"),
        ("vmbr0.40", "vmbr0", "VLAN 40"),
    ]
    # Templates never run. The rest is in order of its ID.
    web, files, old, asleep, dns = report["vms"]
    assert [v["power"] for v in report["vms"]] == ["on", "on", "off", "suspended", "on"]
    first, second = web["nics"]
    assert (first["mac"], first["switch"], first["portgroup"], first["vlan"]) == (
        WEB,
        "vmbr0",
        "VLAN 20",
        20,
    )
    assert first["type"] == "VirtIO" and first["connected"] and not second["connected"]
    assert first["ips"] == ["2001:db8::11", "198.51.100.11"]
    assert web["ip"] == "198.51.100.11" and web["tools"] is True
    assert (web["cpus"], web["cpu_mhz"], web["guest"]) == (4, 6000, "Linux")
    assert files["tools"] is None  # The agent is not enabled, so it is not asked.
    assert [n["portgroup"] for n in files["nics"]] == [
        "Trunk 10,20-30",
        "phones",
        "VLAN 50",
    ]
    assert files["nics"][1]["vlan"] == 30
    assert old["nics"][0]["type"] == "RTL8139" and old["memory_used_mb"] is None
    assert asleep["nics"] == []
    assert (dns["guest"], dns["ip"], dns["cpus"]) == (
        "Container · debian",
        "198.51.100.53",
        1,
    )
    assert dns["nics"][0]["label"] == "net0 (eth0)"
    # Bytes in and out as the guest sees them, only for adapters in the report.
    assert report["counters"]["values"] == {
        "100/0": [1000, 5000, None, None],
        "101/0": [10, 20, None, None],
        "200/0": [7, 9, None, None],
    }
    ports = {p["port"]: p for p in result["ports"]}
    assert ports["eno1"]["description"] == "Uplink of vmbr0"
    assert ports["eno4"]["state"] == "down" and ports["eno4"]["description"] is None
    # The same crosses the connector boundary.
    assert remote_results.normalize(result, "proxmox", routing_enabled=True) == result
    assert "private words" not in json.dumps(result)


def test_open_vswitch():
    node = Node()
    node.network = lambda: [
        {"iface": "vmbr0", "type": "OVSBridge", "ovs_ports": "bond0 mgmt"},
        {
            "iface": "bond0",
            "type": "OVSBond",
            "ovs_bonds": "eno1 eno2",
            "bond_mode": "balance-slb",
            "ovs_bridge": "vmbr0",
        },
        {
            "iface": "mgmt",
            "type": "OVSIntPort",
            "ovs_bridge": "vmbr0",
            "ovs_tag": 15,
            "cidr": "192.0.2.20/24",
        },
        {"iface": "eno1", "type": "eth", "exists": 1, "active": 1},
        {"iface": "eno2", "type": "eth", "exists": 1, "active": 1},
    ]
    report = read(node)["_esxi"]
    (bridge,) = (s for s in report["switches"] if s["kind"] == "ovs")
    assert bridge["uplinks"] == ["eno1", "eno2"]
    assert bridge["teaming"] == "Bond balance-slb"
    assert report["kernel"][0]["portgroup"] == "VLAN 15"


def test_the_token_is_required_and_refusals_are_explained():
    node = Node()
    plain = read(node, username="root@pam")
    assert "API token" in plain["reason"] and node.headers == {}  # Nothing was sent.
    wrong = read(node, password="wrong")
    assert wrong["status"] == "error" and "refused the API token" in wrong["reason"]
    node.refuse["/cluster/status"] = 403
    assert "PVEAuditor" in read(node)["reason"]


def test_missing_rights_leave_the_rest():
    node = Node()
    node.answers[f"/nodes/{NODE}/qemu"] = node.answers[f"/nodes/{NODE}/lxc"] = []
    empty = read(node)
    assert empty["status"] == "online" and empty["_esxi"]["vms"] == []
    # Proxmox VE leaves out guests the token may not see, without an error.
    node.answers["/access/permissions?path=/vms"] = {"/vms": {"VM.Console": 1}}
    blind = read(node)
    assert blind["status"] == "partial" and "virtual machines" in blind["reason"]
    assert blind["_esxi"]["vms"] is None
    node = Node()
    node.refuse = {
        f"/nodes/{NODE}/netstat": 403,
        "/cluster/sdn/zones?running=1": 501,
        "/cluster/sdn/vnets?running=1": 501,
        f"/nodes/{NODE}/qemu/101/config?current=1": 403,
        f"/nodes/{NODE}/qemu/100/agent/network-get-interfaces": 500,
    }
    result = read(node)
    assert result["status"] == "partial" and "traffic" in result["reason"]
    assert "network adapters" in result["reason"]
    web, files = result["_esxi"]["vms"][:2]
    assert web["tools"] is False and web["nics"][0]["ips"] == [] and files["nics"] == []
    assert remote_results.normalize(result, "proxmox", routing_enabled=True) == result


def test_an_older_release_may_not_ask_the_agent():
    node = Node()
    node.refuse[f"/nodes/{NODE}/qemu/100/agent/network-get-interfaces"] = 403
    result = read(node)
    assert result["status"] == "online"
    assert result["_esxi"]["vms"][0]["tools"] is None


def test_connection_check():
    def check(password):
        monitor = drivers.ConnectionMonitor("proxmox", httpx.MockTransport(Node()))
        return asyncio.run(monitor.collect("192.0.2.20", TOKEN, password))

    good = check(SECRET)
    assert good["status"] == "online" and good["release"] == "9.3.1"
    assert "refused the API token" in check("wrong")["reason"]


def test_registry():
    hosts = {k for k, p in platforms.REGISTRY.items() if p.role == "host"}
    assert hosts == set(drivers.HOSTS) == set(virtual.PLATFORMS)
    assert "proxmox" in drivers.PINNABLE and drivers.PORTS["proxmox"] == 8006
    assert set(drivers.HOSTS) <= set(drivers.SAVE_NOT_NEEDED)


@pytest.fixture
def host(client):
    login(client)
    data = dict(device, platform="proxmox", username=TOKEN, password=SECRET)
    r = client.post("/devices", json=data).json()
    assert "id" in r, r
    return r["id"]


def test_traffic_and_issues(client, host, monkeypatch):
    clock = Clock(monkeypatch, START)
    monkeypatch.setattr(virtual, "now", lambda: clock.t)
    node = Node()

    def polled():
        result = read(node)
        result["_esxi"]["counters"]["at"] = float(clock.t)
        poll_with(host, result)

    polled()
    clock.t += 100
    node.sent["100/0"] = [1000 + 12500, 5000 + 125000]
    node.enabled -= {"eno1"}
    polled()
    (found,) = client.get("/virtual").json()["hosts"]
    assert found["platform"] == "proxmox" and found["current"]
    nic = found["report"]["vms"][0]["nics"][0]
    assert (nic["rx_bps"], nic["tx_bps"]) == (1000, 10000)
    past = client.get(
        "/virtual/traffic", params={"device": host, "vm": "100", "hours": 1}
    ).json()
    assert past["adapters"]["0"][-1]["tx"] == 10000
    # An uplink of a bridge that was turned off opens an issue.
    assert ("link_down", "eno1") in active(client)[0]
    latest = client.get("/inventory").json()["devices"][0]["latest"]
    assert latest["esxi"]["running"] == 3 and "web-01" not in json.dumps(latest)
    with db.engine.connect() as c:
        assert "web-01" not in db.run(c, "SELECT encrypted FROM esxi_hosts").scalar()


def test_poll_worker_reads_a_host(client, host):
    assert asyncio.run(poll.once(drivers.ProxmoxHost(httpx.MockTransport(Node()))))
    assert client.get("/virtual").json()["hosts"][0]["status"] == "online"
