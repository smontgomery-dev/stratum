"""VMware ESXi hosts (Infrastructure › VMware ESXi), 2026-12-22.

``Host`` answers the vSphere Web Services API the way the API reference describes it:
sessions, faults, paging and 20-second statistics. The driver was also run against
VMware's own simulator (govmomi vcsim). Names and addresses are made up.
"""

import asyncio
import json
import re
from datetime import UTC, datetime
from typing import ClassVar
from xml.sax.saxutils import escape

import httpx
import pytest

import db
import drivers
import platforms
import poll
import remote_results
import virtual
from test_app import device, login
from test_issues import Clock, active, poll_with

PASSWORD = 'fixture-<secret>&"'
START = 1_800_000_000
GB = 2**30


def vm(uid, name, power="poweredOn", nics=(), ip=None):
    """nics: (key, port group or (switch uuid, key), last MAC octet, name Tools reports)."""
    hardware, guest = "", ""
    for key, group, octet, told in nics:
        backing = (
            f'<backing xsi:type="VirtualEthernetCardNetworkBackingInfo"><deviceName>{escape(group)}</deviceName></backing>'
            if isinstance(group, str)
            else '<backing xsi:type="VirtualEthernetCardDistributedVirtualPortBackingInfo"><port>'
            f"<switchUuid>{group[0]}</switchUuid><portgroupKey>{group[1]}</portgroupKey></port></backing>"
        )
        hardware += (
            f'<VirtualDevice xsi:type="VirtualVmxnet3"><key>{key}</key><deviceInfo><label>Network adapter {key - 3999}'
            f"</label></deviceInfo>{backing}<connectable><connected>true</connected></connectable>"
            f"<macAddress>00:50:56:00:00:{octet:02x}</macAddress></VirtualDevice>"
        )
        guest += (
            f"<GuestNicInfo><network>{escape(told)}</network><ipAddress>{ip}</ipAddress>"
            f"<deviceConfigId>{key}</deviceConfigId></GuestNicInfo>"
            if ip
            else ""
        )
    return {
        "id": uid,
        "name": escape(name),
        "runtime.powerState": power,
        "guest.net": guest,
        "guest.ipAddress": ip or "",
        "guest.toolsRunningStatus": "guestToolsRunning" if ip else "",
        "summary.config": "<guestFullName>Ubuntu Linux (64-bit)</guestFullName><numCpu>4</numCpu><memorySizeMB>8192</memorySizeMB>",
        "summary.quickStats": "<overallCpuUsage>640</overallCpuUsage><guestMemoryUsage>2048</guestMemoryUsage><uptimeSeconds>86400</uptimeSeconds>",
        "config.hardware.device": '<VirtualDevice xsi:type="VirtualDisk"><key>2000</key><backing/></VirtualDevice>'
        + hardware,
    }


def pnic(name, octet, mbps):
    link = f"<linkSpeed><speedMb>{mbps}</speedMb></linkSpeed>" if mbps else ""
    return (
        f"<PhysicalNic><key>key-vim.host.PhysicalNic-{name}</key><device>{name}</device>"
        f"<driver>ixgben</driver>{link}<mac>00:25:90:00:00:{octet:02x}</mac></PhysicalNic>"
    )


def policy(tag, active, standby=()):
    order = "".join(f"<activeNic>{n}</activeNic>" for n in active)
    order += "".join(f"<standbyNic>{n}</standbyNic>" for n in standby)
    return (
        f"<{tag}><security><allowPromiscuous>false</allowPromiscuous><macChanges>false</macChanges>"
        "<forgedTransmits>true</forgedTransmits></security><nicTeaming><policy>loadbalance_srcid</policy>"
        f"<nicOrder>{order}</nicOrder></nicTeaming></{tag}>"
    )


def vswitch(name, uplinks, mtu=1500):
    keys = "".join(f"<pnic>key-vim.host.PhysicalNic-{n}</pnic>" for n in uplinks)
    return (
        f"<HostVirtualSwitch><name>{name}</name><numPorts>2560</numPorts><numPortsAvailable>2540</numPortsAvailable>"
        f"<mtu>{mtu}</mtu>{keys}<spec>{policy('policy', uplinks)}</spec></HostVirtualSwitch>"
    )


def group(name, switch, vlan, uplinks):
    return (
        f"<HostPortGroup>{policy('computedPolicy', uplinks)}<spec><name>{escape(name)}</name><vlanId>{vlan}</vlanId>"
        f"<vswitchName>{switch}</vswitchName></spec></HostPortGroup>"
    )


MACHINES = [
    vm(
        "1",
        "web-01",
        nics=[(4000, "Servers & Apps", 1, "Servers & Apps")],
        ip="10.20.0.11",
    ),
    vm(
        "2",
        "fw-virtual",
        nics=[
            (4000, "Trunk", 2, "Trunk"),
            (4001, ("dvs-uuid", "dvportgroup-7"), 3, "DMZ"),
        ],
        ip="10.20.0.1",
    ),
    vm("3", "old-build", "poweredOff", nics=[(4000, "Servers & Apps", 4, "")]),
]


class Host:
    """A simulated ESXi host for httpx.MockTransport."""

    COUNTERS: ClassVar[dict] = {
        125: "received",
        126: "transmitted",
        130: "droppedRx",
        131: "droppedTx",
    }

    def __init__(self, machines=None, *, api="HostAgent", page=2, down=(), clock=START):
        self.machines = MACHINES if machines is None else machines
        self.api, self.page, self.down, self.clock = api, page, down, clock
        self.calls, self.headers, self.refuse = [], [], {}
        self.dropped = 0

    def rate(self, entity, instance, field, at):
        """KB/s, different for every adapter and direction, moving with time."""
        base = sum(map(ord, entity + instance)) + at // 20 % 7 * 10
        return base * (3 if field == "transmitted" else 1)

    def __call__(self, request):
        if request.method == "GET":
            return httpx.Response(
                200,
                text="<namespaces><namespace><name>urn:vim25</name><version>8.0.3.0</version>"
                "<priorVersions><version>7.0.0.0</version><version>6.7</version></priorVersions></namespace></namespaces>",
            )
        text = request.content.decode()
        operation = re.search(r"Body><(\w+)", text)[1]
        self.calls.append(operation)
        self.headers.append(dict(request.headers))
        assert "authorization" not in request.headers
        fault = self.refuse.get(operation)
        if operation not in ("RetrieveServiceContent", "Login"):
            assert request.headers["cookie"] == 'vmware_soap_session="abc"'
        if (
            operation == "Login"
            and f"<password>{escape(PASSWORD, {chr(34): '&quot;'})}</password>"
            not in text
        ):
            fault = "InvalidLogin"
        if fault:
            return self.envelope(
                f"<soapenv:Fault><faultcode>ServerFaultCode</faultcode><faultstring>private words</faultstring>"
                f'<detail><{fault}Fault xsi:type="{fault}"/></detail></soapenv:Fault>',
                500,
            )
        body = getattr(self, operation)(text)
        return self.envelope(
            f'<{operation}Response xmlns="urn:vim25">{body}</{operation}Response>',
            headers={
                "Set-Cookie": 'vmware_soap_session="abc"; Path=/; HttpOnly; Secure;'
            }
            if operation == "Login"
            else None,
        )

    @staticmethod
    def envelope(body, status=200, headers=None):
        return httpx.Response(
            status,
            headers=headers,
            text='<?xml version="1.0" encoding="UTF-8"?>\n<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"'
            f' xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">\n<soapenv:Body>\n{body}\n</soapenv:Body>\n</soapenv:Envelope>',
        )

    def RetrieveServiceContent(self, _):
        return (
            '<returnval><rootFolder type="Folder">ha-folder-root</rootFolder>'
            '<propertyCollector type="PropertyCollector">ha-property-collector</propertyCollector>'
            '<viewManager type="ViewManager">ViewManager</viewManager>'
            f"<about><version>8.0.3</version><build>24022510</build><apiType>{self.api}</apiType></about>"
            '<sessionManager type="SessionManager">ha-sessionmgr</sessionManager>'
            '<perfManager type="PerformanceManager">ha-perfmgr</perfManager></returnval>'
        )

    def Login(self, _):
        return "<returnval><key>52</key></returnval>"

    def Logout(self, _):
        return ""

    def CreateContainerView(self, text):
        kind = re.search(r"<type>(\w+)</type>", text)[1]
        return f'<returnval type="ContainerView">view-{kind}</returnval>'

    @staticmethod
    def row(kind, uid, values):
        shown = "".join(
            f'<propSet><name>{k}</name><val xsi:type="x">{v}</val></propSet>'
            for k, v in values.items()
            if v != ""
        )
        return f'<objects><obj type="{kind}">{uid}</obj>{shown}</objects>'

    def rows(self, start):
        chosen = self.machines[start : start + self.page]
        more = start + self.page < len(self.machines)
        return (
            "<returnval>"
            + (f"<token>{start + self.page}</token>" if more else "")
            + "".join(
                self.row(
                    "VirtualMachine", m["id"], {k: v for k, v in m.items() if k != "id"}
                )
                for m in chosen
            )
            + "</returnval>"
        )

    def ContinueRetrievePropertiesEx(self, text):
        return self.rows(int(re.search(r"<token>(\d+)<", text)[1]))

    def RetrievePropertiesEx(self, text):
        if "<type>PerformanceManager</type>" in text:
            counters = "".join(
                f"<PerfCounterInfo><key>{k}</key><nameInfo><key>{n}</key></nameInfo><groupInfo><key>net</key></groupInfo>"
                f"<rollupType>{'summation' if 'dropped' in n else 'average'}</rollupType></PerfCounterInfo>"
                for k, n in self.COUNTERS.items()
            )
            return f"<returnval>{self.row('PerformanceManager', 'ha-perfmgr', {'perfCounter': counters})}</returnval>"
        if "<type>VirtualMachine</type>" in text:
            return self.rows(0)
        speeds = {
            n: 0 if n in self.down else 10000 for n in ("vmnic0", "vmnic1", "vmnic2")
        }
        network = {
            "config.network.pnic": "".join(
                pnic(n, i + 1, s) for i, (n, s) in enumerate(speeds.items())
            ),
            "config.network.vswitch": vswitch("vSwitch0", ["vmnic0", "vmnic1"], 9000)
            + vswitch("vSwitch-Lab", []),
            "config.network.proxySwitch": "<HostProxySwitch><dvsUuid>dvs-uuid</dvsUuid><dvsName>DSwitch-Edge</dvsName>"
            "<numPorts>512</numPorts><mtu>1500</mtu><pnic>key-vim.host.PhysicalNic-vmnic2</pnic></HostProxySwitch>",
            "config.network.portgroup": group(
                "Management Network", "vSwitch0", 0, ["vmnic0"]
            )
            + group("Servers & Apps", "vSwitch0", 20, ["vmnic0", "vmnic1"])
            + group("Trunk", "vSwitch0", 4095, ["vmnic0", "vmnic1"]),
            "config.network.vnic": "<HostVirtualNic><device>vmk0</device><portgroup>Management Network</portgroup><spec>"
            "<ip><ipAddress>192.0.2.20</ipAddress></ip><mac>00:25:90:00:00:01</mac><mtu>1500</mtu></spec></HostVirtualNic>",
        }
        values = {
            "name": "esx-01.example.net",
            "summary.hardware": f"<vendor>Dell Inc.</vendor><model>PowerEdge R650</model><cpuModel>Xeon Gold</cpuModel>"
            f"<cpuMhz>2000</cpuMhz><numCpuCores>32</numCpuCores><memorySize>{256 * GB}</memorySize>",
            "summary.quickStats": "<overallCpuUsage>16000</overallCpuUsage><overallMemoryUsage>131072</overallMemoryUsage><uptime>864000</uptime>",
            "hardware.systemInfo": "<serialNumber>ABC1234</serialNumber>",
            "runtime.inMaintenanceMode": "false",
            "config.product": "<version>8.0.3</version><build>24022510</build>",
            "configManager.networkSystem": "",
        } | network
        asked = set(re.findall(r"<pathSet>([^<]+)<", text))
        row = self.row(
            "HostSystem", "ha-host", {k: v for k, v in values.items() if k in asked}
        )
        # A reference carries two types; the object's own one counts.
        system = '<propSet><name>configManager.networkSystem</name><val type="HostNetworkSystem" xsi:type="ManagedObjectReference">networkSystem</val></propSet>'
        return (
            f"<returnval>{row.replace('</objects>', system + '</objects>')}</returnval>"
        )

    def QueryNetworkHint(self, text):
        assert '<_this type="HostNetworkSystem">networkSystem</_this>' in text
        return (
            "<returnval><device>vmnic0</device><connectedSwitchPort><devId>core-sw-01.example.net</devId>"
            "<mgmtAddr>192.0.2.1</mgmtAddr><portId>TenGigabitEthernet1/0/11</portId><hardwarePlatform>cisco C9300</hardwarePlatform>"
            "</connectedSwitchPort></returnval><returnval><device>vmnic2</device><lldpInfo><chassisId>00:11:22:33:44:55</chassisId>"
            "<portId>00:11:22:33:44:66</portId><parameter><key>System Name</key><value>edge-sw</value></parameter>"
            "<parameter><key>Port Description</key><value>ethernet1/1/4</value></parameter></lldpInfo></returnval>"
            "<returnval><device>vmnic1</device></returnval>"
        )

    def QueryPerf(self, text):
        times = [self.clock - self.clock % 20 - 20 * i for i in reversed(range(15))]
        stamps = ",".join(
            f"20,{datetime.fromtimestamp(t, UTC):%Y-%m-%dT%H:%M:%SZ}" for t in times
        )
        out = ""
        for kind, uid in re.findall(r'<entity type="(\w+)">([^<]+)<', text):
            instances = (
                ["vmnic0", "vmnic1", "vmnic2"]
                if kind == "HostSystem"
                else re.findall(
                    r"<key>(4\d+)<",
                    next(m for m in self.machines if m["id"] == uid)[
                        "config.hardware.device"
                    ],
                )
            )
            series = ""
            for key, name in self.COUNTERS.items():
                for instance in ["", *instances]:
                    numbers = [
                        self.dropped
                        if "dropped" in name
                        else self.rate(uid, instance, name, t)
                        for t in times
                    ]
                    series += (
                        f"<value><id><counterId>{key}</counterId><instance>{instance}</instance></id>"
                        f"<value>{','.join(map(str, numbers))}</value></value>"
                    )
            out += (
                f'<returnval xsi:type="PerfEntityMetricCSV"><entity type="{kind}">{uid}</entity>'
                f"<sampleInfoCSV>{stamps}</sampleInfoCSV>{series}</returnval>"
            )
        return out


@pytest.fixture(autouse=True)
def network(monkeypatch):
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")


def read(host, password=PASSWORD, platform="esxi"):
    driver = drivers.EsxiHost(httpx.MockTransport(host))
    return asyncio.run(
        drivers.observe(platform, "192.0.2.20", ("monitor", password), True, driver)
    )


def test_reads_switches_machines_and_traffic():
    host = Host()
    result = read(host)
    assert result["status"] == "online", result
    assert result["hostname"] == "esx-01.example.net"
    assert result["model"] == "Dell Inc. PowerEdge R650"
    assert (result["serial"], result["release"]) == ("ABC1234", "8.0.3 build 24022510")
    assert result["uptime_seconds"] == 864000
    report = result["_esxi"]
    assert (report["cpu_pct"], report["memory_pct"]) == (25, 50)
    first, lab, edge = report["switches"]
    assert first["uplinks"] == ["vmnic0", "vmnic1"] and first["mtu"] == 9000
    assert first["promiscuous"] is False and first["forged"] is True
    assert lab["uplinks"] == [] and edge["kind"] == "distributed"
    assert [(g["name"], g["vlan"]) for g in report["portgroups"]] == [
        ("Management Network", 0),
        ("Servers & Apps", 20),
        ("Trunk", 4095),
    ]
    assert report["kernel"][0]["switch"] == "vSwitch0"
    web, firewall, old = report["vms"]
    nic = web["nics"][0]
    assert (nic["portgroup"], nic["switch"], nic["vlan"]) == (
        "Servers & Apps",
        "vSwitch0",
        20,
    )
    assert nic["type"] == "VMXNET3" and nic["ips"] == ["10.20.0.11"]
    # The newest 20-second sample, KB/s to bit/s, for this adapter and direction.
    newest = START - START % 20
    assert nic["rx_bps"] == host.rate("1", "4000", "received", newest) * 8000
    assert nic["tx_bps"] == host.rate("1", "4000", "transmitted", newest) * 8000
    # Its distributed port group is named by VMware Tools: the host only knows a key.
    dmz = firewall["nics"][1]
    assert (dmz["portgroup"], dmz["switch"], dmz["vlan"]) == (
        "DMZ",
        "DSwitch-Edge",
        None,
    )
    assert old["power"] == "off" and old["nics"][0]["connected"] is False
    assert old["nics"][0]["rx_bps"] is None
    assert result["ports"][0]["description"] == "Uplink of vSwitch0"
    assert result["ports"][0]["speed"] == "10G" and result["ports"][0]["tx_bps"]
    cdp, lldp = result["neighbors"]
    assert (cdp["remote_name"], cdp["remote_port"]) == (
        "core-sw-01.example.net",
        "TenGigabitEthernet1/0/11",
    )
    assert (lldp["remote_name"], lldp["remote_port"]) == ("edge-sw", "ethernet1/1/4")
    # Three machines over pages of two, one session, and it is closed.
    assert host.calls.count("ContinueRetrievePropertiesEx") == 1
    assert host.calls.count("Login") == host.calls.count("Logout") == 1
    assert host.headers[0]["soapaction"] == "urn:vim25/7.0.0.0"
    # The same crosses the connector boundary.
    assert remote_results.normalize(result, "esxi", routing_enabled=True) == result


def test_only_reading_operations_are_sent():
    host = Host()
    read(host)
    assert set(host.calls) == {
        "RetrieveServiceContent",
        "Login",
        "CreateContainerView",
        "RetrievePropertiesEx",
        "ContinueRetrievePropertiesEx",
        "QueryNetworkHint",
        "QueryPerf",
        "Logout",
    }


def test_refusals_are_explained_without_the_hosts_words():
    host = Host()
    wrong = read(host, password="wrong")
    assert wrong["status"] == "error" and "refused the login" in wrong["reason"]
    assert host.calls.count("Login") == 1  # Never retried: ESXi locks accounts.
    center = Host(api="VirtualCenter")
    assert "vCenter" in read(center)["reason"] and "Login" not in center.calls
    blind = Host()
    blind.refuse["CreateContainerView"] = "NoPermission"
    assert "Read-only role" in read(blind)["reason"]
    assert blind.calls[-1] == "Logout"


def test_missing_statistics_leave_the_rest():
    host = Host()
    host.refuse = {
        "QueryPerf": "InvalidArgument",
        "QueryNetworkHint": "HostConfigFault",
    }
    result = read(host)
    assert result["status"] == "partial" and "traffic" in result["reason"]
    assert result["neighbors"] is None and len(result["_esxi"]["vms"]) == 3
    assert "private words" not in json.dumps(result)


def test_connection_check():
    def check(password):
        monitor = drivers.ConnectionMonitor("esxi", httpx.MockTransport(Host()))
        return asyncio.run(monitor.collect("192.0.2.20", "monitor", password))

    good = check(PASSWORD)
    assert good["status"] == "online" and good["model"] == "Dell Inc. PowerEdge R650"
    assert "refused the login" in check("wrong")["reason"]


def test_xml_reader():
    found = drivers.Xml.read(
        b'<?xml version="1.0"?><!-- note --><a:x y="1>2"><b>A&amp;B &#956; &bad;</b><c/><d><![CDATA[<raw>]]></d></a:x>'
    )
    assert found.get("x", "b") == "A&B μ &bad;"
    assert found.get("x", "d") == "<raw>" and found.get("x", "c") is None
    for bad in (
        b"",
        b"plain",
        b"<a><b></a></b>",
        b"<a>",
        b'<!DOCTYPE a [<!ENTITY e "x">]><a>&e;</a>',
        b"<a>" * 100,
    ):
        with pytest.raises(ValueError):
            drivers.Xml.read(bad)


def test_registry():
    assert platforms.is_host("esxi") and platforms.has("esxi", platforms.CHECK)
    assert "esxi" in drivers.PINNABLE


@pytest.fixture
def esxi(client):
    login(client)
    data = dict(device, platform="esxi", username="monitor", password=PASSWORD)
    r = client.post("/devices", json=data).json()
    assert "id" in r, r
    return r["id"]


def test_poll_store_and_history(client, esxi, monkeypatch):
    clock = Clock(monkeypatch, START)
    monkeypatch.setattr(virtual, "now", lambda: clock.t)
    host = Host()
    poll_with(esxi, read(host))
    clock.t += 120
    host.clock = clock.t
    poll_with(esxi, read(host))
    latest = client.get("/inventory").json()["devices"][0]["latest"]
    assert latest["esxi"]["vms"] == 3 and latest["esxi"]["running"] == 2
    assert latest["esxi"]["uplinks"] == ["vmnic0", "vmnic1", "vmnic2"]
    assert "web-01" not in json.dumps(latest)
    (found,) = client.get("/virtual").json()["hosts"]
    assert found["current"] and [v["name"] for v in found["report"]["vms"]] == [
        "web-01",
        "fw-virtual",
        "old-build",
    ]
    assert "series" not in found["report"]
    with db.engine.connect() as c:
        rows = db.run(c, "SELECT seconds,data FROM esxi_traffic ORDER BY stamp").all()
        assert "web-01" not in db.run(c, "SELECT encrypted FROM esxi_hosts").scalar()
    # The first poll brings five minutes, the next only the two that are new.
    assert [r.seconds for r in rows] == [300, 120]
    fresh = [host.rate("1", "4000", "transmitted", clock.t - 20 * i) for i in range(6)]
    assert json.loads(rows[1].data)["1/4000"][1::2] == [
        round(sum(fresh) / 6),
        max(fresh),
    ]
    past = client.get(
        "/virtual/traffic", params={"device": esxi, "vm": "1", "hours": 1}
    )
    points = past.json()["adapters"]["4000"]
    assert points[-1]["tx_max"] == max(fresh) * 8000
    assert points[-1]["tx"] == round(sum(fresh) / 6) * 8000
    uplinks = client.get(
        "/virtual/traffic", params={"device": esxi, "vm": "host"}
    ).json()
    assert set(uplinks["adapters"]) == {"vmnic0", "vmnic1", "vmnic2"}
    assert (
        client.get("/virtual/traffic", params={"device": "x", "vm": "1"}).status_code
        == 404
    )
    # A failed poll keeps the last report, marked as no longer current.
    clock.t += 120
    poll_with(esxi, {"status": "error", "reason": "Timeout"})
    (found,) = client.get("/virtual").json()["hosts"]
    assert not found["current"] and len(found["report"]["vms"]) == 3
    with db.engine.begin() as c:
        assert virtual.prune(c, clock.t) == 2


def test_lost_uplink_is_an_issue(client, esxi, monkeypatch):
    clock = Clock(monkeypatch, START)
    poll_with(esxi, read(Host()))
    clock.t += 120
    # vmnic1 announces no neighbor, but vSwitch0 depends on it.
    poll_with(esxi, read(Host(down=("vmnic1",))))
    assert ("link_down", "vmnic1") in active(client)[0]
    clock.t += 120
    poll_with(esxi, read(Host()))
    assert ("link_down", "vmnic1") not in active(client)[0]


def test_a_clock_set_back_does_not_hide_traffic():
    rows = {"1/4000": [[t, 5, 9, 0, 0] for t in range(1000, 1300, 20)]}
    assert virtual.condense(rows, 1200)[1:] == (80, 1280)
    assert virtual.condense(rows, 9000)[1:] == (300, 1280)
    assert virtual.condense({}, 9000) == ({}, 0, 9000)


def test_poll_worker_reads_a_host(client, esxi):
    assert asyncio.run(poll.once(drivers.EsxiHost(httpx.MockTransport(Host()))))
    assert client.get("/virtual").json()["hosts"][0]["status"] == "online"


def test_counters_become_rates(client, esxi, monkeypatch):
    """A host that only counts bytes: rates come from two polls (virtual.settle)."""
    clock = Clock(monkeypatch, START)
    monkeypatch.setattr(virtual, "now", lambda: clock.t)
    base = read(Host())

    def report(at, web, uplink):
        result = json.loads(json.dumps(base))
        held = result["_esxi"]
        held.pop("series")
        held["counters"] = {
            "at": at,
            "values": {"1/4000": web, "host/vmnic0": uplink},
        }
        # The same crosses the connector boundary.
        assert remote_results.normalize(result, "esxi", routing_enabled=True) == result
        return result

    def shown():
        (found,) = client.get("/virtual").json()["hosts"]
        assert "counters" not in found["report"] and "rates" not in found["report"]
        nic = found["report"]["vms"][0]["nics"][0]
        return nic["rx_bps"], nic["tx_bps"], nic["rx_drops"]

    poll_with(esxi, report(1000.0, [1000, 5000, 0, 0], [10**12, 0, None, None]))
    assert shown() == (None, None, None)
    clock.t += 100
    poll_with(
        esxi, report(1100.5, [21100, 5000, 3, 0], [10**12 + 10050, 0, None, None])
    )
    assert shown() == (1600, 0, 3)
    ports = client.get("/inventory").json()["devices"][0]["latest"]["ports"]
    assert (ports[0]["rx_bps"], ports[0]["tx_bps"]) == (800, 0)
    # The machine restarted: its counter began again, so nothing is known for a while.
    clock.t += 100
    poll_with(esxi, report(1200.0, [50, 9000, 0, 0], [10**12 + 10050, 0, None, None]))
    assert shown()[:2] == (None, round(4000 / 99.5 * 8))
    # A clock set back gives no rate at all.
    clock.t += 100
    poll_with(esxi, report(900.0, [99, 9100, 0, 0], [10**12, 0, None, None]))
    assert shown() == (None, None, None)
    points = client.get(
        "/virtual/traffic", params={"device": esxi, "vm": "1", "hours": 1}
    ).json()["adapters"]["4000"]
    assert [p["rx"] for p in points] == [1600, None] and points[0]["tx"] == 0
