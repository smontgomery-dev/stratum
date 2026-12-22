"""Microsoft Hyper-V hosts (Infrastructure › Virtual hosts), 2026-12-22.

``Host`` answers WS-Management the way Windows does: NTLM on the connection, one
Enumerate per WQL query, paging and faults. Its rows follow Microsoft's WMI class
reference. Names, addresses and identifiers are made up.
"""

import asyncio
import base64
import hashlib
import hmac
import json
import re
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

PASSWORD = "Password"
# MS-NLMP 4.2.2.1.2: the NT hash of "Password".
NT_HASH = bytes.fromhex("a4f49c406510bdcab6824ee7c30fd852")
START = 1_800_000_000


def guid(n):
    return f"{n:08X}-0000-4000-8000-{n:012X}"


WEB, DB, LAB, OLD, CHECKPOINT = (guid(n) for n in range(1, 6))
WEB_NIC, DB_NIC, DB_TRUNK, LAB_NIC, OLD_NIC = (guid(n) for n in range(11, 16))
LAN, CLOSED, INSIDE = (guid(n) for n in range(21, 24))
TEAM, NIC_A, NIC_B, NIC_SPARE, HOST_NIC, HIDDEN = (guid(n) for n in range(31, 37))
PORT_OUT, PORT_HOST, PORT_INSIDE = (guid(n) for n in range(41, 44))
SPACE = r"\\HV-01\root\virtualization\v2:"


def switch_path(uid):
    return f'{SPACE}Msvm_VirtualEthernetSwitch.CreationClassName="Msvm_VirtualEthernetSwitch",Name="{uid}"'


def outside_path(uid):
    return (
        f'{SPACE}Msvm_ExternalEthernetPort.CreationClassName="Msvm_ExternalEthernetPort",'
        f'DeviceID="Microsoft:{{{uid}}}",SystemCreationClassName="Msvm_ComputerSystem",SystemName="HV-01"'
    )


HOST_PATH = (
    f'{SPACE}Msvm_ComputerSystem.CreationClassName="Msvm_ComputerSystem",Name="HV-01"'
)


class Raw(str):
    """Markup that goes into the reply as it is."""


def moment(text):
    return Raw(
        f'<cim:Datetime xmlns:cim="http://schemas.dmtf.org/wbem/wscim/1/common">{text}</cim:Datetime>'
    )


def kvp(name, data):
    return (
        '<INSTANCE CLASSNAME="Msvm_KvpExchangeDataItem"><PROPERTY NAME="Caption" PROPAGATED="true" TYPE="string">'
        f'</PROPERTY><PROPERTY NAME="Data" TYPE="string"><VALUE>{escape(data)}</VALUE></PROPERTY>'
        f'<PROPERTY NAME="Name" TYPE="string"><VALUE>{name}</VALUE></PROPERTY></INSTANCE>'
    )


def port(owner, card, resource, state=2, name="Dynamic Ethernet Switch Port"):
    return {
        "InstanceID": f"Microsoft:{owner}\\{card}\\C",
        "ElementName": name,
        "EnabledState": state,
        "HostResource": resource,
    }


def vlan(owner, card, **values):
    return {
        "InstanceID": f"Microsoft:{owner}\\{card}\\C\\952C5004-4465-451C-8CB8-FA9AB382B773",
        "OperationMode": 1,
        "AccessVlanId": 0,
        "NativeVlanId": 0,
        "TrunkVlanIdArray": [],
        "PrimaryVlanId": 0,
        "SecondaryVlanId": 0,
    } | values


def adapter(uid, name, state=1, hardware=True, hidden=False, mac="A0369F000001"):
    return {
        "Name": name,
        "InterfaceGuid": f"{{{uid}}}",
        "PermanentAddress": mac,
        "DriverName": r"\SystemRoot\System32\drivers\i40ea68.sys",
        "Speed": 10**10,
        "MtuSize": 9000,
        "MediaConnectState": state,
        "InterfaceOperationalStatus": 1 if state == 1 else 2,
        "HardwareInterface": hardware,
        "Hidden": hidden,
    }


def machine(uid, name, state, uptime=0):
    return {
        "Name": uid,
        "ElementName": name,
        "EnabledState": state,
        "OnTimeInMilliseconds": uptime,
    }


def card(uid, nic, last):
    return {
        "InstanceID": f"Microsoft:{uid}\\{nic}",
        "ElementName": "Network Adapter",
        "Address": f"00155D0000{last:02X}",
    }


def rows(clock, down):
    """Every class the driver reads, from the point of view of time ``clock``."""
    ticks = (clock + 11644473600) * 10**7

    def nic_counter(name, uid, nic, rx, tx, drops=0):
        return {
            "Name": f"{name}_Network Adapter_{uid.lower()}--{nic.lower()}",
            "BytesReceivedPersec": rx,
            "BytesSentPersec": tx,
            "DroppedPacketsIncomingPersec": drops,
            "DroppedPacketsOutgoingPersec": 0,
            "Timestamp_Sys100NS": ticks,
        }

    passed = clock - START
    return {
        "Win32_ComputerSystem": [
            {
                "Name": "HV-01",
                "Domain": "example.net",
                "PartOfDomain": True,
                "Manufacturer": "Dell Inc.",
                "Model": "PowerEdge R650",
            }
        ],
        "Win32_OperatingSystem": [
            {
                "Caption": "Microsoft Windows Server 2022 Datacenter",
                "Version": "10.0.20348",
                "LastBootUpTime": moment("2026-12-12T10:00:00.5+00:00"),
                "LocalDateTime": moment("2026-12-22T10:00:00.123456Z"),
                "TotalVisibleMemorySize": 256 * 2**20,
                "FreePhysicalMemory": 64 * 2**20,
            }
        ],
        "Win32_BIOS": [{"SerialNumber": "ABC1234"}],
        "Win32_Processor": [
            {
                "Name": "Intel(R) Xeon(R) Gold",
                "NumberOfCores": 16,
                "MaxClockSpeed": 2000,
            }
        ]
        * 2,
        "Msvm_ComputerSystem": [
            machine("HV-01", "HV-01", 2),
            machine(WEB, "web & shop", 2, 3_600_000),
            machine(DB, "db-01", 2, 7_200_000),
            machine(LAB, "lab", 32768),
            machine(OLD, "old-build", 3),
        ],
        "Msvm_VirtualEthernetSwitch": [
            {"Name": LAN, "ElementName": "LAN"},
            {"Name": CLOSED, "ElementName": "Isolated"},
            {"Name": INSIDE, "ElementName": "Host only"},
        ],
        "Msvm_VirtualEthernetSwitchNicTeamingMember": [
            {
                k: Raw(
                    '<a:ReferenceParameters xmlns:a="x"><w:SelectorSet xmlns:w="y"><w:Selector Name="DeviceID">'
                    f"Microsoft:{{{uid}}}</w:Selector></w:SelectorSet></a:ReferenceParameters>"
                )
                for k, uid in (("Antecedent", TEAM), ("Dependent", member))
            }
            for member in (NIC_A, NIC_B)
        ],
        "Msvm_EthernetPortAllocationSettingData": [
            port("Definition", "Default", []),
            port(LAN, PORT_OUT, [outside_path(TEAM)], name="LAN_External"),
            port(LAN, PORT_HOST, [HOST_PATH], name="LAN"),
            port(INSIDE, PORT_INSIDE, [HOST_PATH], name="Host only"),
            port(WEB, WEB_NIC, [switch_path(LAN)]),
            port(CHECKPOINT, WEB_NIC, [switch_path(CLOSED)]),
            port(DB, DB_NIC, [switch_path(LAN)]),
            port(DB, DB_TRUNK, [switch_path(LAN)]),
            port(LAB, LAB_NIC, [switch_path(CLOSED)]),
            port(OLD, OLD_NIC, [], state=3),
        ],
        "Msvm_EthernetSwitchPortVlanSettingData": [
            vlan(WEB, WEB_NIC, AccessVlanId=20),
            vlan(LAN, PORT_HOST, AccessVlanId=10),
            vlan(
                DB,
                DB_TRUNK,
                OperationMode=2,
                NativeVlanId=1,
                TrunkVlanIdArray=[30, 20, 21, 22],
            ),
        ],
        "Msvm_SyntheticEthernetPortSettingData": [
            {"InstanceID": "Microsoft:Definition\\x\\Default", "ElementName": "x"},
            card(WEB, WEB_NIC, 1),
            card(CHECKPOINT, WEB_NIC, 1),
            card(DB, DB_NIC, 2),
            card(DB, DB_TRUNK, 3),
            card(LAB, LAB_NIC, 4),
        ],
        "Msvm_EmulatedEthernetPortSettingData": [card(OLD, OLD_NIC, 5)],
        "Msvm_ProcessorSettingData": [
            {"InstanceID": f"Microsoft:{uid}\\{guid(90)}\\0", "VirtualQuantity": 4}
            for uid in (WEB, DB, LAB, OLD)
        ],
        "Msvm_MemorySettingData": [
            {
                "InstanceID": f"Microsoft:{uid}\\{guid(91)}",
                "VirtualQuantity": 4096,
                "Limit": limit,
                "DynamicMemoryEnabled": dynamic,
            }
            for uid, limit, dynamic in (
                (WEB, 16384, True),
                (DB, 2**20, True),
                (LAB, 2**20, False),
                (OLD, 2**20, False),
            )
        ],
        "Msvm_Memory": [
            {"SystemName": uid, "BlockSize": 2**20, "NumberOfBlocks": size}
            for uid, size in (("HV-01", 262144), (WEB, 6144), (DB, 8192))
        ],
        "Msvm_Processor": [
            {"SystemName": WEB, "LoadPercentage": n} for n in (20, 40, 0, 40)
        ],
        "Msvm_KvpExchangeComponent": [
            {
                "SystemName": WEB,
                "GuestIntrinsicExchangeItems": [
                    kvp("FullyQualifiedDomainName", "web-01.example.net"),
                    kvp("OSName", "Windows Server 2022 <Core>"),
                ],
            },
            {"SystemName": DB, "GuestIntrinsicExchangeItems": []},
        ],
        "Msvm_GuestNetworkAdapterConfiguration": [
            {
                "InstanceID": f"Microsoft:GuestNetwork\\{WEB}\\{WEB_NIC}",
                "IPAddresses": ["fe80::1", "10.20.0.11"],
            }
        ],
        "MSFT_NetAdapter": [
            adapter(NIC_B, "SLOT 4 Port 2", 2 if down else 1, mac="A0369F000002"),
            adapter(NIC_A, "SLOT 4 Port 1"),
            adapter(NIC_SPARE, "Embedded NIC 1", 2, mac="A0369F000003"),
            adapter(HOST_NIC, "vEthernet (LAN)", hardware=False),
            adapter(HIDDEN, "WFP Filter", hidden=True),
        ],
        "Win32_NetworkAdapterConfiguration": [
            {"SettingID": f"{{{HOST_NIC}}}", "IPAddress": ["10.10.0.5", "fe80::2"]}
        ],
        "Win32_PerfRawData_NvspNicStats_HyperVVirtualNetworkAdapter": [
            nic_counter("web & shop", WEB, WEB_NIC, 5000 * passed, 125000 * passed, 3),
            nic_counter("db-01", DB, DB_NIC, 9, 9),
            nic_counter("vmanagement", guid(80), guid(81), 1, 1),
        ],
        "MSFT_NetAdapterStatisticsSettingData": [
            {
                "Name": name,
                "ReceivedBytes": 10**12 + 1000 * passed,
                "SentBytes": 2000 * passed,
                "ReceivedDiscardedPackets": 0,
                "OutboundDiscardedPackets": 0,
            }
            for name in ("SLOT 4 Port 1", "SLOT 4 Port 2", "vEthernet (LAN)")
        ],
    }


class Host:
    """A simulated Hyper-V host for httpx.MockTransport."""

    PAGE = 3

    def __init__(self, clock=START, down=False, user="STRATUM", domain="EXAMPLE"):
        self.clock, self.down = clock, down
        self.account = (user + domain).encode("utf-16-le")
        self.queries: list = []
        self.actions: list = []
        self.refuse: dict = {}
        self.signed_in = False
        self.logins = self.reads = 0
        self.kept: dict = {}
        self.first = b""

    CHALLENGE: ClassVar[bytes] = bytes.fromhex("0123456789abcdef")

    def challenge(self):
        target = "EXAMPLE".encode("utf-16-le")
        info = (
            b"\2\0"
            + len(target).to_bytes(2, "little")
            + target
            + b"\7\0\10\0"
            + bytes(range(8))
            + bytes(4)
        )
        return (
            b"NTLMSSP\0\2\0\0\0"
            + bytes(8)
            + drivers.NtlmAuth.FLAGS.to_bytes(4, "little")
            + self.CHALLENGE
            + bytes(8)
            + 2 * len(info).to_bytes(2, "little")
            + (48).to_bytes(4, "little")
            + info
        )

    def accepts(self, message):
        """Check a sign-in the way MS-NLMP 3.3.2 describes, without the driver's code."""

        def field(at):
            size, start = message[at : at + 2], message[at + 4 : at + 8]
            start = int.from_bytes(start, "little")
            return message[start : start + int.from_bytes(size, "little")]

        def sign(key, data):
            return hmac.new(key, data, hashlib.md5).digest()

        name, domain, answer = field(36), field(28), field(20)
        assert (name.decode("utf-16-le").upper().encode("utf-16-le") + domain) == (
            self.account
        )
        key = sign(NT_HASH, self.account)
        session = sign(key, answer[:16])
        blank = message[:72] + bytes(16) + message[88:]
        return hmac.compare_digest(
            answer[:16], sign(key, self.CHALLENGE + answer[16:])
        ) and message[72:88] == sign(session, self.first + self.challenge() + blank)

    def __call__(self, request):
        assert request.url.port == 5986 and request.url.path == "/wsman"
        assert "basic" not in request.headers.get("authorization", "").lower()
        scheme, _, token = request.headers.get("authorization", "").partition(" ")
        message = base64.b64decode(token)
        if scheme and message[8] == 1:
            assert not request.content  # The query waits until the host signed us in.
            self.first = message
            token = base64.b64encode(self.challenge()).decode()
            return httpx.Response(
                401, headers={"WWW-Authenticate": f"Negotiate {token}"}
            )
        if scheme:
            self.logins += 1
            self.signed_in = self.accepts(message)
        if not self.signed_in:
            return httpx.Response(
                401,
                headers=[
                    ("WWW-Authenticate", "Negotiate"),
                    ("WWW-Authenticate", "Kerberos"),
                ],
            )
        return self.answer(request.content.decode())

    def answer(self, body):
        action = re.search(r"enumeration/(\w+)</a:Action>", body).group(1)
        self.actions.append(action)
        if action == "Enumerate":
            space = re.search(r"/wmi/(.+)/\*</w:ResourceURI>", body).group(1)
            query = re.search(r"WQL\">(.+)</w:Filter>", body).group(1)
            fields, kind = re.match(r"select (\S+) from (\w+)", query).groups()
            self.queries.append((space, kind))
            if kind in self.refuse:
                return self.fault(self.refuse[kind])
            if kind.endswith("LogicalProcessor"):
                # Two processors, one half busy and one idle between two reads.
                self.reads += 1
                ticks = self.reads * 10**7
                found = [
                    {
                        "Name": name,
                        "PercentTotalRunTime": ticks // part if part else 0,
                        "Timestamp_Sys100NS": ticks,
                    }
                    for name, part in (("Hv LP 0", 2), ("Hv LP 1", 0), ("_Total", 1))
                ]
            else:
                found = rows(self.clock, self.down)[kind]
            wanted = fields.split(",")
            items = ["".join(self.items(row, wanted)) for row in found]
        else:
            key = re.search(r"EnumerationContext>uuid:(\d+)</n:", body).group(1)
            items = self.kept.pop(key)
        page, rest = items[: self.PAGE], items[self.PAGE :]
        end = "<w:EndOfSequence/>"
        if rest:
            key = str(len(self.actions))
            self.kept[key] = rest
            end = ""
        context = f"<n:EnumerationContext>{f'uuid:{key}' if rest else ''}</n:EnumerationContext>"
        listed = "".join(f"<w:XmlFragment>{i}</w:XmlFragment>" for i in page)
        return httpx.Response(
            200,
            text='<s:Envelope xmlns:s="s" xmlns:n="n" xmlns:w="w"><s:Header/><s:Body>'
            f"<n:{action}Response>{context}<w:Items>{listed}</w:Items>{end}</n:{action}Response>"
            "</s:Body></s:Envelope>",
        )

    @staticmethod
    def items(row, wanted):
        for name in row if wanted == ["*"] else wanted:
            value = row.get(name)
            if value is None:
                yield f'<{name} xsi:nil="true"/>'
            for one in value if isinstance(value, list) else [value]:
                if one is not None:
                    text = str(one).lower() if isinstance(one, bool) else str(one)
                    yield f"<{name}>{one if isinstance(one, Raw) else escape(text)}</{name}>"

    @staticmethod
    def fault(code):
        return httpx.Response(
            500,
            text='<s:Envelope xmlns:s="s" xmlns:w="w"><s:Body><s:Fault><s:Code><s:Value>s:Sender</s:Value>'
            f"<s:Subcode><s:Value>w:{code}</s:Value></s:Subcode></s:Code><s:Reason><s:Text>private words"
            "</s:Text></s:Reason></s:Fault></s:Body></s:Envelope>",
        )


@pytest.fixture(autouse=True)
def permitted(monkeypatch):
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")


def read(host, password=PASSWORD, user="EXAMPLE\\stratum"):
    driver = drivers.HypervHost(httpx.MockTransport(host))
    return asyncio.run(
        drivers.observe("hyperv", "192.0.2.30", (user, password), True, driver)
    )


def test_reads_switches_machines_and_counters():
    host = Host()
    result = read(host)
    assert result["status"] == "online", result
    assert result["hostname"] == "hv-01.example.net"
    assert (result["model"], result["serial"]) == (
        "Dell Inc. PowerEdge R650",
        "ABC1234",
    )
    assert result["release"] == "Windows Server 2022 Datacenter (10.0.20348)"
    assert result["uptime_seconds"] == 864000
    report = result["_esxi"]
    assert (report["cpu_pct"], report["memory_pct"], report["cores"]) == (25, 75, 32)
    assert report["memory_bytes"] == 256 * 2**30
    lan, isolated, inside = report["switches"]
    # Switch embedded teaming: the team port stands for its two members.
    assert (lan["kind"], lan["uplinks"], lan["mtu"]) == (
        "external",
        ["SLOT 4 Port 1", "SLOT 4 Port 2"],
        9000,
    )
    assert lan["teaming"] and lan["active"] == lan["uplinks"]
    assert (isolated["kind"], inside["kind"]) == ("private", "internal")
    assert {(g["switch"], g["name"], g["vlan"]) for g in report["portgroups"]} == {
        ("LAN", "VLAN 20", 20),
        ("LAN", "VLAN 10", 10),
        ("LAN", "Untagged", 0),
        ("LAN", "Trunk 20-22,30, native 1", None),
        ("Isolated", "Untagged", 0),
    }
    (own,) = report["kernel"]
    assert (own["name"], own["switch"], own["portgroup"], own["ip"]) == (
        "vEthernet (LAN)",
        "LAN",
        "VLAN 10",
        "10.10.0.5",
    )
    web, data, lab, old = report["vms"]
    assert (web["id"], web["name"], web["power"]) == (WEB.lower(), "web & shop", "on")
    assert web["guest"] == "Windows Server 2022 <Core>"
    assert (web["hostname"], web["ip"]) == ("web-01.example.net", "10.20.0.11")
    assert web["tools"] is True and data["tools"] is None
    # A quarter of four processors at 2 GHz, 6 GB assigned of at most 16.
    assert (web["cpu_mhz"], web["cpus"], web["uptime_seconds"]) == (2000, 4, 3600)
    assert (web["memory_used_mb"], web["memory_mb"]) == (6144, 16384)
    assert (data["memory_used_mb"], data["memory_mb"]) == (8192, 8192)
    # The checkpoint's settings do not show up as a second adapter.
    (nic,) = web["nics"]
    assert (nic["key"], nic["mac"], nic["switch"], nic["vlan"], nic["type"]) == (
        WEB_NIC.lower(),
        "00:15:5d:00:00:01",
        "LAN",
        20,
        "Synthetic",
    )
    assert nic["connected"] and nic["ips"] == ["fe80::1", "10.20.0.11"]
    assert [n["portgroup"] for n in data["nics"]] == [
        "Untagged",
        "Trunk 20-22,30, native 1",
    ]
    assert lab["power"] == "suspended" and old["power"] == "off"
    assert old["nics"][0]["switch"] is None and old["nics"][0]["type"] == "Legacy"
    assert [n["name"] for n in report["nics"]] == [
        "Embedded NIC 1",
        "SLOT 4 Port 1",
        "SLOT 4 Port 2",
    ]
    assert report["nics"][1]["driver"] == "i40ea68.sys"
    assert result["ports"][1]["description"] == "Uplink of LAN"
    assert (result["ports"][0]["state"], result["ports"][1]["speed"]) == ("down", "10G")
    assert report["counters"]["at"] == START
    assert set(report["counters"]["values"]) == {
        f"{WEB}/{WEB_NIC}".lower(),
        f"{DB}/{DB_NIC}".lower(),
        "host/SLOT 4 Port 1",
        "host/SLOT 4 Port 2",
    }
    assert host.logins == 1  # Windows keeps the connection signed in.
    # The same crosses the connector boundary.
    crossed = remote_results.normalize(result, "hyperv", routing_enabled=True)
    assert crossed["_esxi"]["vms"] == report["vms"]
    assert crossed["_esxi"]["counters"] == report["counters"]


def test_only_queries_are_sent():
    host = Host()
    read(host)
    assert set(host.actions) == {"Enumerate", "Pull"}
    assert {space for space, _ in host.queries} == {
        "root/cimv2",
        "root/StandardCimv2",
        "root/virtualization/v2",
    }


def test_refusals_are_explained_without_the_hosts_words():
    host = Host()
    wrong = read(host, password="wrong")
    assert wrong["status"] == "error" and "refused the login" in wrong["reason"]
    assert host.logins == 1 and not host.queries  # Never retried: accounts lock.
    for refused in ("Win32_ComputerSystem", "Msvm_ComputerSystem"):
        blind = Host()
        blind.refuse[refused] = "AccessDenied"
        found = read(blind)
        assert (
            found["status"] == "error" and "Hyper-V Administrators" in found["reason"]
        )

    def basic_only(_request):
        return httpx.Response(401, headers={"WWW-Authenticate": 'Basic realm="WSMAN"'})

    assert "Negotiate" in read(basic_only)["reason"]


def test_missing_parts_leave_the_rest():
    host = Host()
    host.refuse = {
        "Win32_PerfRawData_NvspNicStats_HyperVVirtualNetworkAdapter": "AccessDenied",
        "Msvm_KvpExchangeComponent": "InternalError",
        "Msvm_VirtualEthernetSwitchNicTeamingMember": "InternalError",
    }
    result = read(host)
    assert result["status"] == "partial" and result["reason"].endswith("its traffic")
    assert len(result["_esxi"]["vms"]) == 4 and result["_esxi"]["counters"] is None
    assert "private words" not in json.dumps(result)
    assert remote_results.normalize(result, "hyperv", routing_enabled=True)


def test_connection_check():
    def check(password, host=None):
        transport = httpx.MockTransport(host or Host())
        monitor = drivers.ConnectionMonitor("hyperv", transport)
        return asyncio.run(monitor.collect("192.0.2.30", "EXAMPLE\\stratum", password))

    good = check(PASSWORD)
    assert good["status"] == "online" and good["serial"] == "ABC1234"
    assert "refused the login" in check("wrong")["reason"]
    plain = Host()
    plain.refuse["Msvm_ComputerSystem"] = "InternalError"
    assert "Hyper-V role" in check(PASSWORD, plain)["reason"]


def test_sign_in_follows_the_specification():
    # RFC 1320 appendix A.5, and MS-NLMP 4.2.4.1.1 for the NTLMv2 key.
    assert drivers.md4(b"").hex() == "31d6cfe0d16ae931b73c59d7e0c089c0"
    assert drivers.md4(b"message digest").hex() == "d9130a8164549fe818874806e1c7014b"
    assert drivers.md4(b"1234567890" * 8).hex() == "e33b4ddc9c38f2199c3e7b164fcc0536"
    assert drivers.md4("Password".encode("utf-16-le")) == NT_HASH
    key = drivers.NtlmAuth.seal(NT_HASH, "USERDomain".encode("utf-16-le"))
    assert key.hex() == "0c868a403bfd7a93a3001ef22ef02e3f"
    named = drivers.NtlmAuth
    assert (named("a@b.net", "x").domain, named("a@b.net", "x").name) == ("", "a@b.net")
    assert named(".\\local", "x").domain == ""
    for bad in (b"", b"NTLMSSP\0\3" + bytes(60), bytes(80)):
        with pytest.raises(ValueError):
            named("a", "b").answer(b"", bad)


def test_registry():
    assert platforms.is_host("hyperv") and platforms.has("hyperv", platforms.CHECK)
    assert "hyperv" in drivers.PINNABLE and drivers.PORTS["hyperv"] == 5986


@pytest.fixture
def hyperv(client):
    login(client)
    data = dict(
        device, platform="hyperv", username="EXAMPLE\\stratum", password=PASSWORD
    )
    r = client.post("/devices", json=data).json()
    assert "id" in r, r
    return r["id"]


def test_traffic_between_polls(client, hyperv, monkeypatch):
    clock = Clock(monkeypatch, START)
    monkeypatch.setattr(virtual, "now", lambda: clock.t)
    host = Host()
    poll_with(hyperv, read(host))
    (found,) = client.get("/virtual").json()["hosts"]
    assert found["report"]["vms"][0]["nics"][0]["tx_bps"] is None
    clock.t += 120
    host.clock = clock.t
    poll_with(hyperv, read(host))
    (found,) = client.get("/virtual").json()["hosts"]
    assert found["platform"] == "hyperv" and found["current"]
    nic = found["report"]["vms"][0]["nics"][0]
    # 125,000 bytes a second out of the machine is 1 Mbps.
    assert (nic["tx_bps"], nic["rx_bps"]) == (1_000_000, 40_000)
    assert found["report"]["nics"][1]["tx_bps"] == 16_000
    past = client.get(
        "/virtual/traffic", params={"device": hyperv, "vm": WEB.lower(), "hours": 1}
    ).json()
    assert past["adapters"][WEB_NIC.lower()][-1]["tx"] == 1_000_000
    uplinks = client.get(
        "/virtual/traffic", params={"device": hyperv, "vm": "host"}
    ).json()
    assert set(uplinks["adapters"]) == {"SLOT 4 Port 1", "SLOT 4 Port 2"}
    with db.engine.connect() as c:
        held = db.run(c, "SELECT encrypted FROM esxi_hosts").scalar()
        # Quotes and colons are not in the token alphabet, so this cannot match by chance.
        assert '"vms":' not in held and WEB.lower() not in held


def test_lost_uplink_is_an_issue(client, hyperv, monkeypatch):
    clock = Clock(monkeypatch, START)
    poll_with(hyperv, read(Host()))
    clock.t += 120
    poll_with(hyperv, read(Host(down=True)))
    assert ("link_down", "SLOT 4 Port 2") in active(client)[0]


def test_poll_worker_reads_a_host(client, hyperv):
    assert asyncio.run(poll.once(drivers.HypervHost(httpx.MockTransport(Host()))))
    assert client.get("/virtual").json()["hosts"][0]["status"] == "online"
