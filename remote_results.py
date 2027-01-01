"""Only normalized observations cross the connector boundary. Reject unknown keys."""

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field

import routing
from drivers import SSH_KEY, UPTIME_MAX

# "ecdsa-sha2-nistp521 " + 4096 base64 characters + padding, with room to spare.
SSH_KEY_MAX = 4200


class Record(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        strict=True,
        str_max_length=512,
        hide_input_in_errors=True,
        allow_inf_nan=False,
    )


class Identity(Record):
    status: Literal["online", "partial", "error"]
    reason: str | None = None
    model: str | None = None
    hostname: str | None = None
    serial: str | None = None
    release: str | None = None
    # Seconds since the device last started. Older connectors send none.
    uptime_seconds: int | None = Field(default=None, ge=0, le=UPTIME_MAX)
    # The certificate an untrusted HTTPS device presented, to confirm and pin.
    fingerprint: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    # The SSH host key a switch presented when routing reads could not verify it.
    # Its own length limit: an RSA 3072 or 4096 key is longer than the 512
    # characters every other string here is held to (SSH_KEY allows 4096 of base64).
    ssh_key: str | None = Field(
        default=None, pattern=SSH_KEY.pattern, max_length=SSH_KEY_MAX
    )


class Step(Record):
    """One step of a connection test (drivers.SnmpSteps)."""

    step: Literal["reach", "snmp", "signin", "api", "token", "members"]
    state: Literal["ok", "warn", "fail", "skip"]
    detail: str = Field(max_length=500)


class SetupLine(Record):
    """One part of a FortiGate that is set up by Stratum (fortigate_setup.py)."""

    part: Literal[
        *("user", "agent", "access", "syslog", "quarantine", "snmp"),
        *("list", "inbound", "outbound", "local"),  # flare_fortigate.py
        "commit",  # flare_paloalto.py
        *("account", "policy"),  # watchguard_setup.py
        *("plugin", "traffic"),  # firewall_makes.py
        *("tunnel", "routes", "nat", "limit"),  # site_vpn_side.py
        *("vlan", "dhcp", "remote", "block"),  # quarantine_network_side.py
    ]
    state: Literal["ready", "change", "choose", "done", "fail", "skip"]
    detail: str = Field(max_length=500)


class Place(Record):
    """A UniFi site that Stratum Flare can be set up at (flare_unifi.py)."""

    id: str = Field(pattern=r"^[0-9A-Za-z-]{1,64}$")
    name: str = Field(min_length=1, max_length=80)


Named = Annotated[str, Field(max_length=64)]


class VpnLink(Record):
    """An interface of a firewall that can be one end of a tunnel (site_vpn_side.py)."""

    name: Named
    address: str = Field(max_length=15)
    network: str = Field(max_length=18)
    wan: bool
    main: bool
    moves: bool
    group: Named
    router: Named | None = None


class VpnRoute(Record):
    to: str = Field(max_length=18)
    link: Named
    router: Named | None = None


class VpnPlace(Record):
    unit: int | None = Field(default=None, ge=1, le=9999)
    log: Named | None = None
    # RouterOS: how many NAT and filter rules there are (site_vpn_shells.py)
    nat: int | None = Field(default=None, ge=0, le=10**6)
    filter: int | None = Field(default=None, ge=0, le=10**6)


class Vpn(Record):
    links: list[VpnLink] = Field(max_length=300)
    routes: list[VpnRoute] = Field(max_length=300)
    tunnels: list[Named] = Field(max_length=300)
    place: VpnPlace | None
    # Lines of the configuration that say where a tunnel fits. No secrets among them.
    config: list[Annotated[str, Field(max_length=200)]] | None = Field(
        default=None, max_length=300
    )


class QnetLink(Record):
    """An interface of a firewall that may carry the quarantine VLAN, or why not."""

    name: Named
    network: str = Field(max_length=18)
    wan: bool
    fit: str = Field(max_length=300)
    tagged: bool
    vlan: int | None = Field(default=None, ge=1, le=4094)


class QnetWay(Record):
    to: str = Field(max_length=18)
    link: Named


class Qnet(Record):
    """What a firewall has where the quarantine network goes (quarantine_network_side.py)."""

    links: list[QnetLink] = Field(max_length=300)
    routes: list[Annotated[str, Field(max_length=18)]] = Field(max_length=300)
    ways: list[QnetWay] = Field(max_length=300)
    vlans: list[Annotated[int, Field(ge=1, le=4094)]] = Field(max_length=300)
    dns: list[Annotated[str, Field(max_length=15)]] = Field(max_length=2)
    present: bool
    vlan: int | None = Field(default=None, ge=1, le=4094)
    subnet: str | None = Field(default=None, max_length=18)
    link: Named | None = None
    typed: bool


class Check(Identity):
    """A connection test result. UniFi adds the console certificate fingerprint."""

    steps: list[Step] | None = Field(default=None, max_length=8)
    setup: list[SetupLine] | None = Field(default=None, max_length=10)
    job: int | None = Field(default=None, ge=1, lt=2**31)  # a commit under way
    # What firewall_setup.py has to know afterwards, encrypted by the server.
    kept: str | None = Field(default=None, max_length=4000)
    places: list[Place] | None = Field(default=None, max_length=10)
    vpn: Vpn | None = None
    qnet: Qnet | None = None
    left: bool | None = None  # something may still be on the firewall


class SecureAddress(Record):
    port: str
    mac: str = Field(pattern=r"^[0-9a-f][02468ace](?::[0-9a-f]{2}){5}$")
    vlan: int = Field(ge=1, le=4094)
    type: Literal["static", "sticky", "dynamic"]


class Port(Record):
    security_locked: bool = False
    port: str
    state: str
    speed: str | int | None
    vlan: str | int | None
    description: str | None
    rx_bps: int | None = Field(default=None, ge=0, le=10**13)
    tx_bps: int | None = Field(default=None, ge=0, le=10**13)
    # Interface addresses a firewall reports (IP-MIB), "192.0.2.1/24, ...".
    address: str | None = Field(default=None, max_length=200)
    # The SNMP number of the interface, which NetFlow and sFlow records name it by.
    if_index: int | None = Field(default=None, ge=0, lt=2**32)


class PoeUnit(Record):
    """Power over Ethernet of one switch or stack member, in watts."""

    unit: str = Field(min_length=1, max_length=20)
    used: float | int = Field(ge=0, le=100000)
    budget: float | int = Field(gt=0, le=100000)


Level = Annotated[float | int, Field(ge=-60, le=20)]
Heat = Annotated[float | int, Field(ge=-60, le=200)]


class Lane(Record):
    lane: int = Field(ge=1, le=16)
    rx: Level | None
    tx: Level | None


class Optic(Record):
    """Light levels of a transceiver in dBm, and its own limits (drivers.link_optic)."""

    type: str | None = Field(max_length=64)
    temp: Heat | None
    temp_high: Heat | None
    rx_low_alarm: Level | None
    rx_low_warn: Level | None
    rx_high_alarm: Level | None
    tx_low_alarm: Level | None
    lanes: list[Lane] = Field(min_length=1, max_length=16)


class Link(Record):
    """Damaged frames, duplex and light of one port (drivers.link_row)."""

    port: str
    crc: int | None = Field(ge=0, lt=2**64)
    errors: int | None = Field(ge=0, lt=2**64)
    duplex: Literal["full", "half"] | None
    optic: Optic | None


class Learned(Record):
    port: str
    mac: str = Field(pattern=r"^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$")
    vlan: int = Field(ge=1, le=4094)
    ip: str | None
    name: str | None
    # Every address, when the MAC answers for more than one (drivers.arp_addresses).
    ips: list[str] | None = Field(default=None, max_length=32)


class Neighbor(Record):
    port: str
    remote_name: str | None
    remote_address: str | None
    remote_port: str | None
    protocol: Literal["LLDP", "CDP", "LLDP + CDP"] | None = None
    platform: str | None = None
    capabilities: list[
        Literal[
            "telephone",
            "access-point",
            "router",
            "bridge",
            "station",
            "repeater",
            "docsis",
        ]
    ] = Field(default_factory=list, max_length=7)


class Health(Record):
    """What a firewall reports about itself over SNMP."""

    cpu: int | None = Field(ge=0, le=100)
    memory: int | None = Field(ge=0, le=100)
    disk: int | None = Field(ge=0, le=100)
    sessions: int | None = Field(ge=0, le=10**9)
    session_rate: int | None = Field(ge=0, le=10**9)
    tunnels: int | None = Field(ge=0, le=10**6)
    ha: Literal["standalone", "active-active", "active-passive"] | None
    # Firewalls polled with drivers from 2026-12-19 on; older ones send none.
    tunnels_down: int | None = Field(default=None, ge=0, le=10**6)
    remote_users: int | None = Field(default=None, ge=0, le=10**6)
    ha_role: (
        Literal["active", "standby", "passive", "active-primary", "active-secondary"]
        | None
    ) = None


class Tunnel(Record):
    """One VPN tunnel a firewall reports (drivers.SnmpFirewall)."""

    name: str = Field(min_length=1, max_length=64)
    peer: str | None = Field(default=None, max_length=45)
    kind: Literal["ipsec", "interface"]
    status: Literal["up", "down"]
    uptime_seconds: int | None = Field(default=None, ge=0, le=UPTIME_MAX)
    in_bytes: int | None = Field(default=None, ge=0, le=2**64)
    out_bytes: int | None = Field(default=None, ge=0, le=2**64)
    selectors: int | None = Field(default=None, ge=0, le=100000)
    selectors_up: int | None = Field(default=None, ge=0, le=100000)
    description: str | None = Field(default=None, max_length=120)


class VpnClient(Record):
    """Someone connected to a firewall's client VPN (drivers.vpn_client)."""

    username: str | None = Field(max_length=200)
    ip: str | None = Field(max_length=45)
    public_ip: str | None = Field(max_length=45)
    computer: str | None = Field(max_length=80)
    os: str | None = Field(max_length=80)
    client: str | None = Field(max_length=80)
    group: str | None = Field(max_length=80)
    kind: str | None = Field(max_length=40)
    seconds: int | None = Field(ge=0, le=UPTIME_MAX)
    in_bytes: int | None = Field(ge=0, le=2**62)
    out_bytes: int | None = Field(ge=0, le=2**62)


class VpnClients(Record):
    source: Literal["api", "snmp"]
    state: Literal[
        "ok",
        "no_key",
        "untrusted",
        "changed",
        "denied",
        "unreachable",
        "unavailable",
    ]
    complete: bool
    sessions: list[VpnClient] | None = Field(max_length=2000)


FwName = Annotated[str, Field(min_length=1, max_length=140)]
FwNames = Annotated[list[FwName], Field(max_length=1000)]
Vdom = Annotated[str, Field(min_length=1, max_length=64)]
Tally = Annotated[int, Field(ge=0, le=2**62)]


class FirewallRule(Record):
    """One firewall policy with its usage counters (drivers.FortiRules)."""

    vdom: Vdom
    id: int = Field(ge=1, le=2**32)
    uuid: str | None = Field(max_length=40)
    name: str | None = Field(max_length=128)
    comment: str | None = Field(max_length=255)
    enabled: bool
    action: Literal["accept", "deny", "other"]
    schedule: str | None = Field(max_length=128)
    srcintf: FwNames
    dstintf: FwNames
    src: FwNames
    dst: FwNames
    src6: FwNames
    dst6: FwNames
    service: FwNames
    who: FwNames
    isdb_src: FwNames
    isdb_dst: FwNames
    isdb_src6: FwNames
    isdb_dst6: FwNames
    whole: bool
    negated: list[Annotated[str, Field(max_length=10)]] = Field(max_length=9)
    extras: dict[
        Annotated[str, Field(max_length=40)], Annotated[str, Field(max_length=500)]
    ] = Field(max_length=60)
    log: str | None = Field(max_length=20)
    hits: Tally | None
    bytes: Tally | None
    sessions: Tally | None
    first_used: Tally | None
    last_used: Tally | None


class FirewallObject(Record):
    """An address, virtual IP or address group a policy names."""

    vdom: Vdom
    family: Literal[4, 6]
    name: FwName
    kind: Literal["range", "group", "vip", "other"]
    type: str | None = Field(max_length=40)
    first: str | None = Field(max_length=45)
    last: str | None = Field(max_length=45)
    members: FwNames
    # The inside ports a virtual IP forwards to; "other" when they are not one range.
    ports: str | None = Field(pattern=r"^(?:other|(?:tcp|udp|sctp):\d{1,5}-\d{1,5})$")


ServiceSpan = Annotated[
    list[
        Literal["tcp", "udp", "sctp", "icmp", "icmp6", "ip"]
        | Annotated[int, Field(ge=0, le=65535)]
    ],
    Field(min_length=3, max_length=3),
]


class FirewallService(Record):
    vdom: Vdom
    name: FwName
    kind: Literal["ports", "group", "other"]
    members: FwNames
    spans: list[ServiceSpan] = Field(max_length=1000)


class FirewallZone(Record):
    vdom: Vdom
    name: FwName
    members: FwNames
    # Whether its interfaces may talk to each other without a policy.
    open: bool


class FirewallRules(Record):
    state: Literal[
        "ok",
        "no_key",
        "untrusted",
        "changed",
        "denied",
        "unreachable",
        "unavailable",
    ]
    counted: bool
    complete: bool
    rules: list[FirewallRule] | None = Field(max_length=5000)
    objects: list[FirewallObject] = Field(max_length=20000)
    services: list[FirewallService] = Field(max_length=20000)
    wan: list[Annotated[list[Vdom], Field(min_length=2, max_length=2)]] = Field(
        max_length=2000
    )
    policy_mode: list[Vdom] = Field(max_length=500)
    # Older connectors send none.
    zones: list[FirewallZone] | None = Field(default=None, max_length=2000)


class WanLink(Record):
    """One internet link of a firewall (drivers.SnmpFirewall.internet)."""

    name: str = Field(min_length=1, max_length=64)
    status: Literal["up", "down"]
    ip: str | None = Field(default=None, max_length=45)
    gateway: str | None = Field(default=None, max_length=45)
    main: bool = False
    # What the figures come from: a performance SLA, a link monitor, or link state only.
    source: Literal["sla", "monitor", "link"] = "link"
    latency_ms: int | float | None = Field(default=None, ge=0, le=60000)
    jitter_ms: int | float | None = Field(default=None, ge=0, le=60000)
    loss_pct: int | float | None = Field(default=None, ge=0, le=100)
    rx_bps: int | None = Field(default=None, ge=0, le=10**13)
    tx_bps: int | None = Field(default=None, ge=0, le=10**13)
    speed: int | None = Field(default=None, ge=0, le=10**6)


class ApiStatus(Record):
    """How a firewall's optional REST API read went (drivers.FortiOSRouting)."""

    state: Literal["ok", "untrusted", "changed", "denied", "unreachable", "unavailable"]
    fingerprint: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    # The managed FortiSwitches and FortiAPs. Older connectors do not read them.
    devices: (
        Literal["ok", "untrusted", "changed", "denied", "unreachable", "unavailable"]
        | None
    ) = None


class Ups(Record):
    """What a UPS network card reports over SNMP (drivers.SnmpUps)."""

    vendor: Literal["apc", "eaton", "cyberpower", "vertiv", "tripplite", "other"]
    mib: Literal["rfc1628", "powernet"] | None
    maker: str | None = Field(default=None, max_length=40)
    source: (
        Literal["mains", "battery", "bypass", "boost", "trim", "off", "other"] | None
    )
    battery: Literal["normal", "low", "depleted", "fault"] | None
    charge: int | None = Field(ge=0, le=100)
    runtime: int | None = Field(ge=0, le=10**8)
    on_battery: int | None = Field(ge=0, le=10**8)
    battery_temp: int | None = Field(ge=0, le=150)
    battery_volts: float | int | None = Field(ge=0, le=2000)
    replace: bool | None
    in_volts: int | None = Field(ge=0, le=1000)
    in_hz: float | int | None = Field(ge=0, le=1000)
    out_volts: int | None = Field(ge=0, le=1000)
    out_hz: float | int | None = Field(ge=0, le=1000)
    load: int | None = Field(ge=0, le=200)
    watts: int | None = Field(ge=0, le=10**7)
    va: int | None = Field(ge=1, le=10**7)
    rated_watts: int | None = Field(ge=1, le=10**7)
    test: Literal["passed", "warning", "failed", "aborted", "running", "none"] | None
    test_date: str | None = Field(default=None, max_length=20)
    phases: int | None = Field(ge=1, le=64)
    alarms: list[Annotated[str, Field(max_length=60)]] = Field(
        default_factory=list, max_length=24
    )


Mac = Annotated[str, Field(pattern=r"^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$")]
# vmnic0, eno1 or "SLOT 4 Port 1".
Nic = Annotated[str, Field(max_length=80)]
Rate = Annotated[int, Field(ge=0, le=10**14)]


class EsxiNic(Record):
    """A physical adapter of a virtualization host."""

    name: Nic
    mac: Mac | None
    driver: str | None = Field(max_length=32)
    mbps: int | None = Field(ge=0, le=10**7)
    up: bool
    rx_bps: Rate | None
    tx_bps: Rate | None
    rx_drops: Rate | None
    tx_drops: Rate | None


class EsxiPolicy(Record):
    promiscuous: bool | None
    mac_changes: bool | None
    forged: bool | None
    teaming: str | None = Field(max_length=40)
    active: list[Nic] = Field(max_length=32)
    standby: list[Nic] = Field(max_length=32)


class EsxiSwitch(EsxiPolicy):
    name: str = Field(max_length=80)
    kind: Literal[
        # VMware ESXi
        "standard",
        "distributed",
        # Proxmox VE: a Linux bridge, Open vSwitch, a zone of the cluster's SDN
        "bridge",
        "ovs",
        "sdn",
        # Hyper-V
        "external",
        "internal",
        "private",
    ]
    # What the kind does not say, such as "VLAN aware" or the type of an SDN zone.
    detail: str | None = Field(default=None, max_length=80)
    mtu: int | None = Field(ge=0, le=65535)
    ports: int | None = Field(ge=0, le=10**6)
    ports_free: int | None = Field(ge=0, le=10**6)
    uplinks: list[Nic] = Field(max_length=32)


class EsxiGroup(EsxiPolicy):
    name: str = Field(max_length=128)
    switch: str | None = Field(max_length=64)
    # 0 is untagged, 4095 passes every VLAN to the virtual machine.
    vlan: int | None = Field(ge=0, le=4095)


class EsxiKernel(Record):
    name: Nic
    portgroup: str | None = Field(max_length=128)
    switch: str | None = Field(max_length=80)
    ip: str | None = Field(max_length=45)
    mac: Mac | None
    mtu: int | None = Field(ge=0, le=65535)


class EsxiVnic(Record):
    key: str = Field(pattern=r"^[\w.-]{1,64}$")
    label: str = Field(max_length=80)
    type: str | None = Field(max_length=20)
    mac: Mac | None
    portgroup: str | None = Field(max_length=128)
    switch: str | None = Field(max_length=80)
    vlan: int | None = Field(ge=0, le=4095)
    connected: bool
    ips: list[Annotated[str, Field(max_length=45)]] = Field(max_length=8)
    rx_bps: Rate | None
    tx_bps: Rate | None
    rx_drops: Rate | None
    tx_drops: Rate | None


class EsxiMachine(Record):
    id: str = Field(min_length=1, max_length=64)
    name: str = Field(max_length=128)
    power: Literal["on", "off", "suspended", "unknown"]
    guest: str | None = Field(max_length=100)
    hostname: str | None = Field(max_length=128)
    ip: str | None = Field(max_length=45)
    tools: bool | None
    cpus: int | None = Field(ge=0, le=4096)
    memory_mb: int | None = Field(ge=0, le=10**9)
    cpu_mhz: int | None = Field(ge=0, le=10**8)
    memory_used_mb: int | None = Field(ge=0, le=10**9)
    uptime_seconds: int | None = Field(ge=0, le=UPTIME_MAX)
    nics: list[EsxiVnic] = Field(max_length=32)


# Host time, KB/s in and out of the adapter, packets dropped in and out.
Traffic = Annotated[
    list[Annotated[int, Field(ge=0, le=10**11)] | None],
    Field(min_length=5, max_length=5),
]


AdapterKey = Annotated[str, Field(pattern=r"^[\w.-]{1,64}/[^\x00-\x1f\x7f]{1,80}$")]
Count = Annotated[int, Field(ge=0, le=2**64)]


class EsxiCounters(Record):
    """Bytes counted since the adapter appeared, for hosts that keep no statistics.

    Bytes in and out, packets dropped in and out, as the machine sees them. For
    "host/<adapter>" as the physical adapter sees them. ``at`` is in seconds.
    """

    at: float = Field(ge=0, le=10**11)
    values: dict[
        AdapterKey, Annotated[list[Count | None], Field(min_length=4, max_length=4)]
    ] = Field(max_length=12000)


class Esxi(Record):
    """What a virtualization host reports (a driver of a ``host`` platform)."""

    cpu_model: str | None = Field(max_length=100)
    cores: int | None = Field(ge=1, le=4096)
    cpu_pct: int | None = Field(ge=0, le=100)
    memory_pct: int | None = Field(ge=0, le=100)
    memory_bytes: int | None = Field(ge=1, le=2**62)
    maintenance: bool | None
    cluster: str | None = Field(default=None, max_length=64)
    nics: list[EsxiNic] = Field(max_length=64)
    switches: list[EsxiSwitch] = Field(max_length=160)
    portgroups: list[EsxiGroup] = Field(max_length=512)
    kernel: list[EsxiKernel] = Field(max_length=64)
    vms: list[EsxiMachine] | None = Field(max_length=1024)
    # Either the host's own statistics or its counters (virtual.settle).
    series: dict[AdapterKey, Annotated[list[Traffic], Field(max_length=15)]] = Field(
        default_factory=dict, max_length=12000
    )
    counters: EsxiCounters | None = None


class SwitchVlan(Record):
    id: int = Field(ge=1, le=4094)
    name: str = Field(max_length=64)


class UniFiPoE(Record):
    enabled: bool
    state: Literal["up", "down", "limited", "unknown"]
    standard: str | None


class FortiPort(Port):
    native_vlan: int | None = Field(ge=1, le=4094)
    tagged: list[Annotated[int, Field(ge=1, le=4094)]] | None = Field(max_length=64)
    uplink: bool
    aggregate: bool
    rx_bytes: int | None = Field(ge=0, le=10**18)
    tx_bytes: int | None = Field(ge=0, le=10**18)
    poe: UniFiPoE | None


class FortiSwitch(Record):
    """One FortiSwitch behind a FortiGate (drivers.FortiFabric)."""

    serial: str = Field(pattern=r"^[A-Za-z0-9_-]{4,35}$")
    name: str = Field(min_length=1, max_length=64)
    address: str | None = Field(max_length=15)
    online: bool
    model: str | None = Field(max_length=64)
    release: str | None = Field(max_length=64)
    fortilink: str | None = Field(max_length=64)
    ports: list[FortiPort] | None = Field(max_length=256)
    poe: list[PoeUnit] | None = Field(default=None, max_length=32)
    neighbors: list[Neighbor] | None = Field(max_length=2000)
    learned: list[Learned] | None = Field(max_length=30000)
    vlans: list[SwitchVlan] | None = Field(max_length=1000)
    cpu: int | None = Field(ge=0, le=100)
    memory: int | None = Field(ge=0, le=100)


class FlareRules(Record):
    inbound: Literal["", "off", "gone"]
    outbound: Literal["", "off", "gone"]


Rows = 4096
Vni = Annotated[int, Field(ge=1, le=16777214)]
Word = Annotated[str, Field(max_length=32)]


class Vtep(Record):
    up: bool
    bgp: bool
    source: Word
    address: Word
    shared: Word


class VtepPeer(Record):
    address: Word
    up: bool


class VniState(Record):
    vni: Vni
    up: bool
    l3: bool
    vlan: int | None = Field(ge=1, le=4094)
    vrf: Word


class EvpnNeighbor(Record):
    address: str = Field(max_length=45)
    asn: Word
    up: bool
    state: Word
    routes: int | None = Field(ge=0, lt=2**31)


class Fabric(Record):
    """A Nexus in a VXLAN fabric (drivers.FabricMonitor). config is checked on its own,
    by the same models as a read of the Configure page (fabric.settings)."""

    vtep: Vtep | None
    peers: list[VtepPeer] | None = Field(max_length=Rows)
    vnis: list[VniState] | None = Field(max_length=Rows)
    sessions: list[EvpnNeighbor] = Field(max_length=Rows)
    asn: Word
    router_id: Word
    config: dict | None


class Switch(Identity):
    health: Health | None = None
    esxi: Esxi | None = Field(default=None, alias="_esxi")
    ups: Ups | None = None
    api_read: ApiStatus | None = None
    # Validated on its own (FortiDevices): the FortiSwitches and FortiAPs.
    forti: dict | None = Field(default=None, alias="_forti")
    wan: list[WanLink] | None = Field(default=None, max_length=8)
    vpn: list[Tunnel] | None = Field(default=None, alias="_vpn", max_length=500)
    vpn_clients: VpnClients | None = Field(default=None, alias="_vpn_clients")
    # The policies of a FortiGate. Not with every poll, and older connectors send none.
    rules: FirewallRules | None = Field(default=None, alias="_rules")
    # Whether a Palo Alto still has Stratum Flare's two rules. Not with every poll.
    flare_rules: FlareRules | None = Field(default=None, alias="_flare_rules")
    secure: list[SecureAddress] | None = Field(
        default=None, alias="_secure", max_length=30000
    )
    ports: list[Port] | None = None
    poe: list[PoeUnit] | None = Field(default=None, max_length=32)
    # Cables and optics. Not with every poll, and older connectors send none.
    links: list[Link] | None = Field(default=None, alias="_links", max_length=2000)
    # The VXLAN fabric of a Nexus. Not with every poll, and older connectors send none.
    fabric: Fabric | None = Field(default=None, alias="_fabric")
    neighbors: list[Neighbor] | None = None
    learned: list[Learned] | None = Field(
        default=None, alias="_learned", max_length=30000
    )


APId = Annotated[str, Field(pattern=r"^[a-f0-9]{24}$")]


class AccessPoint(Record):
    id: APId | None
    name: str | None
    address: str | None
    joined: bool | None


class Event(Record):
    stamp: int
    ap_name: str
    # Older connectors send neither.
    ms: int | None = Field(default=None, ge=0, le=600_000)
    how: Literal["full", "okc", "cckm", "11r"] | None = None


class Station(Record):
    mac: str = Field(pattern=r"^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$")
    ssid: str | None
    slot: int | None
    channel: int | None
    rssi: int | None
    hostname: str | None
    ip: str | None
    mobility: list[Event] | None
    # Catalyst 9800 byte counters for top talkers. Older connectors send neither.
    bytes_rx: int | None = Field(default=None, ge=0, le=10**18)
    bytes_tx: int | None = Field(default=None, ge=0, le=10**18)
    # How well the link works (wireless.quality). Only what the controller measured.
    snr: int | None = Field(default=None, ge=0, le=127)
    retries_pct: int | None = Field(default=None, ge=0, le=100)
    rate_mbps: int | None = Field(default=None, ge=0, le=100_000)
    streams: int | None = Field(default=None, ge=1, le=16)
    since: int | None = Field(default=None, ge=0, le=2**33)


class Radio(Record):
    slot: int
    band: str | None
    channel: int | None
    utilization: int | None
    # UniFi only. The others report frame counters in the RF insight.
    retries_pct: int | None = Field(default=None, ge=0, le=100)


class Report(Record):
    clients: list[Station] | None
    radios: list[Radio] | None
    ssids: list[str] | None


class WLAN(Record):
    ssid: str = Field(min_length=1, max_length=32)
    profile: str | None
    enabled: bool | None
    site: str | None


Percent = Annotated[int, Field(ge=0, le=100)]
Count = Annotated[int, Field(ge=0, le=10**18)]
Word = Annotated[str, Field(max_length=80)]


class RFAccessPoint(Record):
    id: APId
    name: str | None
    model: str | None
    software: str | None
    booted: int | None
    joined_at: int | None
    reboot: Word | None
    site_tag: str | None
    rf_tag: str | None
    policy_tag: str | None
    country: Word | None
    uplink_mbps: int | None = Field(ge=1, le=400000)
    uplink_errors: Count | None


class Scan(Record):
    channel: int = Field(ge=1, le=233)
    noise: int | None = Field(ge=-127, le=0)
    strongest: int | None = Field(ge=-120, le=0)
    networks: int | None = Field(ge=0, le=30000)
    busy: Percent | None


class RFRadio(Record):
    ap: APId
    slot: int = Field(ge=0, le=254)
    band: Word | None
    channel: int | None
    width: int | None
    up: bool | None
    enabled: bool | None
    power_dbm: int | None
    power_level: int | None
    utilization: Percent | None
    rx_util: Percent | None
    tx_util: Percent | None
    interference: Percent | None
    stations: int | None
    noise: int | None
    changes: int | None
    changed: int | None
    tx_frames: Count | None
    retries: Count | None
    failed: Count | None
    flags: list[Literal["load", "coverage", "interference", "noise"]]
    scan: list[Scan] | None = Field(max_length=64)


class Rogue(Record):
    mac: str = Field(pattern=r"^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$")
    ssid: str | None = Field(max_length=32)
    kind: Word | None
    channel: int | None
    band: Word | None
    rssi: int | None
    snr: int | None
    heard_by: str | None
    first: int | None
    last: int | None
    clients: int | None
    wired: bool | None
    contained: bool | None
    security: Word | None


class WLANUse(Record):
    id: int | None
    profile: str | None
    connected: int | None
    signing_in: int | None
    bytes: Count | None


Counters = dict[Annotated[str, Field(pattern=r"^[a-z0-9_-]{1,40}$")], Count]


class Insight(Record):
    aps: list[RFAccessPoint] | None = Field(max_length=6000)
    radios: list[RFRadio] | None = Field(max_length=24000)
    rogues: list[Rogue] | None = Field(max_length=400)
    rogue_counts: Counters | None = Field(max_length=16)
    counters: Counters | None = Field(max_length=40)
    failures: Counters | None = Field(max_length=60)
    wlans: list[WLANUse] | None = Field(max_length=512)


class Controller(Identity):
    wlans: list[WLAN] | None = Field(default=None, alias="_wlans", max_length=4096)
    rf: Insight | None = Field(default=None, alias="_rf")
    ports: None = None
    joined_aps: int | None = None
    clients: int | None = None
    access_points: list[AccessPoint] | None = None
    reports: dict[APId, Report] = Field(default_factory=dict, alias="_ap_reports")


class FortiDevices(Record):
    switches: list[FortiSwitch] | None = Field(max_length=300)
    wireless: Controller | None


class UniFiPort(Record):
    port: str
    state: Literal["up", "down", "unknown"]
    connector: str | None
    speed_mbps: int | None
    max_mbps: int | None
    poe: UniFiPoE | None
    # From legacy stat/device, where the console allows it. Newer connectors only.
    name: str | None = Field(default=None, max_length=64)
    vlan: int | None = Field(default=None, ge=1, le=4094)
    rx_bps: int | None = Field(default=None, ge=0, le=10**13)
    tx_bps: int | None = Field(default=None, ge=0, le=10**13)
    uplink: bool | None = None


class UniFiRadio(Record):
    band_ghz: int | float | None
    channel: int | None
    width_mhz: int | None
    standard: str | None
    retries_pct: int | float | None


class UniFiDevice(Record):
    id: str | None
    site: str | None = None
    name: str | None
    model: str | None
    address: str | None
    role: Literal["gateway", "switch", "ap", "other"]
    state: Literal["online", "offline", "updating", "other"]
    firmware: str | None
    updatable: bool | None
    uplink: str | None
    uptime: int | float | None
    cpu_pct: int | float | None
    memory_pct: int | float | None
    rx_bps: int | float | None
    tx_bps: int | float | None
    ports: list[UniFiPort] | None = Field(max_length=128)
    radios: list[UniFiRadio] | None = Field(max_length=8)
    clients: int | None
    serial: str | None = Field(default=None, max_length=40)
    neighbors: list[Neighbor] | None = Field(default=None, max_length=128)
    poe: list[PoeUnit] | None = Field(default=None, max_length=32)
    uplink_mbps: int | float | None = Field(default=None, gt=0, le=400000)


class UniFiRange(Record):
    """A DHCP range a UniFi gateway serves."""

    scope: str = Field(min_length=7, max_length=80)
    name: str | None = Field(max_length=64)
    used: int = Field(ge=0, le=2**24)
    size: int = Field(gt=0, le=2**24)


class UniFiWan(Record):
    name: str = Field(max_length=40)
    status: Literal["up", "down", "degraded", "unknown"]
    site: str | None = None
    ip: str | None = None
    isp: str | None = None
    availability_pct: int | float | None = None
    latency_ms: int | float | None = None
    rx_bps: int | float | None = None
    tx_bps: int | float | None = None
    internet: Literal["up", "down", "unknown"] | None = None
    down_mbps: int | float | None = None
    up_mbps: int | float | None = None


class UniFiSite(Record):
    site: str | None
    sites: list[str] = Field(default_factory=list, max_length=10)
    devices: list[UniFiDevice] = Field(max_length=500)
    wired_clients: int | None
    wireless_clients: int | None
    # Newer connectors only.
    version: str | None = Field(default=None, max_length=24)
    wan: list[UniFiWan] | None = Field(default=None, max_length=16)
    legacy: bool | None = None
    classic: Literal["full", "refused", "timeout"] | None = None
    listed: bool | None = None
    dhcp: list[UniFiRange] | None = Field(default=None, max_length=256)


class UniFiWired(Record):
    mac: str = Field(pattern=r"^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$")
    name: str | None
    ip: str | None
    port: str | None = Field(default=None, pattern=r"^Port \d{1,3}$")
    vlan: int | None = Field(default=None, ge=1, le=4094)


class UniFiConsole(Controller):
    unifi: UniFiSite
    wired: dict[str, list[UniFiWired]] | None = Field(
        default=None, alias="_wired", max_length=500
    )


class Route(Record):
    vrf: str
    prefix: str
    next_hop: str | None
    interface: str | None
    protocol: str
    distance: int | None
    metric: int | None


class Peer(Record):
    vrf: str
    protocol: str
    peer: str
    state: str
    interface: str | None
    asn: str | int | None
    prefixes: int | None


def managed(found):
    """What a FortiGate's managed devices report, checked like a poll of each."""
    devices = FortiDevices.model_validate(found)
    wifi = devices.wireless
    if wifi and not wifi.reports.keys() <= {ap.id for ap in wifi.access_points or []}:
        raise ValueError()
    for switch in devices.switches or []:
        names = {p.port for p in switch.ports or []}
        if len(names) != len(switch.ports or []) or any(
            entry.port not in names for entry in switch.learned or []
        ):
            raise ValueError()
    return {
        "switches": None
        if devices.switches is None
        else [s.model_dump() for s in devices.switches],
        "wireless": wifi.model_dump(by_alias=True, exclude_unset=True)
        if wifi
        else None,
    }


def normalize(payload, platform, *, routing_enabled=False):
    if not isinstance(payload, dict):
        raise TypeError()
    # A console that could not be read has a reason and nothing else.
    failed = payload.get("status") == "error" and "unifi" not in payload
    if platform == "unifi" and not failed:
        console = UniFiConsole.model_validate(payload)
        if not console.reports.keys() <= {ap.id for ap in console.access_points or []}:
            raise ValueError()
        return console.model_dump(by_alias=True, exclude_unset=True)
    if platform in ("c9800", "aos8", "unifi"):
        controller = Controller.model_validate(payload)
        if not controller.reports.keys() <= {
            ap.id for ap in controller.access_points or []
        }:
            raise ValueError()
        return controller.model_dump(by_alias=True, exclude_unset=True)
    sample = dict(payload)
    tables = sample.pop("_routing", None)
    result = Switch.model_validate(sample).model_dump(exclude_unset=True, by_alias=True)
    if result.get("_forti") is not None:
        if platform != "fortigate":
            raise ValueError()
        try:
            result["_forti"] = managed(result["_forti"])
        except ValueError:
            # Unusable FortiSwitch data must not cost the firewall its own poll.
            result.pop("_forti")
            if isinstance(result.get("api_read"), dict):
                result["api_read"]["devices"] = "unavailable"
    ports = {p["port"]: p for p in result.get("ports") or []}
    for p in ports.values():
        if p.get("security_locked") and p["state"].lower() not in (
            "err-disabled",
            "err-disable",
        ):
            raise ValueError()
    for entry in result.get("_secure") or []:
        if entry["port"] not in ports or entry["mac"] == "00:00:00:00:00:00":
            raise ValueError()
    if tables:
        if (
            not routing_enabled
            or not isinstance(tables, dict)
            or tables.keys() != routing.profile(platform, result.get("release")).keys()
        ):
            raise ValueError()
        parsed: dict = {}
        for key, rows in tables.items():
            model = Route if key in routing.TABLES else Peer
            if rows is not None and (
                not isinstance(rows, list) or len(rows) > routing.MAX_ROWS
            ):
                raise ValueError()
            parsed[key] = (
                None
                if rows is None
                else [model.model_validate(row).model_dump() for row in rows]
            )
        result["_routing"] = parsed
    return result
