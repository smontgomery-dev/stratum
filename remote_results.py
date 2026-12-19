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


class Check(Identity):
    """A connection test result. UniFi adds the console certificate fingerprint."""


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


class Learned(Record):
    port: str
    mac: str = Field(pattern=r"^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$")
    vlan: int = Field(ge=1, le=4094)
    ip: str | None
    name: str | None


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


class Switch(Identity):
    secure: list[SecureAddress] | None = Field(
        default=None, alias="_secure", max_length=30000
    )
    ports: list[Port] | None = None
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


class Radio(Record):
    slot: int
    band: str | None
    channel: int | None
    utilization: int | None


class Report(Record):
    clients: list[Station] | None
    radios: list[Radio] | None
    ssids: list[str] | None


class WLAN(Record):
    ssid: str = Field(min_length=1, max_length=32)
    profile: str | None
    enabled: bool | None
    site: str | None


class Controller(Identity):
    wlans: list[WLAN] | None = Field(default=None, alias="_wlans", max_length=4096)
    ports: None = None
    joined_aps: int | None = None
    clients: int | None = None
    access_points: list[AccessPoint] | None = None
    reports: dict[APId, Report] = Field(default_factory=dict, alias="_ap_reports")


class UniFiPoE(Record):
    enabled: bool
    state: Literal["up", "down", "limited", "unknown"]
    standard: str | None


class UniFiPort(Record):
    port: str
    state: Literal["up", "down", "unknown"]
    connector: str | None
    speed_mbps: int | None
    max_mbps: int | None
    poe: UniFiPoE | None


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


def normalize(payload, platform, *, routing_enabled=False):
    if not isinstance(payload, dict):
        raise TypeError()
    if platform == "unifi":
        console = UniFiConsole.model_validate(payload)
        if not console.reports.keys() <= {ap.id for ap in console.access_points or []}:
            raise ValueError()
        return console.model_dump(by_alias=True, exclude_unset=True)
    if platform in ("c9800", "aos8"):
        controller = Controller.model_validate(payload)
        if not controller.reports.keys() <= {
            ap.id for ap in controller.access_points or []
        }:
            raise ValueError()
        return controller.model_dump(by_alias=True, exclude_unset=True)
    sample = dict(payload)
    tables = sample.pop("_routing", None)
    result = Switch.model_validate(sample).model_dump(exclude_unset=True, by_alias=True)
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
