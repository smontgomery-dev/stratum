"""Issues from polls and syslog, and top talkers. Synthetic samples only."""

import json

import pytest

from test_app import device, login

PORTS = [
    {
        "port": "Gi1/0/1",
        "state": "connected",
        "speed": "1G",
        "vlan": "10",
        "description": None,
    },
    {
        "port": "Te1/1/1",
        "state": "connected",
        "speed": "10G",
        "vlan": "trunk",
        "description": None,
    },
    {
        "port": "Gi1/0/2",
        "state": "connected",
        "speed": "1G",
        "vlan": "10",
        "description": None,
    },
]
NEIGHBORS = [
    {
        "port": "Te1/1/1",
        "remote_name": "core-1",
        "remote_address": None,
        "remote_port": "Te1/1/1",
        "protocol": "LLDP",
        "platform": None,
        "capabilities": ["bridge", "router"],
    }
]


class Clock:
    def __init__(self, monkeypatch, start=1_800_000_000):
        import issues
        import poll
        import talkers

        self.t = start
        for module in (poll, issues, talkers):
            monkeypatch.setattr(module, "now", lambda: self.t)


def sample(states=None, **extra):
    ports = [dict(p) for p in PORTS]
    for p in ports:
        if states and p["port"] in states:
            p["state"] = states[p["port"]]
    return {
        "status": "online",
        "model": "C9300-48P",
        "release": "17.12.1",
        "hostname": "lab",
        "serial": "SIM",
        "ports": ports,
        "neighbors": NEIGHBORS,
        **extra,
    }


def poll_with(uid, result):
    import db
    import poll

    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET due=0,until_at=0 WHERE id=:i", i=uid)
    claimed = poll.claim()
    assert claimed and claimed["id"] == uid
    poll.record(claimed, json.loads(json.dumps(result)))


@pytest.fixture
def switch(client):
    login(client)
    return client.post("/devices", json=dict(device, platform="iosxe")).json()["id"]


def active(client, **params):
    data = client.get("/issues", params=params).json()
    return {
        (i["kind"], i["subject"]): i for i in data["issues"] if i["closed"] is None
    }, data


def test_port_flap_link_down_and_quiet_end(client, switch, monkeypatch):
    clock = Clock(monkeypatch)
    poll_with(switch, sample())
    # A desk port going down is normal. An uplink to another switch is not.
    clock.t += 120
    poll_with(switch, sample({"Gi1/0/1": "notconnect", "Te1/1/1": "notconnect"}))
    found, data = active(client)
    assert set(found) == {("link_down", "Te1/1/1")}
    assert found["link_down", "Te1/1/1"]["severity"] == "critical"
    assert data["summary"]["critical"] == 1
    # Back up: the link issue closes. Two more changes on Gi1/0/1 make four: a flap.
    for state in ("connected", "notconnect", "connected"):
        clock.t += 120
        poll_with(switch, sample({"Gi1/0/1": state}))
    found, _ = active(client)
    assert set(found) == {("port_flap", "Gi1/0/1")}
    assert found["port_flap", "Gi1/0/1"]["changes"] == 4
    uid = found["port_flap", "Gi1/0/1"]["id"]
    changes = client.get(f"/issues/{uid}").json()["changes"]
    assert [c["state"] for c in changes][:4] == ["up", "down", "up", "down"]
    # Administrative shutdown is neither a flap change nor a fault.
    clock.t += 120
    poll_with(switch, sample({"Te1/1/1": "disabled"}))
    assert set(active(client)[0]) == {("port_flap", "Gi1/0/1")}
    # Quiet for the window: the flap ends but stays listed for the day.
    clock.t += 1900
    poll_with(switch, sample({"Te1/1/1": "disabled"}))
    found, data = active(client)
    assert not found
    ended = [i for i in data["issues"] if i["kind"] == "port_flap"]
    assert ended and ended[0]["closed"] is not None


def test_device_down_and_error_disabled(client, switch, monkeypatch):
    clock = Clock(monkeypatch)
    poll_with(switch, sample())
    clock.t += 120
    poll_with(switch, {"status": "error", "reason": "Timeout"})
    found, _ = active(client)
    assert found["device_down", ""]["detail"] == "Timeout"
    clock.t += 120
    poll_with(switch, sample({"Gi1/0/2": "err-disabled"}))
    found, _ = active(client)
    # An error sample has no ports, so the comparison is with the sample before it.
    assert set(found) == {("err_disabled", "Gi1/0/2")}
    clock.t += 120
    poll_with(switch, sample())
    clock.t += 120
    poll_with(switch, sample({"Gi1/0/2": "err-disabled"}))
    assert ("err_disabled", "Gi1/0/2") in active(client)[0]


def test_links_that_changed_during_an_outage(client, switch, monkeypatch):
    clock = Clock(monkeypatch)

    def outage():
        for _ in range(2):
            clock.t += 120
            poll_with(switch, {"status": "error", "reason": "Timeout"})
        clock.t += 120

    poll_with(switch, sample())
    outage()
    poll_with(switch, sample({"Te1/1/1": "notconnect"}))
    assert set(active(client)[0]) == {("link_down", "Te1/1/1")}
    outage()
    poll_with(switch, sample())
    assert not active(client)[0]


def test_an_old_link_issue_of_a_port_that_is_up_ends(client, switch, monkeypatch):
    import db
    import issues

    clock = Clock(monkeypatch)
    poll_with(switch, sample())
    with db.engine.begin() as c:
        for port in ("Te1/1/1", "Gi1/0/9"):
            issues.open_issue(c, switch, "link_down", port, clock.t, "poll")
    # Reported moments ago: this poll may have read the port before that.
    clock.t += 30
    poll_with(switch, sample())
    assert ("link_down", "Te1/1/1") in active(client)[0]
    clock.t += 120
    poll_with(switch, sample())
    # A port the device does not list is not known to be up.
    assert set(active(client)[0]) == {("link_down", "Gi1/0/9")}


@pytest.mark.parametrize(
    "raw,clear",
    [
        ("%PLATFORM-2-PS_OK: Power supply 1 ok (Serial number ABC)", True),
        (
            "%PLATFORM-2-MOD_TEMPOK: Module-1 recovered from minor temperature alarm",
            True,
        ),
        (
            "%PLATFORM_FEP-1-FRU_PS_SIGNAL_OK: Switch 1: signal on power supply 1 is restored",
            True,
        ),
        ("%PLATFORM-2-PS_FAIL: Power supply 1 failed", False),
        ("%PLATFORM-2-PS_NOT_OK: Power supply 1 state unknown", False),
        ("%PLATFORM-2-FAN_FAIL: Fan 1 failed and has not recovered", False),
    ],
)
def test_a_recovery_logged_at_the_severity_of_its_fault(raw, clear):
    import syslog_events

    (event,) = syslog_events.parse(f"<186>{raw}".encode())
    assert event["type"] == "hardware" and event["clear"] is clear


def test_multigigabit_ports_match_their_polled_names():
    import radius_journal
    from syslog_events import port_name

    for long, short in (
        ("TwoGigabitEthernet1/0/1", "Tw1/0/1"),
        ("FiveGigabitEthernet1/0/1", "Fi1/0/1"),
        ("TwentyFiveGigE1/0/1", "Twe1/0/1"),
    ):
        assert port_name(long, [{"port": "Twe1/0/9"}, {"port": short}]) == short
        assert port_name(short, [{"port": long}]) == long
        assert any(
            long.lower().startswith(a) and short.startswith(b)
            for a, b in radius_journal._PORTS
        )


def test_routing_neighbor_down_and_flap(client, switch, monkeypatch):
    clock = Clock(monkeypatch)

    def view(state):
        return {
            "IPv4": [],
            "BGP": [
                {
                    "vrf": "default",
                    "protocol": "BGP",
                    "peer": "192.0.2.2",
                    "state": state,
                    "interface": None,
                    "asn": "65001",
                    "prefixes": 3 if state == "Established" else None,
                }
            ],
        }

    poll_with(switch, sample(_routing=view("Established")))
    clock.t += 120
    poll_with(switch, sample(_routing=view("Idle")))
    found, _ = active(client)
    assert ("neighbor_down", "BGP 192.0.2.2") in found
    for state in ("Established", "Active", "Established"):
        clock.t += 120
        poll_with(switch, sample(_routing=view(state)))
    found, _ = active(client)
    assert set(found) == {("route_flap", "BGP 192.0.2.2")}
    # A table that could not be read is unknown, not a neighbor down.
    clock.t += 120
    poll_with(switch, sample(_routing={"IPv4": [], "BGP": None}))
    assert ("neighbor_down", "BGP 192.0.2.2") not in active(client)[0]


MESSAGES = [
    (
        b"<187>%LINK-3-UPDOWN: Interface GigabitEthernet1/0/1, changed state to down",
        {"type": "port", "port": "GigabitEthernet1/0/1", "state": "down"},
    ),
    (
        b"<189>%ETHPORT-5-IF_DOWN_LINK_FAILURE: Interface Ethernet1/1 is down (Link failure)",
        {"type": "port", "port": "Ethernet1/1", "state": "down"},
    ),
    (
        b"<189>%ETHPORT-5-IF_DOWN_ADMIN_DOWN: Interface Ethernet1/9 is down (Administratively down)",
        {"type": "port", "state": "admin"},
    ),
    (
        b"<186>%ETHPORT-2-IF_DOWN_ERROR_DISABLED: Interface Ethernet1/7 is down (Error disabled. Reason:BPDUGuard)",
        {"type": "port", "state": "err"},
    ),
    (
        b"<188>%PM-4-ERR_DISABLE: link-flap error detected on Gi1/0/5, putting Gi1/0/5 in err-disable state",
        {"type": "port", "port": "Gi1/0/5", "state": "err", "reason": "link-flap"},
    ),
    (
        b"<28>mib2d[1]: SNMP_TRAP_LINK_DOWN: ifIndex 526, ifAdminStatus up(1), ifOperStatus down(2), ifName ge-0/0/0",
        {"type": "port", "port": "ge-0/0/0", "state": "down"},
    ),
    (
        b"<189>OS10 %log-notice:IFM_OSTATE_DN: Interface operational state is down :ethernet1/1/3",
        {"type": "port", "port": "ethernet1/1/3", "state": "down"},
    ),
    (
        b"<189>ports: port 12 is now off-line",
        {"type": "port", "port": "12", "state": "down"},
    ),
    (
        b"<189>%BGP-5-ADJCHANGE: neighbor 192.0.2.2 Down BGP Notification sent",
        {"type": "neighbor", "subject": "BGP 192.0.2.2", "up": False},
    ),
    (
        b"<189>%BGP-5-ADJCHANGE: neighbor 192.0.2.2 vpn vrf blue Up",
        {"type": "neighbor", "subject": "BGP 192.0.2.2 (VRF blue)", "up": True},
    ),
    (
        b"<189>%BGP-5-ADJCHANGE:  bgp-65000 [5017] (default) neighbor 10.1.1.2 Down - sent: holdtimer expired error",
        {"type": "neighbor", "subject": "BGP 10.1.1.2", "up": False},
    ),
    (
        b"<189>%BGP-5-ADJCHANGE: peer 10.0.0.1 (VRF default AS 65001) old state Established event Stop new state Idle",
        {"type": "neighbor", "subject": "BGP 10.0.0.1", "up": False},
    ),
    (
        b"<28>rpd[1]: RPD_BGP_NEIGHBOR_STATE_CHANGED: BGP peer 10.0.0.9 (External AS 65001) changed state from Established to Idle (event RecvNotify)",
        {"type": "neighbor", "subject": "BGP 10.0.0.9", "up": False},
    ),
    (
        b"<189>%OSPF-5-ADJCHG: Process 1, Nbr 2.2.2.2 on GigabitEthernet0/1 from FULL to DOWN, Neighbor Down: Dead timer expired",
        {"type": "neighbor", "subject": "OSPF 2.2.2.2", "up": False},
    ),
    (
        b"<189>%OSPF-5-ADJCHANGE: ospf-1 [5032] Nbr 10.0.0.2 on Ethernet1/1 went FULL",
        {"type": "neighbor", "subject": "OSPF 10.0.0.2", "up": True},
    ),
    (
        b"<188>%SW_MATM-4-MACFLAP_NOTIF: Host 0011.2233.4455 in vlan 10 is flapping between port Gi1/0/2 and port Gi1/0/1",
        {
            "type": "mac_flap",
            "subject": "VLAN 10: Gi1/0/1 and Gi1/0/2",
            "detail": "MAC ••:••:••:33:44:55",
        },
    ),
    (
        b"<186>%PLATFORM-2-PS_FAIL: Power supply 2 failed or shut down (Serial number ABC)",
        {
            "type": "hardware",
            "subject": "Power supply 2",
            "clear": False,
            "severity": "critical",
        },
    ),
    (
        b"<189>%PLATFORM-5-PS_OK: Power supply 2 ok (Serial number ABC)",
        {"type": "hardware", "subject": "Power supply 2", "clear": True},
    ),
    (
        b"<186>%PLATFORM-2-FAN_REMOVED: Fan module 3 (Serial number) removed",
        {"type": "hardware", "subject": "Fan 3", "clear": False},
    ),
    (
        b"<187>%ENVMON-3-TEMP_HIGH: Temperature sensor 4 exceeded the high threshold",
        {"type": "hardware", "subject": "Temperature", "severity": "warning"},
    ),
    (
        b"<26>chassisd[1]: CHASSISD_FRU_OFFLINE_NOTICE: Taking FPC 0 offline: Error",
        {"type": "hardware", "subject": "FPC 0", "clear": False},
    ),
    (b"<190>%SYS-6-LOGGINGHOST_STARTSTOP: Logging to host 10.0.0.1 started", None),
    (b"<189>%SYS-5-CONFIG_I: Configured from console by admin", None),
]


@pytest.mark.parametrize(("message", "expected"), MESSAGES)
def test_syslog_parse(message, expected):
    from syslog_events import parse

    events = parse(message)
    if expected is None:
        assert events == []
        return
    assert len(events) == 1
    assert expected.items() <= events[0].items()
    # Only normalized fields: nothing of the raw message beyond what was asked for.
    assert "Serial" not in json.dumps(events[0], ensure_ascii=False)


def test_syslog_ingest(client, switch, monkeypatch):
    import db
    import syslog_events

    clock = Clock(monkeypatch)
    poll_with(switch, sample())
    directory = syslog_events.Directory()
    t = clock.t + 10
    down = (
        b"<187>%LINK-3-UPDOWN: Interface TenGigabitEthernet1/1/1, changed state to down"
    )
    up = b"<187>%LINK-3-UPDOWN: Interface TenGigabitEthernet1/1/1, changed state to up"
    proto = b"<189>%LINEPROTO-5-UPDOWN: Line protocol on Interface TenGigabitEthernet1/1/1, changed state to up"
    batch = [
        ("192.0.2.20", down, t),
        # Unknown sources are ignored.
        ("192.0.2.99", b"<186>%PLATFORM-2-PS_FAIL: Power supply 1 failed", t),
        ("192.0.2.20", b"<186>%PLATFORM-2-PS_FAIL: Power supply 1 failed", t),
    ]
    assert syslog_events.ingest(batch, directory) == 2
    found, data = active(client)
    # The syslog port name is matched to the polled name (Te1/1/1).
    assert set(found) == {("link_down", "Te1/1/1"), ("hardware", "Power supply 1")}
    assert data["syslog_seen"] == t
    # LINK and LINEPROTO both report "up": one change, not two.
    syslog_events.ingest(
        [("192.0.2.20", up, t + 1), ("192.0.2.20", proto, t + 1)], directory
    )
    syslog_events.ingest(
        [("192.0.2.20", down, t + 2), ("192.0.2.20", up, t + 3)], directory
    )
    found, _ = active(client)
    assert ("port_flap", "Te1/1/1") in found and ("link_down", "Te1/1/1") not in found
    with db.engine.connect() as c:
        rows = (
            db.run(
                c,
                "SELECT state FROM issue_changes WHERE subject='Te1/1/1' ORDER BY stamp",
            )
            .scalars()
            .all()
        )
    assert rows == ["down", "up", "down", "up"]
    # The next poll sees the link up again and records nothing new.
    clock.t += 120
    poll_with(switch, sample())
    with db.engine.connect() as c:
        assert (
            db.run(
                c, "SELECT COUNT(*) FROM issue_changes WHERE subject='Te1/1/1'"
            ).scalar()
            == 4
        )
    syslog_events.ingest(
        [("192.0.2.20", b"<189>%PLATFORM-5-PS_OK: Power supply 1 ok", t + 5)], directory
    )
    assert ("hardware", "Power supply 1") not in active(client)[0]


def test_an_issue_shows_what_the_device_said(client, switch, monkeypatch):
    import db
    import issues

    clock = Clock(monkeypatch)
    poll_with(switch, sample())
    with db.engine.begin() as c:
        issues.neighbor_event(
            c, switch, "BGP 192.0.2.5 (VRF red)", False, clock.t, "syslog"
        )
        for uid, kind, subject, ago, text in (
            ("near", "neighbor_down", "BGP 192.0.2.5", 1, "Down, user bob, hold time"),
            ("peer", "neighbor_down", "BGP 192.0.2.6", 1, "another neighbor"),
            ("kind", "hardware", "BGP 192.0.2.5", 1, "another kind"),
            ("past", "neighbor_down", "BGP 192.0.2.5", 9000, "long before"),
        ):
            db.run(
                c,
                """INSERT INTO syslog_messages(id,tenant,site,device,stamp,source,severity,
                tag,kind,subject,message,transport,via)
                VALUES(:id,'default','sandbox',:d,:t,'192.0.2.20',5,'BGP-5-ADJCHANGE',
                :k,:s,:m,'udp','local')""",
                id=uid,
                d=switch,
                t=clock.t - ago,
                k=kind,
                s=subject,
                m=text,
            )
    found, _ = active(client)
    uid = found["neighbor_down", "BGP 192.0.2.5 (VRF red)"]["id"]
    said = client.get(f"/issues/{uid}").json()["messages"]
    assert [(m["tag"], m["message"]) for m in said] == [
        ("BGP-5-ADJCHANGE", "Down, user bob, hold time")
    ]
    login(client, "viewer")
    said = client.get(f"/issues/{uid}").json()["messages"]
    assert len(said) == 1 and "bob" not in said[0]["message"]


def test_issue_scope(client, switch, monkeypatch):
    clock = Clock(monkeypatch)
    poll_with(switch, sample())
    clock.t += 120
    poll_with(switch, {"status": "error", "reason": "Timeout"})
    assert active(client, site="sandbox")[0]
    assert not active(client, site="elsewhere")[0]
    assert client.get("/issues", params={"hours": 5}).status_code == 422
    login(client, "viewer")
    found, _ = active(client)
    assert ("device_down", "") in found
    assert client.get("/issues/unknown").status_code == 404


LEARNED = [
    {
        "port": "Gi1/0/1",
        "mac": "02:00:00:00:00:01",
        "vlan": 10,
        "ip": "192.0.2.101",
        "name": "desk-1",
    },
    {
        "port": "Gi1/0/2",
        "mac": "02:00:00:00:00:02",
        "vlan": 10,
        "ip": None,
        "name": "phone",
    },
    {
        "port": "Gi1/0/2",
        "mac": "02:00:00:00:00:03",
        "vlan": 10,
        "ip": None,
        "name": "pc",
    },
    {
        "port": "Te1/1/1",
        "mac": "02:00:00:00:00:04",
        "vlan": 10,
        "ip": None,
        "name": None,
    },
]


def rated(rx, tx):
    result = sample(_learned=LEARNED)
    for p in result["ports"]:
        # The phone port carries half the traffic of the desk port.
        share = 2 if p["port"] == "Gi1/0/2" else 1
        p["rx_bps"], p["tx_bps"] = rx // share, tx // share
    return result


def test_wired_top_talkers(client, switch, monkeypatch):
    clock = Clock(monkeypatch)
    poll_with(switch, rated(8_000_000, 80_000_000))
    clock.t += 120
    poll_with(switch, rated(8_000_000, 160_000_000))
    data = client.get("/talkers").json()
    names = [c["name"] for c in data["clients"]]
    # The uplink is never a talker. The phone port is a shared port.
    assert names == ["desk-1", "pc, phone"]
    desk = data["clients"][0]
    assert desk["kind"] == "wired" and desk["port"] == "Gi1/0/1"
    assert desk["mac"] == "02:00:00:00:00:01" and desk["ip"] == "192.0.2.101"
    # 80 then 160 Mbit/s for 120 s each toward the client.
    assert desk["tx"] == (80_000_000 + 160_000_000) * 120 // 8
    assert desk["rx"] == 2 * 8_000_000 * 120 // 8
    assert desk["tx_bps"] == 160_000_000
    assert data["clients"][1]["kind"] == "shared" and data["clients"][1]["clients"] == 2
    assert data["reporting_devices"] == 1
    # The identity is stored encrypted, never as a readable MAC.
    import db

    with db.engine.connect() as c:
        stored = " ".join(
            r[0] + r[1] for r in db.run(c, "SELECT client,identity FROM talker_usage")
        )
    assert "02:00:00:00:00:01" not in stored and "desk-1" not in stored
    login(client, "viewer")
    viewer = client.get("/talkers").json()["clients"][0]
    assert viewer["mac"] == "••:••:••:00:00:01" and viewer["ip"] is None
    # After a day the window is empty.
    clock.t += 90000
    login(client)
    assert client.get("/talkers", params={"hours": 24}).json()["clients"] == []
    assert client.get("/talkers", params={"hours": 3}).status_code == 422


def test_wireless_top_talkers(client, monkeypatch):
    import talkers

    clock = Clock(monkeypatch)
    login(client)
    uid = client.post(
        "/devices",
        json=dict(device, platform="c9800", name="wlc", address="192.0.2.30"),
    ).json()["id"]
    ap = "a" * 24

    def controller(rx, tx):
        return {
            "status": "online",
            "joined_aps": 1,
            "clients": 1,
            "access_points": [
                {"id": ap, "name": "AP-1", "address": None, "joined": True}
            ],
            "_ap_reports": {
                ap: {
                    "clients": [
                        {
                            "mac": "02:00:00:00:00:09",
                            "ssid": "Staff",
                            "slot": 1,
                            "channel": 36,
                            "rssi": -50,
                            "hostname": "laptop",
                            "ip": "192.0.2.150",
                            "mobility": None,
                            "bytes_rx": rx,
                            "bytes_tx": tx,
                        }
                    ],
                    "radios": None,
                    "ssids": ["Staff"],
                }
            },
        }

    poll_with(uid, controller(1_000, 5_000))
    assert client.get("/talkers").json()["clients"] == []
    clock.t += 120
    poll_with(uid, controller(3_000, 905_000))
    laptop = client.get("/talkers").json()["clients"][0]
    assert (laptop["rx"], laptop["tx"], laptop["ap"], laptop["ssid"]) == (
        2_000,
        900_000,
        "AP-1",
        "Staff",
    )
    assert laptop["tx_bps"] == 900_000 * 8 // 120
    # The client list carries the same rate for every counted station.
    listed = client.get("/wireless/clients").json()["clients"][0]
    assert (listed["rx_bps"], listed["tx_bps"]) == (2_000 * 8 // 120, 60_000)
    # A counter that went backwards (reconnect) is a new start, not negative traffic.
    clock.t += 120
    poll_with(uid, controller(10, 10))
    assert client.get("/talkers").json()["clients"][0]["tx"] == 900_000
    assert client.get("/wireless/clients").json()["clients"][0]["tx_bps"] is None
    # An idle client has a rate of zero, which is not the same as no reading.
    clock.t += 120
    poll_with(uid, controller(10, 10))
    assert client.get("/wireless/clients").json()["clients"][0]["tx_bps"] == 0
    assert talkers.number("18446744073709551615") is None


def test_a_roaming_station_listed_twice_is_counted_once(client, switch):
    import db
    import talkers

    who = {"name": "laptop", "mac": "02:00:00:00:00:09"}
    twice = [("02:00:00:00:00:09", 1, 1, who), ("02:00:00:00:00:09", 900, 900, who)]
    with db.engine.begin() as c:
        for stamp, listed in ((1000, twice), (1120, twice[::-1])):
            talkers.store(c, switch, "default", stamp, 120, counters=listed)
        rows = db.run(c, "SELECT rx,tx FROM talker_counters").all()
        assert [tuple(r) for r in rows] == [(900, 900)]
        assert not db.run(c, "SELECT COUNT(*) FROM talker_usage WHERE rx>0").scalar()


def test_wireless_counters_from_restconf():
    import wireless

    assert wireless.counter("123456") == 123456
    assert wireless.counter(42) == 42
    assert wireless.counter("-1") is None and wireless.counter(None) is None
    assert wireless.counter(True) is None


def test_remote_station_counters():
    from remote_results import Station

    base = {
        "mac": "02:00:00:00:00:09",
        "ssid": None,
        "slot": None,
        "channel": None,
        "rssi": None,
        "hostname": None,
        "ip": None,
        "mobility": None,
    }
    assert Station.model_validate(base).bytes_rx is None
    assert Station.model_validate(dict(base, bytes_rx=5, bytes_tx=6)).bytes_tx == 6
    with pytest.raises(ValueError):
        Station.model_validate(dict(base, bytes_rx=-1))


def test_intake_short_port_names(client, switch, monkeypatch):
    """The syslog intake passes short names and no infra flag."""
    import db
    import issues

    clock = Clock(monkeypatch)
    poll_with(switch, sample())
    with db.engine.begin() as c:
        issues.port_event(
            c, switch, "TenGigabitEthernet1/1/1", "down", clock.t, "syslog"
        )
        issues.port_event(c, switch, "Gi1/0/1", "down", clock.t, "syslog")
    found, _ = active(client)
    # The uplink is matched to its polled name and judged infrastructure; the desk port is not.
    assert set(found) == {("link_down", "Te1/1/1")}
