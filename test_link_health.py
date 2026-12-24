"""Troubleshooting › Cables and optics (link_health.py): what each platform reports about
its cables and transceivers, and when a port counts as failing. Values are invented."""

import asyncio
import json

import httpx
import pytest

import db
import drivers
import history
import link_health
import poll
import remote_results
import test_snmp_switch as snmp
from test_app import login
from test_history import kept, result  # noqa: F401

HOUR, DAY = 3600, 86400
NOW = 1_790_000_000 - 1_790_000_000 % DAY + 15 * HOUR
UPLINK, DESK = "Te1/1/1", "Gi1/0/9"
LIMITS = {"rx_low_alarm": -14.0, "rx_low_warn": -11.0, "rx_high_alarm": 2.0, "tx_low_alarm": -9.0, "temp_high": 75.0}  # fmt: skip


# ------------------------------------------------------------------ what devices say


def read(platform, answers, ports):
    """LinkMonitor against a device that knows only these answers."""

    def answer(request):
        found = answers(request)
        return httpx.Response(404) if found is None else httpx.Response(200, json=found)

    monitor = drivers.LinkMonitor(
        platform, [{"port": p} for p in ports], httpx.MockTransport(answer)
    )
    links = asyncio.run(monitor.collect("192.0.2.10", "u", "p")).get("_links", [])
    # A site connector's report goes through the same contract.
    for row in links:
        remote_results.Link.model_validate(row)
    return {x["port"]: x for x in links}


@pytest.fixture(autouse=True)
def reachable(monkeypatch):
    monkeypatch.setattr(drivers, "permitted", lambda address: True)
    drivers._links_read.clear()


def test_iosxe_counts_crc_apart_and_reads_light():
    def answers(request):
        if "interfaces-oper" in request.url.path:
            return {"Cisco-IOS-XE-interfaces-oper:interfaces": {"interface": [
                {"name": "TenGigabitEthernet1/1/1", "statistics": {"in-crc-errors": 7, "in-errors": 9, "in-errors-64": "12"},
                 "ether-state": {"negotiated-duplex-mode": "full-duplex"}},
                {"name": "Vlan1", "statistics": {"in-crc-errors": 0}},
            ]}}  # fmt: skip
        if "transceiver" in request.url.path:
            return {"Cisco-IOS-XE-transceiver-oper:transceiver-oper-data": {"transceiver": [
                {"name": "TenGigabitEthernet1/1/1", "present": True, "internal-temp": "31.5",
                 "input-power": {"instant": "-6.1"}, "output-power": {"instant": "-2.4"}},
            ]}}  # fmt: skip

    found = read("iosxe", answers, [UPLINK])
    assert list(found) == [UPLINK]
    row = found[UPLINK]
    assert (row["crc"], row["errors"], row["duplex"]) == (7, 12, "full")
    assert row["optic"]["lanes"] == [{"lane": 1, "rx": -6.1, "tx": -2.4}]
    assert row["optic"]["temp"] == 31.5 and row["optic"]["rx_low_warn"] is None


def test_nxos_reads_lanes_and_limits():
    def answers(request):
        command = json.loads(request.content)["ins_api"]["input"]
        row = {"interface": "Ethernet1/49"}
        if command == "show interface":
            row.update(eth_crc="4", eth_inerr="5", eth_duplex="full")
        else:
            lane = {"rx_pwr": "-3.10", "tx_pwr": "-1.00", "temperature": "33.1", "temp_alrm_hi": "75.0",
                    "rx_pwr_alrm_lo": "-14.0", "rx_pwr_warn_lo": "-11.0", "rx_pwr_alrm_hi": "2.0", "tx_pwr_alrm_lo": "-9.0"}  # fmt: skip
            row["TABLE_lane"] = {"ROW_lane": [lane, dict(lane, rx_pwr="- Inf")]}
        return {"ins_api": {"outputs": {"output": {"code": "200", "msg": "Success",
                "body": {"TABLE_interface": {"ROW_interface": row}}}}}}  # fmt: skip

    row = read("nxos", answers, ["Ethernet1/49"])["Ethernet1/49"]
    assert row["crc"] == 4 and row["errors"] == 5
    assert [x["rx"] for x in row["optic"]["lanes"]] == [-3.1, -40.0]
    assert {k: row["optic"][k] for k in LIMITS} == LIMITS


def test_eos_reads_errors_duplex_and_light():
    def answers(request):
        command = json.loads(request.content)["params"]["cmds"][0]
        reply = {
            "show interfaces counters errors": {"interfaceErrorCounters": {"Ethernet1": {
                "fcsErrors": 3, "alignmentErrors": 1, "symbolErrors": 0, "inErrors": 4}}},
            "show interfaces status": {"interfaceStatuses": {"Ethernet1": {"duplex": "duplexHalf"}}},
            "show interfaces transceiver dom thresholds": {"interfaces": {"Ethernet1": {"mediaType": "10GBASE-SR", "parameters": {
                "rxPower": {"channels": {"-": -4.2}, "threshold": {"lowAlarm": -14.0, "lowWarn": -11.0, "highAlarm": 2.0}},
                "txPower": {"channels": {"-": -2.0}, "threshold": {"lowAlarm": -9.0}},
                "temperature": {"channels": {"-": 30.0}, "threshold": {"highAlarm": 75.0}}}}}},
        }[command]  # fmt: skip
        return {"jsonrpc": "2.0", "id": 1, "result": [reply]}

    row = read("eos", answers, ["Ethernet1"])["Ethernet1"]
    assert (row["crc"], row["errors"], row["duplex"]) == (4, 4, "half")
    assert row["optic"]["lanes"] == [{"lane": 1, "rx": -4.2, "tx": -2.0}]
    assert {k: row["optic"][k] for k in LIMITS} == LIMITS


def test_junos_posts_extensive_and_reads_light():
    def data(**values):
        return {k.replace("_", "-"): [{"data": v}] for k, v in values.items()}

    def answers(request):
        if request.method == "POST":
            assert b"<extensive/>" in request.content
            row = {**data(name="xe-0/0/1", link_mode="Full-duplex"),
                   "ethernet-mac-statistics": [data(input_crc_errors="6")],
                   "input-error-list": [data(input_errors="8")]}  # fmt: skip
        else:
            row = {**data(name="xe-0/0/1"), "optics-diagnostics": [data(
                laser_rx_optical_power_dbm="-5.00", laser_output_power_dbm="-2.00",
                laser_rx_power_low_alarm_threshold_dbm="-14.0", laser_rx_power_low_warn_threshold_dbm="-11.0",
                laser_rx_power_high_alarm_threshold_dbm="2.0", laser_tx_power_low_alarm_threshold_dbm="-9.0",
                module_temperature_high_alarm_threshold="75 degrees C")]}  # fmt: skip
        return {"interface-information": [{"physical-interface": [row]}]}

    row = read("junos", answers, ["xe-0/0/1"])["xe-0/0/1"]
    assert (row["crc"], row["errors"], row["duplex"]) == (6, 8, "full")
    assert row["optic"]["lanes"] == [{"lane": 1, "rx": -5.0, "tx": -2.0}]
    assert {k: row["optic"][k] for k in LIMITS} == LIMITS


def test_sonic_and_os10_count_errors():
    counters = {"in-fcs-errors": "2", "in-errors": "3"}
    sonic = {"openconfig-interfaces:interfaces": {"interface": [{"name": "Ethernet0", "state": {"counters": counters}}]}}  # fmt: skip
    row = read("sonic", lambda r: sonic, ["Ethernet0"])["Ethernet0"]
    assert (row["crc"], row["errors"]) == (2, 3)
    os10 = {"ietf-interfaces:interfaces-state": {"interface": [{"name": "ethernet1/1/1", "statistics": {"in-errors": 9}}]}}  # fmt: skip
    row = read("os10", lambda r: os10, ["ethernet1/1/1"])["ethernet1/1/1"]
    assert (row["crc"], row["errors"]) == (None, 9)


def test_a_refused_table_leaves_the_others():
    def answers(request):
        if "transceiver" in request.url.path:
            return {"Cisco-IOS-XE-transceiver-oper:transceiver-oper-data": {"transceiver": [
                {"name": "TenGigabitEthernet1/1/1", "input-power": {"instant": "-6.1"}}]}}  # fmt: skip

    row = read("iosxe", answers, [UPLINK])[UPLINK]
    assert row["crc"] is None and row["optic"]["lanes"][0]["rx"] == -6.1
    assert read("iosxe", lambda r: None, [UPLINK]) == {}


IOS_ERRORS = """
Port        Align-Err     FCS-Err    Xmit-Err     Rcv-Err  UnderSize  OutDiscards
Gi1/0/1             1          20           0          21          0          999
Gi1/0/2             0           0           5           0          0            0

Port      Single-Col  Multi-Col   Late-Col  Excess-Col  Carri-Sen      Runts     Giants
Gi1/0/1            0          0          0           0          0          0          0
"""
IOS_LIGHT = """
ITU Channel not available (Wavelength not available),
Transceiver is internally calibrated.
mA: milliamperes, dBm: decibels (milliwatts), NA or N/A: not applicable.
++ : high alarm, +  : high warning, -  : low warning, -- : low alarm.
A2D readouts (if they differ), are reported in parentheses.
The threshold values are calibrated.

                              High Alarm  High Warn  Low Warn   Low Alarm
           Temperature        Threshold   Threshold  Threshold  Threshold
Port       (Celsius)          (Celsius)   (Celsius)  (Celsius)  (Celsius)
---------  -----------------  ----------  ---------  ---------  ---------
Te1/1/1    30.8                   75.0       70.0        0.0       -5.0

           Optical            High Alarm  High Warn  Low Warn   Low Alarm
           Transmit Power     Threshold   Threshold  Threshold  Threshold
Port       (dBm)              (dBm)       (dBm)      (dBm)      (dBm)
---------  -----------------  ----------  ---------  ---------  ---------
Te1/1/1     -2.1                   1.0       -1.0       -7.0       -9.0

           Optical            High Alarm  High Warn  Low Warn   Low Alarm
           Receive Power      Threshold   Threshold  Threshold  Threshold
Port       (dBm)              (dBm)       (dBm)      (dBm)      (dBm)
---------  -----------------  ----------  ---------  ---------  ---------
Te1/1/1    -12.4  -                2.0       -1.0      -11.0      -14.0
"""


def test_ios_command_output():
    assert drivers.ClassicCatalyst.damaged(IOS_ERRORS) == {"Gi1/0/1": 21, "Gi1/0/2": 0}
    optic = drivers.ClassicCatalyst.optics(IOS_LIGHT)["Te1/1/1"]
    assert optic["lanes"] == [{"lane": 1, "rx": -12.4, "tx": -2.1}]
    assert optic["temp"] == 30.8 and {k: optic[k] for k in LIMITS} == LIMITS
    assert drivers.ClassicCatalyst.optics("% Invalid input") == {}


def test_snmp_switch_reports_errors_and_duplex(monkeypatch):
    data, number = snmp.switch_tree(), snmp.lab.number
    data[snmp.IF + "14.10101"] = number(50, 0x41)
    dot3 = "1.3.6.1.2.1.10.7.2.1."
    data[dot3 + "2.10101"], data[dot3 + "3.10101"] = number(2, 0x41), number(30, 0x41)
    data[dot3 + "19.10101"] = number(2)
    sample, agent = snmp.poll(monkeypatch, data)
    clean = remote_results.normalize(sample, "snmp")
    row = {x["port"]: x for x in clean["_links"]}["Gi1/0/1"]
    assert (row["crc"], row["errors"], row["duplex"]) == (32, 50, "half")
    assert set(agent.seen) <= {0xA0, 0xA5}  # reads only


def test_cables_are_read_every_quarter_of_an_hour(monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(drivers.time, "monotonic", lambda: clock[0])
    assert drivers.links_due("iosxe", "192.0.2.9")
    clock[0] += 60
    assert not drivers.links_due("iosxe", "192.0.2.9")
    assert drivers.links_due("iosxe", "192.0.2.8")
    clock[0] += 840
    assert drivers.links_due("iosxe", "192.0.2.9")


# ------------------------------------------------------------------ when a port is failing


class Lab:
    """One switch whose readings are stored as if polled, on a clock of its own."""

    def __init__(self, client, clock, monkeypatch):
        self.client, self.clock = client, clock
        self.crc = 1000

    def poll(self, *, crc=0, rx=None, speed="1G", desk=None, duplex="full", up=True, step=900, status="online"):  # fmt: skip
        """The switch counts `crc` more damaged frames on the uplink since the last poll."""
        self.clock[0] += step
        self.crc += crc
        found = result(1, 1, status=status)
        found["ports"][0].update(speed=speed, state="connected" if up else "notconnect")
        if desk:
            found["ports"][1].update(speed=desk, state="connected")
        optic = None
        if rx is not None:
            levels = rx if isinstance(rx, list) else [rx]
            optic = {"type": None, "temp": 30.0, **LIMITS, "lanes": [{"lane": i, "rx": v, "tx": -2.0} for i, v in enumerate(levels, 1)]}  # fmt: skip
        links = [{"port": UPLINK, "crc": self.crc, "errors": None, "duplex": duplex, "optic": optic}]  # fmt: skip
        with db.engine.begin() as c:
            poll.store_sample(c, "sw1", self.clock[0], json.dumps(found), status, links)

    def problems(self):
        rows = self.client.get("/links").json()["problems"]
        return {(x["port"], p["kind"]): p for x in rows for p in x["problems"]}

    def issues(self):
        with db.engine.connect() as c:
            return {
                (r.kind, r.subject): (r.severity, r.detail)
                for r in db.run(c, "SELECT * FROM issues WHERE closed IS NULL")
            }


@pytest.fixture
def lab(kept, monkeypatch):  # noqa: F811
    clock = [NOW - 90 * DAY]
    for module in (link_health, poll, history):
        monkeypatch.setattr(module, "now", lambda: clock[0])
    return Lab(kept, clock, monkeypatch)


def test_steady_damaged_frames_open_and_close_an_issue(lab):
    lab.poll()  # the first reading only says where the counter stands
    assert lab.problems() == {}
    for _ in range(5):
        lab.poll(crc=30, step=HOUR)
    p = lab.problems()[UPLINK, "errors"]
    assert p["severity"] == "warning" and p["text"].startswith("150 damaged frames")
    severity, detail = lab.issues()["cable_errors", UPLINK]
    assert severity == "warning" and "150 damaged frames in 24 hours" in detail
    lab.poll(crc=20_000, step=HOUR)
    assert lab.issues()["cable_errors", UPLINK][0] == "critical"
    # Quiet for a day: the issue ends by itself.
    for _ in range(26):
        lab.poll(step=HOUR)
    assert lab.problems() == {} and lab.issues() == {}


def test_one_burst_is_a_cable_being_plugged(lab):
    lab.poll()
    lab.poll(crc=5000)
    for _ in range(4):
        lab.poll(step=HOUR)
    assert lab.problems() == {}


def test_a_cleared_counter_is_not_a_negative_or_huge_count(lab):
    lab.poll()
    lab.crc = 0
    lab.poll(crc=5)
    hist = lab.client.get("/devices/sw1/links", params={"port": UPLINK}).json()
    assert sum(x["errors"] for x in hist["days"]) == 5


def test_errors_say_when_they_are_rising(lab):
    lab.poll()
    for _ in range(9 * 24):
        lab.poll(crc=5, step=HOUR)
    for _ in range(6):
        lab.poll(crc=100, step=HOUR)
    p = lab.problems()[UPLINK, "errors"]
    assert p["rising"] and "up from about 120 a day" in p["text"]


def test_an_uplink_that_falls_back_to_a_lower_speed(lab):
    lab.poll(speed="10G")
    lab.poll(speed="1G")
    assert lab.problems() == {}
    lab.poll(speed="1G", step=HOUR)
    assert "1 Gb/s, it was 10 Gb/s" in lab.problems()[UPLINK, "slow"]["text"]
    assert ("link_slow", UPLINK) in lab.issues()
    lab.poll(speed="10G")
    assert lab.problems() == {} and lab.issues() == {}


def test_a_desk_port_may_be_slow_for_a_night(lab):
    lab.poll(desk="1G")
    for _ in range(4):  # the PC sleeps every night
        for _ in range(12):
            lab.poll(desk="100M", step=HOUR)
        for _ in range(12):
            lab.poll(desk="1G", step=HOUR)
    assert lab.problems() == {}
    for _ in range(4 * 24):
        lab.poll(desk="100M", step=HOUR)
    assert (DESK, "slow") in lab.problems()


def test_half_duplex_and_a_slow_uplink(lab):
    lab.poll(speed="100M", duplex="half")
    assert lab.problems()[UPLINK, "slow"]["text"] == "Half duplex at 100 Mb/s"
    lab.poll(speed="100M")
    lab.poll(speed="100M", step=HOUR)
    assert "Link to core-1 runs at only 100 Mb/s" in lab.problems()[UPLINK, "slow"]["text"]  # fmt: skip


def test_light_under_the_limits(lab):
    lab.poll(rx=-5)
    lab.poll(rx=-12)
    assert lab.problems() == {}  # one odd reading
    lab.poll(rx=-12)
    p = lab.problems()[UPLINK, "optic"]
    assert p["severity"] == "warning" and "under the warning level of -11 dBm" in p["text"]  # fmt: skip
    lab.poll(rx=-15)
    assert lab.issues()["optic_weak", UPLINK][0] == "critical"
    lab.poll(rx=-5)
    assert lab.issues() == {}


def test_unused_lanes_and_ports_without_a_link_are_no_problem(lab):
    for _ in range(3):
        lab.poll(rx=[-5, -40.0])
    assert lab.problems() == {}
    for _ in range(3):
        lab.poll(rx=-13)
    assert lab.problems()
    lab.poll(rx=-13, up=False)
    assert lab.problems() == {} and lab.issues() == {}


def test_too_much_light(lab):
    lab.poll(rx=3)
    assert "over the highest level of 2 dBm" in lab.problems()[UPLINK, "optic"]["text"]


def test_light_that_fades_is_seen_before_the_limit(lab):
    for day in range(40):
        for _ in range(4):
            lab.poll(rx=round(-5 - max(0, day - 15) * 0.15, 2), step=6 * HOUR)
    p = lab.problems()[UPLINK, "optic"]
    assert p["severity"] == "warning" and "Received light fell by" in p["text"]
    # -8.6 dBm on day 39, 0.15 dB a day to -11: about 16 days.
    assert 12 <= p["days"] <= 20 and "warning level in about" in p["text"]


def test_steady_light_with_noise_is_healthy(lab):
    for day in range(40):
        lab.poll(rx=-5 + (day % 3) * 0.2, step=DAY)
    assert lab.problems() == {}


def test_a_failed_poll_changes_nothing(lab):
    for _ in range(3):
        lab.poll(rx=-13)
    before = lab.problems()
    lab.poll(status="error")
    assert lab.problems() == before


def test_polls_without_cable_readings_keep_what_is_known(lab):
    for _ in range(3):
        lab.poll(rx=-13)
    with db.engine.begin() as c:
        poll.store_sample(c, "sw1", lab.clock[0] + 60, json.dumps(result(1, 1)), "online")  # fmt: skip
        poll.store_sample(c, "sw1", lab.clock[0] + 960, json.dumps(result(1, 1)), "online")  # fmt: skip
    assert (UPLINK, "optic") in lab.problems()


def test_a_fault_here_never_costs_the_poll(lab, monkeypatch):
    monkeypatch.setattr(link_health, "record", lambda *_: 1 / 0)
    lab.poll()
    with db.engine.connect() as c:
        assert db.run(c, "SELECT COUNT(*) FROM samples WHERE device='sw1'").scalar() == 1  # fmt: skip


# ------------------------------------------------------------------ the console


def test_page_port_and_mark_as_fixed(lab):
    lab.poll(speed="10G", rx=-5)
    for _ in range(5):
        lab.poll(speed="1G", crc=50, rx=-12, step=HOUR)
    page = lab.client.get("/links").json()
    assert page["counts"] == {"errors": 1, "slow": 1, "optic": 1}
    assert page["coverage"] == {"devices": 1, "errors": 1, "light": 1, "waiting": 0}
    [optic] = page["optics"]
    assert optic["margin"] == -1.0 and optic["device_name"] == "switch-1"
    assert lab.client.get("/links?site=Branch").json()["problems"] == []
    url = "/devices/sw1/links"
    port = lab.client.get(url, params={"port": UPLINK}).json()
    assert sum(x["errors"] for x in port["days"]) == 250
    assert port["hours"][-1]["rx"] == -12 and port["reset"] is None
    assert lab.client.get(url, params={"port": "Gi9/9/9"}).status_code == 404

    login(lab.client, "viewer")
    assert lab.client.post(url + "/fixed", json={"port": UPLINK}).status_code == 403
    login(lab.client)
    assert lab.client.post(url + "/fixed", json={"port": "x"}).status_code == 404
    assert lab.client.post(url + "/fixed", json={"port": UPLINK}).is_success
    assert lab.problems() == {} and lab.issues() == {}
    assert any(a["action"] == "mark cable as fixed" for a in lab.client.get("/audit").json())  # fmt: skip
    # The present speed counts as normal now, and old frames no longer count.
    for _ in range(3):
        lab.poll(speed="1G", rx=-5, step=HOUR)
    assert lab.problems() == {}
    # A repair that did not help shows again.
    for _ in range(4):
        lab.poll(speed="1G", crc=50, rx=-5, step=HOUR)
    assert (UPLINK, "errors") in lab.problems()


def test_old_readings_are_pruned(lab):
    lab.poll(crc=1, rx=-5)
    lab.clock[0] += 3000 * DAY
    history.prune(lab.clock[0])
    with db.engine.connect() as c:
        assert db.run(c, "SELECT COUNT(*) FROM link_history").scalar() == 0
