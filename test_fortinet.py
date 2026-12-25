"""FortiSwitches and FortiAPs behind a FortiGate (fortinet.py, drivers.FortiFabric).

A simulated FortiGate answers the FortiOS REST API. Response shapes follow the FortiOS
monitor and configuration APIs, with documentation addresses and invented serials."""

import asyncio
import copy
import json
from urllib.parse import unquote

import httpx
import pytest

import db
import drivers
import poll
import port_config
import remote_results
from conftest import site_exchange
from db import run
from test_app import login
from test_firewall_vendors import Session, fortigate

GATE = "192.0.2.92"
SITE = "Office"
TOKEN = "f3q9h1x7m5n0p8r6t4w2"
SW1, SW2, AP1, AP2 = (
    "S124EF0000000001",
    "S124EF0000000002",
    "FP231F0000000001",
    "FP231F0000000002",
)


def live(name, status="up", **more):
    return {
        "interface": name,
        "status": status,
        "duplex": "full",
        "speed": 1000 if status == "up" else 0,
        "vlan": "vsw.fortilink",
        "poe_capable": True,
        "poe_status": "enabled",
        "port_power": 4.5 if status == "up" else 0,
        "fortilink_port": False,
        **more,
    }


def setting(name, vlan="users", allowed=("quarantine.fortilink",), **more):
    return {
        "port-name": name,
        "vlan": vlan,
        "allowed-vlans-all": "disable",
        "allowed-vlans": [{"vlan-name": v} for v in allowed],
        "untagged-vlans": [{"vlan-name": "quarantine.fortilink"}],
        "access-mode": "static",
        "type": "physical",
        "edge-port": "enable",
        "stp-bpdu-guard": "disabled",
        "speed": "auto",
        "status": "up",
        "poe-status": "enable",
        "poe-capable": 1,
        "description": "",
        "members": [],
        **more,
    }


class Gate:
    """Enough of a FortiGate to discover and configure its FortiSwitches."""

    def __init__(self, vdoms=True, old=False):
        self.vdoms, self.old = vdoms, old
        self.sent: list = []
        self.deny_write = False
        self.ignore = False
        self.status = 200
        self.rx = 1000
        self.interfaces = [
            {"name": "fortilink", "vlanid": 0, "type": "aggregate", "status": "up"},
            *(
                {
                    "name": n,
                    "vlanid": v,
                    "interface": "fortilink",
                    "type": "vlan",
                    "status": "up",
                }
                for n, v in (
                    ("vsw.fortilink", 1),
                    ("users", 10),
                    ("voice", 20),
                    ("cameras", 30),
                    ("quarantine.fortilink", 4093),
                )
            ),
            {
                "name": "isp",
                "vlanid": 35,
                "interface": "wan1",
                "type": "vlan",
                "status": "up",
            },
            {"name": "corp", "vlanid": 0, "type": "vap-switch", "status": "up"},
        ]
        self.config = [
            {
                "switch-id": SW1 if old else "sw-floor1",
                **({} if old else {"sn": SW1}),
                "name": "floor1",
                "fsw-wan1-peer": "fortilink",
                "ports": [
                    setting("port1"),
                    setting(
                        "port2",
                        allowed=("quarantine.fortilink", "voice"),
                        description="AP lobby",
                    ),
                    setting("port3", **{"poe-capable": 0}),
                    setting("port24", "vsw.fortilink", **{"access-mode": "static"}),
                    setting(
                        "servers",
                        type="trunk",
                        members=[{"member-name": "port4"}],
                    ),
                    setting("port4"),
                ],
            }
        ]
        self.switches = [
            {
                "name": "floor1",
                "serial": SW1,
                "switch_id": SW1 if old else "sw-floor1",
                "fgt_peer_intf_name": "fortilink",
                "state": "Authorized",
                "status": "Connected",
                "os_version": "S124EF-v7.4.3-build830,240703 (GA)",
                "connecting_from": "10.255.1.2",
                "ports": [
                    live("port1"),
                    live("port2"),
                    live("port3", "down", poe_capable=False),
                    live("port4"),
                    live(
                        "port24",
                        fortilink_port=True,
                        fgt_peer_port_name="port3",
                        fgt_peer_device_name="FGT",
                    ),
                ],
            },
            {
                "name": "floor2",
                "serial": SW2,
                "switch_id": SW2,
                "fgt_peer_intf_name": "fortilink",
                "state": "Authorized",
                "status": "Idle",
                "os_version": "",
                "connecting_from": "0.0.0.0",
                "ports": [],
            },
            {"name": "new", "serial": "S124EF0000000009", "state": "Discovered"},
        ]
        self.points = [
            {
                "name": "lobby",
                "wtp_id": AP1,
                "serial": AP1,
                "status": "connected",
                "state": "authorized",
                "os_version": "FP231F-v7.4.2-build0634",
                "board_mac": "02:00:00:00:01:01",
                "local_ipv4_addr": "10.10.0.21",
                "ap_profile": "FAP231F-default",
                "radio": [
                    {
                        "radio_id": 1,
                        "mode": "AP",
                        "oper_chan": 6,
                        "channel_utilization_percent": 22,
                        "client_count": 1,
                        "noise_floor": -95,
                        "oper_txpower": 14,
                    }
                ],
            },
            {
                "name": "yard",
                "wtp_id": AP2,
                "serial": AP2,
                "status": "disconnected",
                "state": "authorized",
                "board_mac": "02:00:00:00:01:02",
            },
        ]

    def tables(self):
        return {
            "monitor/switch-controller/managed-switch/status": self.switches,
            "monitor/switch-controller/managed-switch/port-stats": [
                {
                    "serial": SW1,
                    "ports": {"port1": {"rx-bytes": self.rx, "tx-bytes": 2 * self.rx}},
                }
            ],
            "monitor/switch-controller/managed-switch/health-status": [],
            "monitor/switch-controller/detected-device": [
                {
                    "mac": "02:00:00:00:00:aa",
                    "switch_id": self.switches[0]["switch_id"],
                    "port_name": "port1",
                    "vlan_id": 10,
                },
                {
                    "mac": "02:00:00:00:01:01",
                    "switch_id": self.switches[0]["switch_id"],
                    "port_name": "port2",
                    "vlan_id": 10,
                },
            ],
            "monitor/network/arp": [{"ip": "10.10.0.50", "mac": "02:00:00:00:00:aa"}],
            "monitor/user/device/query": [
                {"mac": "02:00:00:00:00:aa", "hostname": "front-desk"}
            ],
            "monitor/wifi/managed_ap": self.points,
            "monitor/wifi/client": [
                {
                    "mac": "02:00:00:00:02:01",
                    "wtp_id": AP1,
                    "wtp_radio": 1,
                    "ssid": "Corp",
                    "channel": 6,
                    "signal": -51,
                    "ip": "10.10.0.77",
                    "hostname": "tablet",
                    "bytes_rx": 5,
                    "bytes_tx": 6,
                }
            ],
            "cmdb/wireless-controller/vap": [{"name": "corp", "ssid": "Corp"}],
            "cmdb/system/interface": self.interfaces,
            "cmdb/switch-controller/managed-switch": self.config,
        }

    def __call__(self, request):
        assert request.headers["authorization"] == "Bearer " + TOKEN
        assert TOKEN not in str(request.url)
        path = unquote(request.url.path).removeprefix("/api/v2/")
        if self.status != 200:
            return httpx.Response(self.status)
        if request.method != "GET":
            body = json.loads(request.content)
            self.sent.append((request.method, path, body))
            assert request.url.params.get("vdom") == "root"
            if self.deny_write:
                return httpx.Response(403, json={"status": "error"})
            if not self.ignore:
                self.write(request.method, path, body)
            return httpx.Response(200, json={"status": "success"})
        if request.url.params.get("vdom") == "*" and not self.vdoms:
            return httpx.Response(403)
        rows = self.tables().get(path)
        if rows is None:
            return httpx.Response(404)
        reply = {"status": "success", "vdom": "root", "results": copy.deepcopy(rows)}
        return httpx.Response(
            200, json=[reply] if request.url.params.get("vdom") == "*" else reply
        )

    def write(self, method, path, body):
        if method == "POST":
            assert path == "cmdb/system/interface"
            self.interfaces.append(dict(body, status="up"))
            return
        head, name = path.rsplit("/ports/", 1)
        assert head.endswith("/" + self.config[0]["switch-id"])
        next(p for p in self.config[0]["ports"] if p["port-name"] == name).update(body)

    def port(self, name):
        return next(p for p in self.config[0]["ports"] if p["port-name"] == name)


def sample(gate):
    """One poll of the FortiGate, as a site connector would deliver it."""
    driver = drivers.SnmpFirewall()
    driver.routing_wanted = False
    driver.api_transport = httpx.MockTransport(gate)
    driver.host = GATE
    driver.rest = (TOKEN, 443, None)
    result = asyncio.run(driver.read(Session(fortigate())))
    return remote_results.normalize(
        json.loads(json.dumps(result)), "fortigate", routing_enabled=False
    )


def enroll(client, site=SITE):
    made = client.post(
        "/devices",
        json={
            "name": "edge-fgt",
            "address": GATE,
            "site": site,
            "platform": "fortigate",
            "username": "stratum",
            "password": "authentication-pw\nprivacy-password\n" + TOKEN,
        },
    )
    assert made.status_code == 201, made.text
    return made.json()["id"]


def record(uid, gate):
    with db.engine.begin() as c:
        run(c, "UPDATE devices SET lease='L' WHERE id=:i", i=uid)
    poll.record({"id": uid, "lease": "L", "platform": "fortigate"}, sample(gate))


def inventory(client):
    return {d["name"]: d for d in client.get("/inventory").json()["devices"]}


@pytest.fixture
def gate(client, monkeypatch):
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    login(client)
    made = Gate()
    made.uid = enroll(client)
    record(made.uid, made)
    return made


@pytest.mark.parametrize("old", [False, True])
@pytest.mark.parametrize("vdoms", [False, True])
def test_a_poll_reads_the_managed_devices(monkeypatch, vdoms, old):
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    clean = sample(Gate(vdoms, old))
    assert clean["api_read"]["devices"] == "ok"
    first, second = clean["_forti"]["switches"]  # The unauthorized one is left out.
    assert (first["serial"], first["model"], first["release"]) == (
        SW1,
        "FortiSwitch 124E-FPOE",
        "7.4.3",
    )
    ports = {p["port"]: p for p in first["ports"]}
    assert ports["port1"]["vlan"] == "10" and ports["port1"]["tagged"] is None
    assert ports["port2"]["vlan"] == "trunk" and ports["port2"]["tagged"] == [20]
    assert ports["port24"]["uplink"] and ports["servers"]["aggregate"]
    assert ports["port1"]["poe"]["state"] == "up" and ports["port3"]["poe"] is None
    assert {v["id"] for v in first["vlans"]} == {1, 10, 20, 30, 4093}  # Not wan1's.
    assert {(n["port"], n["remote_name"]) for n in first["neighbors"]} >= {
        ("port2", "lobby")
    }
    assert not second["online"] and second["ports"] is None
    assert clean["_forti"]["wireless"]["joined_aps"] == 1


def test_a_refused_token_and_odd_data_leave_the_firewall_alone(monkeypatch):
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    gate = Gate()
    gate.status = 403
    clean = sample(gate)
    assert clean["status"] == "online" and clean["api_read"]["devices"] == "denied"
    assert clean.get("_forti") is None
    raw = {"status": "online", "api_read": {"state": "ok", "devices": "ok"}}
    kept = remote_results.normalize(
        dict(raw, _forti={"switches": [{"serial": "x"}]}), "fortigate"
    )
    assert "_forti" not in kept and kept["api_read"]["devices"] == "unavailable"
    with pytest.raises(ValueError):
        remote_results.normalize(
            {"status": "online", "_forti": {"switches": None, "wireless": None}}, "nxos"
        )


def test_children_follow_the_fortigate(client, gate):
    found = inventory(client)
    assert set(found) == {"edge-fgt", "edge-fgt-wireless", "floor1", "floor2"}
    switch, wifi = found["floor1"], found["edge-fgt-wireless"]
    assert switch["platform"] == "fortiswitch" and switch["parent"] == gate.uid
    assert switch["address"] == "10.255.1.2" and switch["site"] == SITE
    assert switch["latest"]["status"] == "online"
    assert "rx_bytes" in switch["latest"]["ports"][0]
    assert found["floor2"]["latest"]["status"] == "error"
    assert found["edge-fgt"]["latest"]["fortinet"] == {
        "switches": 2,
        "switches_online": 1,
        "aps": 2,
        "aps_online": 1,
        "wireless_clients": 1,
    }
    wired = client.get("/wired").json()[switch["id"]]["entries"]
    assert ("port1", "front-desk", "10.10.0.50") in {
        (e["port"], e["name"], e["ip"]) for e in wired
    }
    assert wifi["platform"] == "fortiap" and wifi["latest"]["clients"] == 1
    points = {a["name"]: a for a in wifi["latest"]["access_points"]}
    assert points["lobby"]["joined"] and not points["yard"]["joined"]
    detail = client.get(f"/devices/{wifi['id']}/access-points/{points['lobby']['id']}")
    assert detail.json()["clients"][0]["hostname"] == "tablet"
    # Children are never polled, refreshed or moved on their own.
    with db.engine.connect() as c:
        due = run(c, "SELECT MIN(due) FROM devices WHERE parent=:p", p=gate.uid)
        assert due.scalar() == 2**62
    assert client.post(f"/devices/{switch['id']}/refresh").status_code == 409
    # The next poll gives traffic rates and keeps the same devices.
    with db.engine.begin() as c:
        latest = dict(switch["latest"], stamp=switch["latest"]["stamp"] - 100)
        run(
            c,
            "UPDATE devices SET latest=:l WHERE id=:i",
            l=json.dumps(latest),
            i=switch["id"],
        )
    gate.rx += 100_000
    gate.switches.pop(1)
    record(gate.uid, gate)
    after = inventory(client)
    assert after["floor1"]["id"] == switch["id"]
    port = next(p for p in after["floor1"]["latest"]["ports"] if p["port"] == "port1")
    assert 7000 <= port["rx_bps"] <= 8000 and port["tx_bps"] > port["rx_bps"]
    assert "No longer managed" in after["floor2"]["latest"]["reason"]
    # A failed read keeps what was known.
    gate.status = 403
    record(gate.uid, gate)
    assert inventory(client)["floor1"]["latest"]["status"] == "online"
    # The FortiGate takes its children with it.
    gone = client.post(f"/devices/{gate.uid}/offboard", json={"confirm": "edge-fgt"})
    assert gone.status_code == 200, gone.text
    assert not inventory(client)


def test_names_and_addresses_in_use_stay_apart(client, monkeypatch):
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    login(client)
    uid = enroll(client)
    gate = Gate()
    gate.switches[1].update(
        name="floor1", status="Connected", connecting_from="10.255.1.2"
    )
    record(uid, gate)
    children = [
        d
        for d in client.get("/inventory").json()["devices"]
        if d["platform"] == "fortiswitch"
    ]
    assert {d["name"] for d in children} == {"floor1", "floor1-000002"}
    assert {d["address"] for d in children} == {"10.255.1.2", f"10.255.1.2/{SW2}"}
    before = {d["id"]: d["address"] for d in children}
    record(uid, gate)
    assert before == {
        d["id"]: d["address"]
        for d in client.get("/inventory").json()["devices"]
        if d["platform"] == "fortiswitch"
    }


def job(gate, port, kind="read", **extra):
    return asyncio.run(
        drivers.port_job(
            "fortiswitch",
            GATE,
            ("stratum", "authentication-pw\nprivacy-password\n" + TOKEN),
            {"kind": kind, "port": port, "member": SW1, **extra},
            httpx.MockTransport(gate),
        )
    )


@pytest.mark.parametrize("old", [False, True])
def test_the_driver_changes_one_port(monkeypatch, old):
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    monkeypatch.setattr(drivers, "PORT_RETRY", (0,))
    gate = Gate(old=old)
    before = job(gate, "port1")["config"]
    assert (before["mode"], before["access_vlan"], before["poe"]) == (
        "access",
        10,
        "auto",
    )
    after = dict(
        before, mode="trunk", native_vlan=10, allowed_vlans="20,30", description="AP"
    )
    done = job(gate, "port1", "apply", before=before, after=after)
    assert done["code"] == "applied", done
    assert done["config"]["allowed_vlans"] == "20,30"
    method, _, body = gate.sent[-1]
    assert method == "PUT" and body["vlan"] == "users"
    # The quarantine VLAN FortiOS keeps on the port stays there.
    assert [v["vlan-name"] for v in body["allowed-vlans"]] == [
        "quarantine.fortilink",
        "voice",
        "cameras",
    ]
    assert set(body) == {"description", "vlan", "allowed-vlans", "allowed-vlans-all"}
    # The same review again: the port changed since.
    again = job(gate, "port1", "apply", before=before, after=after)
    assert again["code"] == "changed" and len(gate.sent) == 1
    # Back to access, PoE and speed.
    now_ = done["config"]
    back = dict(now_, mode="access", access_vlan=30, poe="off", speed="100")
    done = job(gate, "port1", "apply", before=now_, after=back)
    assert done["code"] == "applied", done
    assert gate.port("port1")["speed"] == "100full"
    assert gate.port("port1")["poe-status"] == "disable"
    # A VLAN the FortiGate lacks: nothing is sent.
    count = len(gate.sent)
    lost = dict(done["config"], access_vlan=77)
    missing = job(gate, "port1", "apply", before=done["config"], after=lost)
    assert missing["code"] == "vlan_missing" and len(gate.sent) == count


def test_the_driver_names_a_refusal(monkeypatch):
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    monkeypatch.setattr(drivers, "PORT_RETRY", (0,))
    gate = Gate()
    before = job(gate, "port1")["config"]
    after = dict(before, description="Printer")
    gate.deny_write = True
    assert job(gate, "port1", "apply", before=before, after=after)["code"] == "refused"
    gate.deny_write, gate.ignore = False, True
    assert job(gate, "port1", "apply", before=before, after=after)["code"] == "rejected"
    assert job(gate, "port99")["code"] == "unreadable"
    assert job(gate, "port4")["config"]["channel"] == "servers"
    assert job(gate, "port24")["config"]["mode"] == "other"
    assert job(gate, "port3")["config"]["poe"] is None
    gate.status = 401
    assert job(gate, "port1")["code"] == "refused"


def work(gate):
    """What the port worker does: run the next queued job against the FortiGate."""
    return asyncio.run(poll.port_once(httpx.MockTransport(gate)))


def test_configure_a_port_from_the_console(client, gate, monkeypatch):
    monkeypatch.setattr(drivers, "PORT_RETRY", (0,))
    uid = inventory(client)["floor1"]["id"]
    url = f"/devices/{uid}/port-config"
    view = client.get(url, params={"port": "port1"}).json()
    assert view["supported"] and not view["blocked"]
    assert {10, 20, 30} <= set(view["vlans"])
    assert client.post(url + "/read", json={"port": "port1"}).status_code == 200
    assert work(gate)
    view = client.get(url, params={"port": "port1"}).json()
    assert view["job"]["code"] == "read", view["job"]
    assert "poe" in view["editable"] and "storm" not in view["features"]
    request = {
        "port": "port1",
        "revision": view["job"]["id"],
        "settings": {"access_vlan": 30, "description": "Camera 4"},
    }
    plan = client.post(url, json=request).json()["plan"]
    assert {c["field"] for c in plan["changes"]} == {"access_vlan", "description"}
    assert not gate.sent
    sent = client.post(url, json=dict(request, approve=plan["digest"]))
    assert sent.status_code == 200, sent.text
    assert work(gate) and not work(gate)
    view = client.get(url, params={"port": "port1"}).json()
    assert view["job"]["code"] == "applied"
    assert gate.port("port1")["vlan"] == "cameras"
    with db.engine.connect() as c:
        rows = dict(run(c, "SELECT id,due FROM devices").all())
    # The FortiGate is polled again at once; its FortiSwitch never on its own.
    assert rows[gate.uid] == 0 and rows[uid] == 2**62
    port = inventory(client)["floor1"]["latest"]["ports"][0]
    assert port["description"] == "Camera 4" and port["vlan"] == "30"

    def read(port):
        client.post(url + "/read", json={"port": port})
        assert work(gate)
        return client.get(url, params={"port": port}).json()

    # A port without PoE does not offer it, and a trunk needs a VLAN.
    view = read("port3")
    assert "poe" not in view["features"] and "poe" not in view["editable"]
    bad = {"mode": "trunk", "allowed_vlans": "none"}
    body = {"port": "port3", "revision": view["job"]["id"], "settings": bad}
    assert client.post(url, json=body).status_code == 422
    warn = client.post(
        url, json=dict(body, settings={"access_vlan": 77}, port="port3")
    ).json()["plan"]
    assert any("Create it first" in w for w in warn["warnings"])
    # The uplink to the FortiGate keeps its VLANs.
    assert "mode" not in read("port24")["editable"]
    assert read("port4")["editable"] == ["description", "enabled"]


def test_create_a_vlan(client, gate):
    uid = inventory(client)["floor1"]["id"]
    url = f"/devices/{uid}/switch-vlans"
    assert {v["id"] for v in client.get(url).json()["vlans"]} >= {10, 20, 30}
    for bad in (
        {"id": 10, "name": "again"},
        {"id": 41, "name": "Users"},
    ):
        assert client.post(url, json=bad).status_code == 409
    for bad in ({"id": 41, "name": 'a"b'}, {"id": 4095, "name": "x"}, {"id": 41}):
        assert client.post(url, json=bad).status_code == 422
    assert (
        client.post(
            url, json={"id": 40, "name": "guest", "description": "Visitors"}
        ).status_code
        == 200
    )
    assert work(gate)
    view = client.get(url).json()
    assert view["job"]["code"] == "applied", view["job"]
    assert "created on the FortiGate" in view["job"]["message"]
    assert {"id": 40, "name": "guest"} in view["vlans"]
    assert gate.sent == [
        (
            "POST",
            "cmdb/system/interface",
            {
                "name": "guest",
                "vdom": "root",
                "type": "vlan",
                "interface": "fortilink",
                "vlanid": 40,
                "description": "Visitors",
            },
        )
    ]
    # In use on the FortiGate by something Stratum does not list.
    client.post(url, json={"id": 41, "name": "isp"})
    assert work(gate)
    assert client.get(url).json()["job"]["code"] == "vlan_name"
    gate.deny_write = True
    client.post(url, json={"id": 42, "name": "lab"})
    assert work(gate)
    job_ = client.get(url).json()["job"]
    assert job_["code"] == "refused" and "Network" in job_["message"]
    # Only where Stratum can do it.
    assert client.get(f"/devices/{gate.uid}/switch-vlans").status_code == 409
    client.post("/settings/device-writes", json={"enabled": False, "name": "ports"})
    assert client.get(url).json()["blocked"]
    assert client.post(url, json={"id": 43, "name": "z"}).status_code == 409


def test_a_site_connector_gets_the_fortigates_login(client, monkeypatch):
    import connectors
    from test_connectors import EMPTY, prepare
    from test_connectors import SITE as REMOTE

    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    pairing = prepare(client)
    identity = connectors.authenticate("cert1", pairing["code"])
    gate, uid = Gate(), enroll(client, REMOTE)
    record(uid, gate)
    switch = inventory(client)["floor1"]
    assert switch["site"] == REMOTE
    url = f"/devices/{switch['id']}/port-config"
    client.post(url + "/read", json={"port": "port1"})
    # The central worker leaves this site to its connector.
    assert not work(gate)
    job_ = site_exchange(identity, dict(EMPTY, port=None))["port"]
    assert job_["address"] == GATE and job_["platform"] == "fortiswitch"
    assert job_["port"]["member"] == SW1 and TOKEN in job_["password"]
    result = asyncio.run(
        drivers.port_run(
            job_["platform"],
            job_["address"],
            (job_["username"], job_["password"]),
            job_["port"],
            httpx.MockTransport(gate),
        )
    )
    site_exchange(identity, dict(EMPTY, port={"id": job_["id"], "result": result}))
    view = client.get(url, params={"port": "port1"}).json()
    assert view["job"]["code"] == "read" and view["job"]["config"]["access_vlan"] == 10


def test_the_fortiswitch_is_not_a_management_target():
    import tenancy

    assert "fortiswitch" in tenancy.NOT_CLOUD and "fortiap" in tenancy.NOT_CLOUD
    assert port_config.support("fortiswitch") == (True, "")


# ------------------------------------------------------ SNMP silent, REST answering


class RestGate(Gate):
    """A FortiGate whose monitor API also describes itself. Shapes follow the captures
    of monitor/system/status, interface, resource/usage and web-ui/state (6.2, 7.0)."""

    def __init__(self, *args):
        super().__init__(*args)
        self.asked: list = []
        self.closed: set = set()

    def __call__(self, request):
        path = unquote(request.url.path).removeprefix("/api/v2/")
        self.asked.append(path)
        if path in self.closed:
            return httpx.Response(403)
        usage = {k: [{"current": v}] for k, v in
                 {"cpu": 7, "mem": 41, "disk": 3, "session": 1234, "setuprate": 15}.items()}  # fmt: skip
        self.rx += 250_000
        found = {
            "monitor/system/status": {
                "model_name": "FortiGate",
                "model_number": "60F",
                "hostname": "edge-fw",
            },
            "monitor/web-ui/state": {
                "snapshot_utc_time": 1_700_086_400_000,
                "utc_last_reboot": 1_700_000_000_000,
            },
            "monitor/system/resource/usage": usage,
            "monitor/system/interface": {
                "wan1": {
                    "name": "wan1",
                    "alias": "Internet",
                    "ip": "198.51.100.2",
                    "mask": 30,
                    "link": True,
                    "speed": 1000.0,
                    "rx_bytes": self.rx,
                    "tx_bytes": 5,
                },
                "isp": {"name": "isp", "ip": "0.0.0.0", "mask": 0, "link": False},
                "ssl.root": {"name": "ssl.root"},
            },
        }.get(path)
        if self.status != 200 or found is None:
            return super().__call__(request)
        assert request.headers["authorization"] == "Bearer " + TOKEN
        reply = {
            "results": found,
            "vdom": "root",
            "serial": "FGT60FTK00000000",
            "version": "v7.4.4",
        }
        every = request.url.params.get("vdom") == "*"
        if every and not self.vdoms:
            return httpx.Response(403)
        return httpx.Response(200, json=[reply] if every else reply)


def silent(monkeypatch, gate, token=TOKEN, platform="fortigate", transport=None):
    """One whole poll, as observe() runs it, while no SNMP comes back."""
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    monkeypatch.setattr(drivers.FortiSystem, "GAP", 0.01)
    drivers._rules_read.clear()

    class Nobody:
        async def get(self, _oids):
            raise drivers.SilentError("No SNMP answer. Check that SNMP is enabled")

        def close(self):
            pass

    async def opener(*_, **__):
        return Nobody()

    driver = drivers.SnmpFirewall(opener)
    driver.api_transport = transport or httpx.MockTransport(gate)
    secret = "authentication-pw\nprivacy-password" + (f"\n{token}" if token else "")
    result = asyncio.run(
        drivers.observe(platform, GATE, ["stratum", secret], True, driver)
    )
    return remote_results.normalize(
        json.loads(json.dumps(result)), platform, routing_enabled=True
    )


@pytest.mark.parametrize("vdoms", [False, True])
def test_a_token_is_enough_when_snmp_is_silent(monkeypatch, vdoms):
    clean = silent(monkeypatch, RestGate(vdoms))
    assert clean["status"] == "partial"
    assert clean["reason"].startswith("Read over the REST API only. SNMP: No SNMP")
    assert (clean["hostname"], clean["model"], clean["serial"], clean["release"]) == (
        "edge-fw",
        "FortiGate 60F",
        "FGT60FTK00000000",
        "7.4.4",
    )
    assert clean["uptime_seconds"] == 86400
    assert clean["health"]["cpu"] == 7 and clean["health"]["sessions"] == 1234
    wan, isp = clean["ports"]  # An interface without a link state is never guessed.
    assert wan["state"] == "connected" and wan["address"] == "198.51.100.2/30"
    assert wan["speed"] == 1000 and wan["rx_bps"] > 0
    assert isp["state"] == "notconnect" and isp["address"] is None
    assert clean["api_read"]["devices"] == "ok"
    assert len(clean["_forti"]["switches"]) == 2
    assert clean["_forti"]["wireless"]["joined_aps"] == 1
    assert clean["_forti"]["wireless"]["clients"] == 1


def test_a_narrow_token_still_brings_in_the_access_points(monkeypatch):
    gate = RestGate()
    gate.closed = {p for p in ("monitor/system/status", "monitor/web-ui/state",
                               "monitor/system/resource/usage", "monitor/system/interface")}  # fmt: skip
    clean = silent(monkeypatch, gate)
    assert clean["status"] == "partial" and clean["ports"] is None
    assert clean["_forti"]["wireless"]["joined_aps"] == 1


def test_no_rest_read_without_a_token_or_on_another_make(monkeypatch):
    gate = RestGate()
    for asked in ({"token": None}, {"platform": "firewall"}):
        clean = silent(monkeypatch, gate, **asked)
        assert clean["status"] == "error" and "No SNMP answer" in clean["reason"]
        assert "api_read" not in clean
    assert gate.asked == []


def test_a_refused_token_reports_both_problems(monkeypatch):
    gate = RestGate()
    gate.status = 401
    clean = silent(monkeypatch, gate)
    assert clean["status"] == "error" and "No SNMP answer" in clean["reason"]
    assert clean["api_read"]["state"] == "denied"
    assert gate.asked == ["monitor/system/status"]  # Not tried again and again.


def test_the_token_waits_for_the_certificate(monkeypatch, tmp_path):
    """A real TLS server with its own certificate: it must see no request before the pin."""
    import ssl
    import subprocess

    key, cert = tmp_path / "key.pem", tmp_path / "cert.pem"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
         "-keyout", key, "-out", cert, "-subj", "/CN=FGT60F"],
        check=True, capture_output=True,
    )  # fmt: skip
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    monkeypatch.setattr(drivers, "permitted", lambda *_: True)
    heard = []

    async def serve(reader, writer):
        try:
            heard.append(await reader.read(4096))
            writer.write(
                b"HTTP/1.1 401 No\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
            await writer.drain()
        except OSError:
            pass
        writer.close()

    async def work():
        server = await asyncio.start_server(serve, "127.0.0.1", 0, ssl=context)
        port = server.sockets[0].getsockname()[1]

        async def poll_with(pin):
            driver = drivers.SnmpFirewall()
            driver.platform, driver.host = "fortigate", "127.0.0.1"
            driver.began = drivers.time.monotonic()
            driver.rest = (TOKEN, port, pin)
            return await driver.without_snmp("No SNMP answer")

        first = await poll_with(None)
        await asyncio.sleep(0.1)
        before = b"".join(heard)
        trusted = await poll_with(first["api_read"]["fingerprint"])
        server.close()
        return first, before, trusted

    first, before, trusted = asyncio.run(work())
    assert first["status"] == "error" and first["api_read"]["state"] == "untrusted"
    assert before == b""
    assert trusted["api_read"]["state"] == "denied"
    assert TOKEN.encode() in b"".join(heard)


def test_the_access_points_reach_the_console_while_snmp_is_silent(client, monkeypatch):
    login(client)
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    uid = enroll(client)
    sampled = silent(monkeypatch, RestGate())
    with db.engine.begin() as c:
        run(c, "UPDATE devices SET lease='L' WHERE id=:i", i=uid)
    assert poll.lacking("fortigate", sampled)
    poll.record(
        {"id": uid, "lease": "L", "platform": "fortigate"}, poll.from_server(sampled)
    )
    seen = inventory(client)
    assert seen["edge-fgt"]["latest"]["status"] == "partial"
    assert seen["edge-fgt"]["latest"]["fortinet"]["aps_online"] == 1
    assert seen["edge-fgt"]["latest"]["polled_from"]["connector"] is None
    assert seen["edge-fgt-wireless"]["latest"]["joined_aps"] == 1
    assert "floor1" in seen
