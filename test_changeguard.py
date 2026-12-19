"""No device network I/O. A fake terminal owns its own 60-second rollback clock."""

import asyncio
import json
from contextlib import asynccontextmanager
from types import SimpleNamespace

import pytest

import changeguard as guard
import db
import guard_device
import guard_worker as worker
from test_app import login
from test_workflows import enroll


class Switch:
    baseline = "version 17.12\nhostname fixture\narchive\n path flash:rollback\ninterface Vlan12\n ip address 192.0.2.1 255.255.255.252\nroute-map FROM_FW permit 10\nroute-map TO_FW permit 10\n"

    def __init__(self, clock):
        self.clock = clock
        self.running = self.baseline
        self.end = 0
        self.commands = []
        self.stdin = self.stdout = self
        self.established = True

    @asynccontextmanager
    async def connect(self, address, **kwargs):
        assert address == "192.0.2.20" and kwargs["known_hosts"]
        yield self

    @asynccontextmanager
    async def create_process(self, **kwargs):
        self.out = "fixture#"
        yield self

    async def read(self, n):
        return self.out

    async def drain(self):
        pass

    def write(self, line):
        cmd = line.strip()
        self.commands.append(cmd)
        self.out = "fixture(config)#"
        if cmd == guard_device.XE_START:
            self.end = self.clock[0] + 60
        elif cmd == "end":
            self.out = "fixture#"
        elif cmd != "exit":
            assert self.end > self.clock[0]
            self.running += cmd + "\n"

    async def run(self, cmd, **kwargs):
        self.commands.append(cmd)
        if self.end and self.clock[0] >= self.end:
            self.running = self.baseline
            self.end = 0
        if cmd == guard_device.RUN:
            output = self.running
        elif cmd == guard_device.XE_TIMER:
            output = (
                "Timer type: absolute timer\nTimer value: 1 min\nUser: lab"
                if self.end
                else "No Rollback Confirmed Change pending"
            )
        elif cmd == guard_device.XE_COMMIT:
            assert self.end > self.clock[0]
            self.end = 0
            output = ""
        elif cmd == "show ip bgp summary":
            output = "192.0.2.2 4 65002 3 5 2 0 0 00:00:30 " + (
                "0" if self.established else "Idle"
            )
        else:
            raise AssertionError(cmd)
        return SimpleNamespace(stdout=output, stderr="")


def request(ids):
    return {
        "kind": "routing",
        "site": "sandbox",
        "members": {i: [] for i in ids},
        "fields": {
            "mode": "External peer",
            "label": "Palo Alto",
            "local": "192.0.2.1/30",
            "asn": "65001",
            "peer": "192.0.2.2",
            "remote_as": "65002",
            "import": "FROM_FW",
            "export": "TO_FW",
        },
    }


@pytest.fixture
def lab(client, monkeypatch, tmp_path):
    login(client)
    clock = [db.now()]
    monkeypatch.setattr(worker, "now", lambda: clock[0])
    monkeypatch.setattr(guard, "now", lambda: clock[0])
    monkeypatch.setenv("STRATUM_CHANGEGUARD", "1")
    i = enroll(client)
    with db.engine.begin() as c:
        config = json.loads(db.run(c, "SELECT latest FROM devices").scalar())
        config["serial"] = "SIM-1"
        db.run(c, "UPDATE devices SET latest=:l", l=json.dumps(config))
    pin = tmp_path / "known_hosts"
    pin.write_text("fixture")
    grants = {
        i: {
            "actor": "admin",
            "site": "sandbox",
            "tenant": "default",
            "platform": "iosxe",
            "address": "192.0.2.20",
            "username": "lab",
            "password": "unused",
            "known_hosts": str(pin),
            "from": clock[0] - 10,
            "until": clock[0] + 300,
            "workflows": ["routing"],
            "serial": "SIM-1",
            "release": "17.12",
        }
    }
    return i, clock, grants, Switch(clock)


def queue(client, uid):
    x = request([uid])
    plan = client.post("/change-plans", json=x).json()
    assert not plan["apply_blocked"] and "Palo Alto" in plan["devices"][0]["after"]
    result = client.post("/changeguard", json=dict(x, approve=plan["digest"]))
    assert result.is_success, result.text
    return "/changeguard/" + result.json()["id"]


def process(grants, sw):
    job = worker.reserve()
    assert job
    asyncio.run(worker.operate(job, grants, sw.connect))


@pytest.mark.parametrize("action", ["confirm", "timeout", "rollback", "idle", "lost"])
def test_lifecycle(lab, client, action):
    uid, clock, grants, sw = lab
    path = queue(client, uid)
    process(grants, sw)
    job = client.get(path).json()
    assert job["state"] == "pending" and job["deadline"] == clock[0] + 60
    assert sw.commands.index(guard_device.XE_START) < sw.commands.index(
        "router bgp 65001"
    )
    assert "neighbor 192.0.2.2 peer-group ST192_0_2_2" in sw.running
    assert (
        client.post(f"/devices/{uid}/site", json={"name": "other"}).status_code == 409
    )
    if action in ("confirm", "idle"):
        sw.established = action == "confirm"
        assert client.post(path + "/confirm", json={}).is_success
        process(grants, sw)
        if action == "confirm":
            assert client.get(path).json()["state"] == "confirmed"
            assert sw.end == 0 and guard_device.XE_COMMIT in sw.commands
            return
    if action == "rollback":
        assert client.post(path + "/rollback", json={}).is_success
    clock[0] += 61
    assert client.post(path + "/confirm", json={}).status_code == 409
    assert client.get(path).json()["state"] == "reverting"
    clock[0] += 32
    if action == "lost":
        sw.baseline = "version 17.12\nunknown change"
    process(grants, sw)
    assert guard_device.XE_COMMIT not in sw.commands
    assert client.get(path).json()["state"] == (
        "uncertain" if action == "lost" else "rolled_back"
    )
    with db.engine.connect() as c:
        assert bool(db.run(c, "SELECT 1 FROM guard_locks").first()) == (
            action == "lost"
        )


def test_pair_and_scope(client, lab, monkeypatch):
    uid, _clock, _grants, sw = lab
    second = enroll(client, name="second", address="192.0.2.21")
    x = request([uid, second])
    x["fields"].update(mode="Two switches", second_import="IN", second_export="OUT")
    plan = client.post("/change-plans", json=x).json()
    a, b = plan["devices"]
    assert (
        a["bgp"]["source"] == b["bgp"]["neighbor"]
        and a["bgp"]["asn"] == b["bgp"]["remote_as"]
    )
    for k, v in [
        ("peer", "192.0.2.1"),
        ("asn", "0"),
        ("export", "OK;end"),
        ("peer", "198.51.100.1"),
    ]:
        assert (
            client.post(
                "/change-plans", json=dict(x, fields={**x["fields"], k: v})
            ).status_code
            == 422
        )
    approved = dict(x, approve=plan["digest"])
    monkeypatch.delenv("STRATUM_CHANGEGUARD")
    assert client.post("/changeguard", json=approved).status_code == 403
    monkeypatch.setenv("STRATUM_CHANGEGUARD", "1")
    assert (
        client.post("/changeguard", json=dict(approved, approve="fake")).status_code
        == 409
    )
    path = queue(client, uid)
    assert client.post("/changeguard", json=approved).status_code == 409
    login(client, "viewer")
    assert client.get(path).status_code == 403
    assert client.post(path + "/confirm", json={}).status_code == 403
    login(client)
    process({}, sw)
    assert client.get(path).json()["state"] == "rejected" and not sw.commands


def test_nexus_candidate_and_recovery(client, lab):
    uid, clock, grants, sw = lab
    before = "version 10.3(4)\nhostname switch\n"
    candidate = before + "feature lldp\n"
    with db.engine.begin() as c:
        sample = json.loads(db.run(c, "SELECT latest FROM devices").scalar())
        sample.update(model="N9K-C93180YC-EX", release="10.3(4)")
        db.run(c, "UPDATE devices SET platform='nxos',latest=:p", p=json.dumps(sample))
    grants[uid].update(
        platform="nxos",
        release="10.3(4)",
        workflows=["neighbors"],
        candidate=guard_device.fingerprint(candidate),
        baseline=guard_device.fingerprint(before),
    )
    sw.running = before

    async def run(cmd, **kw):
        sw.commands.append(cmd)
        if cmd == guard_device.NX_FILE:
            out = candidate
        elif cmd == guard_device.RUN:
            out = sw.running
        elif cmd == guard_device.NX_START:
            sw.running = candidate
            out = "Success"
        elif cmd == guard_device.NX_TIMER:
            out = (
                "File: stratum-guard.cfg\nStatus: Success\nCommit timer status: active"
                if sw.running == candidate
                else "Commit timer status: inactive"
            )
        else:
            raise AssertionError(cmd)
        return SimpleNamespace(stdout=out, stderr="")

    sw.run = run
    req = {
        "kind": "neighbors",
        "members": {uid: []},
        "fields": {"protocols": "LLDP"},
        "site": "sandbox",
    }
    req["approve"] = client.post("/change-plans", json=req).json()["digest"]
    path = "/changeguard/" + client.post("/changeguard", json=req).json()["id"]
    process(grants, sw)
    assert (
        guard_device.NX_START in sw.commands
        and client.get(path).json()["state"] == "pending"
    )
    clock[0] += 93
    sw.running = before
    process(grants, sw)
    assert client.get(path).json()["state"] == "rolled_back"
    assert guard_device.NX_COMMIT not in sw.commands


def test_native_vlan_rollback(lab, client):
    uid, clock, grants, sw = lab
    sw.baseline = sw.running = (
        sw.baseline + "interface GigabitEthernet2\n switchport mode trunk\n"
    )
    grants[uid]["workflows"] = ["port_vlan"]
    intent = {
        "kind": "port_vlan",
        "site": "sandbox",
        "members": {uid: ["Gi2"]},
        "fields": {"mode": "trunk", "native": "20", "tagged": "30,40"},
    }
    for native, tagged in [
        ("", ""),
        ("20", "20"),
        ("0", ""),
        ("4095", "30"),
        ("20", "30,30"),
        ("12", "12;end"),
        ("3", "010"),
        ("1,2", ""),
    ]:
        assert (
            client.post(
                "/change-plans",
                json=dict(
                    intent, fields={"mode": "trunk", "native": native, "tagged": tagged}
                ),
            ).status_code
            == 422
        )
    plan = client.post("/change-plans", json=intent).json()
    assert plan["devices"][0]["lines"] == [
        "interface Gi2",
        " switchport trunk allowed vlan add 20,30,40",
        " switchport trunk native vlan 20",
    ]
    path = (
        "/changeguard/"
        + client.post("/changeguard", json=dict(intent, approve=plan["digest"])).json()[
            "id"
        ]
    )
    process(grants, sw)
    assert client.get(path).json()["state"] == "pending"
    assert "switchport trunk native vlan 20" in sw.running
    clock[0] += 93
    process(grants, sw)
    assert (
        client.get(path).json()["state"] == "rolled_back" and sw.running == sw.baseline
    )


def test_vxlan_plan_and_isolation(lab, client):
    uid, *_ = lab
    intent = {
        "kind": "port_vxlan",
        "site": "sandbox",
        "members": {uid: ["Ethernet1/2"]},
        "fields": {"mode": "access", "vlan": "20", "vni": "10020"},
    }
    with db.engine.begin() as c:
        latest = {
            "model": "N9K-C93180YC-EX",
            "release": "10.3(4)",
            "status": "online",
            "stamp": db.now(),
            "serial": "SIM-1",
            "ports": [{"port": "Ethernet1/2", "vlan": "10"}],
        }
        db.run(
            c,
            "UPDATE devices SET platform='nxos',latest=:l WHERE id=:i",
            i=uid,
            l=json.dumps(latest),
        )
    for bad in ["0", "16777216", "1,2", "10;end", "01"]:
        assert (
            client.post(
                "/change-plans",
                json=dict(intent, fields=dict(intent["fields"], vni=bad)),
            ).status_code
            == 422
        )
    plan = client.post("/change-plans", json=intent).json()["devices"][0]
    assert plan["lines"] == [
        "vlan 20",
        " vn-segment 10020",
        "interface Ethernet1/2",
        " switchport mode access",
        " switchport access vlan 20",
    ]
    config = "feature nv overlay\nfeature vn-segment-vlan-based\ninterface nve1\n  member vni 10020\ninterface Ethernet1/2\n  switchport mode access\n"
    guard_device.check_attachment(plan, config)
    candidate = config + "  switchport access vlan 20\nvlan 20\n  vn-segment 10020\n"
    guard_device.check_attachment(plan, candidate, True)
    guard_device.matches_delta(candidate, plan)
    for bad in [
        config.replace("10020", "10025"),
        config + "vlan 99\n vn-segment 10020\n",
        config + "vlan 20\n vn-segment 11111\n",
        config + " channel-group 1 mode active\n",
    ]:
        with pytest.raises(ValueError):
            guard_device.check_attachment(plan, bad)


def test_vlan_preflight():
    from wizard_commands import compile_lines

    fields = {"mode": "new-trunk", "native": "10", "tagged": "11,12"}
    plan = {"lines": compile_lines("port_vlan", "nxos", fields, ["Eth1/1"], {})}
    base = "interface Ethernet1/1\n  switchport mode access\n"
    guard_device.check_attachment(plan, base)
    trunk = "interface Ethernet1/1\n switchport mode trunk\n switchport trunk native vlan 10\n switchport trunk allowed vlan 10-12\n"
    guard_device.check_attachment(plan, trunk, True)
    update = {
        "lines": compile_lines(
            "port_vlan",
            "nxos",
            dict(fields, mode="trunk", native="", tagged="13"),
            ["Eth1/1"],
            {},
        )
    }
    guard_device.check_attachment(update, trunk)
    guard_device.check_attachment(update, trunk.replace("10-12", "10-13"), True, trunk)
    for spec in ["11-13", "10-14", "13", "all"]:
        with pytest.raises(ValueError):
            guard_device.check_attachment(
                update, trunk.replace("10-12", spec), True, trunk
            )
    for bad in [trunk, base + "vlan dot1q tag native\n", base + " no switchport\n"]:
        with pytest.raises(ValueError):
            guard_device.check_attachment(plan, bad)
    with pytest.raises(ValueError):
        guard_device.check_attachment(plan, trunk.replace("10-12", "10-13"), True)


def test_stale_or_duplicate_approval(client, lab):
    uid, clock, _grants, _sw = lab
    req = request([uid])
    plan = client.post("/change-plans", json=req).json()
    req["approve"] = plan["digest"]
    assert client.post("/changeguard", json=req).is_success
    assert client.post("/changeguard", json=req).status_code == 409
    clock[0] += 31
    assert worker.reserve() is None
    assert client.post("/changeguard", json=req).status_code == 409
    with db.engine.begin() as c:
        assert db.run(c, "SELECT count(*) FROM guard_locks").scalar() == 0
        db.run(c, "UPDATE devices SET address='192.0.2.75'")
    assert client.post("/changeguard", json=req).status_code == 409


def test_pair_blocks_every_write_if_second_map_is_missing(client, lab):
    uid, clock, grants, first = lab
    second = Switch(clock)
    other = enroll(client, name="second", address="192.0.2.21")
    with db.engine.begin() as c:
        config = json.loads(
            db.run(c, "SELECT latest FROM devices WHERE id=:i", i=other).scalar()
        )
        config["serial"] = "SIM-2"
        db.run(
            c, "UPDATE devices SET latest=:l WHERE id=:i", l=json.dumps(config), i=other
        )
    grants[other] = {**grants[uid], "serial": "SIM-2", "address": "192.0.2.21"}
    second.running = second.running.replace("192.0.2.1 ", "192.0.2.2 ")
    req = request([uid, other])
    req["fields"].update(
        mode="Two switches", second_import="MISSING", second_export="TO_FW"
    )
    req["approve"] = client.post("/change-plans", json=req).json()["digest"]
    path = "/changeguard/" + client.post("/changeguard", json=req).json()["id"]

    @asynccontextmanager
    async def connect(address, **kwargs):
        yield first if address == "192.0.2.20" else second

    asyncio.run(worker.operate(worker.reserve(), grants, connect))
    assert client.get(path).json()["state"] == "rejected"
    assert guard_device.XE_START not in first.commands + second.commands


def test_port_description_changeguard(lab, client):
    uid, clock, grants, sw = lab
    grants[uid]["workflows"] = ["description"]
    intent = {
        "kind": "description",
        "site": "sandbox",
        "members": {uid: ["Gi2"]},
        "fields": {"description": "Floor 3: Clinic uplink"},
    }
    for invalid in ("", "   ", "bad; end", "a\nshutdown", "x" * 65):
        bad = dict(intent, fields={"description": invalid})
        assert client.post("/change-plans", json=bad).status_code == 422
    for ports in ([], ["Gi1", "Gi2"], ["Gi9"]):
        bad = dict(intent, members={uid: ports})
        assert client.post("/change-plans", json=bad).status_code == 422
    plan = client.post("/change-plans", json=intent).json()
    assert plan["devices"][0]["lines"] == [
        "interface Gi2",
        " description Floor 3: Clinic uplink",
    ]
    assert not plan["apply_blocked"]
    signed = dict(intent, approve=plan["digest"])
    changed = dict(signed, fields={"description": "Other"})
    assert client.post("/changeguard", json=changed).status_code == 409
    path = "/changeguard/" + client.post("/changeguard", json=signed).json()["id"]
    process(grants, sw)
    job = client.get(path).json()
    assert job["state"] == "pending" and job["deadline"] == clock[0] + 60
    assert "description Floor 3: Clinic uplink" in sw.running
    assert not any("switchport" in line for line in sw.commands)
    clock[0] += 61
    assert client.post(path + "/confirm", json={}).status_code == 409
    clock[0] += 32
    process(grants, sw)
    assert client.get(path).json()["state"] == "rolled_back"


class Crash(BaseException):
    """The worker process dies: no except clause in the worker runs."""


def test_crash_while_staging_is_rolled_back_never_reapplied(lab, client):
    uid, clock, grants, sw = lab
    path = queue(client, uid)
    write = sw.write

    def dying(line):
        write(line)
        if line.strip().startswith("router bgp"):
            raise Crash()

    sw.write = dying
    with pytest.raises(BaseExceptionGroup) as died:
        process(grants, sw)
    assert died.group_contains(Crash)
    sw.write = write
    assert client.get(path).json()["state"] == "applying"
    # A restarted worker never claims a half-applied change again.
    assert worker.reserve() is None
    clock[0] += 61
    assert client.get(path).json()["state"] == "reverting"
    clock[0] += 32
    process(grants, sw)
    assert client.get(path).json()["state"] == "rolled_back"
    assert sw.commands.count(guard_device.XE_START) == 1
    assert guard_device.XE_COMMIT not in sw.commands
    assert sw.running == sw.baseline


def test_rollback_check_without_a_worker_is_surfaced(lab, client, monkeypatch):
    """ChangeGuard turned off (failover pairs) or the worker gone: no endless 'reverting'."""
    uid, clock, grants, sw = lab
    path = queue(client, uid)
    process(grants, sw)
    assert client.get(path).json()["state"] == "pending"
    monkeypatch.setenv("STRATUM_CHANGEGUARD", "0")
    clock[0] += 61
    assert client.get(path).json()["state"] == "reverting"
    clock[0] += guard.LOCAL_RECOVERY_GRACE + 30
    job = client.get(path).json()
    assert job["state"] == "uncertain"
    with db.engine.connect() as c:
        assert db.run(c, "SELECT 1 FROM guard_locks").first()
    # A retry goes back to an explicit check; it never stages again.
    assert client.post(path + "/verify", json={}).is_success
    clock[0] += 1
    process(grants, sw)
    assert client.get(path).json()["state"] == "rolled_back"
    assert sw.commands.count(guard_device.XE_START) == 1


def secure_poll(uid, entries, *, release="17.12", model="C9300"):
    import poll

    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET due=0")
    d = poll.claim()
    assert d["id"] == uid
    poll.record(
        d,
        {
            "status": "online",
            "release": release,
            "model": model,
            "serial": "SIM-1",
            "ports": [
                {"port": "Gi1", "speed": "1G", "vlan": "10"},
                {"port": "Gi2", "vlan": "trunk"},
            ],
            "_learned": [],
            "_secure": entries,
        },
    )


def test_port_security_mac_changeguard(lab, client):
    import site_guard

    uid, _clock, grants, sw = lab
    grants[uid]["workflows"] = ["port_security"]
    sticky = {"port": "Gi1", "mac": "02:00:00:00:00:02", "vlan": 10, "type": "sticky"}
    phone = {"port": "Gi1", "mac": "02:00:00:00:00:03", "vlan": 20, "type": "static"}
    learned = {"port": "Gi1", "mac": "02:00:00:00:00:04", "vlan": 10, "type": "dynamic"}
    secure_poll(uid, [sticky, phone, learned])
    port = client.get("/inventory").json()["devices"][0]["latest"]["ports"][0]
    assert port["secure_count"] == 3

    def intent(**fields):
        return {
            "kind": "port_security",
            "site": "sandbox",
            "members": {uid: fields.pop("ports", ["Gi1"])},
            "fields": fields,
        }

    for bad in (
        intent(action="add", mac=""),
        intent(action="add", mac="01:00:5e:00:00:01"),  # multicast
        intent(action="add", mac="00:00:00:00:00:00"),
        intent(action="add", mac="0200.0000.0001; end"),
        intent(action="add", mac="02:00:00:00:00:02"),  # already secure
        intent(action="add", mac="02:00:00:00:00:09", source="sticky"),
        intent(action="add", mac="02:00:00:00:00:09", ports=["Gi2"]),  # trunk
        intent(action="add", mac="02:00:00:00:00:09", ports=["Gi1", "Gi2"]),
        intent(action="drop", mac="02:00:00:00:00:09"),
        intent(action="remove", mac="02:00:00:00:00:04", source="static"),  # dynamic
        intent(action="remove", mac="02:00:00:00:00:02", source="static"),  # is sticky
        intent(action="remove", mac="02:00:00:00:00:03", source="static"),  # voice
        intent(action="remove", mac="02:00:00:00:00:09", source="static"),
    ):
        assert client.post("/change-plans", json=bad).status_code == 422, bad
    removals = {
        "02:00:00:00:00:02": (
            {"source": "sticky"},
            " no switchport port-security mac-address sticky 0200.0000.0002",
        ),
        "02:00:00:00:00:03": (
            {"source": "static", "voice": "yes"},
            " no switchport port-security mac-address 0200.0000.0003 vlan voice",
        ),
    }
    for mac, (extra, line) in removals.items():
        plan = client.post(
            "/change-plans", json=intent(action="remove", mac=mac, **extra)
        ).json()
        assert plan["devices"][0]["lines"] == ["interface Gi1", line]
    x = intent(action="add", mac="02-00-00-00-00-01", voice="yes")
    plan = client.post("/change-plans", json=x).json()
    lines = [
        "interface Gi1",
        " switchport port-security mac-address 0200.0000.0001 vlan voice",
    ]
    assert plan["devices"][0]["lines"] == lines and not plan["apply_blocked"]
    assert "reference" not in plan["devices"][0]
    # A site connector compiles the same lines from the approved fields alone.
    job = {
        "run": {"kind": "port_security"},
        "fields": x["fields"],
        "devices": [
            {
                "id": uid,
                "name": "lab",
                "serial": "SIM-1",
                "model": "C9300",
                "release": "17.12",
                "platform": "iosxe",
                "address": "192.0.2.20",
                "ports": ["Gi1"],
            }
        ],
        "compiled": __import__("hashlib")
        .sha256(json.dumps([lines]).encode())
        .hexdigest(),
    }
    assert site_guard.compile_devices(job)[0]["lines"] == lines
    login(client, "viewer")
    assert client.post("/change-plans", json=x).status_code == 403
    login(client)
    path = (
        "/changeguard/"
        + client.post("/changeguard", json=dict(x, approve=plan["digest"])).json()["id"]
    )
    process(grants, sw)
    assert client.get(path).json()["state"] == "pending"
    assert (
        "switchport port-security mac-address 0200.0000.0001 vlan voice" in sw.running
    )


def test_port_security_mac_by_hand(lab, client):
    """A release ChangeGuard does not drive, such as a Catalyst 9200 on 26.2, gets lines to paste."""
    uid, _clock, _grants, _sw = lab
    secure_poll(uid, [], release="26.2", model="C9200-48P")
    x = {
        "kind": "port_security",
        "site": "sandbox",
        "members": {uid: ["Gi1"]},
        "fields": {"action": "add", "mac": "0200.0000.0001"},
    }
    plan = client.post("/change-plans", json=x).json()
    d = plan["devices"][0]
    assert d["lines"] == [] and plan["apply_blocked"]
    assert d["reference"] == [
        "interface Gi1",
        " switchport port-security mac-address 0200.0000.0001",
    ]
    assert "Apply to switch" in d["notes"][0]
    assert client.post(
        "/changeguard", json=dict(x, approve=plan["digest"])
    ).status_code in (409, 422)


def test_port_lock_and_sticky_lock(lab, client):
    """Lock, sticky lock and unlock plan fixed lines that the console applies after review."""
    uid, _clock, _grants, _sw = lab
    secure_poll(uid, [])
    base = {"kind": "port_security", "site": "sandbox", "members": {uid: ["Gi1"]}}

    def plan(fields, code=200):
        r = client.post("/change-plans", json=dict(base, fields=fields))
        assert r.status_code == code, r.text
        return r.json()

    lock = plan({"action": "lock", "maximum": "2", "violation": "restrict"})
    d = lock["devices"][0]
    # Never a ChangeGuard deployment, even on a release ChangeGuard drives.
    assert d["lines"] == [] and lock["apply_blocked"]
    assert d["reference"] == [
        "interface Gi1",
        " switchport port-security maximum 2",
        " switchport port-security violation restrict",
        " no switchport port-security mac-address sticky",
        " switchport port-security",
    ]
    assert "up to 2 addresses" in d["after"] and "Apply to switch" in d["notes"][-1]
    assert client.post(
        "/changeguard",
        json=dict(base, fields=lock["intent"]["fields"], approve=lock["digest"]),
    ).status_code in (409, 422)

    sticky = plan({"action": "sticky", "maximum": "1", "access": "yes"})
    d = sticky["devices"][0]
    assert d["reference"] == [
        "interface Gi1",
        " switchport mode access",
        " switchport port-security maximum 1",
        " switchport port-security violation shutdown",
        " switchport port-security mac-address sticky",
        " switchport port-security",
    ]
    assert "sticky lock" in d["after"]
    assert any("Sticky addresses" in n for n in d["notes"])
    assert any("bounces it" in n for n in d["notes"])

    off = plan({"action": "unlock"})
    assert off["devices"][0]["reference"] == [
        "interface Gi1",
        " no switchport port-security mac-address sticky",
        " no switchport port-security",
    ]

    for bad in (
        {"action": "lock", "maximum": "0"},
        {"action": "lock", "maximum": "5000"},
        {"action": "lock", "maximum": "2; reload"},
        {"action": "lock", "violation": "reload"},
        {"action": "sticky", "mac": "0200.0000.0001"},
        {"action": "lock", "access": "maybe"},
    ):
        plan(bad, 422)


def test_port_lock_lines_per_platform():
    import wizard_commands as commands

    top, name, lines = commands.port_lock_lines(
        "nxos", "Eth1/5", "sticky", 3, "protect", True
    )
    assert top == ["feature port-security"] and name == "Ethernet1/5"
    assert lines == [
        " switchport port-security maximum 3",
        " switchport port-security violation protect",
        " switchport port-security mac-address sticky",
        " switchport port-security",
    ]
    for args in (
        ("ios", "Gi1", "lock"),
        ("iosxe", "Gi1", "open"),
        ("iosxe", "Gi1", "lock", 0),
    ):
        with pytest.raises(commands.InvalidPlan):
            commands.port_lock_lines(*args)
