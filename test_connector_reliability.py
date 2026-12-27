"""A connector that keeps working through an outage: logs on its disk, what the server
does with them, the health of its computer, and updates that go wrong."""

import asyncio
import base64
import collections
import json
import os
import signal
import socket
import subprocess
import sys
import threading
import time
import types
import zlib
from pathlib import Path

import pytest

import box_health
import connector_health
import log_spool
import sealed
import site_receiver
from conftest import site_exchange
from test_app import device, login
from test_connectors import EMPTY, SITE, prepare
from test_receiver_ports import paired as pair

SWITCH = device["address"]
SECRET = "hunter2-typed-as-a-user-name"
Disk = collections.namedtuple("Disk", "total used free")
GB = 1024**3


def roomy(folder):
    return Disk(500 * GB, 100 * GB, 400 * GB)


def line(n, at=None, text=None):
    raw = text or f"<189>%SYS-5-CONFIG_I: line {n} {SECRET}"
    return {"source": SWITCH, "raw": raw, "transport": "udp", "received": int(at or time.time())}  # fmt: skip


@pytest.fixture
def target(client):
    return sealed.target("conn-1")


# ------------------------------------------------------------------ on the disk


def test_nothing_readable_reaches_the_disk(target, tmp_path):
    spool = log_spool.Spool(tmp_path / "kept", usage=roomy)
    assert spool.write([line(i) for i in range(50)], target)
    files = [p for p in (tmp_path / "kept").iterdir()]
    assert len(files) == 1 and files[0].stat().st_mode & 0o077 == 0
    data = files[0].read_bytes()
    assert SECRET.encode() not in data and SWITCH.encode() not in data
    assert SECRET not in files[0].name and SWITCH not in files[0].name
    # The server opens it, and only as this connector's.
    held = json.loads(zlib.decompress(sealed.open_sealed(data, "conn-1")))
    assert len(held["records"]) == 50 and SECRET in held["records"][0]["raw"]
    with pytest.raises(ValueError):
        sealed.open_sealed(data, "conn-2")


def test_without_the_servers_key_nothing_is_written(target, tmp_path):
    spool = log_spool.Spool(tmp_path / "kept", usage=roomy)
    for key in (None, "", "v1.nonsense"):
        assert not spool.write([line(1)], key)
    assert spool.problem and not (tmp_path / "kept").exists()
    intake = site_receiver.Intake(tmp_path, accept=lambda a: True)
    intake.syslog(b"<14>one", SWITCH, "udp")
    keeper = log_spool.Keeper(spool, intake, lambda: None)
    keeper.heard -= 3600
    asyncio.run(keeper.look())
    assert len(intake.buffer) == 1


def test_the_limit_drops_the_oldest_and_counts_them(target, tmp_path):
    spool = log_spool.Spool(tmp_path, usage=roomy)
    assert spool.write([line(0)], target)
    size = spool.size
    spool.asked = int(size * 3.5)
    for i in range(1, 6):
        assert spool.write([line(i, 1_000_000 + i)], target)
    assert len(spool.chunks) == 3 and spool.size <= spool.asked
    assert [c.first for c in spool.chunks] == [1_000_003, 1_000_004, 1_000_005]
    assert spool.dropped == 3 and spool.dropped_at
    assert len(list(tmp_path.iterdir())) == 3


def test_a_full_disk_is_never_filled_further(target, tmp_path):
    disk = {"free": 400 * GB}
    spool = log_spool.Spool(tmp_path, usage=lambda f: Disk(500 * GB, 0, disk["free"]))
    assert spool.write([line(0)], target)
    # Something else took the space: nothing is written, and what is here stays.
    disk["free"] = 5 * GB
    assert not spool.write([line(1)], target)
    assert "too full" in spool.problem and len(spool.chunks) == 1 and not spool.dropped
    disk["free"] = 400 * GB
    assert spool.write([line(1)], target) and spool.problem is None


def test_chunks_survive_a_restart_in_order_and_age_out(target, tmp_path):
    spool = log_spool.Spool(tmp_path, usage=roomy)
    now = time.time()
    for days in (20, 3, 1):
        spool.write([line(days, now - days * 86400)], target)
    (tmp_path / "000000000009-half.tmp").write_bytes(b"cut off")
    again = log_spool.Spool(tmp_path, usage=roomy)
    assert [c.id for c in again.chunks] == [c.id for c in spool.chunks]
    assert not list(tmp_path.glob("*.tmp"))
    again.trim()
    assert len(again.chunks) == 2 and again.dropped == 1
    again.write([line(9)], target)
    assert again.chunks[-1].number > again.chunks[-2].number


# ------------------------------------------------------------------ memory and disk


def test_what_is_on_its_way_to_the_hub_stays_out_of_it(tmp_path, monkeypatch):
    box = site_receiver.Intake(tmp_path, accept=lambda a: True)
    monkeypatch.setattr(site_receiver, "BUFFER", 6)
    for i in range(5):
        box.syslog(f"<14>{i}".encode(), SWITCH, "udp")
    sent = box.peek(2)
    out = box.spill(2, 10**6)
    assert [r["raw"] for r in out] == ["<14>2", "<14>3"]
    box.unspill(out)
    assert [r["raw"] for r in box.buffer] == [f"<14>{i}" for i in range(5)]
    # A full buffer lets go of one that is not under way, so the hub's answer
    # removes exactly what it stored.
    for i in (5, 6):
        box.syslog(f"<14>{i}".encode(), SWITCH, "udp")
    assert [r["raw"] for r in box.buffer][:3] == ["<14>0", "<14>1", "<14>3"]
    box.delivered(len(sent))
    assert [r["raw"] for r in box.buffer] == ["<14>3", "<14>4", "<14>5", "<14>6"]


def test_when_messages_go_to_disk(target, tmp_path, monkeypatch):
    box = site_receiver.Intake(tmp_path, accept=lambda a: True)
    keeper = log_spool.Keeper(
        log_spool.Spool(tmp_path / "kept", usage=roomy), box, lambda: target
    )
    box.syslog(b"<14>one", SWITCH, "udp")
    dhcp = bytes([1, 1, 6]) + bytes(233) + b"\x63\x82\x53\x63"
    box.dhcp(dhcp, SWITCH)
    asyncio.run(keeper.look())
    assert len(box.buffer) == 2  # the hub answered a moment ago
    keeper.heard -= log_spool.AWAY + 1
    asyncio.run(keeper.look())
    # The DHCP request stays in memory: it is worth nothing later.
    assert len(box.buffer) == 1 and keeper.spool.chunks[0].count == 1
    box.syslog(b"<14>two", SWITCH, "udp")
    asyncio.run(keeper.look())
    assert len(keeper.spool.chunks) == 1  # not a file for every message
    # Too many at once go to disk even while the hub answers.
    keeper.answered()
    monkeypatch.setattr(log_spool, "CROWDED", 100)
    monkeypatch.setattr(site_receiver, "BURST", 10_000)
    box.buckets.clear()
    for i in range(300):
        box.syslog(f"<14>{i}".encode(), SWITCH, "udp")
    asyncio.run(keeper.look())
    assert len(box.buffer) <= 100 and not box.refused
    # And whatever is left when the connector stops.
    asyncio.run(keeper.close())
    assert len(box.buffer) == 1
    assert sum(c.count for c in keeper.spool.chunks) == 302


def test_a_chunk_that_fails_never_blocks_the_link(target, tmp_path, monkeypatch):
    box = site_receiver.Intake(tmp_path, accept=lambda a: True)
    keeper = log_spool.Keeper(
        log_spool.Spool(tmp_path / "kept", usage=roomy), box, lambda: target
    )
    for i in range(2):
        keeper.spool.write([line(i)], target)
    clock = [1000.0]
    monkeypatch.setattr(log_spool.time, "monotonic", lambda: clock[0])
    first = keeper.message()
    # The link broke with it under way: a pause, longer each time.
    assert keeper.message() is None
    clock[0] += log_spool.ANSWER + 1
    again = keeper.message()
    assert again["id"] == first["id"]
    # The hub could not store it: the next one goes on, this one waits an hour.
    keeper.answer({"id": again["id"], "ok": False})
    clock[0] += 3 * log_spool.ANSWER
    other = keeper.message()
    assert other["id"] != first["id"]
    keeper.answer({"id": other["id"], "ok": True})
    assert keeper.message() is None and len(keeper.spool.chunks) == 1
    clock[0] += 3600
    assert keeper.message()["id"] == first["id"]
    # A server from before this answers nothing: the chunk stays.
    keeper.answer(None)
    assert len(keeper.spool.chunks) == 1


# ------------------------------------------------------------------ on the server


def chunk(records, identity, **extra):
    ident = extra.pop("id", "ab" * 8)
    text = json.dumps({"id": ident, "records": records}).encode()
    blob = sealed.seal(
        zlib.compress(text), sealed.target(extra.pop("owner", identity["uid"]))
    )
    return {"id": ident, "clock": int(time.time()), "data": base64.b64encode(blob).decode(), **extra}  # fmt: skip


def paired(client):
    return pair(client)[1]


def rows(sql, **values):
    import db

    with db.engine.connect() as c:
        return db.run(c, sql, **values).all()


def test_kept_logs_are_stored_once_with_their_own_time(client):
    identity = paired(client)
    then = int(time.time()) - 5 * 86400
    down = line(0, then, "<187>%LINK-3-UPDOWN: Interface Ethernet1/1, changed state to down")  # fmt: skip
    sent = chunk([down, line(1, then + 60)], identity)
    for _ in range(2):  # the first answer was lost
        reply = site_exchange(identity, EMPTY | {"spool": sent})
        assert reply["spooled"] == {"id": sent["id"], "ok": True}
    found = rows("SELECT stamp,kind FROM syslog_messages ORDER BY stamp")
    assert [tuple(r) for r in found] == [(then, "link_down"), (then + 60, "config_change")]  # fmt: skip
    # A port that went down days ago opens no issue today.
    assert not rows("SELECT * FROM issues")
    [seen] = rows("SELECT messages,first_at,last_at FROM connector_spooled")
    assert tuple(seen) == (2, then, then + 60)


def test_a_wrong_clock_is_corrected_and_live_records_keep_their_limit(client):
    identity = paired(client)
    now = int(time.time())
    wrong = now - 7200
    sent = chunk([line(0, wrong - 100)], identity, clock=wrong)
    assert site_exchange(identity, EMPTY | {"spool": sent})["spooled"]["ok"]
    [(stamp,)] = rows("SELECT stamp FROM syslog_messages")
    assert abs(stamp - (now - 100)) < 5
    site_exchange(identity, EMPTY | {"syslog": [line(1, now - 5 * 86400)]})
    assert max(r.stamp for r in rows("SELECT stamp FROM syslog_messages")) >= now - 5


@pytest.mark.parametrize("fault", ["other", "text", "id", "many", "bomb"])
def test_a_bad_chunk_is_refused_and_the_link_stays(client, fault, monkeypatch):
    identity = paired(client)
    records = [line(0)]
    if fault == "many":
        records *= log_spool.RECORDS + 1
    if fault == "bomb":
        monkeypatch.setattr(connector_health, "MAX_CHUNK", 10)
    sent = chunk(records, identity, **({"owner": "someone"} if fault == "other" else {}))  # fmt: skip
    if fault == "text":
        sent["data"] = "%%%"
    if fault == "id":
        sent["id"] = "cd" * 8
    reply = site_exchange(identity, EMPTY | {"spool": sent})
    assert reply["spooled"] == {"id": sent["id"], "ok": False}
    assert not rows("SELECT * FROM syslog_messages")
    assert not rows("SELECT * FROM connector_spooled")


# ------------------------------------------------------------------ the computer


def table(folder, busy, idle, free=8_000_000):
    (folder / "stat").write_text(f"cpu  {busy} 0 0 {idle} 0 0 0 0 0 0\ncpu0 1 2 3\n")
    (folder / "meminfo").write_text(f"MemTotal: 16000000 kB\nMemAvailable: {free} kB\n")
    (folder / "uptime").write_text("90061.5 1.0\n")


def test_the_computers_figures(tmp_path):
    box = box_health.Box(tmp_path, proc=tmp_path, usage=roomy)
    table(tmp_path, 100, 900)
    first = box.message(0)
    assert first["cpu"]["busy"] is None and first["uptime"] == 90061
    box.delivered(0)
    assert box.message(5) is None
    table(tmp_path, 190, 910)
    second = box.message(20)
    assert (second["cpu"]["busy"], second["cpu"]["now"]) == (90.0, 90.0)
    box.delivered(20)
    table(tmp_path, 190, 1010)
    third = box.message(40)
    assert (third["cpu"]["busy"], third["cpu"]["now"], third["cpu"]["over"]) == (45.0, 0.0, 40)  # fmt: skip
    report = connector_health.clean(third, third["clock"])
    assert report["memory"]["used"] == 50.0 and report["disk"]["used"] == 20.0
    # Not Linux: the disk alone.
    bare = box_health.Box(tmp_path, proc=tmp_path / "none", usage=roomy).message(0)
    assert bare["memory"] is None and bare["disk"]["total"] == 500 * GB
    assert connector_health.judge(connector_health.clean(bare, bare["clock"])) == []


def report(used=20, free=50, busy=10.0, **extra):
    return {
        "disk": {"total": 1000, "free": 1000 - used * 10},
        "memory": {"total": 1000, "free": free * 10},
        "cpu": {"busy": busy, "now": busy, "over": 900, "cores": 4},
        "uptime": 5,
        "clock": int(time.time()),
        **extra,
    }


def codes(raw, before=()):
    held = connector_health.clean(raw, int(time.time()))
    return [p[0] for p in connector_health.judge(held, before)]


def test_what_counts_as_a_problem():
    assert codes(report()) == []
    assert codes(report(used=88)) == ["disk"]
    assert codes(report(used=97)) == ["disk-full"]
    assert codes(report(free=5)) == ["memory"]
    assert codes(report(busy=97.0)) == ["cpu"]
    assert codes(report(clock=int(time.time()) - 900)) == ["clock"]
    lost = {"messages": 0, "dropped": 9, "dropped_at": int(time.time()) - 60}
    assert codes(report(spool=lost)) == ["spool-lost"]
    assert codes(report(spool={"problem": "The disk is too full to keep logs."})) == ["spool"]  # fmt: skip
    # At the limit it neither comes nor goes with every report.
    assert codes(report(used=84)) == [] and codes(report(used=84), {"disk"}) == ["disk"]
    assert codes(report(used=80), {"disk"}) == []


@pytest.mark.parametrize("raw", [[], "x", {}, {"disk": 5, "cpu": [], "memory": {"total": 0}}, {"spool": 3, "clock": -4}, {"cpu": {"busy": 1e999}}])  # fmt: skip
def test_a_malformed_report_does_no_harm(client, raw):
    identity = paired(client)
    site_exchange(identity, EMPTY | {"box": raw})
    assert client.get(f"/connectors/{identity['uid']}/health").is_success


def test_the_page_of_a_connector(client):
    identity = paired(client)
    url = f"/connectors/{identity['uid']}/health"
    before = client.get(url).json()
    assert before["system"] is None and not before["fresh"] and before["state"]
    kept = {"messages": 4200, "bytes": 9, "limit": GB, "oldest": 5, "newest": 6}
    site_exchange(identity, EMPTY | {"box": report(used=90, spool=kept), "lan": "192.0.2.5"})  # fmt: skip
    page = client.get(url).json()
    assert page["fresh"] and page["system"]["spool"]["messages"] == 4200
    assert page["system"]["disk"]["used"] == 90.0
    assert [p["code"] for p in page["problems"]] == ["disk"]
    assert page["history"]["points"][-1]["disk"] == 90.0
    assert page["jobs"][0]["name"] == "Device monitoring"
    assert {j["state"] for j in page["jobs"]} <= {"running", "quiet", "waiting", "problem", "offline", "standby"}  # fmt: skip
    [listed] = client.get("/connectors/overview").json()["connectors"]
    assert listed["health"]["disk"] == 90.0 and len(listed["health"]["problems"]) == 1


def test_only_the_organizations_administrators_see_it(client):
    identity = paired(client)
    url = f"/connectors/{identity['uid']}/health"
    assert client.get("/connectors/nobody/health").status_code == 404
    made = client.post("/organizations", json={"name": "Other"})
    assert made.is_success, made.text
    other = made.json()["id"]
    seen = client.get(url, headers={"X-Stratum-Organization": other})
    assert seen.status_code == 404
    client.cookies.clear()
    assert client.get(url).status_code == 401


def test_a_full_disk_alerts_once_and_recovers(client):
    import db

    identity = paired(client)

    def told(old):
        with db.engine.connect() as c:
            found = connector_health.alerts(c, "default", SITE, old)
            return {key: (label, down, words) for key, label, down, words in found}

    tenant = rows("SELECT tenant FROM site_connectors")[0].tenant
    assert tenant == "default"
    site_exchange(identity, EMPTY | {"box": report()})
    assert told({}) == {}
    site_exchange(identity, EMPTY | {"box": report(used=97)})
    [(key, (label, down, words))] = told({}).items()
    assert down and label.endswith(" · disk") and "97% full" in words[0]
    site_exchange(identity, EMPTY | {"box": report()})
    [(_, (_, down, words))] = told({key: True}).items()
    assert not down and words[1] == " · back to normal"
    # While the connector is away nobody knows: no all-clear.
    with db.engine.begin() as c:
        db.run(c, "UPDATE site_connectors SET session_id=NULL")
    [(_, (_, down, _))] = told({key: True}).items()
    assert down


# ------------------------------------------------------------------ updates


@pytest.fixture
def launcher(tmp_path, monkeypatch):
    import connector_runtime

    runtime = connector_runtime.Runtime(tmp_path / "state")
    monkeypatch.setattr(runtime, "verify_folder", lambda v: {"version": v})
    monkeypatch.setattr(connector_runtime, "TRIAL_SECONDS", 0.2)
    return runtime


def test_an_outage_during_an_update_does_not_condemn_it(launcher, monkeypatch):
    good, ran = "a" * 64, []

    async def silent(host, folder, **_):
        await asyncio.sleep(30)

    async def before(host, folder, **_):
        ran.append(launcher.rejected())
        await asyncio.sleep(ran_for[0])
        launcher.healthy()  # the hub answers again

    class Module:
        def __init__(self, run):
            self.run = run

    monkeypatch.setattr(launcher, "activate", lambda v: Module(silent if v else before))
    # The old code needs as long to get through: it was the connection.
    ran_for = [0.3]
    launcher.write("trial.json", {"version": good, "tries": 0})
    asyncio.run(launcher.serve("hub", "."))
    assert ran == [[good]] and launcher.rejected() == [] and launcher.problem is None
    # The old code gets through at once: it was the update.
    ran_for[0] = 0
    launcher.write("trial.json", {"version": good, "tries": 0})
    asyncio.run(launcher.serve("hub", "."))
    assert launcher.rejected() == [good] and "rolled back" in launcher.problem


def test_a_confirmed_update_that_keeps_crashing_goes_back(launcher, monkeypatch):
    bad, good = "b" * 64, "a" * 64
    launcher.write("current.json", {"version": bad, "previous": good})
    ran = []

    class Module:
        def __init__(self, version):
            self.version = version

        async def run(self, host, folder, **_):
            ran.append(self.version)
            if self.version == bad:
                raise RuntimeError("crash")

    monkeypatch.setattr(launcher, "activate", Module)
    for _ in range(2):  # the service manager starts it again
        with pytest.raises(RuntimeError):
            asyncio.run(launcher.serve("hub", "."))
    asyncio.run(launcher.serve("hub", "."))
    assert ran == [bad, bad, bad, good]
    assert launcher.rejected() == [bad]
    # One that reached the hub in between starts counting again.
    launcher.write("current.json", {"version": good, "previous": None})
    launcher.version, launcher.mode = good, "current"
    assert not launcher.crashed() and not launcher.crashed()
    launcher.healthy()
    assert not launcher.crashed()


def test_a_restart_during_a_trial_starts_the_trial_again(launcher, monkeypatch):
    version = "c" * 64

    class Module:
        @staticmethod
        async def run(host, folder, **_):
            raise asyncio.CancelledError

    monkeypatch.setattr(launcher, "activate", lambda v: Module)
    launcher.write("trial.json", {"version": version, "tries": 0})
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(launcher.serve("hub", "."))
    assert launcher.choose() == (version, "trial")


def test_an_update_must_receive_what_the_version_before_did(launcher, tmp_path):
    import connector

    Box = types.SimpleNamespace(listening={"udp": 514, "tls": 6514})

    launcher.mode = "current"
    connector.remember_listeners(launcher, Box)
    assert connector.lost_listeners(launcher, Box) == []
    launcher.mode = "trial"
    assert connector.lost_listeners(launcher, Box) == []
    Box.listening = {"tls": 6514}
    assert connector.lost_listeners(launcher, Box) == ["udp"]
    assert connector.lost_listeners(launcher, None) == ["tls", "udp"]


# ------------------------------------------------------------------ all of it


def test_an_outage_over_loopback(client, monkeypatch, tmp_path):
    """The real connector and hub: the hub goes away, logs keep coming, the connector
    restarts meanwhile, and everything arrives once, with its own time."""
    import connector
    import connector_hub
    import connector_lab
    import connector_runtime

    pairing = prepare(client)
    host, root = "127.0.0.1", tmp_path / "pki"
    connector_lab.generate(root, host, 1)
    site = root / "site"
    (site / "pairing-code").write_text(pairing["code"])
    monkeypatch.setenv("CONNECTOR_INTAKE", "udp")
    monkeypatch.setenv("CONNECTOR_INTAKE_PORTS", "udp=0")
    monkeypatch.setenv("CONNECTOR_AGENTS", "off")
    monkeypatch.setenv("CONNECTOR_UPDATES", "0")
    monkeypatch.setattr(log_spool, "AWAY", 0.5)
    monkeypatch.setattr(log_spool, "EVERY", 0.5)
    monkeypatch.setattr(log_spool, "FLOOR", 1)
    monkeypatch.setattr(log_spool, "FREE", 0)
    boxes, state = [], tmp_path / "state"
    real = site_receiver.Intake

    def intake():
        boxes.append(real(state))
        return boxes[-1]

    monkeypatch.setattr(site_receiver, "Intake", intake)
    monkeypatch.setattr(site_receiver, "configured_ports", lambda: {"udp": free_port()})

    async def until(fn, seconds=20):
        async with asyncio.timeout(seconds):
            while not fn():
                await asyncio.sleep(0.05)

    def agent(port):
        runtime = connector_runtime.Runtime(state)
        return asyncio.create_task(
            connector.run(host, site, port=port, runtime=runtime)
        )

    async def stop(task):
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)

    def kept():
        return list((state / log_spool.FOLDER).glob("*.sealed"))

    def stored():
        return sorted(r.message for r in rows("SELECT message FROM syslog_messages"))

    async def exercise():
        port = free_tcp()
        async with connector_hub.listener(host, port, root / "hub"):
            task = agent(port)
            await until(lambda: boxes and connector.CONFIG["seal"])
            boxes[0].syslog(b"<189>%SYS-5-A: live 0", SWITCH, "udp")
            await until(lambda: len(stored()) == 1)
            url = f"/connectors/{pairing['id']}/health"
            await until(lambda: client.get(url).json()["fresh"])
        # The hub is gone.
        for i in range(1, 4):
            boxes[0].syslog(f"<189>%SYS-5-A: away {i}".encode(), SWITCH, "udp")
        await until(lambda: len(kept()) == 1)
        boxes[0].syslog(b"<189>%SYS-5-A: away 4", SWITCH, "udp")
        await stop(task)  # the computer restarts
        assert len(kept()) == 2
        assert b"away" not in b"".join(p.read_bytes() for p in state.rglob("*") if p.is_file())  # fmt: skip
        task = agent(port)
        await until(lambda: len(boxes) == 2)
        boxes[1].syslog(b"<189>%SYS-5-A: away 5", SWITCH, "udp")
        await until(lambda: len(kept()) == 3)
        async with connector_hub.listener(host, port, root / "hub"):
            await until(lambda: len(stored()) == 6 and not kept(), 40)
            boxes[1].syslog(b"<189>%SYS-5-A: live 6", SWITCH, "udp")
            await until(lambda: len(stored()) == 7)
            await stop(task)

    before = set(threading.enumerate())
    asyncio.run(exercise())
    for thread in set(threading.enumerate()) - before:
        thread.join(5)  # a last write to the database, before its folder goes away
    assert [m.split(": ")[-1] for m in stored()] == [
        *(f"away {i}" for i in range(1, 6)), "live 0", "live 6"
    ]  # fmt: skip
    assert client.get(f"/connectors/{pairing['id']}/health").json()["delivered"]["messages"] >= 5  # fmt: skip


def free_port(kind=None):
    with socket.socket(socket.AF_INET, kind or socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def free_tcp():
    return free_port(socket.SOCK_STREAM)


@pytest.mark.skipif(os.name == "nt", reason="No SIGTERM on Windows")
def test_a_stopped_service_writes_what_is_in_memory(client, tmp_path):
    """SIGTERM, as systemd and Docker send it, to a connector that has no hub."""
    # Messages from loopback are never accepted, so it sends to its own address.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.connect(("192.0.2.1", 9))
        except OSError:
            pytest.skip("No network")
        own = s.getsockname()[0]
    state = tmp_path / "state"
    state.mkdir()
    key = sealed.target("conn-1")
    config = {"digest": "0" * 64, "networks": f"{own}/32", "firewalls": [],
              "probe": None, "ports": None, "flows": None, "synthetics": None,
              "decrypted": None, "seal": key}  # fmt: skip
    (state / "site-config.json").write_text(json.dumps(config))
    code = f"""
import asyncio, connector_runtime
runtime = connector_runtime.Runtime({str(state)!r})
asyncio.run(runtime.serve("127.0.0.1", {str(tmp_path)!r}, port=9))
"""
    port = free_port()
    env = {**os.environ, "CONNECTOR_INTAKE": "udp", "CONNECTOR_AGENTS": "off",
           "CONNECTOR_INTAKE_PORTS": f"udp={port}", "MANAGEMENT_CIDRS": f"{own}/32",
           "CONNECTOR_STATE": str(state)}  # fmt: skip
    proc = subprocess.Popen([sys.executable, "-W", "ignore", "-c", code], env=env, cwd=Path(__file__).parent, stderr=subprocess.PIPE)  # fmt: skip
    try:
        # It says so once it listens.
        assert b"syslog accepted" in proc.stderr.readline()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.sendto(b"<14>before the stop", (own, port))
        time.sleep(1)
        proc.send_signal(signal.SIGTERM)
        _, errors = proc.communicate(timeout=15)
    finally:
        proc.kill()
    assert proc.returncode == 0, errors.decode()[-2000:]
    assert b"Traceback" not in errors
    [path] = (state / "log-spool").iterdir()
    assert b"before the stop" not in path.read_bytes()
    assert b"before the stop" in zlib.decompress(
        sealed.open_sealed(path.read_bytes(), "conn-1")
    )


assert login  # used by the fixtures of test_receiver_ports
