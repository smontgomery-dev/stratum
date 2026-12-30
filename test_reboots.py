"""Scheduled restarts, site time zones and device clock checks.

Synthetic replies through httpx.MockTransport only."""

import asyncio
import email.utils
import json
import time

import httpx
import pytest
from fastapi import HTTPException

import db
import drivers
import poll
import reboots
import site_jobs
from conftest import site_exchange
from test_app import login
from test_workflows import enroll

ACCOUNT = ("admin", "fixture-secret")
ADDRESS = "192.0.2.20"


@pytest.fixture(autouse=True)
def cidrs(monkeypatch):
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")


def turn_on(client, name="restart"):
    r = client.post("/settings/device-writes", json={"enabled": True, "name": name})
    assert r.is_success, r.text
    return r.json()


# ---------------------------------------------------------------- time zones


def test_wall_clock_to_utc():
    # 02:00 in New York on a winter night is 07:00 UTC; in summer 06:00 UTC.
    assert reboots.to_utc("2027-01-10", "02:00", "America/New_York") == 1799564400
    assert reboots.to_utc("2027-07-10", "02:00", "America/New_York") == 1815199200
    view = reboots.describe(1799564400, "America/New_York")
    assert view == {"local": "2027-01-10T02:00", "abbr": "EST", "offset": "UTC-05:00"}


def test_daylight_saving_gaps_and_repeats():
    # 2027-03-14 02:30 does not exist in New York; 2027-11-07 01:30 happens twice.
    with pytest.raises(HTTPException) as gap:
        reboots.to_utc("2027-03-14", "02:30", "America/New_York")
    assert "does not happen" in gap.value.detail
    with pytest.raises(HTTPException) as twice:
        reboots.to_utc("2027-11-07", "01:30", "America/New_York")
    assert "happens twice" in twice.value.detail
    with pytest.raises(HTTPException):
        reboots.to_utc("2027-01-10", "02:00", "Mars/Olympus")
    with pytest.raises(HTTPException):
        reboots.to_utc("2027-02-30", "02:00", "UTC")


def test_site_time_zone(client):
    login(client)
    enroll(client)
    assert "America/Chicago" in client.get("/timezones").json()
    assert (
        client.post(
            "/sites/sandbox/timezone", json={"timezone": "Nowhere/Here"}
        ).status_code
        == 422
    )
    r = client.post("/sites/sandbox/timezone", json={"timezone": "America/Chicago"})
    assert r.is_success, r.text
    sites = client.get("/inventory").json()["sites"]
    assert any(s["timezone"] == "America/Chicago" for s in sites)
    login(client, "viewer")
    assert (
        client.post("/sites/sandbox/timezone", json={"timezone": "UTC"}).status_code
        == 403
    )


# ---------------------------------------------------------------- device calls


def http(handler):
    calls = []

    def reply(request):
        calls.append((request.method, request.url.path, request.url.params, request))
        return handler(request)

    return httpx.MockTransport(reply), calls


def xe_handler(offset=0.0, ntp="synced", reload_status=200):
    def handler(request):
        path = request.url.path
        if path.endswith("current-time"):
            moment = time.strftime(
                "%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(time.time() + offset)
            )
            return httpx.Response(
                200,
                json={"Cisco-IOS-XE-device-hardware-oper:current-time": moment},
            )
        if path.endswith("ntp-status-info"):
            if ntp == "none":
                return httpx.Response(404)
            status = "ntp-peer-sys-peer" if ntp == "synced" else "ntp-peer-rejected"
            return httpx.Response(
                200,
                json={
                    "Cisco-IOS-XE-ntp-oper:ntp-status-info": {
                        "ntp-associations": [{"peer-selection-status": status}]
                    }
                },
            )
        if path.endswith("cisco-ia:save-config"):
            return httpx.Response(
                200,
                json={"cisco-ia:output": {"result": "Save running-config successful"}},
            )
        if path.endswith("Cisco-IOS-XE-rpc:reload"):
            return httpx.Response(reload_status)
        return httpx.Response(404)

    return handler


def test_iosxe_restart_checks_clock_first():
    transport, calls = http(xe_handler())
    job = {"server": time.time(), "received": time.time(), "save": True}
    out = asyncio.run(drivers.restart("iosxe", ADDRESS, ACCOUNT, job, transport))
    assert out["code"] == "sent" and out["clock"]["verdict"] == "ok"
    assert abs(out["clock"]["offset"]) < 5 and out["clock"]["ntp"] == "synced"
    paths = [c[1] for c in calls]
    assert paths[-2].endswith("save-config") and paths[-1].endswith("rpc:reload")
    body = json.loads(calls[-1][3].content)["Cisco-IOS-XE-rpc:input"]
    assert body["force"] is True

    # Ten minutes off: nothing is sent.
    transport, calls = http(xe_handler(offset=600))
    out = asyncio.run(drivers.restart("iosxe", ADDRESS, ACCOUNT, job, transport))
    assert out["code"] == "clock" and 590 < out["clock"]["offset"] < 610
    assert not any("reload" in c[1] for c in calls)

    # NTP configured but not synchronized: refused.
    transport, calls = http(xe_handler(ntp="unsynced"))
    out = asyncio.run(drivers.restart("iosxe", ADDRESS, ACCOUNT, job, transport))
    assert out["code"] == "ntp" and not any("reload" in c[1] for c in calls)

    # No NTP at all, clock right: allowed.
    transport, _ = http(xe_handler(ntp="none"))
    out = asyncio.run(drivers.restart("iosxe", ADDRESS, ACCOUNT, job, transport))
    assert out["code"] == "sent" and out["clock"]["ntp"] == "none"

    transport, _ = http(xe_handler(reload_status=403))
    out = asyncio.run(drivers.restart("iosxe", ADDRESS, ACCOUNT, job, transport))
    assert out["code"] == "refused"


def test_poller_clock_skew_is_not_the_devices_fault():
    # A connector host whose clock runs 15 minutes fast: the device clock is right.
    transport, _ = http(xe_handler())
    server = time.time()
    job = {"server": server - 900, "received": server, "save": False}
    out = asyncio.run(drivers.read_clock("iosxe", ADDRESS, ACCOUNT, job, transport))
    assert out["verdict"] == "clock"  # 900 s ahead of what the server sent
    job = {"server": server - 900, "received": server}
    transport, _ = http(xe_handler(offset=-900))
    out = asyncio.run(drivers.read_clock("iosxe", ADDRESS, ACCOUNT, job, transport))
    assert out["verdict"] == "ok" and abs(out["offset"]) < 5


def test_date_header_clock_and_eos_restart():
    def handler(request):
        body = json.loads(request.content)
        cmds = body["params"]["cmds"]
        headers = {"Date": email.utils.formatdate(time.time() - 3600, usegmt=True)}
        if cmds == ["show clock"]:
            return httpx.Response(200, headers=headers, json={"result": [{}]})
        return httpx.Response(200, json={"result": [{}, {}]})

    transport, calls = http(handler)
    job = {"server": time.time(), "received": time.time()}
    out = asyncio.run(drivers.restart("eos", ADDRESS, ACCOUNT, job, transport))
    assert out["code"] == "clock" and -3610 < out["clock"]["offset"] < -3590
    assert len(calls) == 1


def test_aoscx_restarts_the_running_image():
    seen = []

    def handler(request):
        path = request.url.path
        if path.endswith(("/login", "/logout")):
            return httpx.Response(200)
        if path.endswith("/firmware"):
            return httpx.Response(
                200,
                headers={"Date": email.utils.formatdate(time.time(), usegmt=True)},
                json={
                    "current_version": "FL.10.13.1000",
                    "primary_version": "FL.10.12.1000",
                    "secondary_version": "FL.10.13.1000",
                },
            )
        if path.endswith("/boot"):
            seen.append(request.url.params.get("image"))
            return httpx.Response(200)
        return httpx.Response(404)

    transport, _ = http(handler)
    job = {"server": time.time(), "received": time.time()}
    out = asyncio.run(drivers.restart("aoscx", ADDRESS, ACCOUNT, job, transport))
    assert out["code"] == "sent" and seen == ["secondary"]


def test_dropped_connection_after_sending_counts_as_sent():
    def handler(request):
        if request.url.path.endswith("rpc:reload"):
            raise httpx.RemoteProtocolError("closed", request=request)
        return xe_handler(ntp="none")(request)

    transport, _ = http(handler)
    job = {"server": time.time(), "received": time.time()}
    out = asyncio.run(drivers.restart("iosxe", ADDRESS, ACCOUNT, job, transport))
    assert out["code"] == "sent"


# ---------------------------------------------------------------- schedule flow


class Driver:
    transport = None

    async def collect(self, address, username, password):
        return {"status": "online", "release": "17.12.4", "ports": []}


class Down:
    transport = None

    async def collect(self, address, username, password):
        raise TimeoutError()


def poll_now(uid):
    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET due=0,until_at=0,lease=NULL WHERE id=:i", i=uid)


def test_schedule_and_restart(client, monkeypatch):
    login(client)
    uid = enroll(client)
    url = f"/devices/{uid}/restart"
    view = client.get(url).json()
    assert view["support"] == "api" and "Device writes" in view["blocked"]
    turn_on(client)

    # A clock check rides on the next poll.
    clocks, restarts = [], []

    async def fake_clock(platform, address, account, job, transport=None):
        clocks.append(job)
        return {"offset": 0.4, "ntp": "synced", "verdict": "ok"}

    async def fake_restart(platform, address, account, job, transport=None):
        restarts.append(job)
        return {"code": "sent", "clock": {"offset": 0.2, "ntp": "synced"}}

    monkeypatch.setattr(poll, "read_clock", fake_clock)
    monkeypatch.setattr(poll, "restart", fake_restart)
    assert client.post(f"/devices/{uid}/clock").json()["clock"]["state"] == "checking"
    assert asyncio.run(poll.once(Driver()))
    clock = client.get(url).json()["clock"]
    assert clock["state"] == "ok" and clock["offset"] == 0.4 and clock["fresh"]
    assert clocks and clocks[0]["received"] == clocks[0]["server"]

    # The site needs a time zone first.
    day = time.strftime("%Y-%m-%d", time.gmtime(time.time() + 2 * 86400))
    body = {"date": day, "time": "03:00", "reason": "Memory leak", "save": True}
    r = client.post(url, json=body)
    assert r.status_code == 422 and "time zone" in r.json()["detail"]
    client.post("/sites/sandbox/timezone", json={"timezone": "America/Chicago"})
    r = client.post(url, json=dict(body, date="2020-01-01"))
    assert r.status_code == 422 and "5 minutes" in r.json()["detail"]
    view = client.post(url, json=body).json()
    pending = view["pending"]
    assert pending["state"] == "scheduled" and pending["local"] == f"{day}T03:00"
    assert pending["abbr"] in ("CST", "CDT") and pending["save_first"]
    assert client.post(url, json=body).status_code == 409

    # Not due yet: a poll carries no restart.
    poll_now(uid)
    assert asyncio.run(poll.once(Driver())) and not restarts

    # Due: the nudge makes it poll at once, and the restart rides on that poll.
    with db.engine.begin() as c:
        db.run(c, "UPDATE reboot_schedules SET at=:t", t=db.now() - 5)
        db.run(c, "UPDATE devices SET due=:d", d=db.now() + 999)
    assert asyncio.run(poll.once(Driver()))
    assert restarts and restarts[0]["save"] is True
    pending = client.get(url).json()["pending"]
    assert pending["state"] == "sent" and pending["outcome"] == "Restart sent."

    # The device goes quiet, then answers again.
    poll_now(uid)
    assert asyncio.run(poll.once(Down()))
    assert client.get(url).json()["pending"]["state"] == "down"
    poll_now(uid)
    assert asyncio.run(poll.once(Driver()))
    view = client.get(url).json()
    assert view["pending"] is None and view["history"][0]["state"] == "done"
    assert view["history"][0]["outcome"] == "Back online."
    with db.engine.begin() as c:
        actions = [r[0] for r in db.run(c, "SELECT action FROM audit ORDER BY stamp")]
    assert any(a.startswith("Restart scheduled for") for a in actions)
    assert "Scheduled restart sent" in actions
    assert "Scheduled restart finished" in actions
    listed = client.get("/restarts").json()
    assert listed and listed[0]["device_name"]


def test_the_lease_leaves_room_for_a_clock_check(client):
    login(client)
    uid = enroll(client)
    assert client.post(f"/devices/{uid}/clock").is_success
    assert poll.claim()["clock"]
    with db.engine.connect() as c:
        until = db.run(c, "SELECT until_at FROM devices WHERE id=:i", i=uid).scalar()
    assert until - db.now() > 120


def test_bad_clock_blocks_scheduling(client, monkeypatch):
    login(client)
    uid = enroll(client)
    turn_on(client)
    client.post("/sites/sandbox/timezone", json={"timezone": "Europe/Berlin"})

    async def skewed(platform, address, account, job, transport=None):
        return {"offset": -754.0, "ntp": "unsynced", "verdict": "clock"}

    monkeypatch.setattr(poll, "read_clock", skewed)
    client.post(f"/devices/{uid}/clock")
    asyncio.run(poll.once(Driver()))
    clock = client.get(f"/devices/{uid}/restart").json()["clock"]
    assert clock["state"] == "failed" and "13 minutes" in clock["message"]
    day = time.strftime("%Y-%m-%d", time.gmtime(time.time() + 2 * 86400))
    r = client.post(
        f"/devices/{uid}/restart",
        json={"date": day, "time": "03:00", "reason": "test"},
    )
    assert r.status_code == 409 and "13 minutes" in r.json()["detail"]


def test_clock_refusal_at_restart_time_and_cancel(client, monkeypatch):
    login(client)
    uid = enroll(client)
    turn_on(client)
    client.post("/sites/sandbox/timezone", json={"timezone": "UTC"})
    with db.engine.begin() as c:
        db.run(
            c,
            "INSERT INTO device_clocks(device,requested,checked,report) VALUES(:i,:t,:t,:r)",
            i=uid,
            t=db.now(),
            r=json.dumps({"offset": 1.0, "ntp": "synced", "verdict": "ok"}),
        )
    day = time.strftime("%Y-%m-%d", time.gmtime(time.time() + 2 * 86400))
    url = f"/devices/{uid}/restart"
    view = client.post(url, json={"date": day, "time": "04:00", "reason": "x"}).json()
    sid = view["pending"]["id"]

    # Cancel, then schedule again.
    assert client.post(f"/restarts/{sid}/cancel").json()["pending"] is None
    assert client.post(f"/restarts/{sid}/cancel").status_code == 409
    view = client.post(url, json={"date": day, "time": "04:00", "reason": "x"}).json()

    async def drifted(platform, address, account, job, transport=None):
        return {"code": "clock", "clock": {"offset": 400.0, "ntp": "synced"}}

    monkeypatch.setattr(poll, "restart", drifted)
    with db.engine.begin() as c:
        db.run(
            c, "UPDATE reboot_schedules SET at=:t WHERE state='scheduled'", t=db.now()
        )
    poll_now(uid)
    asyncio.run(poll.once(Driver()))
    history = client.get(url).json()["history"]
    last = next(h for h in history if h["state"] != "cancelled")
    assert last["state"] == "failed" and "7 minutes" in last["outcome"]

    # A slot no poll reached in 15 minutes is missed, never sent late.
    client.post(url, json={"date": day, "time": "05:00", "reason": "x"})
    with db.engine.begin() as c:
        db.run(
            c,
            "UPDATE reboot_schedules SET at=:t WHERE state='scheduled'",
            t=db.now() - reboots.LATE - 60,
        )
        assert reboots.claim(c, uid) is None
    assert "missed" in [h["state"] for h in client.get(url).json()["history"]]


def test_no_answer_and_not_back(client):
    login(client)
    uid = enroll(client)
    with db.engine.begin() as c:
        for sid, state in (("a", "sending"), ("b", "down")):
            db.run(
                c,
                """INSERT INTO reboot_schedules(id,tenant,site,device,at,timezone,local_time,
                reason,actor,created,state,sent) VALUES(:id,'default','sandbox',:d,:t,'UTC','x','r','admin',:t,:s,:t)""",
                id=sid,
                d=uid,
                t=db.now() - reboots.RETURN - 60,
                s=state,
            )
        reboots.expire(c)
        states = dict(db.run(c, "SELECT id,state FROM reboot_schedules").all())
    assert states == {"a": "failed", "b": "not_back"}


def test_connector_site_restart(client):
    import connector_hub as hub
    import connectors
    from test_connectors import EMPTY, prepare

    pairing = prepare(client)
    identity = connectors.authenticate("cert1", pairing["code"])
    with db.engine.begin() as c:
        uid = db.run(c, "SELECT id FROM devices WHERE address=:a", a=ADDRESS).scalar()
        db.run(c, "UPDATE devices SET platform='iosxe' WHERE id=:i", i=uid)
        site = db.run(c, "SELECT site FROM devices WHERE id=:i", i=uid).scalar()
    turn_on(client)
    client.post(f"/sites/{site}/timezone", json={"timezone": "America/New_York"})
    client.post(f"/devices/{uid}/clock")
    job = site_exchange(identity, EMPTY)["poll"]
    assert job["clock"]["server"] and job["restart"] is None
    site_exchange(
        identity,
        {
            "poll": {
                "id": job["id"],
                "result": {
                    "status": "online",
                    "_clock": {"offset": 2.5, "ntp": "synced", "verdict": "ok"},
                },
            },
            "check": None,
        },
    )
    url = f"/devices/{uid}/restart"
    assert client.get(url).json()["clock"]["offset"] == 2.5
    day = time.strftime("%Y-%m-%d", time.gmtime(time.time() + 2 * 86400))
    client.post(url, json={"date": day, "time": "02:00", "reason": "x"})
    with db.engine.begin() as c:
        db.run(c, "UPDATE reboot_schedules SET at=:t", t=db.now())
        db.run(
            c,
            "UPDATE devices SET due=0,until_at=0,lease=NULL,remote_owner=NULL WHERE id=:i",
            i=uid,
        )
    job = site_exchange(identity, EMPTY)["poll"]
    assert job["restart"]["save"] is True
    with db.engine.begin() as c:
        lease = db.run(c, "SELECT until_at FROM devices WHERE id=:i", i=uid).scalar()
    assert lease >= db.now() + hub.LONG_POLL - 5
    # The hub keeps only a fixed code and the clock numbers.
    site_exchange(
        identity,
        {
            "poll": {
                "id": job["id"],
                "result": {
                    "status": "online",
                    "_restart": {
                        "code": "sent",
                        "clock": {"offset": 1, "ntp": "synced", "extra": "<b>x</b>"},
                    },
                },
            },
            "check": None,
        },
    )
    pending = client.get(url).json()["pending"]
    assert pending["state"] == "sent" and "extra" not in pending["clock"]


def test_connector_runs_clock_and_restart(monkeypatch):

    async def observe(*args, **kwargs):
        return {"status": "online"}

    calls = []

    async def clock(platform, address, account, job):
        calls.append(("clock", job))
        return {"offset": 0, "ntp": "none", "verdict": "ok"}

    async def restart(platform, address, account, job):
        calls.append(("restart", job))
        return {"code": "sent", "clock": {}}

    monkeypatch.setattr(site_jobs, "observe", observe)
    monkeypatch.setattr(site_jobs, "read_clock", clock)
    monkeypatch.setattr(site_jobs, "restart", restart)
    job = {
        "platform": "iosxe",
        "address": ADDRESS,
        "username": "u",
        "password": "p",
        "clock": {"server": 1},
        "restart": {"id": "x", "server": 1, "save": True},
    }
    result = asyncio.run(site_jobs.execute("poll", job))
    assert result["_restart"]["code"] == "sent" and result["_clock"]["verdict"] == "ok"
    assert [k for k, _ in calls] == ["clock", "restart"]
    assert calls[1][1]["received"] >= time.time() - 5
    assert site_jobs.limit("poll", job) == site_jobs.LONG_POLL
    assert site_jobs.limit("poll", {"platform": "iosxe"}) == site_jobs.LIMITS["poll"]


def test_unsupported_platforms(client):
    login(client)
    uid = enroll(client, platform="ios", name="old", address="192.0.2.33")
    view = client.get(f"/devices/{uid}/restart").json()
    assert view["support"] == "manual" and view["detail"] == "reload"
    assert client.post(f"/devices/{uid}/clock").status_code == 409


def test_uptime_confirms_or_refutes_a_restart(client):
    login(client)
    uid = enroll(client)
    t = db.now()

    def add(sid, state, sent):
        db.run(
            c,
            """INSERT INTO reboot_schedules(id,tenant,site,device,at,timezone,local_time,
            reason,actor,created,state,sent) VALUES(:id,'default','sandbox',:d,:s,'UTC','x','r','admin',:s,:st,:s)""",
            id=sid,
            d=uid,
            s=sent,
            st=state,
        )

    def state(sid):
        return db.run(
            c, "SELECT state,outcome FROM reboot_schedules WHERE id=:i", i=sid
        ).first()

    with db.engine.begin() as c:
        # Answering right after the restart was sent, but booted after it: done at once.
        add("a", "sent", t - 60)
        reboots.after_poll(c, uid, True, booted=t - 30)
        assert state("a") == ("done", "Restarted and back online.")
        # Still up since before the restart: wait, then call it failed.
        add("b", "sent", t - 60)
        reboots.after_poll(c, uid, True, booted=t - 86400)
        assert state("b")[0] == "sent"
        db.run(c, "UPDATE reboot_schedules SET sent=:s WHERE id='b'", s=t - 11 * 60)
        reboots.after_poll(c, uid, True, booted=t - 86400)
        assert state("b")[0] == "failed" and "did not restart" in state("b")[1]
        # No uptime from this platform: the old inference stands.
        add("c", "down", t - 300)
        reboots.after_poll(c, uid, True)
        assert state("c") == ("done", "Back online.")


def test_task_targets_and_open_restarts_stay_listed(client):
    """Scheduled tasks › Schedule a task lists devices with what each supports, and an
    upcoming restart stays on the page however many finished ones follow it."""
    login(client)
    xe = enroll(client)
    old = enroll(client, platform="ios", name="old", address="192.0.2.33")
    view = client.get("/tasks/devices").json()
    assert view["restarts_on"] is False and view["updates_on"] is False
    found = {d["id"]: d for d in view["devices"]}
    assert found[xe]["restart"] == "api" and found[xe]["software"] is True
    assert found[old]["restart"] == "manual" and found[old]["software"] is False
    assert not found[xe]["restart_open"] and view["zones"] == {"sandbox": ""}
    turn_on(client)
    client.post("/sites/sandbox/timezone", json={"timezone": "America/Chicago"})

    t = db.now()
    with db.engine.begin() as c:
        tenant = db.run(c, "SELECT tenant FROM devices WHERE id=:i", i=xe).scalar()
        row = {
            "tenant": tenant,
            "site": "sandbox",
            "device": xe,
            "tz": "America/Chicago",
            "local": "2030-01-01T02:00",
        }
        db.run(
            c,
            """INSERT INTO reboot_schedules(id,tenant,site,device,at,timezone,local_time,reason,actor,created,state)
            VALUES('open',:tenant,:site,:device,:at,:tz,:local,'Patch','admin',:t,'scheduled')""",
            at=t + 86400,
            t=t - 9999,
            **row,
        )
        for n in range(60):
            db.run(
                c,
                """INSERT INTO reboot_schedules(id,tenant,site,device,at,timezone,local_time,reason,actor,created,state)
                VALUES(:id,:tenant,:site,:device,:at,:tz,:local,'Old','admin',:t,'done')""",
                id=f"done{n}",
                at=t - 86400,
                t=t - n,
                **row,
            )
    listed = client.get("/restarts").json()
    assert listed[0]["id"] == "open" and len(listed) == 51
    view = client.get("/tasks/devices?site=sandbox").json()
    found = {d["id"]: d for d in view["devices"]}
    assert (
        view["restarts_on"]
        and found[xe]["restart_open"]
        and view["zones"] == {"sandbox": "America/Chicago"}
    )
    assert client.get("/tasks/devices?site=elsewhere").json()["devices"] == []
