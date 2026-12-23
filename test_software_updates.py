"""Scheduled software updates for Catalyst 9000 switches.

Synthetic RESTCONF replies through httpx.MockTransport; SSH and SCP are stubbed."""

import asyncio
import contextlib
import hashlib
import json
import time
from datetime import datetime
from zoneinfo import ZoneInfo

import httpx
import pytest

import connector_hub as hub
import db
import drivers
import poll
import software_updates as su
from test_app import login
from test_workflows import enroll

ADDRESS = "192.0.2.20"
IMAGE = "cat9k_iosxe.17.15.03.SPA.bin"
KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"


@pytest.fixture(autouse=True)
def setup(monkeypatch, tmp_path):
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    monkeypatch.setattr(su, "FOLDER", tmp_path / "software")
    monkeypatch.setattr(su, "INCOMING", tmp_path / "software" / "incoming")


def upload(client, name=IMAGE, data=b"x" * 40_000_000, published=""):
    started = client.post(
        "/software/uploads", json={"filename": name, "size": len(data)}
    )
    assert started.is_success, started.text
    uid, chunk = started.json()["id"], started.json()["chunk"]
    offset = 0
    while offset < len(data):
        r = client.put(
            f"/software/uploads/{uid}?offset={offset}",
            content=data[offset : offset + chunk],
        )
        assert r.is_success, r.text
        offset = r.json()["received"]
    return client.post(f"/software/uploads/{uid}/finish", json={"published": published})


def ready(client, uid, timezone="America/New_York"):
    """Writes on, a time zone, a confirmed SSH key and a fresh good clock check."""
    client.post("/settings/device-writes", json={"enabled": True, "name": "firmware"})
    site = client.get(f"/devices/{uid}/software").json()["site"]
    client.post(f"/sites/{site}/timezone", json={"timezone": timezone})
    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET ssh_key=:k WHERE id=:i", k=KEY, i=uid)
        db.run(c, "DELETE FROM device_clocks WHERE device=:i", i=uid)
        db.run(
            c,
            "INSERT INTO device_clocks(device,requested,checked,report) VALUES(:i,:t,:t,:r)",
            i=uid,
            t=db.now(),
            r=json.dumps({"offset": 0.3, "ntp": "synced", "verdict": "ok"}),
        )


def day(offset_days=2):
    return time.strftime("%Y-%m-%d", time.gmtime(time.time() + offset_days * 86400))


def test_image_names_and_models():
    assert su.parse_name("cat9k_lite_iosxe.17.12.04.SPA.bin") == (
        "cat9k_lite_iosxe",
        "17.12.04",
    )
    assert su.parse_name("cat9k_iosxe.26.02.01.SPA.bin") == ("cat9k_iosxe", "26.02.01")
    assert su.parse_name("c2960x-universalk9-mz.152-7.E9.bin") is None
    assert su.parse_name("cat9k_iosxe.17.12.04.SPA.bin.exe") is None
    assert su.fits("cat9k_lite_iosxe", "C9200-48P") and su.fits(
        "cat9k_lite_iosxe", "C9200CX-12P-2X2G"
    )
    assert not su.fits("cat9k_lite_iosxe", "C9300-48P")
    assert su.fits("cat9k_iosxe", "C9300-48UXM") and not su.fits(
        "cat9k_iosxe", "C9200L-24P-4G"
    )
    assert drivers.release_numbers("Version 17.12.04.0.5523") == (17, 12, 4)
    assert drivers.release_numbers("17.12.4") == drivers.release_numbers("17.12.04")


def test_upload_in_chunks(client):
    login(client)
    data = bytes(range(256)) * 160_000
    r = upload(client, data=data, published=hashlib.md5(data).hexdigest())
    assert r.is_success, r.text
    image = r.json()
    assert image["version"] == "17.15.03" and image["published"] == "md5"
    assert image["sha512"] == hashlib.sha512(data).hexdigest() and image["present"]
    assert [i["id"] for i in client.get("/software/images").json()] == [image["id"]]
    # A wrong published checksum keeps nothing.
    bad = upload(client, data=b"y" * 1000, published="0" * 32)
    assert bad.status_code == 422 and "does not match" in bad.json()["detail"]
    assert len(client.get("/software/images").json()) == 1
    # Only Catalyst 9000 install images, with their Cisco names.
    r = client.post("/software/uploads", json={"filename": "evil.sh", "size": 10})
    assert r.status_code == 422
    assert client.post(f"/software/images/{image['id']}/delete").is_success
    assert client.get("/software/images").json() == []
    login(client, "viewer")
    assert (
        client.post(
            "/software/uploads", json={"filename": IMAGE, "size": 10}
        ).status_code
        == 403
    )


def test_resume_after_a_lost_chunk(client):
    login(client)
    started = client.post(
        "/software/uploads", json={"filename": IMAGE, "size": 30}
    ).json()
    uid = started["id"]
    assert (
        client.put(f"/software/uploads/{uid}?offset=0", content=b"a" * 10).json()[
            "received"
        ]
        == 10
    )
    # A retried chunk at the wrong offset is told where to resume.
    assert (
        client.put(f"/software/uploads/{uid}?offset=0", content=b"a" * 10).json()[
            "received"
        ]
        == 10
    )
    assert client.post(f"/software/uploads/{uid}/finish", json={}).status_code == 409
    client.put(f"/software/uploads/{uid}?offset=10", content=b"b" * 20)
    assert client.post(f"/software/uploads/{uid}/finish", json={}).is_success


def test_schedule_checks(client):
    login(client)
    uid = enroll(client)
    image = upload(client).json()
    view = client.get(f"/devices/{uid}/software").json()
    assert view["supported"] and view["images"][0]["fits"]
    assert any("Device writes" in p for p in view["problems"])
    body = {"image": image["id"], "date": day(), "time": "02:00"}
    r = client.post(f"/devices/{uid}/software", json=body)
    assert r.status_code == 409 and "Device writes" in r.json()["detail"]
    ready(client, uid)
    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET ssh_key=NULL WHERE id=:i", i=uid)
    r = client.post(f"/devices/{uid}/software", json=body)
    assert r.status_code == 409 and "SSH host key" in r.json()["detail"]
    ready(client, uid)
    # Wrong family for the model.
    lite = upload(
        client, name="cat9k_lite_iosxe.17.15.03.SPA.bin", data=b"z" * 100
    ).json()
    r = client.post(f"/devices/{uid}/software", json=dict(body, image=lite["id"]))
    assert r.status_code == 409 and "Catalyst 9200" in r.json()["detail"]
    # Too soon to stage first: midnight today at the site, which has passed.
    # The date is the site's (New York), not UTC, where it is already tomorrow
    # for the first hours of each UTC day.
    today = datetime.now(ZoneInfo("America/New_York")).strftime("%Y-%m-%d")
    r = client.post(
        f"/devices/{uid}/software",
        json=dict(body, date=today, time="00:00"),
    )
    assert r.status_code == 422
    view = client.post(f"/devices/{uid}/software", json=body).json()
    assert (
        view["pending"]["state"] == "staging"
        and view["pending"]["from_version"] == "17.12"
    )
    assert client.post(f"/devices/{uid}/software", json=body).status_code == 409
    # Cancel before anything runs on the switch.
    jid = view["pending"]["id"]
    assert client.post(f"/software/jobs/{jid}/cancel").json()["pending"] is None
    assert client.post(f"/software/jobs/{jid}/cancel").status_code == 409


class Online:
    transport = None

    def __init__(self, release):
        self.release = release

    async def collect(self, address, username, password):
        return {
            "status": "online",
            "release": self.release,
            "model": "C9300-48P",
            "ports": [],
        }


class Down:
    transport = None

    async def collect(self, address, username, password):
        raise TimeoutError()


def poll_with(uid, driver):
    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET due=0,until_at=0,lease=NULL WHERE id=:i", i=uid)
    assert asyncio.run(poll.once(driver))


def test_central_stage_activate_commit(client, monkeypatch):
    login(client)
    uid = enroll(client)
    image = upload(client).json()
    ready(client, uid)
    view = client.post(
        f"/devices/{uid}/software",
        json={
            "image": image["id"],
            "date": day(),
            "time": "02:00",
            "abort_minutes": 45,
        },
    ).json()
    jid = view["pending"]["id"]
    steps = []

    async def step(job, path=None, progress=None, transport=None):
        steps.append((job["step"], job))
        if job["step"] == "stage":
            assert path.name == IMAGE and path.is_file()
            assert job["host_key"] == KEY and job["md5"] == image["md5"]
            progress("copy", 50, 100)
            return {"code": "staged"}
        if job["step"] == "activate":
            assert job["abort_minutes"] == 45
            return {"code": "sent", "clock": {"offset": 0.5, "ntp": "synced"}}
        return {"code": "committed"}

    monkeypatch.setattr(su, "firmware_step", step)
    assert asyncio.run(su.run_local())
    pending = client.get(f"/devices/{uid}/software").json()["pending"]
    assert pending["state"] == "staged" and pending["staged"]
    # Not time yet: nothing to do.
    assert not asyncio.run(su.run_local())
    with db.engine.begin() as c:
        db.run(c, "UPDATE firmware_jobs SET at=:t", t=db.now() - 5)
    assert asyncio.run(su.run_local())
    pending = client.get(f"/devices/{uid}/software").json()["pending"]
    assert pending["state"] == "reloading" and "17.15.03" in pending["detail"]
    # Reloading: down, then twice on the new release, then commit.
    poll_with(uid, Down())
    assert client.get(f"/devices/{uid}/software").json()["pending"]["step"] == "down"
    poll_with(uid, Online("17.15.3"))
    assert (
        client.get(f"/devices/{uid}/software").json()["pending"]["state"] == "reloading"
    )
    poll_with(uid, Online("17.15.3"))
    assert (
        client.get(f"/devices/{uid}/software").json()["pending"]["state"]
        == "committing"
    )
    assert asyncio.run(su.run_local())
    view = client.get(f"/devices/{uid}/software").json()
    done = view["history"][0]
    assert view["pending"] is None and done["state"] == "done"
    assert done["detail"] == "Committed. The switch runs 17.15.03."
    assert [s for s, _ in steps] == ["stage", "activate", "commit"]
    with db.engine.begin() as c:
        actions = [r[0] for r in db.run(c, "SELECT action FROM audit ORDER BY stamp")]
    assert "Software update staged" in actions and "Software update finished" in actions
    assert client.get("/software/jobs").json()[0]["id"] == jid


def test_rollback_and_stage_failures(client, monkeypatch):
    login(client)
    uid = enroll(client)
    image = upload(client).json()
    ready(client, uid)
    body = {"image": image["id"], "date": day(), "time": "03:00"}

    async def no_space(job, path=None, progress=None, transport=None):
        return {"code": "space", "free": 300 * 1024**2, "need": 2 * 1024**3}

    monkeypatch.setattr(su, "firmware_step", no_space)
    client.post(f"/devices/{uid}/software", json=body)
    asyncio.run(su.run_local())
    failed = client.get(f"/devices/{uid}/software").json()["history"][0]
    assert (
        failed["state"] == "failed"
        and "300.0 MB free, 2.0 GB needed" in failed["detail"]
    )

    async def fine(job, path=None, progress=None, transport=None):
        return {
            "code": {"stage": "staged", "activate": "sent"}[job["step"]],
            "clock": {},
        }

    monkeypatch.setattr(su, "firmware_step", fine)
    client.post(f"/devices/{uid}/software", json=body)
    asyncio.run(su.run_local())
    with db.engine.begin() as c:
        db.run(c, "UPDATE firmware_jobs SET at=:t WHERE state='staged'", t=db.now())
    asyncio.run(su.run_local())
    poll_with(uid, Down())
    poll_with(uid, Online("17.12"))
    last = client.get(f"/devices/{uid}/software").json()["history"][0]
    assert last["state"] == "rolled_back" and "Nothing was committed" in last["detail"]

    # A reload faster than the poll interval: no failed poll, but the uptime shows it.
    client.post(f"/devices/{uid}/software", json=body)
    asyncio.run(su.run_local())
    with db.engine.begin() as c:
        db.run(c, "UPDATE firmware_jobs SET at=:t WHERE state='staged'", t=db.now())
    asyncio.run(su.run_local())
    with db.engine.begin() as c:
        su.after_poll(
            c,
            uid,
            {
                "status": "online",
                "release": "17.12.4",
                "stamp": db.now(),
                "uptime_seconds": 10**6,
            },
        )
        assert db.run(
            c, "SELECT state FROM firmware_jobs WHERE state='reloading'"
        ).first()
        su.after_poll(
            c,
            uid,
            {
                "status": "online",
                "release": "17.12.4",
                "stamp": db.now(),
                "uptime_seconds": 1,
            },
        )
    last = client.get(f"/devices/{uid}/software").json()["history"][0]
    assert last["state"] == "rolled_back"


def test_activation_refused_when_clock_drifted(client, monkeypatch):
    login(client)
    uid = enroll(client)
    image = upload(client).json()
    ready(client, uid)

    async def drift(job, path=None, progress=None, transport=None):
        if job["step"] == "stage":
            return {"code": "staged"}
        return {"code": "clock", "clock": {"offset": -900.0, "ntp": "unsynced"}}

    monkeypatch.setattr(su, "firmware_step", drift)
    client.post(
        f"/devices/{uid}/software",
        json={"image": image["id"], "date": day(), "time": "03:00"},
    )
    asyncio.run(su.run_local())
    with db.engine.begin() as c:
        db.run(c, "UPDATE firmware_jobs SET at=:t", t=db.now())
    asyncio.run(su.run_local())
    last = client.get(f"/devices/{uid}/software").json()["history"][0]
    assert (
        last["state"] == "failed"
        and "15 minutes" in last["detail"]
        and "stays staged" in last["detail"]
    )


def test_connector_steps_and_stream(client, monkeypatch):
    import connectors
    from test_connectors import EMPTY, prepare

    pairing = prepare(client)
    identity = connectors.authenticate("cert1", pairing["code"])
    with db.engine.begin() as c:
        uid = db.run(c, "SELECT id FROM devices WHERE address=:a", a=ADDRESS).scalar()
        db.run(
            c,
            "UPDATE devices SET platform='iosxe',latest=:l WHERE id=:i",
            l=json.dumps(
                {"status": "online", "release": "17.12.4", "model": "C9300-24T"}
            ),
            i=uid,
        )
    image = upload(client).json()
    ready(client, uid)
    client.post(
        f"/devices/{uid}/software",
        json={"image": image["id"], "date": day(), "time": "04:00"},
    )
    # An older connector (no "software" key) is never given a step.
    assert "software" not in hub.exchange(identity, EMPTY)
    jobs = hub.exchange(identity, dict(EMPTY, software={"busy": False, "reports": []}))
    step = jobs["software"]
    assert step["step"] == "stage" and step["sha256"] == image["sha256"]
    # Only the connector holding the step may stream the image.
    with db.engine.begin() as c:
        cert = db.run(c, "SELECT certificate FROM site_connectors").scalar()
        assert su.stream_check(c, cert, step["id"])["sha256"] == image["sha256"]
        assert su.stream_check(c, cert, "other") is None
    hub.exchange(
        identity,
        dict(
            EMPTY,
            software={
                "busy": True,
                "reports": [{"id": step["id"], "progress": ["copy", 25, 100]}],
            },
        ),
    )
    pending = client.get(f"/devices/{uid}/software").json()["pending"]
    assert pending["progress"] == 25 and "Copying" in pending["detail"]
    hub.exchange(
        identity,
        dict(
            EMPTY,
            software={
                "busy": True,
                "reports": [
                    {"id": step["id"], "result": {"code": "staged", "junk": "<x>"}}
                ],
            },
        ),
    )
    assert client.get(f"/devices/{uid}/software").json()["pending"]["state"] == "staged"


def test_connector_downloads_and_runs(monkeypatch, tmp_path):
    import connector

    data = b"image" * 1000
    sha = hashlib.sha256(data).hexdigest()

    class Link:
        def __init__(self):
            self.frames = [
                json.dumps({"size": len(data), "sha256": sha, "offset": 0}),
                data[:3000],
                data[3000:],
                json.dumps({"done": True}),
            ]
            self.sent = []

        async def send(self, value):
            self.sent.append(value)

        async def recv(self):
            return self.frames.pop(0)

    link = Link()

    @contextlib.asynccontextmanager
    async def outbound(host, port, context, folder=None):
        yield link

    seen = []

    async def step(job, path=None, progress=None, transport=None):
        seen.append(path.read_bytes() == data)
        return {"code": "staged"}

    monkeypatch.setattr(connector, "outbound", outbound)
    monkeypatch.setattr(connector, "firmware_step", step)
    job = {
        "id": "lease1",
        "step": "stage",
        "address": ADDRESS,
        "filename": IMAGE,
        "size": len(data),
        "sha256": sha,
    }
    asyncio.run(connector.software_step("hub", 443, None, tmp_path, job))
    assert link.sent == ["software:lease1:0"] and seen == [True]
    assert connector.SOFTWARE["reports"][-1] == {
        "id": "lease1",
        "result": {"code": "staged"},
    }
    # Cached: a second switch at the site needs no download.
    link.frames = []
    asyncio.run(
        connector.software_step("hub", 443, None, tmp_path, dict(job, id="lease2"))
    )
    assert seen == [True, True] and link.sent == ["software:lease1:0"]


# ---------------------------------------------------------------- device calls


def restconf(state):
    def handler(request):
        path = request.url.path
        if path.endswith("install-location-information"):
            return httpx.Response(
                200,
                json={
                    "Cisco-IOS-XE-install-oper:install-location-information": [
                        {
                            "oper-state": {
                                "boot-mode": f"install-boot-mode-{state.get('mode', 'install')}",
                                "sys-activity": state.get(
                                    "activity", "install-no-activity"
                                ),
                            },
                            "install-version-state-info": state.get("versions", []),
                        }
                    ]
                },
            )
        if path.endswith("q-filesystem"):
            files = [
                {"full-path": f"flash:{n}", "file-size": s}
                for n, s in state.get("files", {}).items()
            ]
            return httpx.Response(
                200,
                json={
                    "Cisco-IOS-XE-platform-software-oper:q-filesystem": [
                        {
                            "partitions": [
                                {
                                    "name": "flash:",
                                    "total-size": 11_000_000,
                                    "used-size": state.get("used", 2_000_000),
                                }
                            ],
                            "image-files": files,
                        }
                    ]
                },
            )
        if path.endswith("install-oper-data"):
            ops = [
                {"op-uuid": u, "op-status": s} for u, s in state.get("ops", {}).items()
            ]
            return httpx.Response(
                200,
                json={
                    "Cisco-IOS-XE-install-oper:install-oper-data": {
                        "install-oper-hist": ops
                    }
                },
            )
        if "Cisco-IOS-XE-install-rpc:" in path:
            name = path.rsplit(":", 1)[1]
            body = json.loads(request.content)["Cisco-IOS-XE-install-rpc:input"]
            state.setdefault("rpcs", []).append((name, body))
            state.setdefault("ops", {})[body["uuid"]] = state.get(
                "result", "install-op-succ"
            )
            return httpx.Response(204)
        if path.endswith("current-time"):
            moment = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime())
            return httpx.Response(
                200, json={"Cisco-IOS-XE-device-hardware-oper:current-time": moment}
            )
        if path.endswith("ntp-status-info"):
            return httpx.Response(404)
        if path.endswith("save-config"):
            return httpx.Response(204)
        return httpx.Response(404)

    return httpx.MockTransport(handler)


def test_xe_stage_copies_verifies_and_adds(monkeypatch, tmp_path):
    image = tmp_path / IMAGE
    image.write_bytes(b"0" * 1000)
    copies, commands = [], []

    class Session:
        async def run(self, command, **kwargs):
            commands.append(command)
            return type("R", (), {"stdout": f"Verified (flash:{IMAGE}) = {'a' * 32}"})()

    @contextlib.asynccontextmanager
    async def ssh(address, username, password, host_key):
        assert host_key == KEY
        yield Session()

    async def scp(src, dst, **kwargs):
        copies.append((src, dst[1]))
        kwargs["progress_handler"](b"", b"", 1000, 1000)

    monkeypatch.setattr(drivers, "_xe_ssh", ssh)
    monkeypatch.setattr(drivers.asyncssh, "scp", scp)
    state = {}
    job = {
        "id": "j1",
        "filename": IMAGE,
        "md5": "a" * 32,
        "size": 1000,
        "version": "17.15.03",
        "host_key": KEY,
    }
    seen = []
    out = asyncio.run(
        drivers.xe_stage(
            ADDRESS,
            ("admin", "pw"),
            job,
            image,
            lambda *a: seen.append(a[0]),
            restconf(state),
        )
    )
    assert out == {"code": "staged"}
    assert copies == [(str(image), "flash:" + IMAGE)]
    assert commands == [f"verify /md5 flash:{IMAGE} {'a' * 32}"]
    assert state["rpcs"] == [
        ("install", {"uuid": "stratum-add-j1", "path": "flash:" + IMAGE})
    ]
    assert seen[:2] == ["check", "copy"] and "add" in seen

    # Bundle mode, a busy installer and a full flash stop before any copy.
    copies.clear()
    for given, code in (
        ({"mode": "bundle"}, "bundle"),
        ({"activity": "install-install-in-progress"}, "busy"),
        ({"used": 10_999_000}, "space"),
    ):
        out = asyncio.run(
            drivers.xe_stage(ADDRESS, ("a", "b"), job, image, None, restconf(given))
        )
        assert out["code"] == code
    assert copies == []


def test_xe_activate_and_commit():
    state = {"files": {IMAGE: 1000}}
    job = {
        "id": "j1",
        "filename": IMAGE,
        "size": 1000,
        "abort_minutes": 45,
        "server": time.time(),
        "received": time.time(),
    }
    out = asyncio.run(drivers.xe_activate(ADDRESS, ("a", "b"), job, restconf(state)))
    assert out["code"] == "sent"
    assert state["rpcs"] == [
        (
            "activate",
            {
                "uuid": "stratum-activate-j1",
                "path": "flash:" + IMAGE,
                "auto-abort-timer-val": 45,
            },
        )
    ]
    # The staged file went missing: nothing is activated.
    gone = {"files": {}}
    assert (
        asyncio.run(drivers.xe_activate(ADDRESS, ("a", "b"), job, restconf(gone)))[
            "code"
        ]
        == "missing"
    )
    assert "rpcs" not in gone
    out = asyncio.run(drivers.xe_commit(ADDRESS, ("a", "b"), job, restconf(state)))
    assert out == {"code": "committed"} and state["rpcs"][-1][0] == "install-commit"
    failing = {"result": "install-op-fail"}
    assert (
        asyncio.run(drivers.xe_commit(ADDRESS, ("a", "b"), job, restconf(failing)))[
            "code"
        ]
        == "failed"
    )
