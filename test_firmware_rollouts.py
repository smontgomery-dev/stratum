"""Site firmware rollouts: waves, pre-checks, link checks, pauses and rollback.

The switch steps are stubbed; the RESTCONF calls are covered in test_software_updates."""

import asyncio
import json

import httpx
import pytest

import db
import drivers
import firmware_rollouts as fr
import software_updates as su
import threat_intel
from test_app import login
from test_software_updates import day, ready, upload
from test_workflows import enroll

OLD = "cat9k_iosxe.17.12.04.SPA.bin"


@pytest.fixture(autouse=True)
def setup(monkeypatch, tmp_path):
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    monkeypatch.setattr(su, "FOLDER", tmp_path / "software")
    monkeypatch.setattr(su, "INCOMING", tmp_path / "software" / "incoming")


def sample(release="17.12.4", down=(), neighbors=None, **extra):
    """A poll of a switch with an uplink and five desk ports."""
    ports = [
        {"port": f"Gi1/0/{n}", "state": "down" if f"Gi1/0/{n}" in down else "up"}
        for n in range(1, 7)
    ]
    return {
        "status": "online",
        "release": release,
        "model": "C9300-48P",
        "ports": ports,
        "neighbors": neighbors
        if neighbors is not None
        else [
            {
                "port": "Gi1/0/1",
                "remote_name": "router.example",
                "capabilities": ["router"],
            }
        ],
        "stamp": db.now(),
        **extra,
    }


def report(uid, result=None):
    """What the poller stores for a switch, followed by the update that waits for it."""
    result = result or {"status": "error", "reason": "timeout"}
    with db.engine.begin() as c:
        db.run(
            c,
            "UPDATE devices SET latest=:p WHERE id=:i",
            p=json.dumps(result),
            i=uid,
        )
        su.after_poll(c, uid, result)


class Switches:
    """The poller side: outcomes per step, all fine by default."""

    def __init__(self, monkeypatch):
        self.steps, self.codes = [], {}
        monkeypatch.setattr(su, "firmware_step", self.step)

    async def step(self, job, path=None, progress=None, transport=None):
        self.steps.append((job["step"], job["address"]))
        fine = {
            "stage": "staged",
            "activate": "sent",
            "commit": "committed",
            "abort": "sent",
        }
        code = self.codes.get((job["step"], job["address"])) or fine[job["step"]]
        return {"code": code, "clock": {}}

    def work(self):
        while asyncio.run(su.run_local()):
            pass


def tick():
    with db.engine.begin() as c:
        su.expire(c)
        fr.advance(c)


def later(monkeypatch, seconds):
    real = db.now()
    for module in (su, fr):
        monkeypatch.setattr(module, "now", lambda: real + seconds)


def begin():
    """The maintenance window opens."""
    with db.engine.begin() as c:
        db.run(c, "UPDATE firmware_rollouts SET at=:t", t=db.now() - 5)


@pytest.fixture
def lab(client, monkeypatch):
    login(client)
    ids = [
        enroll(client, name=f"sw{n}", address=f"192.0.2.{20 + n}") for n in range(1, 4)
    ]
    for uid in ids:
        ready(client, uid)
        report(uid, sample())
    image = upload(client, data=b"n" * 1000).json()
    return client, ids, image, Switches(monkeypatch)


def start(client, waves, image, **extra):
    r = client.post(
        "/software/rollouts",
        json={
            "site": "sandbox",
            "image": image["id"],
            "waves": waves,
            "date": day(),
            "time": "02:00",
            "soak_minutes": 0,
            **extra,
        },
    )
    assert r.is_success, r.text
    return r.json()


def look(client, rid):
    return next(r for r in client.get("/software/rollouts").json() if r["id"] == rid)


def update(uid, release="17.15.3", **extra):
    """A reload: gone, then two good polls on the new release."""
    report(uid)
    for _ in range(2):
        report(uid, sample(release, **extra))


def test_waves_run_in_order(lab):
    client, ids, image, switches = lab
    r = start(client, [[ids[0]], ids[1:]], image)
    assert r["state"] == "scheduled" and r["waves"] == 2 and r["counts"]["total"] == 3
    # The images are copied ahead; nothing is activated before the window.
    switches.work()
    tick()
    switches.work()
    assert [s for s, _ in switches.steps] == ["stage"] * 3
    assert look(client, r["id"])["detail"] == "Every switch has the image and is ready."
    begin()
    tick()
    switches.work()
    assert switches.steps[3:] == [("activate", "192.0.2.21")]
    # The second wave waits for the pilot to be committed.
    tick()
    switches.work()
    assert len(switches.steps) == 4
    update(ids[0])
    switches.work()
    assert switches.steps[4:] == [("commit", "192.0.2.21")]
    tick()
    switches.work()
    assert sorted(switches.steps[5:]) == [
        ("activate", "192.0.2.22"),
        ("activate", "192.0.2.23"),
    ]
    for uid in ids[1:]:
        update(uid)
    switches.work()
    tick()
    done = look(client, r["id"])
    assert done["state"] == "done" and done["counts"]["done"] == 3
    assert "3 of 3 switches now run 17.15.03" in done["detail"]
    with db.engine.begin() as c:
        actions = {x[0] for x in db.run(c, "SELECT action FROM audit")}
    assert "Firmware rollout finished" in actions


def test_lost_uplink_returns_the_switch_and_pauses(lab, monkeypatch):
    client, ids, image, switches = lab
    r = start(client, [[ids[0]], ids[1:]], image)
    switches.work()
    begin()
    tick()
    switches.work()
    update(ids[0], down=("Gi1/0/1",))
    # Not committed while the link has time to come back.
    job = look(client, r["id"])["jobs"][0]
    assert job["state"] == "reloading" and "Gi1/0/1 to router.example" in job["detail"]
    switches.work()
    assert ("commit", "192.0.2.21") not in switches.steps
    later(monkeypatch, su.SETTLE + 60)
    report(ids[0], sample("17.15.3", down=("Gi1/0/1",)))
    assert look(client, r["id"])["jobs"][0]["state"] == "aborting"
    switches.work()
    assert switches.steps[-1] == ("abort", "192.0.2.21")
    report(ids[0], sample("17.15.3", down=("Gi1/0/1",)))
    assert look(client, r["id"])["jobs"][0]["state"] == "reverting"
    report(ids[0])
    report(ids[0], sample())
    tick()
    paused = look(client, r["id"])
    assert paused["jobs"][0]["state"] == "rolled_back"
    assert "17.15.03 was not committed" in paused["jobs"][0]["detail"]
    assert paused["state"] == "paused" and "sw1 did not finish" in paused["detail"]
    # Later waves stay where they are until an administrator resumes.
    tick()
    switches.work()
    assert ("activate", "192.0.2.22") not in switches.steps
    for uid in ids[1:]:
        report(uid, sample(stamp=db.now() + su.SETTLE))
    assert client.post(f"/software/rollouts/{r['id']}/resume", json={}).is_success
    tick()
    switches.work()
    assert ("activate", "192.0.2.22") in switches.steps
    assert ("activate", "192.0.2.21") == [
        s for s in switches.steps if s == ("activate", "192.0.2.21")
    ][-1]
    for uid in ids[1:]:
        update(uid, stamp=db.now() + su.SETTLE)
    switches.work()
    tick()
    done = look(client, r["id"])
    assert done["state"] == "done" and "Not updated: sw1" in done["detail"]


def test_links_that_come_back_are_committed(lab):
    client, ids, image, switches = lab
    start(client, [[ids[0]]], image)
    switches.work()
    begin()
    tick()
    switches.work()
    update(ids[0], down=("Gi1/0/1",))
    report(ids[0], sample("17.15.3"))
    switches.work()
    assert switches.steps[-1] == ("commit", "192.0.2.21")


def test_an_old_connector_leaves_it_to_the_switch(lab, monkeypatch):
    """A connector without the abort step answers "failed": the switch's timer rolls back."""
    client, ids, image, switches = lab
    r = start(client, [[ids[0]]], image)
    switches.codes["abort", "192.0.2.21"] = "failed"
    switches.work()
    begin()
    tick()
    switches.work()
    update(ids[0], down=("Gi1/0/1",))
    later(monkeypatch, su.SETTLE + 60)
    report(ids[0], sample("17.15.3", down=("Gi1/0/1",)))
    switches.work()
    job = look(client, r["id"])["jobs"][0]
    assert job["state"] == "reverting" and "auto-abort timer" in job["detail"]
    # Links that return now change nothing: the switch is on its way back.
    report(ids[0], sample("17.15.3"))
    assert look(client, r["id"])["jobs"][0]["state"] == "reverting"
    later(monkeypatch, 3 * 3600)
    report(ids[0], sample("17.15.3"))
    job = look(client, r["id"])["jobs"][0]
    assert job["state"] == "failed" and "show install summary" in job["detail"]


def test_copy_failure_before_the_window_can_be_retried_or_left_out(lab):
    client, ids, image, switches = lab
    switches.codes["stage", "192.0.2.21"] = "space"
    switches.codes["stage", "192.0.2.22"] = "scp"
    r = start(client, [[ids[0]], ids[1:]], image)
    rid = r["id"]
    switches.work()
    tick()
    seen = look(client, rid)
    # Nothing has started, so the rollout keeps waiting and says what needs attention.
    assert seen["state"] == "scheduled" and "sw1" in seen["detail"]
    jobs = {j["device_name"]: j["id"] for j in seen["jobs"]}
    switches.codes.clear()
    assert client.post(
        f"/software/rollouts/{rid}/retry", json={"job": jobs["sw1"]}
    ).is_success
    assert client.post(
        f"/software/rollouts/{rid}/skip", json={"job": jobs["sw2"]}
    ).is_success
    # A switch that is ready is not a failure to retry.
    assert (
        client.post(
            f"/software/rollouts/{rid}/retry", json={"job": jobs["sw3"]}
        ).status_code
        == 409
    )
    switches.work()
    begin()
    tick()
    switches.work()
    assert switches.steps[-1] == ("activate", "192.0.2.21")
    # Its reload was sent: too late to leave it out.
    r = client.post(f"/software/rollouts/{rid}/skip", json={"job": jobs["sw1"]})
    assert r.status_code == 409


def test_failure_at_the_window_pauses(lab):
    client, ids, image, switches = lab
    switches.codes["activate", "192.0.2.21"] = "clock"
    r = start(client, [[ids[0]], ids[1:]], image)
    switches.work()
    begin()
    tick()
    switches.work()
    tick()
    paused = look(client, r["id"])
    assert paused["state"] == "paused" and paused["jobs"][0]["state"] == "failed"
    # It never reloaded, so Resume copies, checks and starts it again.
    switches.codes.clear()
    assert client.post(f"/software/rollouts/{r['id']}/resume", json={}).is_success
    switches.work()
    tick()
    switches.work()
    assert switches.steps[-1] == ("activate", "192.0.2.21")


def test_offline_window_end_and_changed_release_pause(lab, monkeypatch):
    client, ids, image, switches = lab
    r = start(client, [[ids[0]]], image, window_minutes=60)
    rid = r["id"]
    switches.work()
    begin()
    report(ids[0])
    tick()
    assert "sw1 does not answer" in look(client, rid)["detail"]
    report(ids[0], sample("17.12.5"))
    client.post(f"/software/rollouts/{rid}/resume", json={})
    tick()
    assert "now runs 17.12.5" in look(client, rid)["detail"]
    # An old poll is not a check: ask for a new one and wait.
    report(ids[0], sample(stamp=db.now() - 3600))
    client.post(f"/software/rollouts/{rid}/resume", json={})
    tick()
    seen = look(client, rid)
    assert seen["state"] == "scheduled" and "fresh poll of sw1" in seen["detail"]
    later(monkeypatch, 2 * 3600)
    tick()
    assert "maintenance window ended" in look(client, rid)["detail"]
    assert all(s == "stage" for s, _ in switches.steps)


def test_soak_watches_the_updated_switches(lab, monkeypatch):
    client, ids, image, switches = lab
    r = start(client, [[ids[0]], ids[1:]], image, soak_minutes=30)
    switches.work()
    begin()
    tick()
    switches.work()
    update(ids[0])
    switches.work()
    tick()
    assert "Watching the updated switches" in look(client, r["id"])["detail"]
    report(ids[0], sample("17.15.3", down=("Gi1/0/1",)))
    tick()  # Still inside the soak time: it can come back.
    assert look(client, r["id"])["state"] == "running"
    later(monkeypatch, 31 * 60)
    tick()
    paused = look(client, r["id"])
    assert paused["state"] == "paused" and "sw1: 1 network link" in paused["detail"]
    # Resume accepts what the administrator saw.
    for uid in ids[1:]:
        report(uid, sample(stamp=db.now() + 1800))
    client.post(f"/software/rollouts/{r['id']}/resume", json={})
    tick()
    switches.work()
    assert ("activate", "192.0.2.22") in switches.steps


def test_pause_and_cancel(lab):
    client, ids, image, switches = lab
    r = start(client, [[ids[0]], ids[1:]], image)
    rid = r["id"]
    # The image is in use by the rollout.
    assert client.post(f"/software/images/{image['id']}/delete").status_code == 409
    switches.work()
    assert client.post(f"/software/rollouts/{rid}/pause").json()["state"] == "paused"
    begin()
    tick()
    switches.work()
    assert all(s == "stage" for s, _ in switches.steps)
    seen = client.post(f"/software/rollouts/{rid}/cancel").json()
    assert seen["state"] == "cancelled" and seen["counts"]["skipped"] == 3
    assert client.post(f"/software/rollouts/{rid}/cancel").status_code == 409
    # The switches are free again, and the history goes with the image.
    assert client.get(f"/devices/{ids[0]}/software").json()["pending"] is None
    assert client.post(f"/software/images/{image['id']}/delete").is_success
    assert client.get("/software/rollouts").json() == []


def test_rollback_needs_the_previous_image(lab):
    client, ids, image, switches = lab
    r = start(client, [[ids[0]], [ids[1]]], image)
    rid = r["id"]
    assert client.post(f"/software/rollouts/{rid}/rollback").status_code == 409
    switches.work()
    begin()
    for uid in ids[:2]:
        tick()
        switches.work()
        update(uid)
        switches.work()
    tick()
    done = look(client, rid)
    assert done["state"] == "done"
    assert done["rollback"] == {"possible": True, "missing": ["17.12.4"]}
    refused = client.post(f"/software/rollouts/{rid}/rollback")
    assert refused.status_code == 409 and "Upload the image of 17.12.4" in refused.text
    upload(client, name=OLD, data=b"o" * 1000)
    assert look(client, rid)["rollback"]["missing"] == []
    back = client.post(f"/software/rollouts/{rid}/rollback").json()
    assert back["kind"] == "rollback" and back["version"] == "17.12.04"
    assert [j["wave"] for j in back["jobs"]] == [1, 2]
    # Only once.
    assert client.post(f"/software/rollouts/{rid}/rollback").status_code == 409
    switches.work()
    tick()
    switches.work()
    assert switches.steps[-1] == ("activate", "192.0.2.21")
    update(ids[0], "17.12.4")
    switches.work()
    assert look(client, back["id"])["jobs"][0]["state"] == "done"


def test_review_and_create_checks(lab):
    client, ids, image, _ = lab
    # sw1 and sw2 hang off sw3, so they never share its wave and it comes last.
    for uid in ids[:2]:
        report(
            uid,
            sample(
                neighbors=[
                    {
                        "port": "Gi1/0/1",
                        "remote_name": "sw3",
                        "capabilities": ["bridge"],
                    }
                ]
            ),
        )
    body = {"site": "sandbox", "image": image["id"]}
    seen = client.post("/software/rollouts/review", json=body).json()
    assert seen["enabled"] and len(seen["devices"]) == 3
    assert [ids.index(w[0]) for w in seen["waves"]][-1] == 2
    assert all(not d["problems"] for d in seen["devices"])
    assert any(
        "roll back after the commit" in w for w in seen["devices"][0]["warnings"]
    )
    assert seen["images"][0]["fits"] and seen["images"][0]["cves"]["state"] == "pending"
    # A switch that already runs it is a problem, not a target.
    report(ids[0], sample("17.15.3"))
    seen = client.post("/software/rollouts/review", json=body).json()
    first = next(d for d in seen["devices"] if d["id"] == ids[0])
    assert "already runs" in first["problems"][0]
    assert ids[0] not in [d for w in seen["waves"] for d in w]
    good = {**body, "waves": [[ids[0]]], "date": day(), "time": "02:00"}
    r = client.post("/software/rollouts", json=good)
    assert r.status_code == 409 and r.json()["detail"].startswith("sw1: ")
    twice = {**good, "waves": [[ids[1]], [ids[1]]]}
    assert client.post("/software/rollouts", json=twice).status_code == 422
    other = {**good, "waves": [["nothere"]]}
    assert client.post("/software/rollouts", json=other).status_code == 404
    assert (
        client.post(
            "/software/rollouts", json={**good, "abort_minutes": 30}
        ).status_code
        == 422
    )
    client.post("/settings/device-writes", json={"enabled": False, "name": "firmware"})
    good["waves"] = [[ids[1]]]
    r = client.post("/software/rollouts", json=good)
    assert r.status_code == 409 and "Device writes" in r.text


def test_backup_first_and_clock_requests(lab):
    client, ids, image, _ = lab
    with db.engine.begin() as c:
        db.run(c, "DELETE FROM device_clocks")
    body = {"site": "sandbox", "image": image["id"], "clocks": True}
    seen = client.post("/software/rollouts/review", json=body).json()
    assert {d["clock"] for d in seen["devices"]} == {"checking"}
    start(client, [[ids[0]]], image)
    with db.engine.begin() as c:
        due = db.run(c, "SELECT device FROM backup_jobs WHERE due>0").all()
    assert [d[0] for d in due] == [ids[0]]


def test_viewers_and_other_organizations(lab):
    client, ids, image, _ = lab
    r = start(client, [[ids[0]]], image)
    login(client, "viewer")
    assert look(client, r["id"])["state"] == "scheduled"
    assert client.get("/cves").json()["upgrading"][ids[0]]["version"] == "17.15.03"
    for action in ("pause", "cancel", "rollback"):
        assert client.post(f"/software/rollouts/{r['id']}/{action}").status_code == 403
    assert (
        client.post("/software/rollouts/review", json={"site": "sandbox"}).status_code
        == 403
    )
    login(client)
    bravo = client.post(
        "/organizations",
        json={
            "name": "Bravo",
            "collector": "bravo",
            "administrator": {
                "username": "bravo-admin",
                "password": "only-for-testing",
            },
        },
    )
    assert bravo.is_success
    login(client, "bravo-admin")
    assert client.get("/software/rollouts").json() == []
    assert client.post(f"/software/rollouts/{r['id']}/cancel").status_code == 404
    assert (
        client.post("/software/rollouts/review", json={"site": "sandbox"}).status_code
        == 404
    )


def test_links_compared():
    before = su.baseline(sample())
    assert before["infra"] == {"Gi1/0/1": "router.example"}
    assert su.faults(before, sample()) == []
    # Two desks switched off is normal; most of them is not.
    assert su.faults(before, sample(down=("Gi1/0/2", "Gi1/0/3"))) == []
    lost = su.faults(before, sample(down=("Gi1/0/2", "Gi1/0/3", "Gi1/0/4")))
    assert "3 of 6 ports" in lost[0]
    # A neighbor of the same wave that is reloading too is not a fault.
    assert su.faults(before, sample(down=("Gi1/0/1",)), {"router"}) == []
    assert "could not read" in su.faults(before, {"status": "partial"})[0]
    # A stack member that is gone takes its ports with it.
    gone = sample()
    gone["ports"] = gone["ports"][:1]
    assert "5 of 6 ports" in su.faults(before, gone)[0]
    assert su.faults(None, {}) == []


def test_suggested_waves():
    near = {"a": set(), "b": {"core"}, "c": {"core"}, "core": {"b", "c"}}
    assert fr.suggest(["a", "b", "c", "core"], near) == [["a"], ["b"], ["c"], ["core"]]
    many = [f"s{n}" for n in range(60)]
    waves = fr.suggest(many, {m: set() for m in many})
    assert waves[0] == ["s0"] and max(map(len, waves)) == fr.WAVE_MAX
    assert sorted(d for w in waves for d in w) == sorted(many)
    assert fr.suggest([], {}) == []


def test_copies_wait_while_a_switch_reloads(lab):
    """A copy can take longer than the auto-abort timer, so it never blocks a commit."""
    client, ids, image, switches = lab
    start(client, [[ids[0]]], image)
    switches.work()
    begin()
    tick()
    switches.work()
    client.post(
        f"/devices/{ids[1]}/software",
        json={"image": image["id"], "date": day(), "time": "02:00"},
    )
    switches.work()
    assert switches.steps[-1] == ("activate", "192.0.2.21")
    update(ids[0])
    switches.work()
    assert switches.steps[-2:] == [("commit", "192.0.2.21"), ("stage", "192.0.2.22")]


def test_copies_and_reload_steps_have_their_own_lane(lab):
    client, ids, image, switches = lab
    start(client, [[ids[0]]], image)
    assert not asyncio.run(su.run_local(copies=False))
    assert asyncio.run(su.run_local(copies=True))
    begin()
    tick()
    assert not asyncio.run(su.run_local(copies=True))
    assert asyncio.run(su.run_local(copies=False))
    assert [s for s, _ in switches.steps] == ["stage", "activate"]


def test_the_last_switch_of_a_wave_may_start_late(lab, monkeypatch):
    client, ids, image, switches = lab
    rid = start(client, [[ids[0], ids[1]]], image)["id"]
    switches.work()
    begin()
    tick()
    assert asyncio.run(su.run_local())
    later(monkeypatch, 20 * 60)
    assert asyncio.run(su.run_local())
    assert [s for s, _ in switches.steps][-2:] == ["activate", "activate"]
    jobs = client.get("/software/rollouts").json()[0]
    assert jobs["id"] == rid and "missed" not in [j["state"] for j in jobs["jobs"]]


def test_what_an_image_clears(client, monkeypatch):
    login(client)

    def record(cid, score):
        return {"id": cid, "score": score, "severity": "HIGH"}

    found = {
        "17.12.4": {"CVE-1": record("CVE-1", 9.9), "CVE-2": record("CVE-2", 5.0)},
        "17.15.03": {"CVE-2": record("CVE-2", 5.0)},
    }
    monkeypatch.setattr(
        threat_intel,
        "_scan",
        lambda cache, platform, release: (
            ("scanned", found[release]) if release in found else ("pending", {})
        ),
    )
    with db.engine.begin() as c:
        seen = threat_intel.compare(c, "iosxe", {"17.12.4"}, ["17.15.03", "17.18.01"])
    assert seen["17.15.03"]["cleared"] == 1 and seen["17.15.03"]["remaining"] == 1
    assert seen["17.15.03"]["remaining_p1"] == 0
    assert seen["17.18.01"] == {"state": "pending"}


def test_uploaded_images_are_matched_to_cves(client):
    login(client)
    upload(client, data=b"n" * 1000)
    with db.engine.begin() as c:
        assert ("iosxe", "17.15.03") in threat_intel.releases(c)


def test_xe_abort():
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path))
        if request.method == "POST":
            body = json.loads(request.content)["Cisco-IOS-XE-install-rpc:input"]
            assert set(body) == {"uuid"}
            return httpx.Response(204)
        raise httpx.ConnectError("reloading")

    job = {"id": "a" * 48, "step": "abort", "address": "192.0.2.20"}
    job |= {"username": "u", "password": "p"}
    result = asyncio.run(
        drivers.firmware_step(job, transport=httpx.MockTransport(handler))
    )
    assert result == {"code": "sent"}
    assert calls[0] == (
        "POST",
        "/restconf/operations/Cisco-IOS-XE-install-rpc:abort",
    )
    refused = httpx.MockTransport(lambda r: httpx.Response(403))
    assert asyncio.run(drivers.firmware_step(job, transport=refused)) == {
        "code": "refused"
    }


def test_firmware_waits_for_a_second_administrator(lab, monkeypatch):
    """With change approvals on, a rollout and a single update are held: nothing is
    scheduled or copied until somebody else approves, and the checks run again then."""
    from test_approvals import answer, people, requests, require

    client, ids, image, _ = lab
    people("second")
    require(client)
    asked = start(client, [[ids[0]], [ids[1]]], image)["asked"]
    assert asked["kind"] == "rollout" and "Nothing is scheduled" in asked["message"]
    assert client.get("/software/rollouts").json() == []
    with db.engine.connect() as c:
        assert not db.run(c, "SELECT COUNT(*) FROM firmware_jobs").scalar()
    # One open request for a site, and nobody approves their own.
    again = client.post(
        "/software/rollouts",
        json={
            "site": "sandbox",
            "image": image["id"],
            "waves": [[ids[2]]],
            "date": day(),
            "time": "02:00",
        },
    )
    assert again.status_code == 409
    seen = requests(client)[0]
    assert seen["label"] == "Firmware rollout" and "2 switches" in seen["title"]
    assert [d["name"] for d in seen["devices"]] == ["sw1", "sw2"]
    assert "Wave 2: 17.12.4 to 17.15.03" in seen["devices"][1]["lines"]
    assert client.post(f"/approvals/{asked['id']}/approve", json={}).status_code == 403
    # A single update of the third switch waits as well.
    body = {"image": image["id"], "date": day(), "time": "03:00"}
    single = client.post(f"/devices/{ids[2]}/software", json=body).json()
    assert single["asked"]["kind"] == "firmware" and single["pending"] is None
    assert answer(client, "second", asked["id"]).is_success
    login(client)
    done = {r["id"]: r for r in requests(client)}[asked["id"]]
    assert done["state"] == "done" and "Scheduled" in done["result"]
    rollout = client.get("/software/rollouts").json()[0]
    assert rollout["id"] == done["ref"] and rollout["actor"] == "admin"
    assert [j["wave"] for j in rollout["jobs"]] == [1, 2]
    # The start time passed before the approval: nothing is scheduled, with the reason.
    later(monkeypatch, 3 * 86400)
    assert answer(client, "second", single["asked"]["id"]).is_success
    login(client)
    late = {r["id"]: r for r in requests(client)}[single["asked"]["id"]]
    assert late["state"] == "failed" and late["result"].startswith("Not scheduled:")
    assert client.get(f"/devices/{ids[2]}/software").json()["pending"] is None
    # Going back never waits: pausing, cancelling and rolling back stay immediate.
    assert client.post(f"/software/rollouts/{rollout['id']}/cancel").is_success
