"""Troubleshooting > Ping test: the probe, and the path from the console through a
connector's exchange or the server itself."""

import asyncio
import time

import pytest

import ping_probe as probe
import pings
from test_app import login
from test_connectors import EMPTY, SITE
from test_receiver_ports import paired

LAN = lambda address: address.startswith("192.0.2.")
JOB = {"id": "a", "address": "192.0.2.9", "count": 5, "size": 56}


class Line:
    def __init__(self, answers):
        self.answers, self.closed = iter(answers), False

    def echo(self, timeout):
        answer = next(self.answers)
        if isinstance(answer, Exception):
            raise answer
        return answer

    def close(self):
        self.closed = True


def ran(answers, port=None, job=JOB):
    line, seen, asked = Line(answers), [], []

    def ports(address):
        asked.append(address)
        return port

    try:
        last = probe.test(job, LAN, seen.append, lambda *_: line, ports, every=0)
    finally:
        assert line.closed or not seen
    return last, seen, asked


# ------------------------------------------------------------------ the probe


def test_reports_every_answer_as_it_arrives():
    last, seen, asked = ran([0.0012, None, 0.0009, OSError(113, "x"), 0.002])
    assert last == {"replies": [12, None, 9, None, 20], "port": None, "done": True}
    assert [len(s) for s in seen] == [1, 2, 3, 4, 5] and not asked


def test_tells_a_silent_device_from_a_missing_one():
    last, _, asked = ran([None] * 5, port=22)
    assert last["port"] == 22 and asked == ["192.0.2.9"]
    assert ran([None] * 5)[0]["port"] is None


def test_problems():
    for job in (JOB | {"count": 4}, JOB | {"size": 9000}, JOB | {"address": None}):
        with pytest.raises(probe.Problem, match="failed"):
            ran([], job=job)
    for address in ("10.0.0.1", "127.0.0.1", "169.254.169.254", "switch.example"):
        with pytest.raises(probe.Problem, match="blocked"):
            ran([], job=JOB | {"address": address})
    with pytest.raises(probe.Problem, match="route"):
        ran([OSError(101, "x")] * 5)
    with pytest.raises(probe.Problem, match="icmp"):
        ran([PermissionError(1, "x")])

    def refused(*_):
        raise PermissionError(1, "x")

    with pytest.raises(probe.Problem, match="icmp"):
        probe.test(JOB, LAN, print, refused)


def test_a_refused_connection_is_an_answer():
    import socket

    with socket.socket() as taken:
        taken.bind(("127.0.0.1", 0))
        closed = taken.getsockname()[1]
        assert probe.answers("127.0.0.1", (closed,)) == closed
        taken.listen()
        assert probe.answers("127.0.0.1", (closed,)) == closed


def test_real_pings_on_loopback(monkeypatch):
    try:
        probe.pinger("127.0.0.1", 56).close()
    except OSError:
        pytest.skip("This computer does not allow ICMP sockets")
    monkeypatch.setattr(probe, "usable", lambda *_: True)
    for size in probe.SIZES:
        job = JOB | {"address": "127.0.0.1", "size": size}
        last = probe.test(job, LAN, lambda took: None, every=0)
        assert None not in last["replies"], size


def test_runner_keeps_a_report_until_delivered():
    def test(job, permitted, progress):
        if job["address"] == "bad":
            raise ZeroDivisionError
        progress([1])
        return {"replies": [1, 2], "port": None, "done": True}

    def ended():
        until = time.monotonic() + 5
        while runner.message()["busy"] and time.monotonic() < until:
            time.sleep(0.01)
        return runner.message()

    runner = probe.Runner(LAN, test)
    assert not runner.start(None) and not runner.start({"id": 5})
    assert runner.start(JOB)
    message = ended()
    assert message["report"]["done"] and runner.message()["report"]
    runner.delivered(message)
    assert runner.message() == {"busy": False, "report": None}
    assert runner.start(JOB | {"address": "bad"})
    assert ended()["report"] == {"id": "a", "error": "failed"}


# ------------------------------------------------------------ hub and console


def sql(text, **values):
    import db

    with db.engine.begin() as c:
        return db.run(c, text, **values)


def ask(client, **more):
    return client.post("/pings", json={"site": SITE} | more)


def newest(client, site=SITE):
    return client.get("/pings?site=" + site).json()["tests"][0]


@pytest.fixture
def site(client):
    """(client, connector id, function that runs one exchange)."""
    import connector_hub

    uid, identity = paired(client)

    def said(report=None, busy=False, **more):
        message = {**EMPTY, "ping": {"busy": busy, "report": report}, **more}
        return connector_hub.exchange(identity, message)

    said()
    return client, uid, said, identity


def test_through_a_connector(site):
    import connector_hub

    client, uid, said, identity = site
    page = client.get("/pings?site=" + SITE).json()
    assert page["runner"] == "connector"
    assert page["connectors"] == [{"id": uid, "name": "branch-1", "connected": True}]
    (target,) = page["devices"]
    made = ask(client, device=target["id"], connector=uid, count=5)
    assert made.status_code == 201, made.text
    assert ask(client, device=target["id"]).status_code == 409
    # A connector from before ping tests, or a busy or restarting one, gets none.
    assert "ping" not in connector_hub.exchange(identity, EMPTY)
    assert "ping" not in said(busy=True) and "ping" not in said(hold=True)
    job = said()["ping"]
    assert job == {
        "id": made.json()["id"],
        "address": target["address"],
        "count": 5,
        "size": 56,
    }
    assert "ping" not in said()
    said({"id": job["id"], "replies": [12, None]}, busy=True)
    now = newest(client)
    assert (now["state"], now["sent"], now["lost"]) == ("running", 2, 1)
    said({"id": job["id"], "replies": [12, None, 10, 14, 12], "port": None, "done": True})  # fmt: skip
    done = newest(client)
    assert done["state"] == "done" and done["replies"] == [1.2, None, 1.0, 1.4, 1.2]
    assert (done["average_ms"], done["low_ms"], done["high_ms"]) == (1.2, 1.0, 1.4)
    assert done["name"] == target["name"] and done["connector"] == "branch-1"
    # A late copy changes nothing, and who pinged what is on record.
    said({"id": job["id"], "error": "failed"})
    assert newest(client)["state"] == "done"
    assert any(
        a["action"] == f"ping test to {target['address']}"
        for a in client.get("/audit").json()
    )


def test_a_standby_connector_takes_its_own_test(site, monkeypatch):
    import connectors

    client, uid, said, _ = site
    real = connectors.heartbeat
    monkeypatch.setattr(
        connectors, "heartbeat", lambda c, i: real(c, i) | {"role": "standby"}
    )
    assert ask(client, address="192.0.2.77", connector=uid).is_success
    assert said()["ping"]["address"] == "192.0.2.77"


def test_only_addresses_the_site_may_reach(site):
    client, _, said, _ = site
    for address in ("10.0.0.1", "192.0.2.200", "127.0.0.1", "169.254.169.254"):
        refused = ask(client, address=address)
        assert refused.status_code == 422 and "management networks" in refused.text
    for address in ("", "switch.example", "::1", None):
        assert ask(client, address=address).status_code == 422
    for bad in ({"count": 1000}, {"size": 65000}, {"port": 22}):
        assert ask(client, address="192.0.2.7", **bad).status_code == 422
    assert ask(client, device="nothing").status_code == 404
    assert ask(client, address="192.0.2.7", connector="other").status_code == 409
    assert ask(client, address="8.8.8.8").is_success
    assert said()["ping"]["address"] == "8.8.8.8"


@pytest.mark.parametrize(
    "report,error",
    [
        ({"replies": [1] * 11, "done": True}, "failed"),
        ({"replies": [1], "done": True}, "failed"),
        ({"replies": ["1"]}, "failed"),
        ({"replies": [], "text": "raw"}, "failed"),
        ({"error": "a sentence"}, "failed"),
        ({"error": "route"}, "route"),
    ],
)
def test_reports_are_checked(site, report, error):
    client, _, said, _ = site
    assert ask(client, address="192.0.2.7").is_success
    job = said()["ping"]
    said({"id": job["id"], **report})
    row = newest(client)
    assert (row["state"], row["error"]) == ("failed", error)


def test_tests_that_never_come_back(site):
    client, _, said, _ = site
    assert ask(client, address="192.0.2.7").is_success
    sql("UPDATE ping_tests SET created=created-:s", s=pings.QUEUE_SECONDS)
    assert "ping" not in said()
    assert newest(client)["error"] == "waiting"
    assert ask(client, address="192.0.2.7").is_success
    job = said()["ping"]
    said({"id": job["id"], "replies": [5]}, busy=True)
    sql("UPDATE ping_tests SET lease_until=1 WHERE state='running'")
    row = newest(client)
    assert row["error"] == "lost" and row["replies"] == [0.5]


def test_who_may_ping(site):
    client, _, _, _ = site
    sql("UPDATE site_connectors SET last_seen=1")
    refused = ask(client, address="192.0.2.7")
    assert refused.status_code == 409 and "not connected" in refused.text
    login(client, "viewer")
    assert ask(client, address="192.0.2.7").status_code == 403
    assert client.get("/pings?site=" + SITE).status_code == 403


def test_the_server_pings_devices_of_a_site_without_a_connector(client):
    from test_app import device

    login(client)
    uid = client.post("/devices", json=device).json()["id"]
    name = device["site"]
    assert client.get("/pings?site=" + name).json()["runner"] == "server"
    typed = client.post("/pings", json={"site": name, "address": "192.0.2.7"})
    assert typed.status_code == 409 and "Choose a device" in typed.text
    made = client.post("/pings", json={"site": name, "device": uid, "count": 5})
    assert made.status_code == 201, made.text
    assert pings._take("another-pool") is None
    job = pings._take("local")
    assert job["address"] == device["address"] and pings._take("local") is None

    def test(job, permitted, progress):
        return {"replies": [None] * 5, "port": 443, "done": True}

    asyncio.run(pings.perform(job, probe.Runner(LAN, test)))
    done = newest(client, name)
    assert (done["state"], done["lost"], done["port"]) == ("done", 5, 443)
    assert done["average_ms"] is None and done["runner"] == ""
    # The result outlives its device.
    sql("DELETE FROM devices WHERE id=:i", i=uid)
    assert newest(client, name)["name"] == device["name"]


def test_old_tests_are_dropped(client):
    from test_app import device

    login(client)
    uid = client.post("/devices", json=device).json()["id"]
    body = {"site": device["site"], "device": uid}
    for _ in range(3):
        assert client.post("/pings", json=body).is_success
        sql("UPDATE ping_tests SET state='done',finished=1,created=created-1")
    keep, pings.KEEP = pings.KEEP, 2
    try:
        assert client.post("/pings", json=body).is_success
    finally:
        pings.KEEP = keep
    assert len(client.get("/pings?site=" + device["site"]).json()["tests"]) == 2
