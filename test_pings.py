"""Troubleshooting > Ping test: the probe, and the path from the console through a
connector's exchange or the server itself."""

import asyncio
import time

import pytest

import ping_probe as probe
import pings
from conftest import site_exchange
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
    assert runner.message() == {"busy": False, "report": None, "trace": True}
    assert runner.start(JOB | {"address": "bad"})
    assert ended()["report"] == {"id": "a", "error": "failed"}


# ------------------------------------------------------------------ traceroute

ROUTE = {"id": "t", "address": "192.0.2.9", "trace": True}
GATE = [("198.51.100.1", 0.0004, probe.EXPIRED)] * 3
END = [("192.0.2.9", 0.002, probe.REACHED), probe.SILENT, probe.SILENT]
NONE = [probe.SILENT] * 3


class Way:
    def __init__(self, hops):
        self.hops, self.closed, self.limits = hops, False, []

    def hop(self, limit, timeout):
        self.limits.append(limit)
        found = self.hops[min(limit, len(self.hops)) - 1]
        if isinstance(found, Exception):
            raise found
        return found

    def close(self):
        self.closed = True


def traced(hops, port=None, job=ROUTE):
    way, seen = Way(hops), []
    last = probe.trace(
        job, LAN, seen.append, lambda _: way, lambda _: port, lambda: False
    )
    assert way.closed and way.limits == list(range(1, len(last["hops"]) + 1))
    assert len(seen) == len(last["hops"])
    return last


def test_traceroute_ends():
    last = traced([GATE, NONE, END])
    assert last["ending"] == "reached" and last["port"] is None
    assert last["hops"][0] == [["198.51.100.1", 4]] * 3
    assert last["hops"][1] == [[None, None]] * 3
    assert last["hops"][2] == [["192.0.2.9", 20], [None, None], [None, None]]
    last = traced([GATE, NONE], port=443)
    assert (last["ending"], last["port"]) == ("silent", 443)
    assert len(last["hops"]) == 1 + probe.QUIET
    last = traced([GATE, [("198.51.100.1", 0.001, probe.REFUSED)] * 3])
    assert last["ending"] == "refused" and len(last["hops"]) == 2
    last = traced([GATE])
    assert last["ending"] == "limit" and len(last["hops"]) == probe.HOPS


def test_traceroute_problems():
    for address in ("10.0.0.1", "127.0.0.1", "169.254.169.254", "-h", "a;reboot"):
        with pytest.raises(probe.Problem, match="blocked"):
            traced([END], job=ROUTE | {"address": address})
    with pytest.raises(probe.Problem, match="failed"):
        traced([END], job=ROUTE | {"address": ["192.0.2.9"]})
    with pytest.raises(probe.Problem, match="route"):
        traced([OSError(101, "x")])
    with pytest.raises(probe.Problem, match="icmp"):
        traced([PermissionError(1, "x")])


def test_the_job_says_which_test_runs(monkeypatch):
    monkeypatch.setattr(probe, "trace", lambda job, permitted, progress: "trace")
    monkeypatch.setattr(probe, "test", lambda job, permitted, progress: "ping")
    assert probe.perform(ROUTE, LAN, print) == "trace"
    assert probe.perform(JOB, LAN, print) == "ping"
    assert probe.perform(JOB | {"trace": "yes"}, LAN, print) == "ping"


def test_a_real_traceroute_on_loopback():
    try:
        line = probe.Path("127.0.0.1")
    except OSError:
        pytest.skip("This computer does not allow ICMP sockets")
    try:
        found = line.hop(1, 1)
    finally:
        line.close()
    assert [(who, kind) for who, _, kind in found] == [("127.0.0.1", probe.REACHED)] * 3


def test_only_a_bridged_container_is_its_own_first_hop(tmp_path):
    cards = tmp_path / "sys/class/net"
    (cards / "eth0").mkdir(parents=True)
    assert not probe.boxed(tmp_path)
    (tmp_path / ".dockerenv").touch()
    assert probe.boxed(tmp_path)
    (cards / "eth0" / "device").mkdir()  # a real card: the host's own network
    assert not probe.boxed(tmp_path)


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

    uid, identity = paired(client)

    def said(report=None, busy=False, **more):
        message = {**EMPTY, "ping": {"busy": busy, "report": report}, **more}
        return site_exchange(identity, message)

    said()
    return client, uid, said, identity


def test_through_a_connector(site):

    client, uid, said, identity = site
    page = client.get("/pings?site=" + SITE).json()
    assert page["runner"] == "connector"
    assert page["connectors"] == [{"id": uid, "name": "branch-1", "connected": True}]
    (target,) = page["devices"]
    made = ask(client, device=target["id"], connector=uid, count=5)
    assert made.status_code == 201, made.text
    assert ask(client, device=target["id"]).status_code == 409
    # A connector from before ping tests, or a busy or restarting one, gets none.
    assert "ping" not in site_exchange(identity, EMPTY)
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


def test_a_traceroute_through_a_connector(site):
    client, _, said, identity = site
    (target,) = client.get("/pings?site=" + SITE).json()["devices"]
    assert ask(client, device=target["id"], kind="trace").status_code == 201
    assert ask(client, address="192.0.2.7").status_code == 409
    # A connector from before traceroutes is never given one: it would not know it.
    assert "ping" not in said()

    def exchanged(report=None, busy=False):
        ping = {"busy": busy, "report": report, "trace": True}
        return site_exchange(identity, {**EMPTY, "ping": ping})

    job = exchanged()["ping"]
    assert job == {"id": job["id"], "address": target["address"], "trace": True}
    near, end = [["172.18.0.1", 1]] * 3, [[target["address"], 14], [None, None], ["192.0.2.3", 9]]  # fmt: skip
    exchanged({"id": job["id"], "hops": [near]}, busy=True)
    now = newest(client)
    assert (now["kind"], now["state"], len(now["hops"])) == ("trace", "running", 1)
    exchanged({"id": job["id"], "hops": [near, end], "ending": "reached", "port": None, "boxed": True, "done": True})  # fmt: skip
    done = newest(client)
    assert (done["state"], done["ending"]) == ("done", "reached")
    assert done["hops"][0]["own"] and not done["hops"][1]["own"]
    assert done["hops"][1]["ms"] == [1.4, None, 0.9]
    assert done["hops"][1]["routers"] == [
        {"address": target["address"], "name": target["name"]},
        {"address": "192.0.2.3", "name": None},
    ]
    assert any(
        a["action"] == f"traceroute to {target['address']}"
        for a in client.get("/audit").json()
    )


@pytest.mark.parametrize(
    "report",
    [
        {"replies": [1]},
        {"done": True},
        {"hops": [[["192.0.2.1", 1]] * 3], "done": True},
        {"hops": [[["192.0.2.1", 1]] * 2]},
        {"hops": [[["<b>", 1]] * 3]},
        {"hops": [[["192.0.2.1", "1"]] * 3]},
        {"hops": [[["192.0.2.1"]] * 3]},
        {"hops": [[[None, None]] * 3] * 31},
        {"hops": [[[None, None]] * 3], "ending": "a sentence", "done": True},
    ],
)
def test_reports_of_a_traceroute_are_checked(site, report):
    client, _, _, identity = site
    assert ask(client, address="192.0.2.7", kind="trace").is_success
    ping = {"busy": False, "report": None, "trace": True}
    job = site_exchange(identity, {**EMPTY, "ping": ping})["ping"]
    ping["report"] = {"id": job["id"], **report}
    site_exchange(identity, {**EMPTY, "ping": ping})
    row = newest(client)
    assert (row["state"], row["error"], row["hops"]) == ("failed", "failed", [])


def test_a_ping_takes_no_hops(site):
    client, _, said, _ = site
    assert ask(client, address="192.0.2.7").is_success
    job = said()["ping"]
    said({"id": job["id"], "hops": [[["192.0.2.1", 1]] * 3]})
    assert newest(client)["error"] == "failed"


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
