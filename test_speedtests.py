"""Troubleshooting > Speed test: the measurement against a local HTTP server with a
known speed, and the path from the console through a connector's exchange."""

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

import speedtests
import wan_speed
from test_app import login
from test_connectors import EMPTY, SITE, prepare

GOOD = {
    "down_mbps": 412.5,
    "up_mbps": 38.1,
    "latency_ms": 11.2,
    "jitter_ms": 0.6,
    "down_latency_ms": 48.0,
    "up_latency_ms": 95.5,
    "limited": False,
    "bytes": 512_000_000,
    "server": "speed.example.net",
    "colo": "ORD",
    "ip": "8.8.4.4",
}


class Line:
    """A shared line of a fixed speed, like a WAN link under several connections."""

    def __init__(self, mbps):
        self.rate = mbps * 1e6 / 8
        self.lock = threading.Lock()
        self.free = 0.0

    def carry(self, count):
        with self.lock:
            self.free = max(self.free, time.perf_counter()) + count / self.rate
            due = self.free
        time.sleep(max(0, due - time.perf_counter()))


@pytest.fixture
def internet():
    """A speed test server: 40 Mbps down, 16 Mbps up."""
    state = {"down": Line(40), "up": Line(16), "refuse": False, "hold": 0, "asked": 0}

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def answer(self, status, body=b"", length=None):
            self.send_response(status)
            self.send_header("Server-Timing", "cfReqDur;dur=0.1")
            self.send_header("Content-Length", str(length or len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path == "/cdn-cgi/trace":
                return self.answer(200, b"ip=8.8.4.4\ncolo=ORD\nloc=US\n")
            count = int(self.path.rpartition("=")[2])
            if count and state["refuse"]:
                return self.answer(429)
            self.hold()
            self.answer(200, length=count)
            try:
                while count:
                    part = min(count, 16384)
                    state["down"].carry(part)
                    self.wfile.write(bytes(part))
                    count -= part
            except OSError:
                self.close_connection = True

        def hold(self):
            """Sit on every n-th request, like a busy speed test server."""
            state["asked"] += 1
            if state["hold"] and state["asked"] % state["hold"] == 0:
                time.sleep(20)

        def do_POST(self):
            left = int(self.headers["Content-Length"])
            while left:
                part = min(left, 16384)
                self.rfile.read(part)
                state["up"].carry(part)
                left -= part
            self.hold()
            self.answer(429 if state["refuse"] else 200)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    state["url"] = f"http://127.0.0.1:{server.server_port}"
    yield state
    server.shutdown()
    server.server_close()


def test_measures_a_known_line(internet, monkeypatch):
    monkeypatch.setattr(wan_speed, "SECONDS", 4)
    seen = []
    result = wan_speed.Test(
        internet["url"], progress=lambda phase, mbps: seen.append((phase, mbps))
    ).run()
    assert 33 < result["down_mbps"] < 45
    assert 12 < result["up_mbps"] < 19
    assert result["ip"] == "8.8.4.4" and result["colo"] == "ORD"
    assert result["latency_ms"] < 50 and not result["limited"]
    assert {phase for phase, _ in seen} == {"latency", "down", "up"}
    speedtests.Result.model_validate(result)


def test_a_server_that_does_not_answer_is_not_a_slow_line(internet, monkeypatch):
    monkeypatch.setattr(wan_speed, "SECONDS", 5)
    monkeypatch.setattr(wan_speed, "REQUEST", 1024 * 1024)
    monkeypatch.setattr(wan_speed, "PING_TIMEOUT", 1)
    internet["hold"] = 9  # the ninth request is one of the first latency checks
    began = time.perf_counter()
    result = wan_speed.Test(internet["url"]).run()
    assert time.perf_counter() - began < 25
    assert 33 < result["down_mbps"] < 45
    assert 11 < result["up_mbps"] < 19
    assert result["waits"] >= 3
    speedtests.Result.model_validate(result)


def test_pauses_and_bursts_are_left_out_of_the_rate():
    meter = wan_speed.Meter()
    for i in range(40):  # 100 Mbps for ten seconds, with a pause and a burst
        rate = {10: 0, 11: 0, 12: 0, 30: 500}.get(i, 100)
        meter.add(i / 4, (i + 1) / 4, rate * 1e6 / 8 / 4)
    assert meter.steady(0, 10) == pytest.approx(100)
    assert meter.steady(0, 0.5) == pytest.approx(100)
    assert wan_speed.Meter().steady(5, 5) == 0


def test_light_test_stops_at_its_total(internet, monkeypatch):
    internet["down"].rate *= 10
    monkeypatch.setattr(wan_speed, "LIGHT", {"down": 20_000_000, "up": 1_000_000})
    began = time.perf_counter()
    result = wan_speed.Test(internet["url"], light=True).run()
    assert time.perf_counter() - began < 8
    assert 20_000_000 <= result["bytes"] < 40_000_000


def test_server_time_is_left_out_of_latency():
    assert wan_speed.served("cfReqDur;dur=12.5, cfL4;desc=x") == 12.5
    assert wan_speed.served("cfSpeedEdge;dur=3, cfSpeedWorker;dur=27") == 30
    assert wan_speed.served('cfL4;desc="?rtt=9481"') == wan_speed.served("") == 0


def test_public_roots_and_who_issued_a_refused_certificate(tmp_path, monkeypatch):
    """A locked-down Windows server lacks roots its own programs never needed."""
    import ssl

    import connector_lab
    import connector_link

    connector_lab.generate(tmp_path / "pki", "127.0.0.1", 1)
    hub, own = tmp_path / "pki" / "hub", tmp_path / "pki" / "hub" / "ca.pem"
    # The system store holds one unrelated CA. The bundled public roots still count.
    monkeypatch.setenv("SSL_CERT_FILE", str(own))
    monkeypatch.setenv("SSL_CERT_DIR", str(tmp_path))
    monkeypatch.delenv("CONNECTOR_PUBLIC_CA", raising=False)

    def names(context):
        return {
            dict(p for r in ca["subject"] for p in r).get("commonName")
            for ca in context.get_ca_certs()
        }

    needed = {"GTS Root R4", "ISRG Root X1"}
    assert not needed & names(ssl.create_default_context())
    assert needed <= names(connector_link.web_context())
    assert needed <= names(connector_link.public_context())
    monkeypatch.setenv("CONNECTOR_PUBLIC_CA", str(own))
    assert not needed & names(connector_link.public_context())
    # A server whose certificate nobody here trusts, like an inspecting firewall.
    monkeypatch.delenv("SSL_CERT_FILE")
    server = ThreadingHTTPServer(("127.0.0.1", 0), BaseHTTPRequestHandler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(hub / "cert.pem", hub / "key.pem", password=lambda: b"")
    server.socket = context.wrap_socket(
        server.socket, server_side=True, do_handshake_on_connect=False
    )
    server.handle_error = lambda *args: None
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        with pytest.raises(wan_speed.Problem) as refused:
            wan_speed.Test(f"https://127.0.0.1:{server.server_port}").run()
    finally:
        server.shutdown()
        server.server_close()
    assert refused.value.code == "untrusted"
    assert refused.value.issuer


def test_failures_have_a_code(internet):
    internet["refuse"] = True
    with pytest.raises(wan_speed.Problem) as refused:
        wan_speed.Test(internet["url"]).run()
    assert refused.value.code == "limited"
    with pytest.raises(wan_speed.Problem) as closed:
        wan_speed.Test("http://127.0.0.1:9").run()
    assert closed.value.code == "unreachable"
    for url in (
        "http://a.example",
        "https://u:p@a.example",
        "https://a b",
        "file:///x",
    ):
        with pytest.raises(ValueError):
            wan_speed.endpoint(url)
    assert wan_speed.endpoint(None) == wan_speed.DEFAULT
    assert (
        wan_speed.endpoint("https://speed.example.net:8443/lab/")
        == "https://speed.example.net:8443/lab"
    )


def test_through_the_site_connector(client):
    import connector_hub
    import connectors
    import db

    paired = prepare(client)
    path = "/speedtests?site=" + SITE
    # Nobody at the site could run it.
    refused = client.post("/speedtests", json={"site": SITE})
    assert refused.status_code == 409 and "not connected" in refused.text

    identity = connectors.authenticate("a" * 64, paired["code"], db.now() + 86400)

    idle = {"busy": False, "report": None}

    def said(speed):
        return connector_hub.exchange(identity, dict(EMPTY, poll="busy", speed=speed))

    assert client.get(path).json()["connected"]
    started = client.post("/speedtests", json={"site": SITE})
    assert started.status_code == 201, started.text
    test = started.json()["id"]
    assert client.post("/speedtests", json={"site": SITE}).status_code == 409
    # The server never runs a connector site's test, and older connectors get none.
    with db.engine.begin() as c:
        assert speedtests.claim(c) is None
    assert "speed" not in connector_hub.exchange(identity, dict(EMPTY, poll="busy"))
    assert "speed" not in said({"busy": True, "report": None})
    assert said(idle)["speed"] == {
        "id": test,
        "url": wan_speed.DEFAULT,
        "light": False,
    }
    assert "speed" not in said(idle)
    said(
        {
            "busy": True,
            "report": {"id": test, "progress": {"phase": "down", "mbps": 300.0}},
        }
    )
    now = client.get(path).json()["tests"][0]
    assert now["state"] == "running" and now["progress"]["mbps"] == 300
    said({"busy": False, "report": {"id": test, "result": GOOD}})
    done = client.get(path).json()["tests"][0]
    assert done["state"] == "done" and done["result"]["down_mbps"] == 412.5
    assert done["connector"] == "branch-1" and done["result"]["link"] is None
    # A late copy of an older report changes nothing.
    said({"busy": False, "report": {"id": test, "error": "failed"}})
    assert client.get(path).json()["tests"][0]["state"] == "done"
    assert client.post("/speedtests", json={"site": SITE}).status_code == 429
    login(client, "viewer")
    assert client.get(path).json()["tests"][0]["result"]["ip"] == "8.8.4.4"
    assert client.post("/speedtests", json={"site": SITE}).status_code == 403


def test_server_runs_it_without_a_connector(client, monkeypatch):
    import asyncio

    import db

    login(client)
    assert client.post("/sites", json={"name": "HQ"}).is_success
    assert client.get("/speedtests?site=HQ").json()["runner"] == "server"

    class Runner(wan_speed.Runner):
        def _work(self, job, proxy):
            self._tell(job["id"], result=dict(GOOD, ip="10.0.0.5"))
            self.busy = False

    assert client.post("/speedtests", json={"site": "HQ", "light": True}).is_success
    assert asyncio.run(speedtests.once(Runner()))
    assert not asyncio.run(speedtests.once(Runner()))
    done = client.get("/speedtests?site=HQ").json()["tests"][0]
    assert done["state"] == "done" and done["light"] and done["runner"] == "server"
    assert done["result"]["ip"] is None  # Not a public address.
    # Bad figures close the test instead of being stored, and lost tests expire.
    for change, error in (("result", "failed"), (None, "lost")):
        with db.engine.begin() as c:
            db.run(c, "UPDATE speed_tests SET finished=finished-100 WHERE state='done'")
        uid = client.post("/speedtests", json={"site": "HQ"}).json()["id"]
        with db.engine.begin() as c:
            assert speedtests.claim(c)["id"] == uid
            if change:
                speedtests.accept(c, {"id": uid, "result": dict(GOOD, down_mbps="x")})
            else:
                db.run(c, "UPDATE speed_tests SET lease_until=1 WHERE id=:i", i=uid)
        last = {t["id"]: t for t in client.get("/speedtests?site=HQ").json()["tests"]}
        assert last[uid]["state"] == "failed" and last[uid]["error"] == error
    uid = client.post("/speedtests", json={"site": "HQ"}).json()["id"]
    with db.engine.begin() as c:
        speedtests.claim(c)
        speedtests.accept(c, {"id": uid, "error": "untrusted", "issuer": "Fortinet"})
    last = {t["id"]: t for t in client.get("/speedtests?site=HQ").json()["tests"]}
    assert (last[uid]["error"], last[uid]["issuer"]) == ("untrusted", "Fortinet")
    uid = client.post("/speedtests", json={"site": "HQ"}).json()["id"]
    with db.engine.begin() as c:
        db.run(c, "UPDATE speed_tests SET created=created-60 WHERE id=:i", i=uid)
        assert speedtests.claim(c) is None
    last = {t["id"]: t for t in client.get("/speedtests?site=HQ").json()["tests"]}
    assert last[uid]["error"] == "waiting"
    assert client.post("/speedtests", json={"site": "nowhere"}).status_code == 404


def test_names_the_wan_link_it_used(client):
    import db

    login(client)
    from test_app import device

    uid = client.post("/devices", json=device).json()["id"]
    with db.engine.begin() as c:
        db.run(
            c,
            """INSERT INTO wan_links(device,name,position,main,status,since,first_seen,
            last_seen,public_ip,isp) VALUES(:d,'wan2',1,0,'up',1,1,1,'8.8.4.4','Coax')""",
            d=uid,
        )
        found = speedtests.link(c, "default", device["site"], "8.8.4.4")
        assert found == {"name": "wan2", "main": False, "isp": "Coax"}
        assert speedtests.link(c, "default", "elsewhere", "8.8.4.4") is None


def test_runner_keeps_a_report_until_delivered(monkeypatch):
    monkeypatch.setattr(wan_speed.Test, "run", lambda self: dict(GOOD))
    runner = wan_speed.Runner()
    assert not runner.start(None)
    assert runner.start({"id": "a", "url": None, "light": False})
    for _ in range(100):
        message = runner.message()
        if message["report"] and not message["busy"]:
            break
        time.sleep(0.02)
    assert message["report"] == {"id": "a", "result": GOOD}
    assert runner.message()["report"]  # The link dropped: it is sent again.
    runner.delivered(message)
    assert runner.message()["report"] is None
    json.dumps(message)
