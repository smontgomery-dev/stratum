"""Synthetic monitoring: the probes at a site against small local servers, the runner,
and the hub's settings, results, alerts, access and retention."""

import http.server
import json
import socket
import ssl
import struct
import threading
import time
from contextlib import contextmanager

import pytest

import synthetic_probe as probe
import synthetics
from conftest import site_exchange
from synthetic_probe import Failed
from test_app import login
from test_connectors import EMPTY, SITE
from test_receiver_ports import paired

LAN = lambda address: address.startswith("192.0.2.")


# ------------------------------------------------------------------ settings


@pytest.mark.parametrize(
    "kind,value,words",
    [
        ("dns", {"name": "bad name"}, "must be a name"),
        ("dns", {"name": "a.example", "server": "dns.example"}, "IPv4 address"),
        ("dns", {"name": "a.example", "record": "ANY"}, "record type"),
        ("http", {"url": "ftp://a.example"}, "https://"),
        ("http", {"url": "https://user:secret@a.example"}, "passwords"),
        ("http", {"url": "https://a.example/a\r\nX: 1"}, "not valid"),
        ("http", {"url": "https://a.example", "status": 42}, "from 100 to 599"),
        ("saas", {"hosts": []}, "one to five"),
        ("saas", {"hosts": ["a/b"]}, "must be a name"),
        ("voice", {"host": ""}, "Enter"),
        ("voice", {"host": "sip.example", "sip": 70000}, "from 0 to 65535"),
        ("ping", {}, "what to check"),
    ],
)
def test_bad_settings(kind, value, words):
    with pytest.raises(ValueError, match=words):
        probe.spec(kind, value)


def test_settings():
    check = {
        "id": "a" * 32,
        "kind": "voice",
        "every": 300,
        "spec": {"host": "192.0.2.9"},
    }
    [found] = probe.settings([check])
    assert found["spec"] == {"host": "192.0.2.9", "sip": 0}
    assert probe.settings(None) is None and probe.settings([]) is None
    for bad in ({**check, "every": 60}, {**check, "id": "../x"}, "x"):
        with pytest.raises(ValueError):
            probe.settings([bad])


def test_boundary(monkeypatch):
    """Public addresses, and private ones only inside the management networks."""
    assert probe.usable("8.8.8.8", LAN) and probe.usable("192.0.2.4", LAN)
    for address in ("10.0.0.1", "127.0.0.1", "169.254.169.254", "0.0.0.0", "224.0.0.1", "::1"):  # fmt: skip
        assert not probe.usable(address, LAN)
    assert not probe.usable("127.0.0.1", lambda a: True)
    with pytest.raises(Failed) as problem:
        probe.run_http(probe.spec("http", {"url": "http://127.0.0.1:1/"}), LAN)
    assert problem.value.code == "blocked"
    with pytest.raises(Failed) as problem:
        probe.run_dns(
            probe.spec("dns", {"name": "a.example", "server": "10.9.9.9"}), LAN
        )
    assert problem.value.code == "blocked"


# ------------------------------------------------------------------ DNS


def reply(asked, *records, code=0, flags=0x80):
    """An answer whose names point back at the question."""
    head = asked[:2] + bytes([flags | 1, 0x80 | code]) + struct.pack("!4H", 1, len(records), 0, 0)  # fmt: skip
    return (
        head
        + asked[12:]
        + b"".join(
            b"\xc0\x0c" + struct.pack("!HHIH", kind, 1, 60, len(value)) + value
            for kind, value in records
        )
    )


def lookup(answer, **more):
    check = probe.spec("dns", {"name": "www.example.com", **more})
    return probe.run_dns(
        check, LAN, ask=lambda server, asked, timeout: answer(asked), resolvers=lambda: ["127.0.0.53"]
    )  # fmt: skip


def test_dns():
    a = (1, socket.inet_aton("203.0.113.10"))
    alias = (5, b"\x03cdn\xc0\x10")
    took, detail = lookup(lambda q: reply(q, alias, a), expect="203.0.113.10")
    assert detail == {"server": "127.0.0.53", "answers": ["203.0.113.10"]} and took >= 0
    _, detail = lookup(
        lambda q: reply(q, alias), record="CNAME", expect="CDN.example.com."
    )
    assert detail["answers"] == ["cdn.example.com"]
    mx = (15, struct.pack("!H", 10) + b"\x04mail\xc0\x10")
    assert lookup(lambda q: reply(q, mx), record="MX")[1]["answers"] == [
        "mail.example.com"
    ]
    txt = (16, b"\x05v=spf\x02 1")
    assert lookup(lambda q: reply(q, txt), record="TXT", expect="spf 1")[1][
        "answers"
    ] == ["v=spf 1"]


def silent(asked):
    raise TimeoutError()


@pytest.mark.parametrize(
    "answer,more,code",
    [
        (lambda q: reply(q, code=3), {}, "nxdomain"),
        (lambda q: reply(q, code=2), {}, "servfail"),
        (lambda q: reply(q, code=5), {}, "dns-refused"),
        (lambda q: reply(q), {}, "empty"),
        (
            lambda q: reply(q, (1, b"\x01\x02\x03\x04")),
            {"expect": "4.3.2.1"},
            "mismatch",
        ),
        (lambda q: reply(q, (5, b"\xc0\x2d")), {"record": "CNAME"}, "dns-error"),
        (lambda q: reply(q, (1, b"\x01"))[:-1], {}, "dns-error"),
        (silent, {}, "timeout"),
    ],
)
def test_dns_problems(answer, more, code):
    with pytest.raises(Failed) as problem:
        lookup(answer, **more)
    assert problem.value.code == code


# ------------------------------------------------------------------ web


class Pages(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        self.server.seen.append((self.path, dict(self.headers)))
        if self.path.startswith("/slow"):
            for _ in range(100):  # one byte at a time must not hold a check
                self.wfile.write(b"H")
                time.sleep(0.02)
            return
        status, where = 200, None
        if self.path == "/moved":
            status, where = 302, "/ok"
        elif self.path == "/loop":
            status, where = 302, "/loop"
        elif self.path == "/away":
            status, where = 302, "http://10.1.2.3/"
        elif self.path == "/broken":
            status = 503
        self.send_response(status)
        if where:
            self.send_header("Location", where)
        self.end_headers()
        self.wfile.write(b"<h1>All systems fine</h1>")


@contextmanager
def web(context=None):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Pages)
    server.seen, server.daemon_threads = [], True
    if context:
        server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield server.server_port, server.seen
    finally:
        server.shutdown()
        server.server_close()


@pytest.fixture
def local(monkeypatch):
    """Names under .example stand for this computer, which a check may use here only."""
    monkeypatch.delenv("CONNECTOR_PROXY", raising=False)
    real, usable = socket.getaddrinfo, probe.usable
    monkeypatch.setattr(
        socket, "getaddrinfo",
        lambda host, *a, **k: real("127.0.0.1" if str(host).endswith(".example") else host, *a, **k),
    )  # fmt: skip
    monkeypatch.setattr(probe, "usable", lambda a, p: a == "127.0.0.1" or usable(a, p))


def visit(port, path="/ok", scheme="http", **more):
    check = {"url": f"{scheme}://shop.example:{port}{path}", **more}
    return probe.run_http(probe.spec("http", check), LAN)


def problem_of(*args, **more):
    with pytest.raises(Failed) as problem:
        visit(*args, **more)
    return problem.value.code


def test_http(local, monkeypatch):
    with web() as (port, seen):
        took, detail = visit(port, contains="systems fine")
        assert detail["status"] == 200 and detail["address"] == "127.0.0.1" and took > 0
        assert set(detail["phases"]) == {"dns", "connect", "tls", "wait"}
        assert seen[0][1]["Host"] == f"shop.example:{port}"
        assert visit(port, "/moved")[1]["status"] == 200
        assert visit(port, "/moved", status=302)[1]["status"] == 302
        assert visit(port, "/broken", status=503)[1]["status"] == 503
        assert problem_of(port, "/broken") == "status"
        assert problem_of(port, "/loop") == "redirects"
        assert (
            problem_of(port, "/away") == "blocked"
        )  # not to a private address elsewhere
        assert problem_of(port, contains="Sold out") == "text"
        monkeypatch.setattr(probe, "DEADLINE", 0.3)
        began = time.monotonic()
        assert problem_of(port, "/slow") == "timeout"
        assert time.monotonic() - began < 1.5
    monkeypatch.setattr(probe, "DEADLINE", 5)
    assert problem_of(port) == "refused"


def certificate(folder, name, days):
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.generate_private_key(ec.SECP256R1())
    who = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, name)])
    end = datetime.datetime.now(datetime.UTC) + datetime.timedelta(days=days)
    made = (
        x509.CertificateBuilder().subject_name(who).issuer_name(who).public_key(key.public_key())
        .serial_number(5).not_valid_before(end - datetime.timedelta(days=90)).not_valid_after(end)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), False)
        .add_extension(x509.BasicConstraints(True, None), True)
        .sign(key, hashes.SHA256())
    )  # fmt: skip
    path = folder / f"{name}{days}.pem"
    path.write_bytes(
        made.public_bytes(serialization.Encoding.PEM)
        + key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )  # fmt: skip
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(path)
    return context, path, int(end.timestamp())


def test_https_certificates(local, monkeypatch, tmp_path):
    context, path, end = certificate(tmp_path, "shop.example", 30)
    trusted = lambda: ssl.create_default_context(cafile=str(path))
    with web(context) as (port, _):
        assert problem_of(port, scheme="https") == "certificate"
        _, detail = visit(port, scheme="https", insecure=True)
        assert abs(detail["cert"] - end) < 2
        monkeypatch.setattr(probe, "web_context", trusted)
        _, detail = visit(port, scheme="https")
        assert abs(detail["cert"] - end) < 2 and detail["phases"]["tls"] > 0
    context, path, _ = certificate(tmp_path, "shop.example", -1)
    with web(context) as (port, _):
        assert problem_of(port, scheme="https") == "certificate-expired"
    context, path, _ = certificate(tmp_path, "other.example", 30)
    with web(context) as (port, _):
        assert problem_of(port, scheme="https") == "certificate-name"


def test_through_a_proxy(local, monkeypatch):
    """A public name goes through the site's proxy; a private one never does."""
    with web() as (port, _), socket.create_server(("127.0.0.1", 0)) as gate:
        asked = []

        def relay():
            while True:
                try:
                    client, _ = gate.accept()
                except OSError:
                    return
                head = b""
                while not head.endswith(b"\r\n\r\n"):
                    head += client.recv(1)
                asked.append(head.split(b"\r\n")[0])
                if b"denied" in head:
                    client.sendall(b"HTTP/1.1 403 No\r\n\r\n")
                    client.close()
                    continue
                with socket.create_connection(("127.0.0.1", port)) as back:
                    client.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
                    back.sendall(client.recv(4096))
                    while piece := back.recv(4096):
                        client.sendall(piece)
                client.close()

        threading.Thread(target=relay, daemon=True).start()
        monkeypatch.setenv(
            "CONNECTOR_PROXY", f"http://127.0.0.1:{gate.getsockname()[1]}"
        )
        monkeypatch.setattr(
            probe, "resolve", lambda host, p: (_ for _ in ()).throw(Failed("resolve"))
        )
        assert visit(port)[1]["status"] == 200
        assert asked == [f"CONNECT shop.example:{port} HTTP/1.1".encode()]
        with pytest.raises(Failed) as problem:
            probe.run_http(probe.spec("http", {"url": "http://denied.example/"}), LAN)
        assert problem.value.code == "proxy"
        monkeypatch.setattr(probe, "resolve", lambda host, p: ["127.0.0.1"])
        assert visit(port)[1]["address"] == "127.0.0.1" and len(asked) == 2


def test_saas():
    def fetch(url, until, permitted):
        if "gone" in url:
            raise Failed("resolve")
        return {"status": 503 if "ill" in url else 403}

    check = probe.spec("saas", {"app": "Zoom", "hosts": ["a.example", "b.example"]})
    _, detail = probe.run_saas(check, LAN, fetch)
    assert [h[0] for h in detail["hosts"]] == ["a.example", "b.example"]
    check = probe.spec(
        "saas", {"app": "", "hosts": ["a.example", "ill.example", "gone.example"]}
    )
    with pytest.raises(Failed) as problem:
        probe.run_saas(check, LAN, fetch)
    assert problem.value.code == "status"
    assert [h[2] for h in problem.value.detail["hosts"]] == ["", "status", "resolve"]


# ------------------------------------------------------------------ voice


class Line:
    """A path of 20 ms that loses every tenth packet."""

    count, lock, dead = 0, threading.Lock(), False

    def __init__(self, address):
        self.address = address

    def echo(self, timeout):
        with Line.lock:
            Line.count += 1
            lost = self.dead or Line.count % 10 == 0
        return None if lost else 0.020 + 0.002 * (Line.count % 2)

    def close(self):
        pass


def test_voice(monkeypatch):
    monkeypatch.setattr(Line, "count", 0)
    check = probe.spec("voice", {"host": "192.0.2.9"})
    took, detail = probe.run_voice(check, LAN, Line, seconds=1)
    assert 0.019 < took < 0.023 and detail["sent"] == 50 and detail["lost"] == 5
    monkeypatch.setattr(Line, "dead", True)
    with pytest.raises(Failed) as problem:
        probe.run_voice(check, LAN, Line, seconds=1)
    assert problem.value.code == "no-answer"
    # A phone system that drops pings but answers SIP is up, without a call quality.
    check = probe.spec("voice", {"host": "192.0.2.9", "sip": 5060})
    took, detail = probe.run_voice(check, LAN, Line, lambda a, p: (0.03, 200), 1)
    assert took == 0.03 and "sent" not in detail and detail["sip_status"] == 200
    for answer, code in (((None, None), "sip-silent"), ((0.01, 503), "sip-error")):
        with pytest.raises(Failed) as problem:
            probe.run_voice(check, LAN, Line, lambda a, p, r=answer: r, 1)
        assert problem.value.code == code


def test_sip_options():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as phone:
        phone.bind(("127.0.0.1", 0))
        seen = []

        def answer():
            data, peer = phone.recvfrom(4096)  # the first question gets lost
            data, peer = phone.recvfrom(4096)
            seen.append(data)
            call = next(x for x in data.split(b"\r\n") if x.startswith(b"Call-ID"))
            phone.sendto(b"SIP/2.0 200 OK\r\nCall-ID: other\r\n\r\n", peer)
            phone.sendto(b"SIP/2.0 100 Trying\r\n" + call + b"\r\n\r\n", peer)
            phone.sendto(b"SIP/2.0 405 No\r\n" + call + b"\r\n\r\n", peer)

        threading.Thread(target=answer, daemon=True).start()
        port = phone.getsockname()[1]
        took, status = probe.options("127.0.0.1", port, 0.2)
        assert status == 405 and took >= 0.2
        assert seen[0].startswith(b"OPTIONS sip:127.0.0.1:")
    assert probe.options("127.0.0.1", port, 0.1) == (None, None)


# ------------------------------------------------------------------ the runner


def test_runner():
    clock, code = [1_800_000_000.0], [""]
    made = probe.Runner(
        LAN, lambda: clock[0], lambda c, p: {"ms": 5, "code": code[0], "detail": {}}
    )
    made.start = lambda *a: None
    check = {"id": "0" * 32, "kind": "dns", "every": 300, "run": 0, "spec": {}}

    def turn():
        found = made.ready()
        for item in found:
            made.work(*item)
        return [at for _, at in found]

    made.configure([check])
    assert turn() == [1_800_000_000]  # a new check runs at once
    clock[0] += 10
    made.configure([check, check | {"id": "1" * 32}])
    assert turn() == [1_800_000_010] and turn() == []  # only the added one
    made.configure([check])
    clock[0] = 1_800_000_301
    code[0] = "timeout"
    assert turn() == [1_800_000_300]  # on the same moment at every connector
    clock[0] += 30
    assert turn() == [1_800_000_331]  # a first failure is looked at again
    clock[0] += 30
    assert 1_800_000_361 not in turn()  # and a second one is not
    made.configure([check | {"run": 7}])
    assert turn() == [int(clock[0])]  # Run now
    message = made.message()
    assert len(message["runs"]) == message["last"] == made.number
    made.delivered(message)
    assert made.message() is None
    made.configure(None)
    assert made.stop is None and turn() == []


def test_runner_limits():
    made = probe.Runner(LAN, lambda: 1_800_000_000.0)
    made.start = lambda *a: None
    checks = [
        {"id": f"{i:032x}", "kind": "voice" if i < 3 else "dns", "every": 300, "run": 0, "spec": {}}
        for i in range(20)
    ]  # fmt: skip
    made.configure(checks)
    made.due = dict.fromkeys(made.due, 1.8e9)
    kinds = [c["kind"] for c, _ in made.ready()]
    assert len(kinds) == probe.WORKERS and kinds.count("voice") == 1


def test_odd_failure_is_contained(monkeypatch):
    monkeypatch.setitem(probe.RUN, "dns", lambda *a: 1 / 0)
    assert probe.perform({"kind": "dns", "spec": {}}, LAN)["code"] == "failed"
    assert set(synthetics.WORDS) == probe.CODES


# ------------------------------------------------------------------ the hub

WEB = {"name": "Shop", "kind": "http", "spec": {"url": "https://shop.example/?key=abc"}}


def exchange(identity, runs=None, **more):

    message = EMPTY | {"config": None} | more
    if runs is not None:
        message["synthetics"] = {
            "clock": synthetics.now(),
            "last": len(runs),
            "runs": runs,
        }
    return site_exchange(identity, message)


def result(uid, at, ms=1200, code="", **detail):
    return {
        "id": uid,
        "at": at,
        "ms": None if code else ms,
        "code": code,
        "detail": detail,
    }


@pytest.fixture
def site(client):
    _, identity = paired(client)
    return client, identity


def add(client, **more):
    got = client.post("/synthetics", json=WEB | more)
    assert got.status_code == 201, got.text
    return got.json()["id"]


def place(client, uid):
    checks = client.get("/synthetics").json()["checks"]
    places = next(c for c in checks if c["id"] == uid)["places"]
    return next(p for p in places if p["site"] == SITE)


def test_settings_reach_the_connector(site):
    client, identity = site
    assert "synthetics" not in exchange(identity)["config"]
    uid = add(client, every=60)
    off = add(client, enabled=False)
    sent = exchange(identity)["config"]["synthetics"]
    assert [c["id"] for c in sent] == [uid]
    [check] = probe.settings(sent)
    assert check["spec"]["url"] == WEB["spec"]["url"] and check["every"] == 60
    # Run now travels as a changed setting.
    assert client.post(f"/synthetics/{uid}/run", json={}).is_success
    assert exchange(identity)["config"]["synthetics"][0]["run"] > 0
    assert client.post(f"/synthetics/{off}/run", json={}).status_code == 409
    assert client.post(f"/synthetics/{uid}/remove", json={}).is_success
    assert "synthetics" not in exchange(identity)["config"]


def test_results(site):
    client, identity = site
    uid, t = add(client), synthetics.now()
    assert place(client, uid)["state"] == "waiting"
    phases = {"dns": 10, "connect": 100, "tls": 200, "wait": 900}
    runs = [
        result(uid, t - 900, status=200, phases=phases, cert=t + 90 * 86400),
        result(uid, t - 600, ms=40000, status=200),
        result(uid, t - 300, code="timeout", host="shop.example"),
    ]
    exchange(identity, runs)
    exchange(identity, runs)  # repeated after a lost answer: counted once
    seen = place(client, uid)
    assert seen["state"] == "failed" and seen["last"]["problem"] == "No answer in time"
    assert seen["availability"] == pytest.approx(66.67) and seen["average_ms"] == 2060
    for hours in (24, 720):
        got = client.get(
            f"/synthetics/{uid}", params={"site": SITE, "hours": hours}
        ).json()
        assert got["summary"]["runs"] == 3 and got["summary"]["failed"] == 1
        assert got["summary"]["slow"] == 1 and got["summary"]["high_ms"] == 4000
        assert [r["state"] for r in got["trouble"]] == ["failed", "slow"]
    exchange(identity, [result(uid, t, status=200, phases=phases)])
    seen = place(client, uid)
    assert seen["state"] == "ok" and seen["last"]["detail"]["phases"]["wait"] == 90
    # One that arrives late is history and not the present.
    exchange(identity, [result(uid, t - 1200, code="refused")])
    assert place(client, uid)["state"] == "ok"
    with synthetics.db.engine.begin() as c:
        synthetics.run(c, "UPDATE synthetic_state SET at=at-3600")
    assert place(client, uid)["state"] == "silent"


def test_odd_results_are_left_out(site):
    client, identity = site
    uid, t = add(client), synthetics.now()
    odd = [
        None, {}, {"id": uid}, result("f" * 32, t), result(uid, t + 9999), result(uid, 5),
        result(uid, True), {"id": [uid], "at": t},
    ]  # fmt: skip
    exchange(identity, odd)
    assert place(client, uid)["last"] is None
    exchange(identity, [result(uid, t, code="<b>", host="a\nb", status="x", hosts=[["a", -1, "no"], 3], secret="s")])  # fmt: skip
    last = place(client, uid)["last"]
    assert last["problem"] == synthetics.WORDS["failed"]
    assert last["detail"] == {
        "host": "ab",
        "hosts": [{"host": "a", "ms": None, "problem": ""}],
    }


def test_call_quality(site):
    client, identity = site
    voice = {"name": "Phones", "kind": "voice", "spec": {"host": "192.0.2.9"}}
    uid, t = add(client, **voice), synthetics.now()
    good = {"sent": 500, "lost": 0, "jitter": 20, "low": 180, "high": 260}
    exchange(identity, [result(uid, t - 300, ms=200, **good)])
    seen = place(client, uid)
    assert seen["state"] == "ok" and seen["last"]["quality"] >= 4
    exchange(identity, [result(uid, t, ms=2500, **good | {"lost": 50, "jitter": 600})])
    seen = place(client, uid)
    assert seen["state"] == "slow" and seen["last"]["quality"] < 3.6
    assert client.post("/synthetics", json=voice | {"every": 60}).status_code == 422
    assert client.post("/synthetics", json=voice | {"slow": 900}).status_code == 422


def test_alerts(site):
    import alerts

    client, identity = site
    uid = add(client)
    assert client.post(
        "/alerts", json={"site": SITE, "kind": "synthetic", "channels": ["email"]}
    ).is_success
    t = synthetics.now() - 3000
    moment, phone = [t], {}

    def told(*runs):
        for more in runs:
            moment[0] += 60
            exchange(identity, [result(uid, moment[0], **more)])
        with synthetics.db.engine.begin() as c:
            synthetics.run(c, "UPDATE alert_rules SET due=0")
            synthetics.run(
                c, "UPDATE synthetic_state SET at=:n", n=synthetics.now()
            )  # still reporting
        alerts.evaluate()
        phone.update(client.get("/mobile/home").json())
        with synthetics.db.engine.begin() as c:
            found = synthetics.run(c, "SELECT message,state FROM alert_events").all()
            synthetics.run(c, "DELETE FROM alert_events")
            synthetics.run(c, "UPDATE synthetic_state SET at=:n", n=moment[0])
        return [tuple(r) for r in found]

    down = {"code": "timeout"}
    assert told({}) == [] and told(down) == []  # one failure is not an outage
    assert told(down) == [(f"Shop from {SITE} · failing: no answer in time", "down")]
    [problem] = phone["problems"]
    assert problem["title"] == "Synthetic check problem" and not problem["device"]
    assert told(down) == []
    assert told({}) == [(f"Shop from {SITE} · works again", "up")]
    assert not phone["problems"]
    slow = {"ms": 50000}
    assert told(slow, slow) == []
    assert told(slow) == [(f"Shop from {SITE} · slow, 5000 ms", "down")]
    assert told({}) == [(f"Shop from {SITE} · answers at its usual speed again", "up")]
    [(words, _)] = told({"cert": synthetics.now() + 5 * 86400})
    assert "certificate expires" in words
    assert "renewed" in told({"cert": synthetics.now() + 80 * 86400})[0][0]
    # A site that stops reporting neither raises nor ends anything.
    assert len(told(down, down)) == 1
    with synthetics.db.engine.begin() as c:
        synthetics.run(c, "UPDATE alert_rules SET due=0")
        synthetics.run(c, "UPDATE synthetic_state SET at=5")
    alerts.evaluate()
    with synthetics.db.engine.connect() as c:
        assert not synthetics.run(c, "SELECT COUNT(*) FROM alert_events").scalar()
    # Turning the check off settles what was open.
    assert client.post(
        "/synthetics", json=WEB | {"id": uid, "enabled": False}
    ).is_success
    with synthetics.db.engine.begin() as c:
        synthetics.run(c, "UPDATE alert_rules SET due=0")
    alerts.evaluate()
    with synthetics.db.engine.connect() as c:
        assert synthetics.run(c, "SELECT state FROM alert_events").scalars().all() == [
            "up"
        ]


def test_sites_and_access(site):
    client, identity = site
    everywhere, own, other = (
        add(client),
        add(client, sites=[SITE]),
        add(client, sites=["local"]),
    )
    places = {c["id"]: c["places"] for c in client.get("/synthetics").json()["checks"]}
    assert {p["site"]: p["state"] for p in places[everywhere]} == {
        "local": "none",
        SITE: "waiting",
    }
    assert [p["site"] for p in places[own]] == [SITE]
    assert {c["id"] for c in exchange(identity)["config"]["synthetics"]} == {
        everywhere,
        own,
    }
    # A result for a check of another site is not this connector's to give.
    exchange(identity, [result(other, synthetics.now())])
    with synthetics.db.engine.connect() as c:
        assert not synthetics.run(c, "SELECT COUNT(*) FROM synthetic_results").scalar()
    assert client.get(f"/synthetics/{other}?site={SITE}").status_code == 404
    assert (
        client.post("/synthetics", json=WEB | {"sites": ["Nowhere"]}).status_code == 404
    )
    assert client.post("/synthetics", json=WEB | {"id": own, "kind": "dns", "spec": {"name": "a.example"}}).status_code == 422  # fmt: skip
    bad = client.post("/synthetics", json=WEB | {"spec": {"url": "x"}})
    assert bad.status_code == 422 and "https://" in bad.json()["detail"]

    # A site administrator manages the checks of that site alone.
    user = {"tenant": "default", "scope": SITE, "role": "admin", "name": "s", "platform_admin": False}  # fmt: skip
    edit = {c["id"]: c["editable"] for c in synthetics.listing(user)["checks"]}
    assert edit == {everywhere: False, own: True}
    for uid, status in ((everywhere, 403), (other, 404)):
        with pytest.raises(synthetics.HTTPException) as refused:
            synthetics.remove(user, uid)
        assert refused.value.status_code == status
    with pytest.raises(synthetics.HTTPException):
        synthetics.save(user, synthetics.Check(**WEB))

    client.post("/logout", json={})
    login(client, "viewer")
    seen = client.get("/synthetics").json()["checks"]
    assert len(seen) == 3 and all(c["spec"] is None for c in seen)
    assert "abc" not in json.dumps(
        seen
    )  # a key in the address stays with administrators
    for path in ("/synthetics", f"/synthetics/{own}/run", f"/synthetics/{own}/remove"):
        assert client.post(path, json=WEB).status_code == 403


def test_limit_per_site(site, monkeypatch):
    client, _ = site
    monkeypatch.setattr(synthetics, "MAX_SITE", 2)
    uid = add(client)
    add(client, sites=[SITE])
    assert client.post("/synthetics", json=WEB).status_code == 409
    assert client.post(
        "/synthetics", json=WEB | {"id": uid, "name": "Changed"}
    ).is_success
    assert client.post("/synthetics", json=WEB | {"enabled": False}).is_success


def test_rename_and_retention(site):
    client, identity = site
    # Both runs fall in the same hour, whatever the time is now.
    uid, t = add(client), synthetics.now() // 3600 * 3600 - 60
    exchange(identity, [result(uid, t - 60), result(uid, t, code="refused")])
    with synthetics.db.engine.begin() as c:
        for table, column in (("results", "at"), ("hours", "bucket")):
            synthetics.run(
                c, f"UPDATE synthetic_{table} SET {column}={column}-:d", d=4 * 86400
            )
        synthetics.prune(c)
        left = synthetics.run(c, "SELECT state FROM synthetic_results").scalars().all()
        assert left == ["failed"]  # good runs go after three days, failures stay
        assert synthetics.run(c, "SELECT COUNT(*) FROM synthetic_hours").scalar() == 1
        synthetics.run(c, "UPDATE synthetic_results SET at=5")
        synthetics.run(c, "UPDATE synthetic_hours SET bucket=5")
        synthetics.prune(c)
        for table in ("results", "hours"):
            assert not synthetics.run(
                c, f"SELECT COUNT(*) FROM synthetic_{table}"
            ).scalar()
        synthetics.run(c, "UPDATE sites SET name='Moved' WHERE name=:s", s=SITE)
        assert synthetics.run(c, "SELECT site FROM synthetic_state").scalar() == "Moved"


def test_applications():
    """Every application offered is a valid check, and its logo is known by name."""
    for app, hosts in synthetics.APPS.items():
        assert probe.spec("saas", {"app": app, "hosts": hosts})["hosts"] == hosts
