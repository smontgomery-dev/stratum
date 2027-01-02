"""Open a firewall's own web page through Stratum (firewall_web.py, firewall_tunnel.py).

The firewall is a small HTTPS server on this computer. Addresses are documentation ranges.
"""

import asyncio
import contextlib
import datetime
import os
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

import connector_hub as hub
import connector_link
import connectors
import console_relay
import db
import firewall_tunnel as ft
import firewall_web as fw
import site_relay
from test_app import login
from test_approvals import people
from test_connectors import SITE, prepare

HOST = "192.0.2.95"
WEB = "https://firewalls.test"
BIG = os.urandom(3 * 1024 * 1024)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass

    def answer(self, status, body=b"", **headers):
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers.items():
            for one in v if isinstance(v, list) else [v]:
                self.send_header(k.replace("_", "-"), one)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self.server.seen.append((self.command, self.path, dict(self.headers), b""))
        if self.path == "/big":
            return self.answer(200, BIG)
        if self.path == "/login":
            return self.answer(
                302,
                Location=f"https://{HOST}/ng/?x=1",
                Set_Cookie=["ccsrf=1; Path=/; Domain=firewalls.test; Secure", "session=stolen; Path=/"],
                Strict_Transport_Security="max-age=999",
                Clear_Site_Data='"*"',
            )  # fmt: skip
        return self.answer(200, b"<h1>FortiGate</h1>", Content_Type="text/html")

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        self.server.seen.append((self.command, self.path, dict(self.headers), body))
        self.answer(200, b"%d" % len(body))


def certificate(folder, name):
    key = ec.generate_private_key(ec.SECP256R1())
    who = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    t = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(who)
        .issuer_name(who)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(t - datetime.timedelta(days=1))
        .not_valid_after(t + datetime.timedelta(days=5))
        .sign(key, hashes.SHA256())
    )
    path = folder / f"{name}.pem"
    path.write_bytes(
        cert.public_bytes(serialization.Encoding.PEM)
        + key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return path, cert.fingerprint(hashes.SHA256()).hex()


@contextlib.contextmanager
def running(folder, name="gate"):
    path, pin = certificate(folder, name)
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(path)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    server.seen, server.pin = [], pin
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()


@pytest.fixture
def page(client, monkeypatch, tmp_path):
    """A firewall whose page answers, and an administrator who may open it."""
    monkeypatch.setenv("STRATUM_FIREWALL_WEB_URL", WEB)
    monkeypatch.setenv("STRATUM_PUBLIC_URL", "https://test")
    monkeypatch.setenv("STRATUM_REQUIRE_MFA", "off")
    login(client)
    with running(tmp_path) as server:
        server.dialed = []
        real = asyncio.open_connection

        async def dial(host=None, port=None, **more):
            if isinstance(asyncio.get_running_loop(), site_relay.SiteLoop):
                # On its way through the site, whose end comes back to this function.
                return await real(host, port, **more)
            server.dialed.append((host, port))
            assert (host, port) == (HOST, 443)
            return await real(*server.socket.getsockname(), **more)

        monkeypatch.setattr(asyncio, "open_connection", dial)
        yield server
        client.portal.call(fw.stop)


def add(client, site="Central"):
    made = client.post(
        "/devices",
        json={"name": "edge", "address": HOST, "site": site, "platform": "fortigate", "username": "snmp", "password": "auth-secret\npriv-secret"},
    )  # fmt: skip
    assert made.status_code == 201, made.text
    return made.json()["id"]


def allow(client, uid, **more):
    body = {"web": True, "web_users": ["admin"]} | more
    r = client.post(f"/devices/{uid}/firewall-access", json=body)
    assert r.is_success, r.text
    return r.json()


def ask(client, uid, **body):
    return client.post(f"/devices/{uid}/firewall-web", json=body)


def enter(client, uid):
    """Confirm the certificate and go in, as a browser does."""
    shown = ask(client, uid).json()
    if "fingerprint" in shown:
        shown = ask(client, uid, trust=shown["fingerprint"]).json()
    r = client.get(shown["url"])
    assert r.status_code == 200, r.text
    return shown["url"]


def test_off_until_someone_is_named(client, page, monkeypatch):
    uid = add(client)
    assert ask(client, uid).status_code == 403
    url = f"/devices/{uid}/firewall-access"
    assert client.post(url, json={"web": True}).status_code == 422
    assert client.post(url, json={"web": True, "web_users": ["viewer"]}).status_code == 422  # fmt: skip
    people("second")
    assert allow(client, uid, web_users=["second"])["web_open"] is False
    assert ask(client, uid).status_code == 403
    assert not page.dialed
    monkeypatch.delenv("STRATUM_FIREWALL_WEB_URL")
    assert "web address of their own" in client.get(url).json()["web_problem"]
    # The same name as Stratum's would let a firewall's page act as Stratum.
    monkeypatch.setenv("STRATUM_FIREWALL_WEB_URL", "https://test:8443")
    assert client.get(url).json()["web_problem"]


def test_the_page_opens_after_its_certificate_is_confirmed(client, page):
    uid = add(client)
    allow(client, uid)
    first = ask(client, uid).json()
    assert first["fingerprint"].replace(":", "").lower() == page.pin
    assert not first["changed"] and not page.seen
    assert "fingerprint" in ask(client, uid, trust="00" * 32).json()
    url = ask(client, uid, trust=first["fingerprint"]).json()["url"]
    entered = client.get(url)
    assert "httponly" in entered.headers["set-cookie"].lower()
    assert "samesite=strict" in entered.headers["set-cookie"].lower()
    r = client.get(WEB + "/")
    assert r.text == "<h1>FortiGate</h1>"
    # The link worked once.
    client.cookies.delete("__Host-stratum-fw")
    assert client.get(url).status_code == 401
    assert client.get(WEB + "/").status_code == 401
    # Confirmed for the next time.
    assert "url" in ask(client, uid).json()


def test_what_passes_and_what_does_not(client, page):
    uid = add(client)
    allow(client, uid)
    enter(client, uid)
    client.cookies.set("session", "stratum-secret", domain="firewalls.test")
    r = client.get(
        WEB + "/login?u=a%2Fb",
        headers={"origin": WEB, "referer": WEB + "/x", "x-forwarded-for": "198.51.100.9", "cf-connecting-ip": "198.51.100.9"},
        follow_redirects=False,
    )  # fmt: skip
    _, path, headers, _ = page.seen[-1]
    assert path == "/login?u=a%2Fb"
    low = {k.lower(): v for k, v in headers.items()}
    assert low["host"] == HOST and low["origin"] == f"https://{HOST}"
    assert low["referer"] == f"https://{HOST}/x"
    assert not [k for k in low if k.startswith(("x-forwarded", "cf-"))]
    assert "stratum" not in low.get("cookie", "")
    r = client.get(WEB + "/login", follow_redirects=False)
    assert r.headers["location"] == "/ng/?x=1"
    assert "ccsrf=1" in r.headers["set-cookie"] and "omain" not in r.headers["set-cookie"]  # fmt: skip
    # A cookie with a name of Stratum's goes under another name and comes back as its own.
    assert "fw--session=stolen" in r.headers["set-cookie"]
    assert not {"strict-transport-security", "clear-site-data"} & set(r.headers)
    client.cookies.set("CF_Authorization", "access-token", domain="firewalls.test")
    client.get(WEB + "/")
    cookie = {k.lower(): v for k, v in page.seen[-1][2].items()}["cookie"]
    assert "ccsrf=1" in cookie and "session=stolen" in cookie
    assert "stratum-secret" not in cookie and "access-token" not in cookie
    # Opening another one clears what the firewall left, not the way in at Cloudflare.
    again = client.get(ask(client, uid).json()["url"]).headers.get_list("set-cookie")
    assert any(c.startswith("fw--session=;") for c in again)
    assert not any("CF_Authorization" in c for c in again)


def test_large_answers_and_uploads(client, page):
    uid = add(client)
    allow(client, uid)
    enter(client, uid)
    assert client.get(WEB + "/big").content == BIG
    assert client.post(WEB + "/up", content=BIG).text == str(len(BIG))
    assert page.seen[-1][3] == BIG


def test_the_two_addresses_stay_apart(client, page):
    uid = add(client)
    allow(client, uid)
    # Nothing of Stratum is served at the firewall address, signed in or not.
    for path in ("/", "/inventory", "/login", "/app.js", "/stratum/console-relay/x"):
        assert client.get(WEB + path).status_code == 401
    enter(client, uid)
    assert client.get(WEB + "/inventory").text == "<h1>FortiGate</h1>"
    # And no page of a firewall at Stratum's.
    assert "devices" in client.get("/inventory").json()
    assert client.get("/__stratum/open?ticket=x").status_code == 404


@pytest.mark.parametrize("how", ["off", "unnamed", "signed out", "idle", "old"])
def test_a_page_stops_with_the_right_to_it(client, page, monkeypatch, how):
    uid = add(client)
    allow(client, uid)
    enter(client, uid)
    assert client.get(WEB + "/").status_code == 200
    (session,) = fw.SESSIONS.values()
    if how == "off":
        allow(client, uid, web=False)
    elif how == "unnamed":
        people("second")
        allow(client, uid, web_users=["second"])
    elif how == "signed out":
        client.post("/logout")
        session.checked = float("-inf")
    elif how == "idle":
        session.used -= fw.IDLE + 1
    else:
        session.began -= fw.LIFE + 1
    count = len(page.seen)
    assert client.get(WEB + "/").status_code == 401
    assert len(page.seen) == count and not fw.SESSIONS
    assert not os.path.exists(session.folder)


def test_another_certificate_ends_it(client, page, tmp_path):
    uid = add(client)
    allow(client, uid)
    enter(client, uid)
    with running(tmp_path, "other") as other:
        old, page.socket = page.socket, other.socket
        # Connections that are open keep the certificate they were made with.
        (session,) = fw.SESSIONS.values()
        client.portal.call(session.http.aclose)
        r = client.get(WEB + "/")
        assert r.status_code == 502 and "certificate changed" in r.text
        assert not other.seen
        shown = ask(client, uid).json()
        assert shown["changed"] and shown["fingerprint"].replace(":", "").lower() == other.pin  # fmt: skip
        page.socket = old


def test_the_audit_log_has_who_and_when_and_nothing_of_the_page(client, page):
    uid = add(client)
    allow(client, uid)
    url = enter(client, uid)
    client.post(WEB + "/logincheck", content=b"username=a&secretkey=hunter2")
    client.get(WEB + "/__stratum/close")
    text = client.get("/audit").text
    for said in ("Firewall access changed", "trust firewall web certificate", "Firewall web page opened", "Firewall web page closed"):  # fmt: skip
        assert said in text
    for kept in ("hunter2", "logincheck", url.split("=")[1]):
        assert kept not in text


# ------------------------------------------------------------ through a site connector


class Link:
    """A websockets-style connection made of two queues."""

    def __init__(self, inbox, outbox):
        self.inbox, self.outbox = inbox, outbox

    async def recv(self):
        frame = await self.inbox.get()
        if frame is None:
            raise ConnectionError()
        return frame

    async def send(self, frame):
        await self.outbox.put(frame)


def pair(sealed):
    """(the server's end, the site's end), plain or as through Cloudflare Tunnel."""
    a, b = asyncio.Queue(), asyncio.Queue()
    ends = Link(a, b), Link(b, a)
    if not sealed:
        return ends
    one, two = b"1" * 32, b"2" * 32
    return (
        connector_link.SecureChannel(ends[0], one, two, b"hub", sealed == "frag"),
        connector_link.SecureChannel(ends[1], two, one, b"site", sealed == "frag"),
    )


@pytest.mark.parametrize("sealed", [None, "frag", "whole"])
def test_the_page_opens_through_the_site_connector(client, page, monkeypatch, sealed):
    """The server dials through the connector's relay; TLS ends in firewall_web.py."""
    pairing = prepare(client)
    identity = connectors.authenticate("cert1", pairing["code"])
    uid = add(client, SITE)
    allow(client, uid)
    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET due=:t", t=2**31)
    monkeypatch.setattr(console_relay, "LOCAL", True)
    monkeypatch.setattr(site_relay, "PERIOD", 0.3)
    monkeypatch.setattr(site_relay, "COUNT_EVERY", 0)
    dialled, jobs, tasks = [], [], []

    def permitted(address):
        dialled.append(address)
        return address == HOST

    def work(connector, message):
        reply = hub.work(connector, message)
        jobs.extend([reply["console"]] if "console" in reply else [])
        return reply

    async def start():
        ours, theirs = pair(sealed)
        edge = connector_link.Edge(permitted)
        tasks.append(asyncio.create_task(edge.serve(theirs)))
        tasks.append(
            asyncio.create_task(
                site_relay.serve(identity["uid"], ours, work, lambda *_: None, 3600)
            )
        )

    async def stop():
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        await fw.stop()
        async with asyncio.timeout(10):
            while site_relay.SITES:
                await asyncio.sleep(0.05)

    client.portal.call(start)
    try:
        enter(client, uid)
        assert client.get(WEB + "/").text == "<h1>FortiGate</h1>"
        assert client.get(WEB + "/big").content == BIG
        assert client.post(WEB + "/up", content=BIG).text == str(len(BIG))
    finally:
        client.portal.call(stop)
    assert set(jobs[0]) == {"id", "kind", "address", "port", "token", "limit"}
    assert jobs[0]["kind"] == "web" and set(dialled) == {HOST}
    # What passed is in the connector's traffic, both ways (hub_traffic.relayed).
    with db.engine.connect() as c:
        up, down = db.run(
            c,
            "SELECT SUM(bytes),SUM(sent) FROM connector_days WHERE kind='all'",
        ).one()
    assert up > len(BIG) and down > len(BIG)


def test_the_port_starts_at_the_one_of_the_api_and_can_be_changed(client, page):
    made = client.post(
        "/devices",
        json={"name": "edge", "address": HOST, "site": "Central", "platform": "fortigate", "username": "snmp;https=8443", "password": "auth-secret\npriv-secret"},
    )  # fmt: skip
    uid = made.json()["id"]
    assert client.get(f"/devices/{uid}/firewall-access").json()["web_port"] == 8443
    assert allow(client, uid)["web_port"] == 8443
    assert ask(client, uid, port=0).status_code == 422
    first = ask(client, uid, port=443).json()
    assert "url" in ask(client, uid, port=443, trust=first["fingerprint"]).json()
    # Another port is another page: its certificate is confirmed again.
    with db.engine.begin() as c:
        db.run(c, "UPDATE firewall_access SET web_port=4443")
    assert ask(client, uid, port=443).json()["fingerprint"]


def test_an_older_connector_leaves_it(client, page, monkeypatch):
    prepare_site = prepare(client)
    connectors.authenticate("cert1", prepare_site["code"])
    uid = add(client, SITE)
    allow(client, uid)
    monkeypatch.setattr(console_relay, "LIFETIME", 0.2)
    r = ask(client, uid)
    assert r.status_code == 504 and "Stratum Relay" in r.json()["detail"]
    assert not fw.SESSIONS and not fw.TICKETS


def test_a_slow_stream_does_not_hold_up_another():
    async def scenario():
        a, b = pair(None)
        release = asyncio.Event()

        async def serve(reader, writer):
            first = await reader.readexactly(4)
            if first == b"slow":
                writer.write(b"x" * (4 * ft.WINDOW))
            else:
                writer.write(b"done")
            await writer.drain()
            await release.wait()
            writer.close()

        server = await asyncio.start_server(serve, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        site = asyncio.create_task(ft.serve(b, "127.0.0.1", port))
        mux = ft.Mux(a)
        ours = asyncio.create_task(mux.run())
        slow, quick = await mux.open(), await mux.open()
        await slow.write(b"slow")
        await asyncio.sleep(0.1)
        assert slow.waiting == ft.WINDOW  # Nobody reads it: it waits at the window.
        await quick.write(b"fast")
        assert await asyncio.wait_for(quick.read(), 5) == b"done"
        got = 0
        while got < 4 * ft.WINDOW:
            got += len(await asyncio.wait_for(slow.read(), 5))
        release.set()
        # An end that does not keep to the window, or opens a stream itself, is cut off.
        await a.outbox.put("D\0\0\0\1" + "x" * (ft.WINDOW + 1))
        await asyncio.wait([site], timeout=5)
        assert site.done() and isinstance(site.exception(), ft.Closed)
        await b.outbox.put("O\0\0\0\7")
        await asyncio.wait([ours], timeout=5)
        assert isinstance(ours.exception(), ft.Closed)
        server.close()

    asyncio.run(scenario())


# ------------------------------------------------------------ its web address, in the console


@pytest.fixture
def unset(client, monkeypatch):
    monkeypatch.delenv("STRATUM_FIREWALL_WEB_URL", raising=False)
    monkeypatch.setenv("STRATUM_PUBLIC_URL", "https://test")
    monkeypatch.setenv("STRATUM_REQUIRE_MFA", "off")
    monkeypatch.setitem(fw.STORED, "url", "")
    login(client)
    return client


def name(client, host):
    return client.post("/settings/firewall-web", json={"host": host})


def test_the_address_is_set_in_the_console(unset, monkeypatch):
    client = unset
    uid = add(client)
    url = f"/devices/{uid}/firewall-access"
    assert client.get(url).json()["web_address"] == {"url": None, "fixed": False, "can_set": True}  # fmt: skip
    monkeypatch.setenv("CONNECTOR_HOST", "connect.test")
    for bad in ("test", "connect.test", "a b.test", "x.test:8443", "x.test/p", "192.0.2.1", "nodot", "u@x.test"):  # fmt: skip
        assert name(client, bad).status_code == 422, bad
    assert not fw.STORED["url"]
    assert name(client, "https://Firewalls.test/").json()["url"] == WEB
    seen = client.get(url).json()
    assert seen["web_problem"] == "" and seen["web_address"]["url"] == WEB
    assert client.get(WEB + "/inventory").status_code == 401
    assert "Firewall page address changed" in client.get("/audit").text
    # Another process, or the next start, reads it from the database.
    fw.STORED["url"] = ""
    fw.load()
    assert fw.base()[0] == WEB
    # The server's own setting wins.
    monkeypatch.setenv("STRATUM_FIREWALL_WEB_URL", "https://other.test")
    assert client.get(url).json()["web_address"] == {"url": "https://other.test", "fixed": True, "can_set": False}  # fmt: skip
    assert name(client, "more.test").status_code == 409
    monkeypatch.delenv("STRATUM_FIREWALL_WEB_URL")
    assert name(client, "").json()["url"] is None


def test_only_a_platform_administrator_sets_it(unset):
    for user in (
        {"role": "viewer", "scope": None, "platform_admin": True},
        {"role": "admin", "scope": None, "platform_admin": False},
    ):
        user |= {"name": "x", "tenant": "default"}
        with pytest.raises(fw.HTTPException) as no:
            fw.set_address(user, "test", fw.Address(host="firewalls.test"))
        assert no.value.status_code == 403
        with pytest.raises(fw.HTTPException) as no:
            asyncio.run(fw.check_address(user))
        assert no.value.status_code == 403


@pytest.mark.parametrize(
    "answer,state",
    [
        (httpx.Response(200, text=fw.HELLO), "ready"),
        (httpx.Response(302, headers={"location": "https://team.cloudflareaccess.com/cdn-cgi/access/login/x"}), "ready"),
        (httpx.Response(302, headers={"location": "https://elsewhere.test/"}), "wrong"),
        (httpx.Response(200, text="<title>Stratum</title>" * 99), "wrong"),
        (httpx.Response(403), "unsure"),
        (httpx.Response(530), "wrong"),
        (httpx.ConnectError("Name or service not known"), "waiting"),
        (httpx.ConnectError("[SSL: CERTIFICATE_VERIFY_FAILED]"), "wrong"),
        (httpx.ReadTimeout("slow"), "waiting"),
    ],
)  # fmt: skip
def test_the_check_says_where_the_address_leads(unset, answer, state):
    name(unset, "firewalls.test")

    def reply(request):
        assert str(request.url) == WEB + "/__stratum/hello"
        if isinstance(answer, Exception):
            raise answer
        return answer

    user = {"name": "admin", "role": "admin", "scope": None, "platform_admin": True}
    found = asyncio.run(fw.check_address(user, httpx.MockTransport(reply)))
    assert found["state"] == state and found["text"]


def test_the_address_answers_the_check_without_a_sign_in(unset):
    name(unset, "firewalls.test")
    unset.cookies.clear()
    assert unset.get(WEB + "/__stratum/hello").text == fw.HELLO
    assert unset.get("/__stratum/hello").status_code == 404


def test_a_firebox_starts_at_its_own_port(client, page):
    made = client.post(
        "/devices",
        json={"name": "box", "address": HOST, "site": "Central", "platform": "watchguard", "username": "snmp", "password": "auth-secret\npriv-secret"},
    )  # fmt: skip
    assert made.status_code == 201, made.text
    uid = made.json()["id"]
    assert client.get(f"/devices/{uid}/firewall-access").json()["web_port"] == 8080
    assert allow(client, uid)["web_port"] == 8080
