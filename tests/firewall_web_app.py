"""A Firebox's own web page through Stratum, from naming the address to signing in on the
firewall, in Chromium, over HTTPS, with a stand-in for the Firebox.

    python -m pytest -q tests/firewall_web_app.py

CHROMIUM names another browser binary, SHOTS a folder for screenshots.
"""

import asyncio
import json
import os
import socket
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx
import pytest
import uvicorn
from firewall_quarantine_app import shooter
from playwright.sync_api import expect, sync_playwright

import api
import firewall_web as fw
from test_app import login
from test_firewall_web import HOST, certificate

OWN, NAME = "app.stratum.test", "firewalls.stratum.test"
STYLE = "<style>body{font:15px system-ui;background:#f4f4f4;margin:0}header{background:#c8102e;color:#fff;padding:14px 24px;font-weight:600}main{padding:24px}input{display:block;margin:8px 0;padding:6px}</style>"


class Firebox(BaseHTTPRequestHandler):
    """Signs in with a form, a cookie called session and absolute redirects."""

    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass

    def reply(self, status, body="", kind="text/html", **headers):
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body.encode())))
        for k, v in headers.items():
            self.send_header(k.replace("_", "-"), v)
        self.end_headers()
        self.wfile.write(body.encode())

    def inside(self):
        return "session=box-session" in self.headers.get("Cookie", "")

    def do_GET(self):
        self.server.seen.append((self.path, dict(self.headers)))
        here = f"https://{HOST}:8080"
        if self.path.startswith("/auth/login"):
            return self.reply(200, f"{STYLE}<title>Stand-in Firebox</title><header>Stand-in Firebox</header><main><form method=post action=/auth/login><input name=username placeholder=User><input name=password type=password placeholder=Passphrase><button>Log in</button></form></main>")  # fmt: skip
        if not self.inside():
            return self.reply(302, Location=here + "/auth/login?from=/")
        if self.path == "/status":
            return self.reply(200, json.dumps({"model": "M470"}), "application/json")
        self.reply(200, f"{STYLE}<title>Stand-in Firebox</title><header>Stand-in Firebox</header><main>Model <b id=m>…</b></main><script>fetch('/status',{{method:'GET'}}).then(r=>r.json()).then(x=>m.textContent=x.model)</script>")  # fmt: skip

    def do_POST(self):
        self.rfile.read(int(self.headers["Content-Length"]))
        here = f"https://{HOST}:8080"
        if self.headers["Origin"] != here or self.headers["Host"] != here[8:]:
            return self.reply(403, "Wrong origin")
        self.reply(302, Location=here + "/", Set_Cookie="session=box-session; Path=/; Secure; HttpOnly")  # fmt: skip


@pytest.fixture
def box(client, monkeypatch, tmp_path):
    monkeypatch.delenv("STRATUM_FIREWALL_WEB_URL", raising=False)
    monkeypatch.setenv("STRATUM_PUBLIC_URL", f"https://{OWN}")
    monkeypatch.setenv("STRATUM_REQUIRE_MFA", "off")
    monkeypatch.setitem(fw.STORED, "url", "")
    login(client)
    made = client.post(
        "/devices",
        json={"name": "stand-in-m470", "address": HOST, "site": "Central", "platform": "watchguard", "username": "snmp", "password": "auth-secret\npriv-secret"},
    )  # fmt: skip
    assert made.status_code == 201, made.text
    path, pin = certificate(tmp_path, "box")
    server = ThreadingHTTPServer(("127.0.0.1", 0), Firebox)
    server.daemon_threads = True
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(path)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    server.seen, server.pin, server.up = [], pin, True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    real = asyncio.open_connection

    async def dial(host=None, port=None, **more):
        assert (host, port) == (HOST, 8080)
        if not server.up:
            raise ConnectionRefusedError
        return await real(*server.server_address, **more)

    monkeypatch.setattr(asyncio, "open_connection", dial)
    server.device = made.json()["id"]
    yield server
    server.shutdown()
    server.server_close()


def test_from_no_address_to_the_page(box, monkeypatch, tmp_path):
    cert, _ = certificate(tmp_path, "edge")
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(api.app, port=port, log_level="error", lifespan="off", ssl_certfile=cert))  # fmt: skip
    threading.Thread(target=server.run, daemon=True).start()
    while not server.started:
        time.sleep(0.05)
    # Cloudflare's part: first the name is not there yet, then it leads here.
    edge, ready = httpx.AsyncClient, []

    def client(**more):
        def missing(request):
            raise httpx.ConnectError("Name or service not known")

        more["transport"] = httpx.ASGITransport(api.app) if ready else httpx.MockTransport(missing)  # fmt: skip
        return edge(**more)

    monkeypatch.setattr(fw.httpx, "AsyncClient", client)
    with sync_playwright() as p:
        browser = p.chromium.launch(
            executable_path=os.getenv("CHROMIUM") or None,
            # Both names are this computer: no proxy in between.
            args=["--no-proxy-server", f"--host-resolver-rules=MAP *.stratum.test:443 127.0.0.1:{port}"],
        )
        context = browser.new_context(ignore_https_errors=True, viewport={"width": 1376, "height": 900})  # fmt: skip
        g, errors = context.new_page(), []
        g.on("pageerror", lambda e: errors.append(str(e)))
        g.set_default_timeout(8000)
        shot = shooter(g)
        g.goto(f"https://{OWN}")
        g.fill("#username", "admin")
        g.fill("#password", "only-for-testing")
        g.click("#enter")
        expect(g.locator("#shell")).to_be_visible()
        if g.locator("#release-notes").is_visible():
            g.evaluate("document.getElementById('release-notes').close()")
        g.evaluate(f"firewallSetup.open(devices.find(x => x.id === '{box.device}'), 'web')")  # fmt: skip
        pane = g.locator("#ss-pane")
        expect(pane.locator("[name=host]")).to_have_value(NAME)
        shot("1-address")
        g.set_viewport_size({"width": 390, "height": 844})
        assert g.evaluate("document.querySelector('#ss-pane').scrollWidth <= document.querySelector('#ss-pane').clientWidth")  # fmt: skip
        shot("1-address-phone")
        g.set_viewport_size({"width": 1376, "height": 900})
        pane.locator("[name=host]").fill(OWN)
        g.click("#ss-next")
        expect(pane).to_contain_text("Stratum itself uses this name")
        pane.locator("[name=host]").fill(NAME)
        g.click("#ss-next")
        expect(pane).to_contain_text("cannot be reached yet")
        shot("2-not-yet")
        ready.append(1)
        g.click("#ss-act")
        expect(pane).to_contain_text(f"{NAME} leads to Stratum")
        expect(pane.locator("#fs-port")).to_have_value("8080")
        shot("3-ready")
        # A Firebox that does not answer says where to look.
        box.up = False
        g.click("#ss-act")
        expect(pane).to_contain_text("WatchGuard Web UI")
        box.up = True
        g.click("#ss-act")
        expect(pane).to_contain_text("Confirm this is your firewall")
        assert box.pin[:8] in pane.inner_text().replace(":", "").lower()
        shot("4-certificate")
        with context.expect_page() as opened:
            g.click("#ss-act")
        f = opened.value
        f.set_default_timeout(8000)
        expect(f.get_by_placeholder("Passphrase")).to_be_visible()
        assert f.url.startswith(f"https://{NAME}/auth/login")
        shooter(f)("5-sign-in")
        f.get_by_placeholder("User", exact=True).fill("status")
        f.get_by_placeholder("Passphrase").fill("anything")
        f.get_by_role("button").click()
        expect(f.locator("#m")).to_have_text("M470")
        shooter(f)("6-inside")
        # Stratum's own sign-in was never sent on, and still works.
        assert not [h for _, h in box.seen if "stratum" in h.get("Cookie", "")]
        expect(pane).to_contain_text("Opened in a new tab")
        assert g.evaluate("fetch('/inventory').then(r => r.status)") == 200
        # Signed out of Stratum: the firewall's page stops as well.
        g.evaluate("api('logout', {})")
        (session,) = fw.SESSIONS.values()
        g.wait_for_timeout(300)
        session.checked = float("-inf")
        f.reload()
        expect(f.locator("h1")).to_have_text("This firewall page is closed")
        assert not errors, errors
        browser.close()
    server.should_exit = True
