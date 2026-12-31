"""The phone app (mobile.js, mobile_worker.js) clicked through in Chromium at phone size,
against a real server. Simulated: the push service, the browser's subscription and the
switch. The service worker and its notifications are the browser's own.

    pip install playwright && playwright install chromium
    python -m pytest -q tests/phone_app.py

CHROMIUM names another browser binary, SHOTS a folder for screenshots.
"""

import json
import os
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest
import uvicorn
from playwright.sync_api import expect, sync_playwright

import api
import auto_quarantine as aq
import db
import web_push
from test_alert_channels import rule, setup
from test_app import login
from test_auto_quarantine import offer, reachable  # noqa: F401
from test_mobile import (  # noqa: F401
    Browser,
    dispatch,
    go_down,
    quick,
    rows,
    service,
    without_the_wait,
)
from test_port_config import NX_ALL, Cli, ready, run_poll
from test_quarantine import place

SHOTS = os.getenv("SHOTS")
expect.set_options(timeout=8000)
side = ThreadPoolExecutor(1)


def off(f, *a, **k):
    return side.submit(f, *a, **k).result()  # outside playwright's loop


STUB = """
(() => {
  const key = %s;   // the simulated phone's keys
  const b = t => Uint8Array.from(atob(t.replaceAll('-','+').replaceAll('_','/')), c => c.charCodeAt(0));
  const make = (n, app) => ({endpoint: key.base + n, options:{applicationServerKey: b(app).buffer},
    toJSON(){return {endpoint:this.endpoint, keys:{p256dh:key.p256dh, auth:key.auth}}},
    async unsubscribe(){localStorage.removeItem('stub'); window.unsubscribed = (window.unsubscribed||0)+1; return true}});
  PushManager.prototype.getSubscription = async () => { const s = JSON.parse(localStorage.getItem('stub')||'null'); return s ? make(s.n, s.app) : null };
  PushManager.prototype.subscribe = async o => { const n = localStorage.getItem('stub-n') || 'one';
    const app = btoa(String.fromCharCode(...o.applicationServerKey)).replaceAll('+','-').replaceAll('/','_').replaceAll('=','');
    localStorage.setItem('stub', JSON.stringify({n, app})); return make(n, app) };
})();"""


class Phone:
    def __init__(self, p, url, device="Pixel 7"):
        self.push = Browser()
        self.url = url
        self.b = p.chromium.launch(
            executable_path=os.getenv("CHROMIUM") or None, args=["--no-sandbox"]
        )
        self.ctx = self.b.new_context(
            **{
                k: v
                for k, v in p.devices[device].items()
                if k != "default_browser_type"
            }
        )
        self.ctx.grant_permissions(["notifications"], origin=url)
        self.ctx.add_init_script(
            STUB
            % json.dumps(
                {
                    "base": self.push.endpoint[:-3],
                    "p256dh": web_push.b64(self.push.public),
                    "auth": web_push.b64(self.push.auth),
                }
            )
        )
        self.page = self.ctx.new_page()
        self.errors = []
        self.page.on("pageerror", lambda e: self.errors.append(str(e)))
        self.page.on(
            "console",
            lambda m: (
                self.errors.append(m.text)
                if m.type == "error" and "401" not in m.text
                else None
            ),
        )

    def sign_in(self, name="admin", path="/app"):
        g = self.page
        g.goto(self.url + path)
        g.locator("#username").first.fill(name)
        g.locator("input[type=password]").first.fill("only-for-testing")
        g.keyboard.press("Enter")
        expect(g.locator("nav a[data-tab=alerts]")).to_be_visible()
        expect(g.locator("#title")).to_have_text("Alerts")

    def shot(self, name):
        if SHOTS:
            self.page.wait_for_timeout(150)
            self.page.screenshot(path=f"{SHOTS}/{name}.png")

    def worker(self):
        for _ in range(50):
            if self.ctx.service_workers:
                return self.ctx.service_workers[0]
            self.page.wait_for_timeout(100)
        raise AssertionError("no worker")

    def deliver(self, payload):
        """Through the browser's own push event, as a push service would."""
        cdp = self.ctx.new_cdp_session(self.page)
        found = []
        cdp.on(
            "ServiceWorker.workerRegistrationUpdated",
            lambda e: found.extend(e["registrations"]),
        )
        cdp.send("ServiceWorker.enable")
        self.page.wait_for_timeout(300)
        cdp.send(
            "ServiceWorker.deliverPushMessage",
            {
                "origin": self.url,
                "registrationId": found[0]["registrationId"],
                "data": json.dumps(payload),
            },
        )
        self.page.wait_for_timeout(500)

    def notes(self):
        return self.worker().evaluate(
            "async()=>(await registration.getNotifications()).map(n=>({title:n.title,body:n.body,tag:n.tag,actions:n.actions.map(a=>a.action),data:n.data}))"
        )

    def tap(self, action=""):
        self.worker().evaluate(
            """async a=>{const [n]=await registration.getNotifications();
          dispatchEvent(new NotificationEvent('notificationclick',{notification:n,action:a}))}""",
            action,
        )
        self.page.wait_for_timeout(800)


@pytest.fixture
def url(client, monkeypatch):
    monkeypatch.setenv("LOCAL_HTTP", "1")
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    srv = uvicorn.Server(
        uvicorn.Config(api.app, port=port, log_level="warning", lifespan="off")
    )
    t = threading.Thread(target=srv.run, daemon=True)
    t.start()
    while not srv.started:
        time.sleep(0.05)
    yield f"http://localhost:{port}"
    srv.should_exit = True
    t.join(5)


@pytest.fixture
def phone(url):
    with sync_playwright() as p:
        x = Phone(p, url)
        yield x
        x.b.close()


def turn_on(phone):
    g = phone.page
    g.click("nav a[data-tab=settings]")
    g.click("[data-do=on]")
    expect(g.locator("[data-do=test]")).to_be_visible()


def test_outage_journey(client, service, phone):  # noqa: F811
    uid = off(setup, client)
    g = phone.page
    phone.sign_in()
    phone.shot("1-start")
    turn_on(phone)
    phone.shot("2-settings")
    g.click("[data-do=test]")
    expect(g.locator("#tested")).to_contain_text("Sent")
    phone.deliver(phone.push.read(service.requests[-1].content))
    assert phone.notes()[0]["title"] == "Test alert"
    g.click("nav a[data-tab=alerts]")
    g.click("[data-do=rules]")
    expect(g.locator("#ask")).to_be_empty()
    off(go_down, uid)
    off(dispatch)
    msg = phone.push.read(service.requests[-1].content)
    phone.deliver(msg)
    n = next(x for x in phone.notes() if x["title"] == "Device down")
    assert n["actions"] == ["acknowledge", "open"]
    phone.worker().evaluate(
        "async()=>{for(const n of await registration.getNotifications()) if(n.title==='Test alert') n.close()}"
    )
    phone.tap("open")
    expect(g.locator("#linked")).to_be_visible()
    phone.shot("3-alert")
    phone.deliver(msg)
    phone.tap("acknowledge")
    assert phone.notes()[0]["title"] == "Acknowledged by admin", phone.notes()
    g.click("#refresh")
    expect(g.locator("#view")).to_contain_text("admin is on it")
    g.click("[data-do=device]")
    expect(g.locator("#title")).to_have_text("core")
    g.click("[data-minutes='60']")
    expect(g.locator("#view")).to_contain_text("Alerts muted until")
    phone.shot("4-device")
    g.click("nav a[data-tab=devices]")
    expect(g.locator("#devices")).to_contain_text("core")
    g.fill("#search", "zzz")
    expect(g.locator("#devices")).to_contain_text("No device matches")
    assert g.evaluate("document.documentElement.scrollWidth<=innerWidth")
    kept = g.evaluate("Object.keys({...localStorage,...sessionStorage})")
    # Nothing about the network stays on the phone.
    assert {k for k in kept if k.startswith("stratum.app.")} <= {
        "stratum.app." + k for k in ("org", "site", "phone", "later", "no-passkey")
    }
    assert "192.0.2" not in g.evaluate(
        "JSON.stringify({...localStorage,...sessionStorage})"
    )
    assert g.evaluate("caches.keys()") == []
    g.click("nav a[data-tab=settings]")
    g.click("[data-do=signout]")
    g.wait_for_selector("input[type=password]")
    assert off(rows, "SELECT id FROM push_phones") == []
    assert phone.errors == [], phone.errors


def test_bounce_and_threat(client, quick, phone):  # noqa: F811
    off(login, client)
    uid = off(ready, client)
    off(place, uid)
    off(offer, uid)
    off(aq.work)
    sw = Cli("nxos", "Ethernet1/5", NX_ALL)
    g = phone.page
    phone.sign_in()
    expect(g.locator("[data-do=hold]")).to_be_visible()
    phone.shot("5-threat")
    g.click("[data-do=why]")
    expect(g.locator("#sheet")).to_contain_text("What Stratum saw")
    phone.shot("6-why")
    g.click("#sheet [data-do=close]")
    g.goto(phone.url + f"/app#/device/{uid}?port=Eth1%2F5")
    expect(g.locator("#sheet")).to_contain_text("Eth1/5")
    g.click("[data-do=bounce]")
    expect(g.locator("[data-do=confirm]")).to_be_visible()
    expect(g.locator("#loses b")).to_be_visible()
    phone.shot("7-bounce")
    g.click("[data-do=confirm]")
    expect(g.locator("#sheet")).to_contain_text("Bouncing")
    off(run_poll, uid, sw.nxapi)
    assert sw.sent == ["shutdown", "no shutdown"]
    expect(g.locator("#sheet")).to_contain_text("Eth1/5 is done")
    phone.shot("8-done")
    g.click("#sheet [data-do=close]")
    g.click("nav a[data-tab=alerts]")

    g.click("article [data-do=hold]")
    g.wait_for_timeout(700)
    off(run_poll, uid, sw.nxapi)
    expect(g.locator("[data-do=holdnow]")).to_be_visible()
    phone.shot("9-hold")
    g.click("[data-do=holdnow]")
    g.wait_for_timeout(700)
    off(run_poll, uid, sw.nxapi)
    expect(g.locator("#sheet")).to_contain_text("is in quarantine")
    g.click("#sheet [data-do=close]")
    g.click("[data-do=release]")
    g.wait_for_timeout(700)
    off(run_poll, uid, sw.nxapi)
    expect(g.locator("#sheet")).to_contain_text("is released")
    assert phone.errors == [], phone.errors


def test_sign_out_after_removed_elsewhere(client, service, phone):  # noqa: F811
    off(setup, client)
    g = phone.page
    phone.sign_in()
    turn_on(phone)
    (p,) = off(rows, "SELECT id FROM push_phones")
    assert off(client.post, "/mobile/phones/remove", json=p).is_success
    g.click("[data-do=signout]")
    g.wait_for_selector("input[type=password]", timeout=5000)


def test_next_person_on_the_phone(client, service, phone):  # noqa: F811
    """admin's session ends by itself; viewer signs in on the same phone."""
    off(setup, client)
    g = phone.page
    phone.sign_in()
    turn_on(phone)
    phone.ctx.clear_cookies()
    phone.sign_in("viewer")
    g.wait_for_timeout(1500)
    assert g.evaluate("localStorage.getItem('stub')") is None, (
        "admin's alerts still reach a phone where viewer is signed in"
    )
    assert g.evaluate("localStorage.getItem('stratum.app.phone')") is None


def test_level_keeps_the_organization(client, service, phone):  # noqa: F811
    off(setup, client)
    with db.engine.begin() as c:
        db.run(
            c, "INSERT INTO organizations(id,name,collector) VALUES('b','Second','x')"
        )
    g = phone.page
    phone.sign_in()
    turn_on(phone)
    g.select_option("[data-set=everywhere]", label="Only Default organization")
    g.wait_for_timeout(600)
    before = off(rows, "SELECT tenant FROM push_phones")
    assert before[0]["tenant"]
    other = "b" if before[0]["tenant"] != "b" else "default"
    g.select_option("[data-set=org]", other)
    g.wait_for_timeout(800)
    g.select_option("[data-set=level]", "outages")
    g.wait_for_timeout(600)
    after = off(rows, "SELECT tenant,level FROM push_phones")
    assert after == [{"tenant": before[0]["tenant"], "level": "outages"}]


def test_password_change_stops_the_phone(client, service, phone):  # noqa: F811
    """Changed in the console on another browser; the app then offers to turn alerts on again."""
    uid = off(setup, client)
    g = phone.page
    phone.sign_in()
    turn_on(phone)
    off(rule, client, "device", "push")
    r = off(client.post, "/account/sessions/revoke", json={})
    assert r.json()["phones"] == 1
    off(go_down, uid)
    off(dispatch)
    assert service.requests == []
    phone.sign_in()
    expect(g.locator("#ask")).to_contain_text("Get alerts on this phone")
    turn_on(phone)
    assert len(off(rows, "SELECT id FROM push_phones")) == 1
    g.goto(phone.url + "/#account")
    g.wait_for_timeout(1000)
    g.evaluate("document.getElementById('release-notes').close()")
    if not g.locator("#phone-section").is_visible():
        g.evaluate("document.getElementById('account-open').click()")
    expect(g.locator("#phone-section")).to_contain_text("Android phone, Chrome")
    g.get_by_role("button", name="Log out other sessions").click()
    expect(g.locator("body")).to_contain_text("Phones get no more alerts")
    expect(g.locator("#phone-section")).not_to_contain_text("Android phone")
    assert phone.errors == [], phone.errors


def test_turning_on_survives_a_refresh(client, service, phone):  # noqa: F811
    """The permission question hides and shows the page, which draws it again meanwhile."""
    off(setup, client)
    g = phone.page
    phone.sign_in()
    g.click("nav a[data-tab=settings]")
    expect(g.locator("[data-do=on]")).to_be_visible()
    g.evaluate(
        """()=>{document.querySelector('[data-do=on]').click(); for(const ms of [0,5,15,30,60,120]) setTimeout(()=>show(true),ms)}"""
    )
    g.wait_for_timeout(1500)
    expect(g.locator("[data-do=test]")).to_be_visible()
    assert (
        g.evaluate("localStorage.getItem('stub')")
        and len(off(rows, "SELECT id FROM push_phones")) == 1
    )


def test_offline_and_iphone_size(client, service, phone):  # noqa: F811
    off(setup, client)
    phone.sign_in()
    g = phone.page
    phone.worker()
    g.wait_for_timeout(500)
    phone.ctx.set_offline(True)
    g.click("#refresh")
    expect(g.locator("#offline")).to_contain_text("Cannot reach Stratum")
    phone.shot("11-offline")
    phone.ctx.set_offline(False)
    g.click("#refresh")
    expect(g.locator("#offline")).to_be_hidden()
    g.set_viewport_size({"width": 320, "height": 568})
    for tab in ("alerts", "devices", "settings"):
        g.click(f"nav a[data-tab={tab}]")
        g.wait_for_timeout(500)
        assert g.evaluate("document.documentElement.scrollWidth<=innerWidth"), tab


def test_no_organization_can_still_sign_out(client, phone):
    off(login, client)
    g = phone.page
    phone.sign_in("viewer")
    with db.engine.begin() as c:
        db.run(c, "DELETE FROM memberships WHERE username='viewer'")
    g.click("#refresh")
    expect(g.locator("#offline")).to_be_visible()
    phone.shot("10-no-access")
    g.click("[data-do=signout]")
    g.wait_for_selector("input[type=password]")


def test_broken_link(client, phone):
    off(login, client)
    phone.sign_in()
    g = phone.page
    g.goto(phone.url + "/app#/device/%E0%A4%A")
    g.wait_for_timeout(1000)
    assert (
        "Loading" not in g.inner_text("#view")
        and g.locator("#offline").is_visible()
        and not [e for e in phone.errors if "404" not in e]
    ), (g.inner_text("#view"), phone.errors)
