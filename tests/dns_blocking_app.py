"""Security › DNS lookups, "DNS blocking", in Chromium against a real server: turn on with
the site's own domain, the steps for Windows DNS and DHCP, what was blocked, allow, off.

    python -m pytest -q tests/dns_blocking_app.py

CHROMIUM names another browser binary, SHOTS a folder for screenshots.
"""

import os
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import uvicorn
from playwright.sync_api import expect, sync_playwright

import api
import db
import dns_block
import firewall_feeds as ff
from test_connectors import SITE
from test_dns_blocking import here, hit, report, send
from test_firewall_feeds import FEEDS, listed, paired

SHOTS = os.getenv("SHOTS")
expect.set_options(timeout=8000)
side = ThreadPoolExecutor(1)


def linux():
    with db.engine.begin() as c:
        db.run(c, "UPDATE site_connectors SET runtime_kind='docker'")


def current():
    with db.engine.connect() as c:
        return db.run(c, "SELECT sha256 FROM feed_files").scalar()


def test_dns_blocking(client):
    _, identity = paired(client)
    linux()
    listed(FEEDS)
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(api.app, port=port, log_level="error"))
    threading.Thread(target=server.run, daemon=True).start()
    while not server.started:
        time.sleep(0.05)
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=os.getenv("CHROMIUM") or None)
        g = browser.new_page(viewport={"width": 1376, "height": 900})
        errors = []
        g.on("pageerror", lambda e: errors.append(str(e)))
        g.set_default_timeout(6000)

        def shot(name, what=None):
            if SHOTS:
                (what or g).screenshot(path=f"{SHOTS}/{name}.png")

        def to(site):
            g.evaluate(f"document.getElementById('site').value='{site}'; document.getElementById('site').dispatchEvent(new Event('change'))")  # fmt: skip

        def again():
            g.reload()
            expect(g.locator("#shell")).to_be_visible()
            to(SITE)
            g.evaluate("navigate('dnslookups')")
            expect(box).to_be_visible()

        g.goto(f"http://127.0.0.1:{port}")
        g.fill("#username", "admin")
        g.fill("#password", "only-for-testing")
        g.click("#enter")
        expect(g.locator("#shell")).to_be_visible()
        if g.locator("#release-notes").is_visible():
            g.evaluate("document.getElementById('release-notes').close()")
        g.evaluate("navigate('dnslookups')")
        box = g.locator("#dns-blocking")
        mine = box.locator(".flow-site", has=g.locator(f"b:text-is('{SITE}')"))
        dialog = g.locator("#guide")
        to("local")
        expect(box).to_contain_text("This site has none")
        to(SITE)
        expect(mine).to_contain_text("Off")

        # A domain without a server is explained, not saved.
        mine.get_by_role("button", name="Turn on").click()
        expect(dialog.locator("[data-own]")).to_be_hidden()
        dialog.locator("[name=provider]").select_option("own")
        expect(dialog.locator("[data-own]")).to_be_visible()
        dialog.locator("[name=provider]").select_option("quad9")
        dialog.locator("[name=zones]").fill("corp.example.com")
        dialog.get_by_role("button", name="Turn on").click()
        expect(dialog.get_by_role("alert")).to_contain_text("after corp.example.com")
        dialog.locator("[name=zones]").fill("com 10.0.0.10")
        dialog.get_by_role("button", name="Turn on").click()
        expect(dialog.get_by_role("alert")).to_contain_text("Write the whole domain")
        dialog.locator("[name=zones]").fill("corp.example.com 10.0.0.10, 10.0.0.11")
        shot("1-turn-on")
        dialog.get_by_role("button", name="Turn on").click()
        expect(mine).to_contain_text("Waiting")

        # The program is not allowed on the sensor's computer yet.
        side.submit(ff.run_due).result()
        side.submit(send, identity, report(state="absent", listening=None)).result()
        again()
        expect(mine.locator("code")).to_contain_text("STRATUM_DNS=1")
        shot("2-command", box)

        held = {"sha256": side.submit(current).result(), "items": 4, "at": db.now()}
        said = report(
            hit("login.zz-bank.example.org", listed="zz-bank.example.org", count=7),
            hit("cdn.example.org", client="192.168.7.61", listed="aa.example.com", via="aa.example.com"),
            hit(dns_block.TEST, client="192.168.7.77", count=1, ago=20),
            batch="1" * 16, list=held,
        )  # fmt: skip
        side.submit(send, identity, said).result()
        again()
        expect(mine).to_contain_text("Blocking")
        expect(mine).to_contain_text("Answers at 192.0.2.5")
        expect(box).to_contain_text("zz-bank.example.org is listed")
        expect(box).to_contain_text("It leads to aa.example.com")
        expect(box).to_contain_text("Blocking works")
        shot("3-blocking", box)

        mine.get_by_role("button", name="Send clients here").click()
        expect(dialog).to_contain_text(
            "Set-DnsServerForwarder -IPAddress 192.0.2.5,9.9.9.9 -EnableReordering $false"
        )
        time.sleep(0.4)
        shot("4-windows")
        dialog.locator("[data-way]").select_option("dhcp")
        expect(dialog).to_contain_text("cannot open anything by name")
        shot("5-dhcp")
        g.set_viewport_size({"width": 390, "height": 844})
        shot("6-phone-steps")
        g.keyboard.press("Escape")
        box.scroll_into_view_if_needed()
        shot("7-phone", box)
        assert g.evaluate(
            "document.documentElement.scrollWidth <= document.documentElement.clientWidth"
        )
        g.set_viewport_size({"width": 1376, "height": 900})

        row = box.locator("tr", has_text="cdn.example.org")
        row.get_by_role("button", name="Allow").click()
        expect(dialog).to_contain_text("aa.example.com is never blocked again")
        dialog.get_by_role("button", name="Allow").click()
        expect(box).to_contain_text("aa.example.com is allowed")

        mine.get_by_role("button", name="Change").click()
        expect(dialog.locator("[name=zones]")).to_have_value(
            "corp.example.com 10.0.0.10, 10.0.0.11"
        )
        g.keyboard.press("Escape")
        mine.get_by_role("button", name="Turn off").click()
        expect(dialog).to_contain_text("First point your clients somewhere else")
        shot("8-off")
        dialog.get_by_role("button", name="Turn off").click()
        expect(mine.get_by_role("button", name="Turn on")).to_be_visible()
        assert not side.submit(here, client).result()["enabled"]
        assert not errors, errors
        browser.close()
    server.should_exit = True
