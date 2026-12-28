"""Security › Threat intelligence, "Lists for your firewalls", in Chromium against a real
server: turn on, what to enter on a FortiGate and a Palo Alto, who reads, turn off.

    python -m pytest -q tests/firewall_feeds_app.py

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
import firewall_feeds as ff
from conftest import site_exchange
from test_connectors import EMPTY, SITE
from test_firewall_feeds import FEEDS, here, listed, paired

SHOTS = os.getenv("SHOTS")
expect.set_options(timeout=8000)
side = ThreadPoolExecutor(1)


def serves(identity, reader=True):
    """The connector fetched what it was told to, and a firewall read it."""
    config = site_exchange(identity, EMPTY | {"config": None, "lan": "192.0.2.5"})
    t = db.now()
    held = {
        n: {"sha256": x["sha256"], "items": x["items"], "at": t - 40}
        for n, x in config["config"]["feeds"]["lists"].items()
    }
    seen = {
        "address": "192.0.2.1",
        "lists": {n: t - 20 for n in held},
        "count": 2,
        "at": t - 20,
        "code": 200,
    }
    outside = seen | {"address": "198.51.100.7", "lists": {}, "code": 403}
    report = {
        "now": t,
        "port": 6516,
        "mutual": False,
        "held": held,
        "trouble": None,
        "readers": [seen, outside] if reader else [],
    }
    site_exchange(identity, EMPTY | {"lan": "192.0.2.5", "feeds": report})


def test_lists_for_the_firewalls(client):
    _, identity = paired(client)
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
            g.evaluate("navigate('threatintel')")
            expect(box).to_be_visible()

        g.goto(f"http://127.0.0.1:{port}")
        g.fill("#username", "admin")
        g.fill("#password", "only-for-testing")
        g.click("#enter")
        expect(g.locator("#shell")).to_be_visible()
        if g.locator("#release-notes").is_visible():
            g.evaluate("document.getElementById('release-notes').close()")
        g.evaluate("navigate('threatintel')")
        box = g.locator("#firewall-feeds")
        mine = box.locator(".flow-site", has=g.locator(f"b:text-is('{SITE}')"))
        dialog = g.locator("#guide")
        to("local")
        expect(box).to_contain_text("This site has none")
        to(SITE)
        expect(mine).to_contain_text("Off")
        shot("1-off", box)

        mine.get_by_role("button", name="Turn on").click()
        expect(dialog).to_be_visible()
        dialog.locator("[name=firewall]").select_option("paloalto")
        expect(dialog.locator("[data-list=hashes]")).to_be_hidden()
        dialog.locator("[name=firewall]").select_option("fortigate")
        for name in ("urls", "hashes", "scanners"):
            dialog.locator(f"[name={name}]").check()
        shot("2-turn-on")
        dialog.get_by_role("button", name="Turn on").click()
        expect(mine).to_contain_text("Being made")

        side.submit(ff.run_due).result()
        side.submit(serves, identity).result()
        again()
        expect(mine).to_contain_text("Serves the current lists")
        expect(mine).to_contain_text("Reads the lists")
        expect(mine).to_contain_text("Its address is not in this site's networks")
        shot("3-serving", box)

        mine.get_by_role("button", name="Set up the firewall").click()
        expect(dialog.locator("pre")).to_contain_text(
            'set resource "https://192.0.2.5:6516/feeds/ips.txt"'
        )
        expect(dialog.locator("pre")).to_contain_text("set type malware")
        shot("4-fortigate")
        g.keyboard.press("Escape")

        mine.get_by_role("button", name="Change").click()
        dialog.locator("[name=firewall]").select_option("paloalto")
        dialog.get_by_role("button", name="Save").click()
        expect(dialog).to_be_hidden()
        assert "hashes" not in side.submit(here, client).result()["chosen"]
        expect(mine.get_by_role("button", name="Set up the firewall")).to_be_visible()
        mine.get_by_role("button", name="Set up the firewall").click()
        expect(dialog).to_contain_text("External Dynamic Lists")
        shot("5-paloalto")
        g.set_viewport_size({"width": 390, "height": 844})
        shot("6-phone-steps")
        g.keyboard.press("Escape")
        box.scroll_into_view_if_needed()
        shot("7-phone")
        assert g.evaluate(
            "document.documentElement.scrollWidth <= document.documentElement.clientWidth"
        )
        g.set_viewport_size({"width": 1376, "height": 900})

        mine.get_by_role("button", name="Turn off").click()
        dialog.get_by_role("button", name="Turn off").click()
        expect(mine.get_by_role("button", name="Turn on")).to_be_visible()
        assert not errors, errors
        browser.close()
    server.should_exit = True
