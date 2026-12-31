"""Stratum Flare on a UniFi gateway and the steps for a WatchGuard Firebox, in Chromium
against a real server and the simulated console of unifi_lab.py.

    python -m pytest -q tests/flare_unifi_app.py

CHROMIUM names another browser binary, SHOTS a folder for screenshots.
"""

import asyncio
import os
import socket
import threading
import time

import uvicorn
from playwright.sync_api import expect, sync_playwright

import api
import connection_checks
import db
import flare_link
from test_connectors import SITE
from test_flare_unifi import allow, held, mine, several, unifi

__all__ = ["unifi"]
SHOTS = os.getenv("SHOTS")
expect.set_options(timeout=8000)


def test_unifi_and_watchguard(client, unifi, monkeypatch):
    monkeypatch.setattr(flare_link, "origin", lambda: "https://stratum.example.net")
    allow(client, unifi, False)
    with db.engine.begin() as c:
        db.run(c, "INSERT INTO sites(tenant,name) VALUES('default','Branch')")
    client.post("/plugins", json={"plugin": "flare", "sites": {SITE: True, "Branch": True}})  # fmt: skip
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(api.app, port=port, log_level="error"))
    threading.Thread(target=server.run, daemon=True).start()
    while not server.started:
        time.sleep(0.05)
    done = threading.Event()

    def worker():
        while not done.is_set():
            asyncio.run(connection_checks.once())
            done.wait(0.1)

    threading.Thread(target=worker, daemon=True).start()
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=os.getenv("CHROMIUM") or None)
        errors = []
        g = browser.new_context(viewport={"width": 1376, "height": 900}).new_page()
        g.on("pageerror", lambda e: errors.append(str(e)))
        g.goto(f"http://127.0.0.1:{port}")
        g.fill("#username", "admin")
        g.fill("#password", "only-for-testing")
        g.click("#enter")
        expect(g.locator("#shell")).to_be_visible()
        if g.locator("#release-notes").is_visible():
            g.evaluate("document.getElementById('release-notes').close()")

        def shot(what, name):
            if SHOTS:
                what.screenshot(path=f"{SHOTS}/{name}.png")

        g.evaluate("navigate('flare')")
        view, guide = g.locator("#operations-view"), g.locator("#guide")
        sites = view.locator("section.panel", has=g.locator("h2:text-is('Your sites')"))
        row = sites.locator("tr", has=g.locator(f"text={SITE}"))
        close = lambda: g.evaluate("document.getElementById('guide').close()")

        # Not before changes are allowed on this controller.
        row.locator("[data-steps]").click()
        expect(guide).to_contain_text("gw (UniFi gateway)")
        expect(guide).to_contain_text("inbound, outbound and at the gateway itself")
        guide.locator("[type=submit]").click()
        expect(guide).to_contain_text("Stratum may only read this controller")
        shot(guide, "unifi-not-allowed")
        close()
        allow(client, unifi)

        row.locator("[data-steps]").click()
        guide.locator("[type=submit]").click()
        expect(guide).to_contain_text("Nothing has been changed yet")
        expect(guide).to_contain_text("the zones Internal, Gateway, Vpn, Hotspot")
        assert not unifi.writes
        shot(guide, "unifi-review")
        guide.locator("[type=submit]").click()
        expect(guide).to_contain_text("Done. The gateway blocks these addresses")
        assert len(held(unifi)) == 2 and len(mine(unifi)) == 11
        shot(guide, "unifi-done")
        close()
        expect(row).to_contain_text("In and out")
        expect(row).to_contain_text("gw: 2 addresses")
        shot(sites, "unifi-sites")
        row.locator("[data-steps]").click()
        guide.locator("[data-remove]").click()
        expect(guide).to_contain_text("Delete the 11 policies")
        shot(guide, "unifi-remove")
        guide.locator("[type=submit]").click()
        expect(guide).to_contain_text("Removed.")
        assert not mine(unifi) and not unifi.lists
        close()

        # A controller with several UniFi sites: the one of Branch by its name, and a
        # choice where two are left.
        there, _ = several(client, unifi)
        g.evaluate("navigate('devices'); navigate('flare')")
        g.reload()
        expect(g.locator("#shell")).to_be_visible()
        g.evaluate("navigate('flare')")
        row.locator("[data-steps]").click()
        guide.locator("[type=submit]").click()
        expect(guide).to_contain_text("Which UniFi site is")
        assert guide.locator("[name=place] option").all_inner_texts() == ["Default", "Lab"]  # fmt: skip
        shot(guide, "unifi-pick")
        guide.locator("[name=place]").select_option(label="Default")
        guide.locator("[type=submit]").click()
        expect(guide).to_contain_text("UniFi site Default: Add the address list")
        guide.locator("[type=submit]").click()
        expect(guide).to_contain_text("Done. The gateway blocks these addresses")
        assert len(mine(unifi)) == 11 and not there.writes
        close()
        other = sites.locator("tr", has=g.locator("text=Branch"))
        other.locator("[data-steps]").click()
        guide.locator("[type=submit]").click()
        expect(guide).to_contain_text("UniFi site Branch: Add the address list")
        guide.locator("[type=submit]").click()
        expect(guide).to_contain_text("Done. The gateway blocks these addresses")
        assert len(held(there)) == 2
        close()
        expect(other).to_contain_text("UniFi site Branch: 2 addresses")
        shot(sites, "unifi-two-sites")

        # By hand: a Firebox, and a gateway whose controller Stratum does not read.
        branch = sites.locator("tr", has=g.locator("text=Branch"))
        branch.locator("[data-steps]").click()
        guide.locator("[data-hand]").click()
        guide.locator("footer [type=submit], footer button.primary").first.click()
        guide.locator("[data-brand]").select_option("watchguard")
        expect(guide).to_contain_text("IP Address/Domain Feed")
        expect(guide).to_contain_text("from and to")
        assert guide.locator("pre").inner_text().startswith("https://stratum.example.net/stratum/flare/")  # fmt: skip
        assert guide.locator("pre").inner_text().endswith("/flare.txt")
        shot(guide, "watchguard-steps")
        guide.locator("[data-brand]").select_option("unifi")
        expect(guide).to_contain_text("once a day at best")
        shot(guide, "unifi-by-hand")
        guide.locator("[data-brand]").select_option("other")
        expect(guide).not_to_contain_text("WatchGuard:")
        g.set_viewport_size({"width": 390, "height": 844})
        guide.locator("[data-brand]").select_option("watchguard")
        assert g.evaluate("document.documentElement.scrollWidth") <= 390
        shot(guide, "watchguard-phone")
        assert errors == []
        browser.close()
    done.set()
    server.should_exit = True
