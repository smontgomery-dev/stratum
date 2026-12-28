"""Stratum Deception and Administration › Plugins in Chromium against a real server: add the
plugin, choose sites, who touched a decoy, one visitor with every visit, remove it again.

    python -m pytest -q tests/deception_app.py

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
import decoys
from test_connectors import SITE
from test_decoys import contact, told, visit
from test_receiver_ports import paired

SHOTS = os.getenv("SHOTS")
expect.set_options(timeout=8000)
side = ThreadPoolExecutor(1)
DAY = 86400


def fill(identity):
    """Made-up visitors at two sites, and the days before."""
    t = int(time.time())
    everything = {"share": ["10.0.0.5"], "web": ["10.0.0.5"], "telnet": ["10.0.0.5"]}
    told(identity, [
        contact("10.0.0.9", service="share", count=14, signins=12, accounts=["ACME\\svc-print", "ACME\\bob"], first=t - 900, last=t - 60,
                visits=[visit(900 - 60 * i, signins=1, account="ACME\\" + ("bob" if i % 3 else "svc-print"), computer="EVE-LAPTOP", system="10.0.22631", seconds=2) for i in range(12)]),
        contact("10.0.0.9", first=t - 960, last=t - 940, count=2, visits=[visit(960, did=["page"], tool="nmap"), visit(940, did=["secrets"], tool="nmap")]),
        contact("10.0.0.50", count=3, first=t - 4000, last=t - 3990, visits=[visit(4000, silent=True, seconds=0)]),
        contact("10.0.0.50", service="telnet", port=23, first=t - 3995, last=t - 3995, visits=[visit(3995, silent=True, seconds=0)]),
        contact("10.0.0.77", first=t - 300, last=t - 300, visits=[visit(300, did=["page"], tool="browser", seconds=24)]),
    ], listening=everything, failed={}, visits=True)  # fmt: skip
    with db.engine.begin() as c:
        far = {"t": "default", "s": "local"}
        there = contact("10.7.0.4", service="share", signins=2, accounts=["ACME\\svc-print"])  # fmt: skip
        decoys.store(c, far, "x", [decoys.Hit(**there)])
        here = {"t": "default", "s": SITE}
        for ago, hits, signins in ((3, 4, 0), (6, 9, 2), (7, 2, 0), (13, 21, 6), (21, 3, 0), (26, 5, 1)):  # fmt: skip
            old = contact("10.0.0.61", count=hits, signins=signins, first=t - ago * DAY, last=t - ago * DAY)  # fmt: skip
            decoys.store(c, here, "x", [decoys.Hit(**old)])
        db.run(c, "UPDATE decoy_hits SET handled=last_seen WHERE source='10.0.0.61'")
        db.run(
            c,
            """INSERT INTO client_identities(tenant,site,mac,ip,hostname,source,first_seen,last_seen)
            VALUES('default',:s,'3c:52:82:11:22:33','10.0.0.77','FRONTDESK-PC','dhcp',:n,:n)""",
            s=SITE,
            n=t,
        )


def test_deception(client):
    _, identity = paired(client, kind="docker")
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

        def shot(name, full=True):
            if SHOTS:
                time.sleep(0.4)
                if full:  # the sidebar and the page scroll by themselves
                    g.locator(".workspace").screenshot(path=f"{SHOTS}/{name}.png")
                else:
                    g.screenshot(path=f"{SHOTS}/{name}.png")

        def to(site, page):
            g.evaluate(f"document.getElementById('site').value='{site}'; document.getElementById('site').dispatchEvent(new Event('change'))")  # fmt: skip
            g.evaluate(f"navigate('{page}')")

        def fits():
            assert g.evaluate(
                "document.documentElement.scrollWidth <= document.documentElement.clientWidth"
            )

        g.goto(f"http://127.0.0.1:{port}")
        g.fill("#username", "admin")
        g.fill("#password", "only-for-testing")
        g.click("#enter")
        expect(g.locator("#shell")).to_be_visible()
        if g.locator("#release-notes").is_visible():
            g.evaluate("document.getElementById('release-notes').close()")
        menu = g.locator("nav [data-page=decoys]")
        dialog = g.locator("#guide")
        card = g.locator("[data-card=deception]")

        # Not in the menu, the search or by its address until somebody adds it.
        assert menu.get_attribute("hidden") is not None
        assert not g.evaluate("accessible('decoys')")
        g.evaluate("navigate('plugins')")
        expect(card).to_contain_text("Stratum Deception")
        shot("1-plugins")
        card.get_by_role("button", name="Add").click()
        dialog.get_by_text("Only the sites I choose").click()
        dialog.get_by_role("button", name="Add").click()
        expect(dialog.get_by_role("alert")).to_contain_text("at least one site")
        dialog.locator(".plugin-sites").get_by_text(SITE).click()
        shot("2-add", False)
        dialog.get_by_role("button", name="Add").click()
        expect(card).to_contain_text("On at 1 of 2 sites")
        assert menu.get_attribute("hidden") is None
        to("local", "decoys")
        view = g.locator("#operations-view")
        expect(view).to_contain_text("Not installed at this site")

        side.submit(fill, identity).result()
        g.evaluate("navigate('plugins')")
        card.get_by_role("button", name="Choose sites").click()
        dialog.get_by_text("Every site").click()
        dialog.get_by_role("button", name="Save").click()
        expect(card).to_contain_text("On at every site, also new ones")
        card.locator("summary").click()
        expect(card).to_contain_text("Working")
        expect(card).to_contain_text("No Stratum Sensor yet")
        shot("3-plugin-on")

        to(SITE, "decoys")
        expect(view).to_contain_text("somebody is guessing passwords")
        expect(view).to_contain_text("was also at local")
        expect(view).to_contain_text("FRONTDESK-PC")
        expect(view.locator(".decoy-tile")).to_have_count(3)
        view.locator(".decoy-chart").focus()
        g.keyboard.press("ArrowLeft")
        expect(view.locator(".net-tip")).to_contain_text("Sign-ins tried")
        g.locator("#title").click()
        shot("4-deception")
        shot("4-deception-window", False)
        view.locator("article", has_text="10.0.0.9").get_by_role("button", name="See every visit").click()  # fmt: skip
        expect(view).to_contain_text("EVE-LAPTOP")
        expect(view).to_contain_text("Windows 11")
        expect(view).to_contain_text("Also seen elsewhere")
        expect(view.locator("section", has_text="Every visit").locator("tbody tr")).to_have_count(14)  # fmt: skip
        shot("5-visitor")
        view.get_by_role("button", name="See visits").first.click()
        expect(view.locator("h2").first).to_contain_text("10.7.0.4")
        expect(view).to_contain_text("Only the number of connections is known")
        view.get_by_role("button", name="All visitors").click()
        g.set_viewport_size({"width": 390, "height": 844})
        expect(view).to_contain_text("Accounts somebody tried")
        fits()
        shot("6-phone")
        view.locator("article", has_text="10.0.0.9").get_by_role("button", name="See every visit").click()  # fmt: skip
        expect(view).to_contain_text("Every visit")
        fits()
        shot("7-phone-visitor")
        view.get_by_role("button", name="Mark as handled").click()
        expect(view.get_by_role("button", name="Open again")).to_be_visible()
        g.evaluate("navigate('plugins')")
        expect(card).to_be_visible()
        fits()
        shot("8-phone-plugins")
        g.set_viewport_size({"width": 1376, "height": 900})

        card.get_by_role("button", name="Remove", exact=True).first.click()
        expect(dialog).to_contain_text("settings stay")
        dialog.get_by_role("button", name="Remove").click()
        expect(card.get_by_role("button", name="Add")).to_be_visible()
        assert menu.get_attribute("hidden") is not None
        assert not errors, errors
        browser.close()
    server.should_exit = True
