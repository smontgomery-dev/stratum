"""Quarantine at a firewall in Chromium, against a real server and a simulated FortiGate.

    python -m pytest -q tests/firewall_quarantine_app.py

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
from test_firewall_ban import IP, LAPTOP, net, quick, site_of  # noqa: F401
from test_port_config import run_poll

SHOTS = os.getenv("SHOTS")
expect.set_options(timeout=8000)
side = ThreadPoolExecutor(1)


def test_hold_and_release(net):  # noqa: F811
    _, switch, wall, gate = net
    site = side.submit(site_of, switch).result()
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    server = uvicorn.Server(
        uvicorn.Config(api.app, port=port, log_level="error", lifespan="off")
    )
    threading.Thread(target=server.run, daemon=True).start()
    while not server.started:
        time.sleep(0.05)
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=os.getenv("CHROMIUM") or None)
        g = browser.new_page(viewport={"width": 1376, "height": 900})
        errors = []
        g.on("pageerror", lambda e: errors.append(str(e)))
        g.set_default_timeout(8000)

        def shot(name):
            if SHOTS:
                g.wait_for_timeout(200)
                g.screenshot(path=f"{SHOTS}/{name}.png")

        def dialog():
            g.evaluate(f"quarantineView.open({{site:'{site}',mac:'{LAPTOP}'}})")

        def fits():
            return g.evaluate(
                "document.documentElement.scrollWidth<=innerWidth && "
                "[...document.querySelectorAll('dialog[open]')].every(d=>d.scrollWidth<=d.clientWidth)"
            )

        g.goto(f"http://127.0.0.1:{port}")
        g.fill("#username", "admin")
        g.fill("#password", "only-for-testing")
        g.click("#enter")
        expect(g.locator("#shell")).to_be_visible()
        if g.locator("#release-notes").is_visible():
            g.evaluate("document.getElementById('release-notes').close()")
        box = g.locator("#quarantine-body")

        # Off, with one button that turns it on.
        dialog()
        expect(box).to_contain_text("Holding clients at edge-fgt is turned off")
        expect(box).to_contain_text("whole installation")
        assert g.locator("[name=method][value=firewall]").is_disabled()
        shot("1-off")
        g.click("[data-q-wall]")
        expect(g.locator("[name=method][value=firewall]")).to_be_enabled()
        g.check("[name=method][value=firewall]")
        expect(box).to_contain_text(f"edge-fgt bans {IP}")
        assert g.locator("[name=vlan]").is_hidden() and not gate.sent
        shot("2-choose")
        g.set_viewport_size({"width": 390, "height": 844})
        assert fits()
        shot("3-choose-phone")
        g.set_viewport_size({"width": 1376, "height": 900})

        # The review names the call. Nothing is sent before it is confirmed.
        g.locator("#quarantine-form button.primary").click()
        expect(box).to_contain_text("add_users")
        assert not gate.sent
        shot("4-review")
        for tick in g.locator("#quarantine-body input[type=checkbox]:visible").all():
            tick.check()
        g.locator("#quarantine-body button.primary").click()
        g.wait_for_timeout(700)
        side.submit(run_poll, wall, gate).result()
        expect(box).to_contain_text("is in quarantine")
        assert list(gate.bans["root"]) == [IP]
        shot("5-held")
        g.keyboard.press("Escape")

        g.evaluate("navigate('quarantine')")
        expect(g.locator("main")).to_contain_text("Blocked at the firewall")
        expect(g.locator("main")).to_contain_text("edge-fgt")
        shot("6-page")

        # The switch for one firewall, which stays on while it holds somebody.
        g.evaluate(f"firewallSetup.open(devices.find(d=>d.id==='{wall}'),'access')")
        expect(g.locator("#ss-form [name=quarantine]")).to_be_checked()
        g.locator("#ss-form [name=quarantine]").scroll_into_view_if_needed()
        shot("7-access")
        g.uncheck("#ss-form [name=quarantine]")
        g.click("#ss-next")
        expect(g.locator("#ss-error")).to_contain_text("holds 1 client in quarantine")
        g.evaluate("document.getElementById('switch-setup').close()")

        g.locator("main [data-q-release]").first.click()
        g.wait_for_timeout(700)
        side.submit(run_poll, wall, gate).result()
        expect(g.locator("main")).to_contain_text("Released")
        assert not gate.bans["root"]
        shot("8-released")
        assert not errors, errors
        browser.close()
    server.should_exit = True
