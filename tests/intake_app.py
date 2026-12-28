"""The plugin Stratum Intake in Chromium: what the menu and Intrusion detection show with
and without it, and adding and removing it.

    python -m pytest -q tests/intake_app.py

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
from test_call_quality import WIDE
from test_connectors import SITE
from test_decrypted import exchange
from test_intrusion import few, on  # noqa: F401
from test_receiver_ports import paired

SHOTS = os.getenv("SHOTS")
expect.set_options(timeout=8000)
side = ThreadPoolExecutor(1)


def test_add_use_and_remove(client, few):  # noqa: F811
    uid, identity = paired(client, kind="native")
    exchange(identity, capture_sources=WIDE)
    assert on(client).is_success
    assert "decrypted" not in exchange(identity)["config"]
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

        def shot(name):
            if SHOTS:
                g.wait_for_timeout(400)
                g.screenshot(path=f"{SHOTS}/{name}.png")

        def to(page):
            g.evaluate(f"navigate('{page}')")

        def here():
            g.evaluate(f"document.getElementById('site').value='{SITE}'; document.getElementById('site').dispatchEvent(new Event('change'))")  # fmt: skip

        g.set_default_timeout(6000)
        g.goto(f"http://127.0.0.1:{port}")
        g.fill("#username", "admin")
        g.fill("#password", "only-for-testing")
        g.click("#enter")
        expect(g.locator("#shell")).to_be_visible()
        if g.locator("#release-notes").is_visible():
            g.evaluate("document.getElementById('release-notes').close()")
        here()
        view = g.locator("#operations-view")

        def there(shown):
            for page in ("decrypted", "calls"):
                button = g.locator(f"#sidebar [data-page={page}]")
                assert button.evaluate("e => e.hidden") is not shown, page

        # Without it: the logs half only, and no pages.
        there(False)
        to("intrusion")
        expect(view).to_contain_text("Firewall logs")
        expect(view).to_contain_text("Stratum Intake")
        expect(view.locator("[data-span]")).to_have_count(0)
        shot("1-intrusion-without")
        to("decrypted")
        expect(g.locator("#sidebar [aria-current=page], #sidebar .active").first).not_to_contain_text("Decrypted")  # fmt: skip

        # Add it at every site.
        to("plugins")
        card = view.locator("[data-card=intake]")
        expect(card).to_contain_text("port mirror")
        shot("2-plugins")
        card.locator("[data-add]").click()
        shot("3-add")
        g.locator("#guide").get_by_role("button", name="Add", exact=True).click()
        expect(card).to_contain_text("On at every site")
        shot("4-added")
        there(True)
        told = side.submit(exchange, identity).result()["config"]["decrypted"]
        assert told["interface"] == "*"
        to("intrusion")
        expect(view.locator("[data-span]")).to_have_count(1)
        shot("5-intrusion-with")
        to("calls")
        expect(view).to_contain_text(SITE)
        shot("6-calls")
        to("decrypted")
        expect(view).to_contain_text(SITE)
        shot("7-decrypted")

        # The Features tab of its connector has it too, and can remove and add it.
        to("connectors")
        g.evaluate(f"sensorView.open('{uid}','features')")
        row = view.locator("[data-feature=intake]")
        expect(row).to_contain_text("Stratum Intake")
        expect(row.locator("[data-act]")).to_have_count(2)
        shot("8-features")
        row.get_by_role("button", name="Remove").click()
        g.locator("#guide").get_by_role("button", name="Remove", exact=True).click()
        expect(row.locator("[data-act]")).to_have_count(1)
        assert not g.evaluate(f"hasPlugin('intake','{SITE}')")
        expect(view.locator("[data-feature=intrusion]")).to_have_count(1)
        row.get_by_role("button", name="Add").click()
        g.locator("#guide").get_by_role("button", name="Add", exact=True).click()
        expect(row.locator("[data-act]")).to_have_count(2)
        assert g.evaluate(f"hasPlugin('intake','{SITE}')")

        # And take it away again.
        to("plugins")
        card.locator("[data-remove]").click()
        g.locator("#guide").get_by_role("button", name="Remove", exact=True).click()
        expect(card.locator("[data-remove]")).to_have_count(0)
        there(False)
        assert "decrypted" not in side.submit(exchange, identity).result()["config"]
        g.set_viewport_size({"width": 390, "height": 844})
        shot("9-phone")
        assert not errors, errors
        browser.close()
    server.should_exit = True
