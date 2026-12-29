"""Security › Threat intelligence, "Lookalike domains", in Chromium against a real server:
add a domain, what was found, file it, the mark in the menu, stop watching.

    python -m pytest -q tests/lookalikes_app.py

CHROMIUM names another browser binary, SHOTS a folder for screenshots.
"""

import os
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import httpx
import uvicorn
from playwright.sync_api import expect, sync_playwright

import api
import lookalikes
from test_app import login
from test_lookalikes import Logs

SHOTS = os.getenv("SHOTS")
expect.set_options(timeout=8000)
side = ThreadPoolExecutor(1)


def test_lookalike_domains(client):
    login(client)
    for name in ("Central", "East"):
        assert client.post("/sites", json={"name": name}).is_success
    client.post("/alerts", json={"site": "Central", "kind": "device", "channels": ["email"]})  # fmt: skip
    logs = Logs()

    def due():
        side.submit(lookalikes.run_due, httpx.MockTransport(logs)).result()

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
        box, dialog = g.locator("#lookalikes"), g.locator("#guide")

        def shot(name, what=None):
            if SHOTS:
                (what or g).screenshot(path=f"{SHOTS}/{name}.png")

        def every(site="Central"):
            g.select_option("#site", site, force=True)
            g.evaluate("navigate('threatintel')")
            expect(box).to_be_visible()

        def again():
            g.reload()
            expect(g.locator("#shell")).to_be_visible()
            every()

        g.goto(f"http://127.0.0.1:{port}")
        g.fill("#username", "admin")
        g.fill("#password", "only-for-testing")
        g.click("#enter")
        expect(g.locator("#shell")).to_be_visible()
        if g.locator("#release-notes").is_visible():
            g.evaluate("document.getElementById('release-notes').close()")
        every()
        expect(box).to_contain_text("No domain is watched yet")
        shot("1-empty", box)

        box.get_by_role("button", name="Add a domain").click()
        expect(dialog.locator("[name=site]")).to_be_hidden()
        expect(dialog.locator("[data-alert]")).to_be_visible()
        dialog.locator("[name=domains]").fill("com")
        dialog.get_by_role("button", name="Watch").click()
        expect(dialog).to_contain_text("is not a domain name")
        dialog.locator("[name=domains]").fill(
            "https://www.northwind.com/\nnorthwind.org"
        )
        shot("2-add")
        dialog.get_by_role("button", name="Watch").click()
        expect(box).to_contain_text("Starting")
        expect(box).to_contain_text("None open")

        due()
        logs.entries["good"] = logs.entries["good"] + [
            ["northwind-login.com", "www.northwind-login.com"],
            ["xn--nrthwind-nbh.com"],
            ["mail.northwind.com.verify.net"],
            ["northwind.net"],
            ["nortwind.com"],
            ["northwindtraders.com"],
        ] + [["a.example"]] * 300  # fmt: skip
        due()
        again()
        expect(box).to_contain_text("Reading")
        expect(box).to_contain_text("5 lookalikes")
        expect(box).to_contain_text("browsers may show nоrthwind.com")
        shot("3-found", box)
        mark = g.locator("#threat-count")
        expect(mark).to_have_text("5")
        strip = g.locator("#security-alerts")
        expect(strip).to_contain_text("Lookalike of a client's domain")
        shot("4-page")

        row = box.locator("tr", has=g.locator("text=northwind.net")).first
        row.get_by_role("button", name="Harmless").click()
        expect(box).to_contain_text("4 lookalikes")
        expect(mark).to_have_text("4")
        box.locator("summary", has_text="Already filed").click()
        row = box.locator("details tr", has=g.locator("text=northwind.net"))
        row.get_by_role("button", name="Undo").click()
        expect(box).to_contain_text("5 lookalikes")
        strip.locator("li", has_text="nortwind.com").get_by_role("button", name="Dismiss").click()  # fmt: skip
        expect(box).to_contain_text("4 lookalikes")

        g.set_viewport_size({"width": 390, "height": 844})
        wide = g.evaluate("document.documentElement.scrollWidth")
        assert wide <= 390, wide
        shot("5-phone", box)
        g.set_viewport_size({"width": 1376, "height": 900})

        box.get_by_role("button", name="Stop watching northwind.org").click()
        dialog.get_by_role("button", name="Stop watching").click()
        expect(box).not_to_contain_text("northwind.org")
        every("East")
        expect(box).to_contain_text("No domain is watched yet")
        box.get_by_role("button", name="Add a domain").click()
        expect(dialog.locator("[data-alert]")).to_be_hidden()
        assert not errors, errors
        browser.close()
    server.should_exit = True
