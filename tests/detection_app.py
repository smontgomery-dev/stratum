"""Firewall logs, Threat intelligence and DNS lookups in Chromium, against a real server
that got FortiGate lines the way a Stratum Sensor sends them.

    python -m pytest -q tests/detection_app.py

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
from test_connectors import SITE
from test_decrypted import site  # noqa: F401
from test_detection_chain import BAD, C2, GO, LEASE, lists
from test_firewall_logs import FORTI, forti_dns
from test_intrusion_logs import firewall  # noqa: F401

SHOTS = os.getenv("SHOTS")
expect.set_options(timeout=8000)
side = ThreadPoolExecutor(1)


def test_empty_pages_say_why(firewall):  # noqa: F811
    _, _, _, send = firewall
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
                g.screenshot(path=f"{SHOTS}/{name}.png")

        def to(page):
            g.evaluate(f"navigate('{page}')")

        def here():
            g.evaluate(f"document.getElementById('site').value='{SITE}'; document.getElementById('site').dispatchEvent(new Event('change'))")  # fmt: skip

        def again():
            g.reload()
            expect(g.locator("#shell")).to_be_visible()
            here()

        g.set_default_timeout(6000)
        g.goto(f"http://127.0.0.1:{port}")
        g.fill("#username", "admin")
        g.fill("#password", "only-for-testing")
        g.click("#enter")
        expect(g.locator("#shell")).to_be_visible()
        if g.locator("#release-notes").is_visible():
            g.evaluate("document.getElementById('release-notes').close()")

        here()
        # Traffic only: no security profile reports.
        side.submit(send, GO.format(1000, "203.0.113.9")).result()
        to("firewall")
        g.click("[data-open=security]")
        expect(g.locator(".fwlog")).to_contain_text("none from a security profile")
        g.click("text=What to turn on in the FortiGate")
        shot("1-no-profile")

        # Profiles report, and let everything through.
        allowed = 'type="utm" subtype="{}" action="{}" srcip=192.0.2.44 hostname="www.example.com"'
        side.submit(
            send,
            LEASE,
            *[FORTI + allowed.format("app-ctrl", "pass")] * 40,
            *[FORTI + allowed.format("webfilter", "passthrough")] * 12,
            forti_dns("www.example.com", "pass", 1),
        ).result()
        g.click("[data-value=block]")
        expect(g.locator(".fwlog")).to_contain_text("is working: its application control, web filter and DNS filter")  # fmt: skip
        g.evaluate("document.querySelector('#fwlog-firewalls').open = true")
        shot("2-nothing-blocked")
        to("dnslookups")
        expect(g.locator(".dns-lookups")).to_contain_text("The firewall's log has 1 lookup")  # fmt: skip
        shot("3-dns-lookups")

        # A listed name and address, one of them stopped.
        side.submit(lists).result()
        side.submit(
            send,
            forti_dns(BAD, "redirect", 2, catdesc="Malicious Websites"),
            GO.format(1001, C2),
        ).result()
        again()
        to("threatintel")
        expect(g.locator(".ti")).to_contain_text("names in firewall logs (newest")
        expect(g.locator(".ti")).to_contain_text(BAD)
        shot("4-threat-intelligence")
        to("firewall")
        g.click(".segmented [data-open=security]")
        expect(g.locator(".auth-line")).to_contain_text("Malicious Websites")
        shot("5-security-events")
        g.set_viewport_size({"width": 390, "height": 844})
        assert g.evaluate("document.documentElement.scrollWidth<=innerWidth")
        shot("6-phone")
        assert not errors
        browser.close()
    server.should_exit = True
