"""The one prompt that sets up the quarantine network, and the switches after it, in
Chromium, against a real server, a simulated FortiGate and a simulated switch.

    python -m pytest -q tests/quarantine_network_app.py

CHROMIUM names another browser binary, SHOTS a folder for screenshots.
"""

import threading

from firewall_quarantine_app import console, shooter
from playwright.sync_api import expect

from test_quarantine_network import _networks, at_the_switch, fast, site  # noqa: F401


def fits(g):
    return g.evaluate(
        "document.documentElement.scrollWidth<=innerWidth && "
        "[...document.querySelectorAll('dialog[open]')].every(d=>d.scrollWidth<=d.clientWidth)"
    )


def test_one_prompt(site):  # noqa: F811
    before = site.gate.state()
    stop = threading.Event()

    def switch():  # the worker that runs jobs at switches
        while not stop.is_set():
            at_the_switch(site)
            stop.wait(0.05)

    worker = threading.Thread(target=switch)
    worker.start()
    try:
        with console() as g:
            shot = shooter(g)
            g.evaluate("navigate('quarantine')")
            panel = g.locator("#qn-panel")
            expect(panel).to_contain_text("Not set up")
            panel.get_by_role("button", name="Set up").click()
            box = g.locator("#qn-body")
            expect(box.locator("h2")).to_have_text("Set up the quarantine network?")
            expect(box.locator(".qn-lead")).to_contain_text("stratum-quarantine-vlan")
            expect(box.locator(".qn-lead")).to_contain_text("VLAN 873")
            assert site.gate.state() == before and fits(g)
            shot("qn-1-prompt")
            box.locator("summary").click()
            expect(box.locator(".qn-details")).to_contain_text("Created by Stratum")
            shot("qn-2-details")
            g.set_viewport_size({"width": 390, "height": 844})
            shot("qn-2-phone")
            assert fits(g)
            g.set_viewport_size({"width": 1376, "height": 900})
            box.get_by_role("button", name="Set up").click()
            expect(box.locator("h2")).to_have_text("Carry it to your switches?", timeout=20000)  # fmt: skip
            shot("qn-3-firewall-done")
            box.get_by_role("button", name="Set up").click()
            expect(box.locator("h2")).to_have_text("The quarantine network is ready", timeout=30000)  # fmt: skip
            expect(box.locator(".qn-switches")).to_contain_text("Ready")
            assert fits(g)
            shot("qn-4-ready")
            box.get_by_role("button", name="Close").last.click()
            expect(panel).to_contain_text("1 of 1 switches ready")
            expect(panel).to_contain_text("VLAN 873")
            shot("qn-5-page")
            g.once("dialog", lambda d: d.accept())
            panel.get_by_role("button", name="Remove").click()
            expect(panel).to_contain_text("Not set up", timeout=20000)
    finally:
        stop.set()
        worker.join()
    assert site.gate.state() == before
    assert site.whole.vlans[873] == "stratum-quarantine-vlan"
