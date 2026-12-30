"""Network › VXLAN fabric in Chromium, with simulated Nexus switches behind it: reading a
fabric, adding a tenant and a network on several switches, a switch that refuses, and
removing a network.

    python -m pytest -q tests/fabric_app.py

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
from test_fabric import lab, paired_up, parsed, swap  # noqa: F401

SHOTS = os.getenv("SHOTS")
expect.set_options(timeout=10000)
side = ThreadPoolExecutor(1)  # Playwright has a loop of its own in the main thread.


def test_the_fabric_page(lab):  # noqa: F811
    paired_up(lab)
    swap(lab.switches["leaf03"], "172.16.30.1/24", "172.16.30.254/24")
    lab.switches["leaf03"].sessions.append(("10.0.0.102", "Idle"))
    lab.poll(db.now() - 60)
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(api.app, port=port, log_level="error"))
    threading.Thread(target=server.run, daemon=True).start()
    while not server.started:
        time.sleep(0.05)
    stop = threading.Event()

    def worker():
        while not stop.is_set():
            lab.work()
            time.sleep(0.2)

    threading.Thread(target=worker, daemon=True).start()
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=os.getenv("CHROMIUM") or None)
        g = browser.new_page(viewport={"width": 1376, "height": 900})
        errors = []
        g.on("pageerror", lambda e: errors.append(str(e)))

        def shot(name, full=False):
            if SHOTS:
                g.wait_for_timeout(400)
                g.screenshot(path=f"{SHOTS}/{name}.png", full_page=full)

        g.set_default_timeout(6000)
        g.goto(f"http://127.0.0.1:{port}")
        g.fill("#username", "admin")
        g.fill("#password", "only-for-testing")
        g.click("#enter")
        expect(g.locator("#shell")).to_be_visible()
        if g.locator("#release-notes").is_visible():
            g.evaluate("document.getElementById('release-notes').close()")
        g.evaluate("navigate('fabric')")
        view, box = g.locator("#operations-view"), g.locator("#guide")
        expect(view).to_contain_text("gateway 172.16.30.254/24 here and 172.16.30.1/24")
        expect(view).to_contain_text("EVPN neighbor 10.0.0.102 is Idle")
        expect(view).to_contain_text("vPC pair with leaf02")
        shot("1-fabric")

        # A tenant on every switch.
        view.get_by_role("button", name="Add tenant").click()
        box.locator("[name=name]").fill("guest")
        box.locator("[name=vlan]").fill("900")
        box.locator("[name=vni]").fill("50900")
        box.get_by_role("button", name="Continue").click()
        expect(box).to_contain_text("Show commands")
        box.get_by_role("button", name="Add on 3 switches").click()
        expect(box.locator("#guide-title")).to_have_text("Done")
        assert all(len(parsed(s)["tenants"]) == 2 for s in lab.switches.values())
        box.locator("#fab-back").click()

        # A network. One switch refuses a line, takes the change back and is tried again.
        lab.switches["leaf03"].refuse = "suppress-arp"
        view.get_by_role("button", name="Add network").click()
        box.locator("[name=name]").fill("cameras")
        box.locator("[name=vlan]").fill("40")
        expect(box.locator("[name=vni]")).to_have_value("10040")
        box.locator("[name=vrf]").select_option("guest")
        box.locator("[name=gateway]").fill("10.0.40.1/24")
        shot("2-add-network")
        box.get_by_role("button", name="Continue").click()
        expect(box).to_contain_text("Show commands")
        box.get_by_text("Show commands").click()
        expect(box).to_contain_text("vn-segment 10040")
        shot("3-review")
        box.get_by_role("button", name="Add on 3 switches").click()
        expect(box.locator("#guide-title")).to_have_text("Done on 2 of 3 switches")
        shot("4-one-refused")
        assert not lab.switches["leaf03"].node("vlan 40")
        lab.switches["leaf03"].refuse = ""
        box.get_by_role("button", name="Try again there").click()
        box.get_by_role("button", name="Add on 1 switch").click()
        expect(box.locator("#guide-title")).to_have_text("Done")
        box.locator("#fab-back").click()
        row = view.locator("tr", has_text="cameras")
        expect(row).to_contain_text("10.0.40.1/24")
        expect(row.locator(".fab-cell")).to_have_count(3)

        # Away on leaf01: its partner goes with it.
        row.get_by_role("button", name="Remove").click()
        box.locator("[name=switch]").first.check()
        expect(box.locator("[name=switch]").nth(1)).to_be_checked()
        box.get_by_role("button", name="Continue").click()
        expect(box).to_contain_text("lose their gateway")
        shot("5-remove")
        box.locator("[name=confirm]").check()
        box.get_by_role("button", name="Remove on 2 switches").click()
        expect(box.locator("#guide-title")).to_have_text("Done")
        box.locator("#fab-back").click()
        expect(row.locator(".fab-cell")).to_have_count(1)
        side.submit(lab.poll, db.now()).result()
        assert len(parsed(lab.switches["leaf01"])["networks"]) == 1

        # And back, with the settings of the switch that has it. The tenant is there.
        row.get_by_role("button", name="Add to a switch").click()
        box.locator("[name=switch]").first.check()
        box.get_by_role("button", name="Continue").click()
        box.locator("[name=confirm]").check()  # The VLAN stayed behind.
        box.get_by_role("button", name="Add on 2 switches").click()
        expect(box.locator("#guide-title")).to_have_text("Done")
        box.locator("#fab-back").click()
        expect(row.locator(".fab-cell")).to_have_count(3)
        g.set_viewport_size({"width": 390, "height": 844})
        shot("6-phone")
        assert g.evaluate("document.documentElement.scrollWidth") <= 390
        assert not errors, errors
        browser.close()
    stop.set()
    server.should_exit = True
