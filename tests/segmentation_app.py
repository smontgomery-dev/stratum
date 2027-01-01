"""The Segmentation page in Chromium, against a real server with made-up rules: from the
mark in the menu to the rules that close a gap, and a network whose purpose is corrected.

    python -m pytest -q tests/segmentation_app.py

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
from test_segmentation import (  # noqa: F401
    CONFIG,
    NETS,
    SITE,
    add,
    backup,
    between,
    flow,
    fresh,
    gate,
    hq,
    local,
    machine,
    policy,
    route,
    rules,
)

SHOTS = os.getenv("SHOTS")
expect.set_options(timeout=8000)
side = ThreadPoolExecutor(1)


def prepare(uid):
    add("dhcp_servers", id="d", tenant="default", site=SITE, name="dc01", address="10.0.10.5", token_hash="x", token_hint="x", created=1, actor="a", names=4)  # fmt: skip
    rules(uid, [
        between(3, "vlan30", "vlan10", name="Guest DNS", service=("DNS",)),
        between(4, "vlan40", "vlan10", name="Camera setup", service=("SSH", "HTTP")),
        between(5, "vlan50", "vlan10", name="Phones", action="deny"),
        policy(7, name="Allow all", srcintf=("any",), dstintf=("any",)),
    ])  # fmt: skip
    flow("10.0.30.9", "10.0.10.8", 445)


def test_from_the_menu_to_the_rules(hq, gate):  # noqa: F811
    side.submit(prepare, gate).result()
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
                g.wait_for_timeout(400)
                g.screenshot(path=f"{SHOTS}/{name}.png", full_page=full)

        g.goto(f"http://127.0.0.1:{port}")
        g.fill("#username", "admin")
        g.fill("#password", "only-for-testing")
        g.click("#enter")
        expect(g.locator("#shell")).to_be_visible()
        if g.locator("#release-notes").is_visible():
            g.evaluate("document.getElementById('release-notes').close()")
        g.select_option("#site", SITE, force=True)

        # The mark in the menu says how many.
        g.click("[data-more=security]>summary")
        mark = g.locator("nav [data-page=segmentation] .alert-count")
        expect(mark).to_be_visible()
        g.click("nav [data-page=segmentation]")
        cards = g.locator(".seg [data-check]")
        expect(cards.first).to_be_visible()
        assert int(mark.text_content()) == int(g.locator(".seg .metric strong").first.text_content())  # fmt: skip
        guest = g.locator(f'[data-check="{SITE}|10.0.30.0/24>10.0.10.0/24"]')
        expect(guest).to_contain_text("rule Allow all (ID 7) on edge")
        expect(guest).to_contain_text("In use in the last day")
        shot("1-page")

        # The rules, and what stays reachable.
        guest.get_by_role("button", name="Show the rules to add").click()
        lines = g.locator("#guide .q-lines pre")
        expect(lines).to_contain_text("move 8 before 7")
        assert "seg-tcp-445" not in lines.text_content()
        g.locator("#guide .seg-keep label", has_text="445").click()
        expect(lines).to_contain_text("seg-tcp-445")
        shot("2-rules", full=False)
        g.keyboard.press("Escape")

        # Meant to be so, and back.
        before = cards.count()
        guest.get_by_role("button", name="This is meant to be so").click()
        g.fill("#guide [name=note]", "Print server for guests")
        g.locator("#guide footer button.primary").click()
        expect(cards).to_have_count(before - 1)
        expect(g.locator(".seg .fwr-kept")).to_contain_text("Print server for guests")
        g.click(".seg [data-reopen]")
        expect(cards).to_have_count(before)

        # Somebody corrects what a network is for, and the check follows.
        g.select_option('.seg [data-role="10.0.40.0/24"]', "office")
        expect(cards.filter(has_text="CCTV").filter(has_text="Servers")).to_have_count(
            0
        )
        g.select_option('.seg [data-role="10.0.40.0/24"]', "")
        expect(cards.filter(has_text="CCTV").first).to_be_visible()

        # The list has its groups, and a kind from one of them counts at once.
        users = g.locator('.seg [data-role="10.0.20.0/24"]')
        assert users.locator("optgroup").count() == 5
        users.select_option("payment")
        expect(cards.filter(has_text="CCTV (VLAN 40) can reach everything in Users")).to_have_count(1)  # fmt: skip
        users.evaluate("e => { e.size = 26; e.style.height = 'auto' }")
        shot("4-list")
        users.evaluate("e => { e.size = 0; e.style.height = '' }")
        users.select_option("")

        # On a phone nothing is wider than the screen.
        g.set_viewport_size({"width": 390, "height": 844})
        shot("3-phone")
        wide = g.evaluate("document.documentElement.scrollWidth")
        assert wide <= 390, wide
        assert not errors, errors
        browser.close()
    server.should_exit = True
