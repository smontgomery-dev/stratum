"""The marks of the Security section in Chromium, against a real server: from the closed
menu to the finding itself, dismissing alerts and bringing them back.

    python -m pytest -q tests/security_alerts_app.py

CHROMIUM names another browser binary, SHOTS a folder for screenshots.
"""

import json
import os
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import uvicorn
from playwright.sync_api import expect, sync_playwright

import api
import db
import poll
import threat_intel
from test_app import device
from test_connectors import SITE
from test_decoys import contact, told, turn_on
from test_decrypted import site  # noqa: F401
from test_detection_chain import BAD, C2, GO, LEASE, lists
from test_firewall_logs import forti_dns
from test_intrusion_logs import firewall  # noqa: F401
from test_threat_intel import feeds, set_release

ADDRESS = "192.0.2.221"
SHOTS = os.getenv("SHOTS")
expect.set_options(timeout=8000)
side = ThreadPoolExecutor(1)


def prepare(client, identity, send):
    """A client on threat lists, a touched decoy, a locked port and a known exploited CVE."""
    lists()
    send(LEASE, forti_dns(BAD, "pass", 2), *(GO.format(1000 + n, C2) for n in range(6)))
    assert turn_on(client).is_success
    told(identity, [contact("10.0.0.9", signins=2, service="share")])
    # Polled at the site without a sensor, then moved to the one with the firewall.
    while other := poll.claim():
        poll.record(other, {"status": "online", "release": "17.12", "ports": []})
    uid = client.post("/devices", json=device | {"platform": "iosxe", "name": "core-1", "site": "local", "address": ADDRESS})  # fmt: skip
    assert uid.status_code == 201, uid.text
    uid = uid.json()["id"]
    due = poll.claim()
    assert due["id"] == uid
    ports = [{"port": "Gi1", "speed": "1G", "vlan": "10"}, {"port": "Gi2"}]
    poll.record(due, {"status": "online", "release": "17.12", "model": "C9300", "ports": ports})  # fmt: skip
    set_release(client, uid, "17.09.04a")
    with db.engine.begin() as c:
        latest = json.loads(
            db.run(c, "SELECT latest FROM devices WHERE id=:i", i=uid).scalar()
        )
        latest["ports"][0] |= {"security_locked": True, "state": "err-disabled"}
        db.run(c, "UPDATE devices SET latest=:l,site=:s WHERE id=:i", l=json.dumps(latest), s=SITE, i=uid)  # fmt: skip
    assert client.post("/cves/refresh").is_success
    threat_intel.run_due(feeds([]), lambda _: None)


def test_from_the_menu_to_the_finding(firewall):  # noqa: F811
    client, _, identity, send = firewall
    side.submit(prepare, client, identity, send).result()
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

        def shot(name):
            if SHOTS:
                g.screenshot(path=f"{SHOTS}/{name}.png")

        def marks():
            """{page: number} of the open Security section."""
            return g.evaluate(
                "Object.fromEntries([...document.querySelectorAll('[data-more=security]>button[data-page]')]"
                ".map(b => [b.dataset.page, Number(b.querySelector('small.alert-count:not([hidden])')?.textContent || 0)]).filter(x => x[1]))"
            )

        def adds_up():
            found = marks()
            total = found.pop("sec-overview", 0)
            assert total == sum(found.values()), (total, found)
            said = g.locator("[data-more=security]>summary .nav-sum").text_content()
            assert (said or "0") == str(total)
            return found

        g.goto(f"http://127.0.0.1:{port}")
        g.fill("#username", "admin")
        g.fill("#password", "only-for-testing")
        g.click("#enter")
        expect(g.locator("#shell")).to_be_visible()
        if g.locator("#release-notes").is_visible():
            g.evaluate("document.getElementById('release-notes').close()")

        g.select_option("#site", SITE, force=True)

        # The closed section has the sum, and its entries say where it comes from.
        total = g.locator("[data-more=security]>summary .nav-sum")
        expect(total).to_be_visible()
        shot("1-closed")
        g.click("[data-more=security]>summary")
        expect(g.locator("[data-page=decoys] .alert-count")).to_be_visible()
        first = adds_up()
        assert {"suspicious", "threatintel", "decoys", "security", "cves"} <= set(first), first  # fmt: skip
        shot("2-menu")

        # The page lists what it is about, and its tab has the mark too.
        g.click("nav [data-page=cves]")
        strip = g.locator("#security-alerts")
        expect(strip).to_contain_text("CVE-2025-0001")
        expect(strip.locator("li")).to_have_count(first["cves"])
        expect(g.locator("[data-tab-alert=cves]")).to_have_text(str(first["cves"]))
        shot("3-cves")
        strip.locator("li", has_text="CVE-2025-0001").locator("[data-show]").click()
        expect(g.locator("details[data-open='CVE-2025-0001']")).to_have_class("alert-found")  # fmt: skip
        assert g.locator("details[data-open='CVE-2025-0001']").evaluate("d => d.open")
        shot("4-found")

        # Every other alert leads to its finding.
        for name in set(first) - {"cves", "security"}:
            g.click(f"nav [data-page={name}]")
            expect(strip.locator("li").first).to_be_visible()
            for i in range(strip.locator("[data-show]").count()):
                strip.locator("[data-show]").nth(i).click()
                expect(g.locator("#operations-view .alert-found").first).to_be_visible()
                assert not strip.locator("[role=alert]").count(), name
                g.evaluate("document.querySelectorAll('.alert-found').forEach(x => x.classList.remove('alert-found'))")  # fmt: skip
        g.click("nav [data-page=security]")
        strip.locator("[data-show]").first.click()
        expect(g.locator("#detail")).to_be_visible()
        g.evaluate("document.getElementById('detail').close()")

        # Dismissed: the mark goes everywhere, the finding stays, also after a reload.
        g.click("nav [data-page=suspicious]")
        expect(strip.locator("li")).to_have_count(first["suspicious"])
        shot("5-suspicious")
        strip.locator("[data-dismiss]").first.click()
        expect(strip.locator("ul:not(.gone) li")).to_have_count(first["suspicious"] - 1)
        assert adds_up()["suspicious"] == first["suspicious"] - 1
        assert g.locator("#suspect-list [data-finding]").count() >= first["suspicious"]
        g.reload()
        expect(strip).to_contain_text("dismissed")
        expect(strip.locator("ul:not(.gone) li")).to_have_count(first["suspicious"] - 1)
        strip.locator("[data-gone]").click()
        expect(strip.locator(".gone")).to_contain_text("Dismissed by admin until")
        shot("6-dismissed")
        strip.locator("[data-back]").click()
        expect(strip.locator("ul:not(.gone) li")).to_have_count(first["suspicious"])

        # Decoys have "handled" of their own, and both are the same thing.
        g.click("nav [data-page=decoys]")
        strip.locator("[data-dismiss]").click()
        expect(strip).to_be_hidden()
        expect(g.locator("#operations-view")).to_contain_text("Handled or approved")
        assert "decoys" not in adds_up()

        # All of them at once, from the overview.
        g.click("nav [data-page=sec-overview]")
        expect(g.locator("[data-clear-all]")).to_be_visible()
        shot("7-overview")
        g.click("[data-clear-all]")
        shot("8-dismiss-all")
        g.click("#guide-form [type=submit]")
        expect(g.locator("#security-all-count")).to_be_hidden()
        assert adds_up() == {}
        expect(g.locator("[data-clear-all]")).to_have_count(0)
        shot("9-clear")

        # A new contact brings its mark back.
        side.submit(told, identity, [contact("10.0.0.10")], "c" * 16).result()
        g.click("nav [data-page=decoys]")
        expect(strip).to_contain_text("10.0.0.10")
        assert adds_up() == {"decoys": 1}
        expect(g.locator("#decoy-count")).to_have_class("alert-count medium")

        # The narrow menu has a dot instead of a number.
        g.click("#menu")
        assert g.locator("#decoy-count").bounding_box()["width"] == 8
        shot("10-narrow")
        g.click("#menu")

        # A phone, and an account that may only look.
        g.set_viewport_size({"width": 390, "height": 844})
        assert g.evaluate("document.documentElement.scrollWidth<=innerWidth")
        shot("11-phone")
        v = browser.new_page(viewport={"width": 1376, "height": 900})
        v.on("pageerror", lambda e: errors.append(str(e)))
        v.goto(f"http://127.0.0.1:{port}")
        v.fill("#username", "viewer")
        v.fill("#password", "only-for-testing")
        v.click("#enter")
        expect(v.locator("#shell")).to_be_visible()
        v.evaluate("document.getElementById('release-notes').close()")
        v.select_option("#site", SITE, force=True)
        v.evaluate("navigate('cves')")
        # Dismissed for everybody, and only an administrator may change that.
        expect(v.locator("#security-alerts")).to_contain_text("1 alert is dismissed")
        v.click("#security-alerts [data-gone]")
        assert v.locator("#security-alerts [data-back]").count() == 0
        assert not errors, errors
        browser.close()
    server.should_exit = True
