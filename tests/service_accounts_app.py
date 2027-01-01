"""Stratum's own accounts on devices, in Chromium, against a real server and simulated
switches.

    python -m pytest -q tests/service_accounts_app.py

CHROMIUM names another browser binary, SHOTS a folder for screenshots.
"""

from add_firewall_app import fits
from firewall_quarantine_app import console, shooter, side
from playwright.sync_api import expect

from test_app import login
from test_credential_rotation import OLD, quick, stored  # noqa: F401
from test_service_accounts import devices, drive, later, own, sql


def test_create_change_and_interval(client):
    login(client)
    switches = devices(client, 3)
    first, *_ = switches
    sql("UPDATE devices SET platform='fortigate' WHERE id=:i", i=list(switches)[2])
    with console() as g:
        shot = shooter(g)
        g.evaluate("navigate('switch-passwords')")
        box = g.locator("[data-part=own]")
        expect(box).to_contain_text("Typed login")
        expect(box).to_contain_text("1 device without one")
        shot("accounts-before")
        box.get_by_role("button", name="Create on all 2 devices").click()
        expect(g.locator("#guide")).to_contain_text(
            "no longer keeps the login you typed"
        )
        shot("accounts-create")
        g.locator("#guide").get_by_role("button", name="Create", exact=True).click()
        expect(box.locator(".badge", has_text="Working")).to_have_count(2)
        side.submit(drive, switches).result()
        expect(box.locator(".badge", has_text="By Stratum")).to_have_count(2, timeout=15000)  # fmt: skip
        shot("accounts-made")
        name = side.submit(stored, first).result()[0]
        expect(box).to_contain_text(name)
        box.locator("select").select_option("30")
        expect(box.locator("select")).to_have_value("30")
        # One that fails says why, and the other goes on.
        switches[first].odd = {"full": True}
        side.submit(later, 30 * 86400).result()
        side.submit(own.work).result()
        side.submit(drive, switches).result()
        g.evaluate("showOperation()")
        expect(box.locator(".own-bad")).to_contain_text("did not save")
        g.wait_for_timeout(300)
        g.mouse.move(0, 0)
        shot("accounts-problem")
        switches[first].odd = {}
        box.get_by_role("button", name="Change now").first.click()
        side.submit(drive, switches).result()
        expect(box.locator(".own-bad")).to_have_count(0, timeout=15000)
        g.set_viewport_size({"width": 390, "height": 844})
        assert fits(g)
        expect(box.get_by_role("button", name="Change now").first).to_be_in_viewport(
            ratio=1
        )
        shot("accounts-phone")


def test_a_new_switch_gets_one_unless_it_is_unticked(client):
    login(client)
    devices(client, 1)
    with console() as g:
        shot = shooter(g)
        for name, address, keep in (("new-1", "192.0.2.90", True), ("new-2", "192.0.2.91", False)):  # fmt: skip
            expect(g.locator("#save")).to_be_enabled(timeout=15000)
            g.evaluate("enroll()")
            g.locator("#save").click()
            expect(g.locator("#enroll-own")).to_be_visible()
            g.locator("#enroll input[name=name]").fill(name)
            g.locator("#enroll input[name=address]").fill(address)
            g.locator("#enroll [name=site]").fill("HQ")
            g.locator("#enroll input[name=username]").fill("admin")
            g.locator("#enroll input[name=password]").fill(OLD)
            tick = g.locator("#own-account")
            expect(tick).to_be_checked()
            if not keep:
                tick.uncheck()
            shot("add-switch" if keep else "add-switch-without")
            g.locator("#save").click()
            expect(g.locator("#enroll-summary")).to_contain_text("Own account")
            g.locator("#save").click()
            expect(g.locator("#modal")).to_be_hidden(timeout=15000)
            g.keyboard.press("Escape")
    found = side.submit(sql, "SELECT d.name FROM service_accounts s JOIN devices d ON d.id=s.device").result()  # fmt: skip
    assert [r["name"] for r in found] == ["new-1"]
