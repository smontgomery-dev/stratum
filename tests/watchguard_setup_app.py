"""Adding a WatchGuard Firebox that Stratum sets up, and changing its passwords later, in
Chromium, against a real server and a simulated Firebox.

    python -m pytest -q tests/watchguard_setup_app.py

CHROMIUM names another browser binary, SHOTS a folder for screenshots.
"""

import asyncio
from types import SimpleNamespace

import pytest
from add_firewall_app import choose, fits
from firewall_quarantine_app import console, shooter, side
from playwright.sync_api import expect

import db
import watchguard_setup as setup
from conftest import site_exchange
from test_app import login
from test_connectors import EMPTY, SITE
from test_receiver_ports import paired, report
from test_watchguard_setup import ADMIN, BOX, Firebox, go


@pytest.fixture
def net(client, monkeypatch):
    login(client)
    _, identity = paired(client)
    report(identity)
    box, say = Firebox(), SimpleNamespace(snmp=False, lost=False)
    box.logs[1], box.plain = "192.0.2.77", True  # which number that is, is not said

    async def run_check(user, session, data, request, device=None, task=None):
        sign_in = (data.username, data.password.get_secret_value())
        if say.lost:
            return {"status": "error", "reason": "Connection timed out."}
        rest = {k: v for k, v in task.items() if k != "op"}
        op = task["op"].removeprefix("watchguard-")
        found = await asyncio.to_thread(go, monkeypatch, box, op, say.snmp, sign_in, **rest)  # fmt: skip
        side.submit(report, identity)  # the relay is still there
        return found

    monkeypatch.setattr(setup.connection_checks, "run_check", run_check)
    yield client, box, say, identity


def test_set_up_by_stratum_and_managed_later(net):
    _, box, say, identity = net
    with console() as g:
        shot = shooter(g)

        def phone(name):
            g.set_viewport_size({"width": 390, "height": 844})
            assert fits(g), name
            shot(name)
            g.set_viewport_size({"width": 1376, "height": 900})

        page = g.locator("#af-body")
        choose(g, "watchguard")
        g.select_option("#af-body [name=site]", SITE)
        g.fill("#af-body [name=address]", BOX)
        g.fill("#af-body [name=username]", ADMIN[0])
        g.fill("#af-body [name=password]", ADMIN[1])
        shot("1-sign-in")
        phone("1-sign-in-phone")
        g.click("#af-body button[type=submit]")
        expect(page).to_contain_text("Is this your firewall?")
        assert not box.seen
        shot("2-ssh-key")
        g.click("[data-af=trust]")
        expect(page).to_contain_text("Nothing has been changed yet")
        expect(page).to_contain_text("192.0.2.77")
        expect(g.locator("#af-body button[type=submit]")).to_be_disabled()
        shot("3-other-syslog-server")
        g.select_option("#af-body [name=slot]", "2")
        expect(g.locator("#af-body button[type=submit]")).to_be_enabled(timeout=15000)
        assert not box.writes()
        shot("4-review")
        phone("4-review-phone")
        # SNMP does not answer: everything is taken back, and the reason stands there.
        g.click("#af-body button[type=submit]")
        expect(page).to_contain_text("took its changes back", timeout=60000)
        expect(g.locator("[data-af=anyway]")).to_be_visible()
        assert not box.rules and box.logs[2] is None
        shot("5-snmp-fails")
        # The review was read again.
        expect(page).to_contain_text("Try again", timeout=15000)
        say.snmp = True
        g.locator("#af-body button", has_text="Try again").click()
        expect(page).to_contain_text("edge-box is added", timeout=30000)
        expect(page).to_contain_text("The first message comes within a few minutes")
        assert box.logs == {1: "192.0.2.77", 2: "192.0.2.5", 3: None}
        shot("6-added")

        def hear():
            with db.engine.begin() as c:
                db.run(c, "UPDATE firewalls SET last_seen=:t", t=db.now())
            site_exchange(identity, EMPTY)

        side.submit(hear).result()
        expect(page).to_contain_text("Logs are arriving", timeout=12000)
        phone("6-added-phone")
        assert ADMIN[1] not in g.content()
        g.click("[data-af=finish]")
        expect(g.locator("#add-firewall")).to_be_hidden()
        expect(g.locator("#device-title")).to_contain_text("edge-box")
        page = g.locator("#wg-body")
        # The passwords later, from the page of the Firebox.
        link = g.locator("[data-managed-passwords]")
        expect(link).to_be_visible()
        shot("7-firewall-page")
        link.click()
        expect(page).to_contain_text("Last changed")
        shot("8-access")
        before = box.users["stratum"][0]
        g.click("#wg-body button[type=submit]")
        expect(page).to_contain_text("The new password works", timeout=30000)
        assert box.users["stratum"][0] != before
        shot("9-changed")
        phone("9-changed-phone")
        say.lost = True
        g.click("#wg-body button[type=submit]")
        expect(page).to_contain_text("It is unknown how the last change ended")
        shot("10-find-out")
        say.lost = False
        g.locator("#wg-body button", has_text="Find out").click()
        expect(g.locator("#wg-body button", has_text="Change it now")).to_be_visible(timeout=30000)  # fmt: skip
        assert box.users["stratum"][0] not in g.content()


def test_a_firebox_that_refuses_the_syslog_command(net):
    """As an M470 did: it is added, and the page says what to enter by hand."""
    _, box, say, _ = net
    box.logs[1], say.snmp, box.refuse = None, True, ("log-setting",)
    box.users["stratum"] = ["left-from-a-try", "Device-Administrator"]
    with console() as g:
        shot = shooter(g)
        page = g.locator("#af-body")
        choose(g, "watchguard")
        g.select_option("#af-body [name=site]", SITE)
        g.fill("#af-body [name=address]", BOX)
        g.fill("#af-body [name=username]", ADMIN[0])
        g.fill("#af-body [name=password]", ADMIN[1])
        g.click("#af-body button[type=submit]")
        g.click("[data-af=trust]")
        expect(page).to_contain_text("Create the service account stratum-2")
        shot("12-service-account")
        g.click("#af-body button[type=submit]")
        expect(page).to_contain_text("edge-box is added", timeout=30000)
        expect(page).to_contain_text("Add it in Fireware Web UI")
        assert box.users["stratum"][0] == "left-from-a-try"
        shot("13-logs-by-hand")


def test_by_hand_names_what_a_firebox_offers(net):
    with console() as g:
        shot = shooter(g)
        choose(g, "watchguard")
        g.select_option("#af-body [name=site]", SITE)
        g.click("[data-af=hand]")
        assert fits(g)
        shot("11-by-hand")
        expect(g.locator("#enroll")).to_contain_text("DES")
