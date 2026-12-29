"""Adding a FortiGate that Stratum sets up, and one set up by hand, in Chromium, against a
real server and a simulated FortiGate.

    python -m pytest -q tests/fortigate_setup_app.py

CHROMIUM names another browser binary, SHOTS a folder for screenshots.
"""

import json
from types import SimpleNamespace

import httpx
import pytest
from firewall_quarantine_app import console, shooter, side
from playwright.sync_api import expect

import db
import drivers
import fortigate_setup as setup
from conftest import site_exchange
from test_app import login
from test_connectors import EMPTY, SITE
from test_fortigate_setup import Fresh
from test_fortinet import GATE, TOKEN
from test_receiver_ports import paired, report

FINGER = "ab" * 32


@pytest.fixture
def net(client, monkeypatch):
    """A site with a Stratum Relay that listens, and a FortiGate nobody has set up."""
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    monkeypatch.setattr(setup, "WAITS", (0,))
    login(client)
    _, identity = paired(client)
    report(identity)
    gate, say = Fresh(), SimpleNamespace(snmp=False)

    async def snmp(self, address, username, password):
        ok = say.snmp
        text = "Signed in." if ok else "Nothing answers SNMP."
        return [{"step": "signin", "state": "ok" if ok else "fail", "detail": text}], None  # fmt: skip

    async def run_check(user, session, data, request, device=None, task=None):
        account = (data.username, data.password.get_secret_value())
        if "pin=" not in data.username:
            return {"status": "error", "reason": "Compare it.", "fingerprint": FINGER}
        unpinned = (data.username.split(";pin=")[0], account[1])
        found = await setup.run(data.address, unpinned, task, httpx.MockTransport(gate))
        return json.loads(json.dumps(found))

    monkeypatch.setattr(drivers.SnmpSteps, "snmp", snmp)
    monkeypatch.setattr(setup.connection_checks, "run_check", run_check)
    yield client, gate, say, identity


def fits(g):
    return g.evaluate(
        "document.documentElement.scrollWidth<=innerWidth && "
        "[...document.querySelectorAll('dialog[open]')].every(d=>d.scrollWidth<=d.clientWidth)"
    )


def choose(g, platform):
    g.evaluate(f"enroll(false,{{platform:'{platform}',site:'{SITE}',name:'edge-fw-01',address:'{GATE}'}})")  # fmt: skip


def test_set_up_by_stratum(net):
    _, gate, say, identity = net
    with console() as g:
        shot = shooter(g)
        g.evaluate("enroll()")
        g.locator("#enroll-kinds button", has_text="Firewall").click()
        g.locator("#enroll-vendors button", has_text="Fortinet").click()
        automatic = g.locator("#enroll-profiles button", has_text="set up by Stratum")
        expect(automatic).to_have_attribute("aria-pressed", "true")
        shot("0-add-a-firewall")
        g.click("#save")
        g.select_option("#fg-body [name=site]", SITE)
        box = g.locator("#fg-body")
        expect(box).to_contain_text("execute api-user generate-key stratum")
        expect(box).to_contain_text("ipv4-trusthost 192.0.2.5")
        shot("1-api-key")
        g.check("#fg-body [name=vdoms]")
        expect(box).to_contain_text("config global")
        g.uncheck("#fg-body [name=vdoms]")
        g.fill("#fg-body [name=name]", "edge-fw-01")
        g.fill("#fg-body [name=address]", GATE)
        # The line as the FortiGate prints it.
        g.fill("#fg-body [name=token]", "New API key: " + TOKEN)
        g.click("#fg-body button[type=submit]")
        expect(box).to_contain_text("Confirm the FortiGate's certificate")
        shot("2-certificate")
        g.click("[data-fg=trust]")
        expect(box).to_contain_text("Nothing has been changed yet")
        expect(g.locator("#fg-body [name=quarantine]")).to_be_checked()
        assert not gate.sent
        shot("3-review")
        g.set_viewport_size({"width": 390, "height": 844})
        assert fits(g)
        shot("3-review-phone")
        g.set_viewport_size({"width": 1376, "height": 900})
        # SNMP does not answer: everything is taken back, and the reason stands there.
        g.click("#fg-body button[type=submit]")
        expect(box).to_contain_text("Stratum took its changes back")
        expect(g.locator("[data-fg=anyway]")).to_be_visible()
        assert not gate.users
        shot("4-snmp-fails")
        say.snmp = True
        g.click("#fg-body button[type=submit]")
        expect(box).to_contain_text("edge-fw-01 is added")
        expect(box).to_contain_text("Waiting for the first message")
        expect(box).to_contain_text("nothing can be blocked yet")
        g.click("[data-fg=writes]")
        expect(box).to_contain_text("Open a client and choose Quarantine")
        shot("5-added")
        assert gate.links["lan/1"]["allowaccess"] == "ping https snmp"

        def hear():
            with db.engine.begin() as c:
                db.run(c, "UPDATE firewalls SET last_seen=:t", t=db.now())
            site_exchange(identity, EMPTY)

        side.submit(hear).result()
        expect(box).to_contain_text("Logs are arriving", timeout=12000)
        g.set_viewport_size({"width": 390, "height": 844})
        assert fits(g)
        shot("6-receiving-phone")
        g.set_viewport_size({"width": 1376, "height": 900})
        assert TOKEN not in g.content()
        g.click("[data-fg=finish]")
        expect(g.locator("#fortigate-setup")).to_be_hidden()
        expect(g.locator("#device-title")).to_contain_text("edge-fw-01")


def test_by_hand_asks_for_the_key(net):
    with console() as g:
        shot = shooter(g)
        choose(g, "fortigate")
        for _ in range(3):
            if g.locator("#forti-token").is_visible():
                break
            g.click("#save")
        g.fill("#enroll [name=username]", "stratum")
        g.fill("#enroll [name=password]", "authentication-pw")
        g.click("#save")
        expect(g.locator("#enroll")).to_contain_text("Paste the REST API key")
        shot("7-by-hand")
        assert fits(g)
        g.fill("#forti-token", TOKEN)
        g.click("#save")
        expect(g.locator("#enroll")).to_contain_text("REST API key")
        shot("8-by-hand-review")
