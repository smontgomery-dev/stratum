"""Quarantining a wired client shuts its port, in Chromium, against a real server and a simulated switch.

    python -m pytest -q tests/quarantine_port_app.py

CHROMIUM names another browser binary, SHOTS a folder for screenshots.
"""

from firewall_quarantine_app import console, shooter, side
from playwright.sync_api import expect

from test_port_config import run_poll
from test_quarantine import LAPTOP, PHONE, place, port, site_of, sql  # noqa: F401


def test_the_port_is_shut(port):  # noqa: F811
    client, uid, switch = port
    site = side.submit(site_of, uid).result()

    def ready():
        place(uid, PHONE, name="desk-phone")
        client.post("/quarantine/settings", json={"site": site, "vlan": 30})

    side.submit(ready).result()
    with console() as g:
        shot = shooter(g)
        box = g.locator("#quarantine-body")

        def answer():
            g.wait_for_timeout(700)
            side.submit(run_poll, uid, switch.nxapi).result()

        # The port comes first, although this site has a quarantine VLAN.
        g.evaluate(f"quarantineView.open({{site:'{site}',mac:'{LAPTOP}'}})")
        expect(g.locator("[name=method][value=shut]")).to_be_checked()
        assert g.locator("[name=method]").first.get_attribute("value") == "shut"
        assert g.locator("[name=vlan]").is_hidden()
        shot("1-choose")
        g.check("[name=method][value=vlan]")
        expect(g.locator("[name=vlan]")).to_have_value("30")
        g.check("[name=method][value=shut]")

        g.locator("#quarantine-form button.primary").click()
        answer()
        expect(box).to_contain_text("desk-phone")
        expect(box).to_contain_text("loses its connection too")
        assert not switch.sent
        shot("2-review")
        g.check("[name=confirm]")
        g.locator("#quarantine-body button.primary").click()
        answer()
        expect(box).to_contain_text("Its port is down.")
        assert switch.sent[-1] == "shutdown"
        shot("3-held")
        g.keyboard.press("Escape")

        g.evaluate("navigate('quarantine')")
        expect(g.locator("main")).to_contain_text("Port shut down")
        g.locator("[data-advice-auto]").first.click()
        expect(g.locator("#guide [name=method]")).to_have_value("shut")
        g.keyboard.press("Escape")
        g.locator("main [data-q-release]").first.click()
        answer()
        expect(g.locator("main")).to_contain_text("Released")
        assert switch.sent[-1] == "no shutdown"
