"""Adding a firewall with one sign-in, a FortiGate with an API key, and one by hand, in
Chromium, against a real server and simulated firewalls.

    python -m pytest -q tests/add_firewall_app.py

CHROMIUM names another browser binary, SHOTS a folder for screenshots.
"""

import asyncio
import json
from types import SimpleNamespace

import httpx
import pytest
from firewall_quarantine_app import console, shooter, side
from playwright.sync_api import expect

import db
import drivers
import firewall_setup
import fortigate_setup as setup
import unifi_lab
import unifi_logs
from conftest import site_exchange
from test_app import login
from test_connectors import EMPTY, SITE
from test_firewall_setup import (
    ADMIN,
    NEW,
    SHELLS,
    Asa,
    Forti,
    OpnSense,
    PanOs,
    Pf,
    SophosFw,
    go,
)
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


def choose(g, make):
    """The way an administrator goes: Add device, Firewall, and the make."""
    g.evaluate("enroll()")
    g.locator("#enroll-kinds button", has_text="Firewall").click()
    g.click(f"#af-makes [data-make={make}]")


def phone(g, shot, name):
    g.set_viewport_size({"width": 390, "height": 844})
    assert fits(g), name
    shot(name)
    g.set_viewport_size({"width": 1376, "height": 900})


@pytest.fixture
def one(client, monkeypatch):
    """A site with a Stratum Relay, and the simulated firewall in ``box``."""
    login(client)
    _, identity = paired(client)
    report(identity)
    at = SimpleNamespace(client=client, box=None, snmp=True, slow=0)
    monkeypatch.setattr(setup, "_made", lambda n=[0]: (n.append(0), NEW[len(n) % 2])[1])

    async def run_check(user, session, data, request, device=None, task=None):
        side.submit(report, identity)  # the relay is still there
        if not isinstance(at.box, SHELLS) and not task["pin"]:
            return {"status": "error", "reason": "Compare it.", "fingerprint": FINGER}
        if task["op"] == "firewall-finish" and at.slow:
            at.slow -= 1
            await asyncio.sleep(1.5)
            return {"status": "online", "hostname": None, "model": None, "serial": None, "release": None, "setup": task["lines"], "job": task["job"], "kept": "x"}  # fmt: skip
        sign_in = (data.username, data.password.get_secret_value())
        rest = {k: v for k, v in task.items() if k != "op"}
        if not isinstance(at.box, SHELLS):
            rest["pin"] = None
        return await asyncio.to_thread(go, monkeypatch, at.box, task["op"].removeprefix("firewall-"), at.snmp, sign_in, **rest)  # fmt: skip

    monkeypatch.setattr(firewall_setup.connection_checks, "run_check", run_check)
    return at


def test_one_admin_sign_in(one):
    one.box, one.snmp = Asa(), False
    with console() as g:
        shot, page = shooter(g), g.locator("#af-body")
        g.evaluate("enroll()")
        g.locator("#enroll-kinds button", has_text="Firewall").click()
        expect(page).to_contain_text("Which make is it?")
        shot("0-make")
        phone(g, shot, "0-make-phone")
        g.click("#af-makes [data-make=asa]")
        # The only site is chosen, and nothing but the address and the sign-in is asked.
        g.select_option("#af-body [name=site]", SITE)
        g.fill("#af-body [name=address]", GATE)
        g.fill("#af-body [name=username]", ADMIN[0])
        g.fill("#af-body [name=password]", ADMIN[1])
        shot("1-sign-in")
        phone(g, shot, "1-sign-in-phone")
        g.click("#af-body .af-more summary")
        g.fill("#af-body [name=enable]", Asa.enable)
        g.click("#af-body button[type=submit]")
        expect(page).to_contain_text("Is this your firewall?")
        expect(page).to_contain_text(f"ssh {ADMIN[0]}@{GATE}")
        assert not one.box.seen
        shot("2-ssh-key")
        g.click("[data-af=trust]")
        expect(page).to_contain_text("Nothing has been changed yet")
        expect(g.locator("#af-body [name=name]")).to_have_value("edge-asa")
        assert "configure terminal" not in one.box.seen
        shot("3-review")
        phone(g, shot, "3-review-phone")
        g.click("#af-body button[type=submit]")
        expect(page).to_contain_text("took its changes back", timeout=30000)
        expect(g.locator("[data-af=anyway]")).to_be_visible()
        shot("4-snmp-fails")
        one.snmp = True
        g.locator("#af-body button", has_text="Try again").click()
        expect(page).to_contain_text("edge-asa is added", timeout=30000)
        expect(page).to_contain_text("It was not stored")
        expect(page.get_by_text("It was not stored")).to_have_count(1)
        shot("5-added")
        phone(g, shot, "5-added-phone")
        assert ADMIN[1] not in g.content() and Asa.enable not in g.content()
        g.click("[data-af=another]")
        expect(page).to_contain_text("Which make is it?")
        g.click("#af-makes [data-make=asa]")
        expect(g.locator("#af-body [name=password]")).to_be_visible()
        g.fill("#af-body [name=address]", GATE)
        g.fill("#af-body [name=username]", "x")
        g.fill("#af-body [name=password]", "x")
        g.click("#af-body button[type=submit]")
        expect(page).to_contain_text("already registered")


def test_a_commit_that_takes_its_time(one):
    one.box, one.slow = PanOs(), 1
    with console() as g:
        shot, page = shooter(g), g.locator("#af-body")
        choose(g, "panos")
        g.select_option("#af-body [name=site]", SITE)
        g.click("[data-method=key]")
        expect(page).to_contain_text("Kept encrypted, to read clients")
        g.fill("#af-body [name=address]", GATE)
        g.fill("#af-body [name=token]", PanOs.key)
        g.click("#af-body button[type=submit]")
        g.click("[data-af=trust]")
        expect(page).to_contain_text("What the rules allow or deny does not change")
        shot("6-palo-alto-review")
        phone(g, shot, "6-palo-alto-review-phone")
        g.click("#af-body button[type=submit]")
        expect(page).to_contain_text("The firewall is committing")
        shot("7-palo-alto-commit")
        expect(page).to_contain_text("edge-pa is added", timeout=30000)
        assert one.box.running.find(".//service") is not None and one.box.lock is None


def test_an_admin_sign_in_at_a_fortigate_and_a_refused_one(one):
    one.box = Forti()
    with console() as g:
        shot, page = shooter(g), g.locator("#af-body")
        choose(g, "fortigate")
        g.select_option("#af-body [name=site]", SITE)
        g.fill("#af-body [name=address]", GATE)
        g.fill("#af-body [name=username]", ADMIN[0])
        g.fill("#af-body [name=password]", "wrong")
        g.click("#af-body button[type=submit]")
        g.click("[data-af=trust]")
        expect(page).to_contain_text("refuses this user name and password")
        expect(g.locator("#af-body [name=address]")).to_have_value(GATE)
        g.fill("#af-body [name=password]", ADMIN[1])
        g.click("#af-body button[type=submit]")
        expect(page).to_contain_text("Create the API administrator stratum")
        shot("8-fortigate-review")
        g.click("#af-body button[type=submit]")
        expect(page).to_contain_text("edge-fw is added", timeout=30000)
        expect(page).to_contain_text("makes its own API administrator")
        shot("9-fortigate-added")


def test_every_make_has_its_form(one):
    one.box = SophosFw()
    with console() as g:
        shot, page = shooter(g), g.locator("#af-body")
        choose(g, "sophos")
        g.select_option("#af-body [name=site]", SITE)
        expect(page).to_contain_text("with 192.0.2.5 as an allowed address")
        shot("10-sophos")
        for make, said in (("opnsense", "one-time code"), ("srx", "Junos"), ("mikrotik", "group full"), ("checkpoint", "Gaia")):  # fmt: skip
            g.click("[data-af=make]")
            g.click(f"#af-makes [data-make={make}]")
            expect(page).to_contain_text(said)
            assert fits(g)
        g.click("[data-af=make]")
        g.click("#af-makes [data-make=opnsense]")
        g.click("[data-method=key]")
        expect(page).to_contain_text("API secret")
        # What cannot be set up from outside goes to the steps by hand, and back.
        g.click("[data-af=make]")
        g.click("#af-makes [data-make=sonicwall]")
        expect(page).to_contain_text("cannot be set up from outside yet")
        shot("11-by-hand")
        g.click("#af-body button[type=submit]")
        expect(g.locator("#enroll-connection")).to_be_visible()
        expect(g.locator("#enroll-profile")).to_contain_text("SonicWall")
        g.click("#enroll-back")
        expect(page).to_contain_text("Which make is it?")
        g.click("#af-makes [data-make=unifi]")
        expect(g.locator("#enroll-profiles")).to_contain_text("How is this UniFi gateway managed?")  # fmt: skip
        g.evaluate("document.getElementById('modal').close()")
        # From the page of the logs, also for one that only sends them.
        g.evaluate("navigate('firewall')")
        g.click("#firewall-add")
        shot("12-from-the-logs")
        g.click("[data-af=logs]")
        expect(g.locator("#guide")).to_contain_text("Address the firewall sends syslog from")  # fmt: skip


def test_a_pfsense_from_start_to_end(one):
    """The package is missing, and the rules do not log."""
    one.box = Pf()
    with console() as g:
        shot, page = shooter(g), g.locator("#af-body")
        choose(g, "pfsense")
        g.select_option("#af-body [name=site]", SITE)
        g.fill("#af-body [name=address]", GATE)
        g.fill("#af-body [name=username]", ADMIN[0])
        g.fill("#af-body [name=password]", ADMIN[1])
        g.click("#af-body button[type=submit]")
        g.click("[data-af=trust]")
        expect(page).to_contain_text("package net-snmp")
        expect(g.locator("#af-body [name=traffic]")).to_be_checked()
        shot("22-pfsense-review")
        phone(g, shot, "22-pfsense-review-phone")
        g.click("#af-body button[type=submit]")
        expect(page).to_contain_text("edge-pf is added", timeout=30000)
        expect(page).to_contain_text("Every rule logs its traffic")
        shot("23-pfsense-added")
        phone(g, shot, "23-pfsense-added-phone")
        assert one.box.config["rules"][1]["log"] and one.box.open == 0


def test_an_opnsense_with_its_administrator_and_silent_rules(one):
    one.box = OpnSense()
    one.box.installed = True
    with console() as g:
        page = g.locator("#af-body")
        choose(g, "opnsense")
        g.select_option("#af-body [name=site]", SITE)
        g.fill("#af-body [name=address]", GATE)
        g.fill("#af-body [name=username]", ADMIN[0])
        g.fill("#af-body [name=password]", ADMIN[1])
        g.click("#af-body button[type=submit]")
        g.click("[data-af=trust]")
        g.uncheck("#af-body [name=traffic]")
        g.click("#af-body button[type=submit]")
        expect(page).to_contain_text("is added", timeout=30000)
        expect(page).to_contain_text("Left as it is, as you chose")
        assert one.box.rules["0a6e7a0c-0000-4000-8000-000000000001"]["log"] == "0"


def test_device_changes_are_turned_on_from_here(one):
    one.client.post("/settings/device-writes", json={"name": "ports", "enabled": False})
    with console() as g:
        page = g.locator("#af-body")
        choose(g, "asa")
        g.select_option("#af-body [name=site]", SITE)
        expect(page).to_contain_text("Device changes are turned off")
        shooter(g)("24-device-changes-off")
        g.click("[data-af=ports]")
        expect(g.locator("#af-body [name=username]")).to_be_visible()


@pytest.mark.parametrize("used", [False, True])
def test_a_unifi_console_sends_its_logs(one, monkeypatch, used):
    sim = unifi_lab.Console()
    if used:
        sim.book.syslog |= {"enabled": True, "ip": "192.0.2.77"}

    async def run_check(user, session, data, request, device=None, task=None):
        account = (data.username, data.password.get_secret_value())
        return await setup.run(data.address, account, task, sim.transport())

    monkeypatch.setattr(unifi_logs.connection_checks, "run_check", run_check)
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    with console() as g:
        shot = shooter(g)
        g.evaluate("enroll(false,{platform:'unifi',hand:true,name:'console'})")
        g.click("#save")
        g.fill("#enroll [name=address]", GATE)
        g.fill("#enroll [name=site]", SITE)
        g.fill("#enroll [name=password]", unifi_lab.KEY)
        g.click("#save")
        expect(g.locator("#enroll-unifi-logs")).to_be_checked()
        shot("25-unifi-review")
        phone(g, shot, "25-unifi-review-phone")
        g.click("#save")
        if used:
            expect(g.locator("#enroll-result")).to_contain_text("192.0.2.77")
            shot("26-unifi-logs-in-use")
            g.click("#save")
        expect(g.locator("#enroll")).to_be_hidden()
        expect(g.locator("#device-title")).to_contain_text("console")
        assert sim.book.syslog["ip"] == ("192.0.2.77" if used else "192.0.2.5")


def test_a_fortigate_with_an_api_key(net):
    _, gate, say, identity = net
    with console() as g:
        shot = shooter(g)
        box = g.locator("#af-body")
        choose(g, "fortigate")
        g.select_option("#af-body [name=site]", SITE)
        g.click("[data-method=key]")
        g.click("#af-body .fg-less:not(.af-more) summary")
        expect(box).to_contain_text("execute api-user generate-key stratum")
        expect(box).to_contain_text("ipv4-trusthost 192.0.2.5")
        shot("13-api-key")
        g.check("#af-body [name=vdoms]")
        expect(box).to_contain_text("config global")
        g.uncheck("#af-body [name=vdoms]")
        g.fill("#af-body [name=address]", GATE)
        # The line as the FortiGate prints it.
        g.fill("#af-body [name=token]", "New API key: " + TOKEN)
        g.click("#af-body button[type=submit]")
        expect(box).to_contain_text("Is this your firewall?")
        shot("15-certificate")
        g.click("[data-af=trust]")
        expect(box).to_contain_text("Nothing has been changed yet")
        expect(g.locator("#af-body [name=quarantine]")).to_be_checked()
        assert not gate.sent
        shot("16-review")
        g.set_viewport_size({"width": 390, "height": 844})
        assert fits(g)
        shot("16-review-phone")
        g.set_viewport_size({"width": 1376, "height": 900})
        # SNMP does not answer: everything is taken back, and the reason stands there.
        g.click("#af-body button[type=submit]")
        expect(box).to_contain_text("Stratum took its changes back")
        expect(g.locator("[data-af=anyway]")).to_be_visible()
        assert not gate.users
        shot("17-snmp-fails")
        say.snmp = True
        g.click("#af-body button[type=submit]")
        expect(box).to_contain_text("edge-fw is added")
        expect(box).to_contain_text("The first message comes within a few minutes")
        expect(box).to_contain_text("nothing can be blocked yet")
        g.click("[data-af=writes]")
        expect(box).to_contain_text("Use Quarantine on a client")
        shot("18-added")
        assert gate.links["lan/1"]["allowaccess"] == "ping https snmp"

        def hear():
            with db.engine.begin() as c:
                db.run(c, "UPDATE firewalls SET last_seen=:t", t=db.now())
            site_exchange(identity, EMPTY)

        side.submit(hear).result()
        expect(box).to_contain_text("Logs are arriving", timeout=12000)
        g.set_viewport_size({"width": 390, "height": 844})
        assert fits(g)
        shot("19-receiving-phone")
        g.set_viewport_size({"width": 1376, "height": 900})
        assert TOKEN not in g.content()
        g.click("[data-af=finish]")
        expect(g.locator("#add-firewall")).to_be_hidden()
        expect(g.locator("#device-title")).to_contain_text("edge-fw")


def test_by_hand_asks_for_the_key(net):
    with console() as g:
        shot = shooter(g)
        choose(g, "fortigate")
        g.fill("#af-body [name=address]", GATE)
        g.select_option("#af-body [name=site]", SITE)
        g.click("[data-af=hand]")
        g.fill("#enroll [name=name]", "edge-fw-01")
        g.fill("#enroll [name=username]", "stratum")
        g.fill("#enroll [name=password]", "authentication-pw")
        g.click("#save")
        expect(g.locator("#enroll")).to_contain_text("Paste the API key")
        shot("20-by-hand")
        assert fits(g)
        g.fill("#forti-token", TOKEN)
        g.click("#save")
        expect(g.locator("#enroll")).to_contain_text("REST API key")
        shot("21-by-hand-review")
