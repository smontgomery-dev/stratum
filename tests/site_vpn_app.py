"""Connecting two firewalls with one button, in Chromium, against a real server and
simulated firewalls.

    python -m pytest -q tests/site_vpn_app.py

CHROMIUM names another browser binary, SHOTS a folder for screenshots.
"""

import json

import httpx
import pytest
from firewall_quarantine_app import console, shooter, side
from playwright.sync_api import expect

import db
import fortigate_setup as setup
import site_vpn
import site_vpn_fortigate as fg
import site_vpn_paloalto as pa
from test_app import login
from test_site_vpn import ACCOUNT, ADMIN, FORTI, PALO, Forti, Palo, add, stored


@pytest.fixture
def boxes(client, monkeypatch):
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    monkeypatch.setattr(pa, "PAUSE", 0)
    monkeypatch.setattr(site_vpn.port_config, "enabled", lambda c: True)
    login(client)
    out = {FORTI: Forti(), PALO: Palo()}
    add("austin-fw", "Austin", "fortigate", FORTI)
    add("dallas-fw", "Dallas", "panos", PALO)

    async def run_check(user, session, data, request, device=None, task=None):
        found = await setup.run(data.address, ACCOUNT, task, httpx.MockTransport(out[data.address]))  # fmt: skip
        return json.loads(json.dumps(found))

    monkeypatch.setattr(site_vpn.connection_checks, "run_check", run_check)
    return out


def fits(g):
    return g.evaluate(
        "document.documentElement.scrollWidth<=innerWidth && "
        "[...document.querySelectorAll('dialog[open]')].every(d=>d.scrollWidth<=d.clientWidth)"
    )


def phone(g, shot, name):
    g.set_viewport_size({"width": 390, "height": 844})
    assert fits(g), name
    shot(name)
    g.set_viewport_size({"width": 1376, "height": 900})


def test_two_firewalls_and_one_button(boxes):
    forti, palo = boxes[FORTI], boxes[PALO]
    before = forti.state(), palo.text()
    with console() as g:
        shot, page = shooter(g), g.locator("#sv-body")
        g.evaluate("navigate('vpn')")
        expect(g.locator("#vpn-connect")).to_be_visible()
        shot("0-page")
        g.click("#vpn-connect")
        # The only two are chosen already.
        expect(g.locator("#sv-body [name=device1]")).not_to_have_value("")
        shot("1-choose")
        phone(g, shot, "1-choose-phone")
        g.click("#sv-body button[type=submit]")
        expect(page).to_contain_text("Nothing has been changed yet")
        expect(page).to_contain_text("tunnel.2")
        assert not forti.sent and not palo.sent
        shot("2-review")
        phone(g, shot, "2-review-phone")
        g.click("[data-sv=edit]")
        expect(page).to_contain_text("Networks that use the tunnel")
        g.uncheck("#sv-body [value='10.1.9.0/24']")
        shot("3-edit")
        phone(g, shot, "3-edit-phone")
        g.click("#sv-body button[type=submit]")
        expect(page).to_contain_text("Allow all traffic between 10.1.0.0/24 (on internal)")  # fmt: skip
        forti.up = palo.up = True
        g.click("#sv-body button[type=submit]")
        expect(page).to_contain_text("The sites are connected", timeout=20000)
        shot("4-connected")
        phone(g, shot, "4-connected-phone")
        assert forti.tables[fg.ONE][0]["psksecret"] not in g.content()
        g.click("#sv-body .actions [data-sv=close]")
        expect(g.locator(".sv-list")).to_contain_text("austin-fw and dallas-fw")
        shot("5-list")
        phone(g, shot, "5-list-phone")
        g.click("[data-sv-remove]")
        expect(page).to_contain_text("deletes this tunnel")
        shot("6-remove")
        g.click("[data-sv=remove]")
        expect(page).to_contain_text("The tunnel is removed", timeout=20000)
        assert (forti.state(), palo.text()) == before
        g.click("#sv-body .actions [data-sv=close]")
        expect(g.locator(".sv-list")).to_have_count(0)


def test_a_sign_in_when_the_key_may_only_read(boxes):
    forti, palo = boxes[FORTI], boxes[PALO]
    forti.readonly = palo.readonly = True
    with console() as g:
        shot, page = shooter(g), g.locator("#sv-body")
        g.evaluate("siteVpn.open()")
        g.click("#sv-body button[type=submit]")
        expect(page).to_contain_text("Nothing has been changed yet")
        g.click("#sv-body button[type=submit]")
        for name in ("austin-fw", "dallas-fw"):
            expect(page).to_contain_text(f"Sign in to {name}", timeout=20000)
            shot("7-sign-in-" + name)
            g.fill("[name=sign-user]", ADMIN[0])
            g.fill("[name=sign-password]", ADMIN[1])
            g.press("[name=sign-password]", "Enter")
        expect(page).to_contain_text("The tunnel is built", timeout=20000)
        assert ADMIN[1] not in g.content()
        shot("8-not-up-yet")


def test_a_side_that_fails(boxes):
    forti, palo = boxes[FORTI], boxes[PALO]
    before, palo.outcome = forti.state(), "FAIL"
    with console() as g:
        shot, page = shooter(g), g.locator("#sv-body")
        g.evaluate("siteVpn.open()")
        g.click("#sv-body button[type=submit]")
        expect(page).to_contain_text("Nothing has been changed yet")
        g.click("#sv-body button[type=submit]")
        expect(page).to_contain_text("The tunnel was not built", timeout=20000)
        expect(page).to_contain_text("refused the commit")
        shot("9-taken-back")
        assert forti.state() == before
        g.click("[data-sv=restart]")
        expect(g.locator("#sv-body [name=device0]")).to_be_enabled()


def test_the_other_side_by_hand_and_from_the_firewall(boxes):
    with console() as g:
        shot, page = shooter(g), g.locator("#sv-body")
        g.evaluate("sync()")
        g.evaluate("siteVpn.open(devices.find(d=>d.name==='dallas-fw').id)")
        first = g.locator("#sv-body [name=device0] option:checked")
        expect(first).to_contain_text("dallas-fw")
        g.select_option("#sv-body [name=device1]", "hand")
        g.fill("[name=other-name]", "Partner office")
        g.fill("[name=other-public]", "9.9.9.9")
        g.fill("[name=other-networks]", "172.16.10.0/24, 172.16.20.0/24")
        shot("10-by-hand")
        g.click("#sv-body button[type=submit]")
        expect(page).to_contain_text("group 14")
        g.click("#sv-body button[type=submit]")
        expect(page).to_contain_text("Enter this on Partner office", timeout=20000)
        key = page.locator(".sv-values code").inner_text()
        assert len(key) == 40 and key in boxes[PALO].text()
        page.locator(".sv-values code").evaluate("e=>e.textContent='(hidden here)'")
        shot("11-values")
        phone(g, shot, "11-values-phone")
        g.click("#sv-body .actions [data-sv=close]")
        assert key not in g.content()

        def rows():
            with db.engine.connect() as c:
                return str(db.run(c, "SELECT * FROM site_vpns").mappings().all())

        assert key not in side.submit(rows).result()


def test_firewalls_over_ssh_sign_in_first(boxes, monkeypatch):
    """A Cisco ASA and a MikroTik: Stratum stores no sign-in that may change them."""
    import test_site_vpn_shells as ssh

    asa, tik = ssh.Asa(), ssh.Router()
    by = {ssh.ASA: asa, ssh.TIK: tik}
    with db.engine.begin() as c:
        db.run(c, "DELETE FROM devices")
    add("houston-fw", "Houston", "asa", ssh.ASA, key=None)
    add("waco-fw", "Waco", "mikrotik", ssh.TIK, key=None)

    async def run_check(user, session, data, request, device=None, task=None):
        listeners = await ssh.serve(monkeypatch, [by[data.address]])
        try:
            found = await setup.run(data.address, ACCOUNT, task)
        finally:
            for x in listeners:
                x.close()
        return json.loads(json.dumps(found))

    monkeypatch.setattr(site_vpn.connection_checks, "run_check", run_check)
    with console() as g:
        shot, page = shooter(g), g.locator("#sv-body")
        g.evaluate("navigate('vpn')")
        g.click("#vpn-connect")
        expect(g.locator("#sv-body [name=device1]")).not_to_have_value("")
        g.click("#sv-body button[type=submit]")
        for name, box in (("houston-fw", asa), ("waco-fw", tik)):
            expect(page).to_contain_text("Sign in to " + name)
            expect(page.locator("[name=sign-enable]")).to_have_count(int(box is asa))
            g.fill("[name=sign-user]", ssh.ADMIN[0])
            g.fill("[name=sign-password]", ssh.ADMIN[1])
            if box is asa:
                g.fill("[name=sign-enable]", ssh.Asa.enable)
                shot("12-ssh-sign-in")
                phone(g, shot, "12-ssh-sign-in-phone")
            g.click("[data-sv=sign]")
            # Nothing is sent before the key of the firewall was compared.
            expect(page).to_contain_text(f"Is this {name}?")
            expect(page).to_contain_text("SHA256:")
            assert not box.seen
            if box is asa:
                shot("13-ssh-key")
                phone(g, shot, "13-ssh-key-phone")
            g.click("[data-sv=trust]")
        expect(page).to_contain_text("Nothing has been changed yet")
        expect(page).to_contain_text("NAT exemption")
        expect(page).to_contain_text("NAT bypass")
        shot("14-review-asa-mikrotik")
        phone(g, shot, "14-review-asa-mikrotik-phone")
        g.click("#sv-body button[type=submit]")
        expect(page).to_contain_text("The tunnel is built", timeout=30000)
        name = stored()[0]["name"]
        assert name in ssh.text(asa) and name in ssh.text(tik)
        shot("15-built-asa-mikrotik")


def test_a_firebox_whose_interface_and_networks_are_typed(boxes, monkeypatch):
    """WatchGuard: Stratum cannot read it and cannot delete there, and says both."""
    import test_site_vpn_shells as ssh

    box = ssh.Firebox()
    with db.engine.begin() as c:
        db.run(c, "DELETE FROM devices WHERE platform='panos'")
    add("laredo-fw", "Laredo", "watchguard", box.address, key=None)
    inner = site_vpn.connection_checks.run_check

    async def run_check(user, session, data, request, device=None, task=None):
        if data.address != box.address:
            return await inner(user, session, data, request, device, task)
        listeners = await ssh.serve(monkeypatch, [box])
        try:
            found = await setup.run(data.address, ACCOUNT, task)
        finally:
            for x in listeners:
                x.close()
        return json.loads(json.dumps(found))

    monkeypatch.setattr(site_vpn.connection_checks, "run_check", run_check)
    with console() as g:
        shot, page = shooter(g), g.locator("#sv-body")
        g.evaluate("siteVpn.open()")
        g.click("#sv-body button[type=submit]")
        expect(page).to_contain_text("Sign in to laredo-fw")
        expect(page).to_contain_text("port 4118")
        g.fill("[name=sign-user]", ssh.wgt.ADMIN[0])
        g.fill("[name=sign-password]", ssh.wgt.ADMIN[1])
        g.click("[data-sv=sign]")
        g.click("[data-sv=trust]")
        expect(page).to_contain_text("External interface, as the firewall names it")
        expect(page.locator(".alert")).to_have_count(0)
        n = g.evaluate("siteVpn && [...document.querySelectorAll('#sv-body input')].find(i=>i.value==='External').name.at(-1)")  # fmt: skip
        g.fill(f"[name=public{n}]", "8.8.4.60")
        g.fill(f"[name=more{n}]", "10.6.0.0/24")
        shot("16-firebox-typed")
        phone(g, shot, "16-firebox-typed-phone")
        g.click("#sv-body button[type=submit]")
        expect(page).to_contain_text("cannot delete a gateway or a tunnel")
        shot("17-firebox-review")
        phone(g, shot, "17-firebox-review-phone")
        g.click("#sv-body button[type=submit]")
        expect(page).to_contain_text("The tunnel is built", timeout=30000)
        assert box.vpn["gateway"][stored()[0]["name"]]["enable"]


def test_a_meraki_mx_to_another_make(boxes, monkeypatch):
    """An MX is changed in the Meraki dashboard, with an API key that may write."""
    import meraki_lab
    import site_vpn_meraki as mx

    lab = meraki_lab.Dashboard()
    monkeypatch.setattr(mx, "TRANSPORT", lab.transport())
    monkeypatch.setattr(mx.meraki.PACE, "wait", lambda bucket: 0)
    secret = db.vault().encrypt(json.dumps(["", meraki_lab.KEY]).encode()).decode()
    with db.engine.begin() as c:
        db.run(c, "DELETE FROM devices WHERE platform='panos'")
        db.run(c, "INSERT INTO sites(tenant,name) VALUES('default','Summit Law')")
        db.run(
            c,
            """INSERT INTO devices(id,name,address,site,platform,secret,tenant,collector,due)
            VALUES('a0a0','Summit Law','api.meraki.com/100003/N_3001','Summit Law','meraki',:x,
            'default','local',:d)""",
            x=secret,
            d=db.now() + 10**6,
        )
        db.run(
            c,
            """INSERT INTO devices(id,name,address,site,platform,secret,tenant,collector,due,
            parent,latest) VALUES('a0a1','summit-mx','172.16.5.1','Summit Law','meraki-mx',:x,
            'default','local',:d,'a0a0',:l)""",
            x=db.vault().encrypt(json.dumps(["", ""]).encode()).decode(),
            d=db.now() + 10**6,
            l=json.dumps({"meraki_member": {"network_id": "N_3001"}}),
        )
    with console() as g:
        shot, page = shooter(g), g.locator("#sv-body")
        g.evaluate("siteVpn.open()")
        expect(g.locator("#sv-body [name=device1]")).not_to_have_value("")
        g.click("#sv-body button[type=submit]")
        expect(page).to_contain_text("Nothing has been changed yet")
        expect(page).to_contain_text("non-Meraki VPN peer")
        assert not lab.peers and not lab.tags
        shot("18-review-meraki")
        phone(g, shot, "18-review-meraki-phone")
        g.click("#sv-body button[type=submit]")
        # Stratum's own key for Meraki may only read.
        expect(page).to_contain_text("Sign in to summit-mx", timeout=20000)
        expect(page.locator("[name=sign-user]")).to_be_hidden()
        expect(page).to_contain_text("Meraki API key")
        shot("19-meraki-key")
        phone(g, shot, "19-meraki-key-phone")
        g.fill("[name=sign-password]", meraki_lab.WRITE_KEY)
        g.click("[data-sv=sign]")
        expect(page).to_contain_text("The tunnel is built", timeout=30000)
        name = stored()[0]["name"]
        assert [p["name"] for p in lab.peers["100003"]] == [name]
        assert meraki_lab.WRITE_KEY not in g.content()
        shot("20-built-meraki")


def test_advanced_and_changing_a_built_tunnel(boxes):
    forti = boxes[FORTI]
    with console() as g:
        shot, page = shooter(g), g.locator("#sv-body")
        g.evaluate("siteVpn.open()")
        g.click("#sv-body button[type=submit]")
        expect(page).to_contain_text("Nothing has been changed yet")
        g.click("[data-sv=tune]")
        expect(page.locator("#sv-advanced")).to_be_visible()
        expect(page.locator("[name=pair]")).to_have_count(4)
        page.locator("[name=pair]").nth(1).uncheck()
        g.select_option("[name=adv-ike]", "4")
        g.select_option("[name=adv-child]", "2")
        page.locator("#sv-advanced").scroll_into_view_if_needed()
        shot("21-advanced")
        phone(g, shot, "21-advanced-phone")
        # The pairs follow the networks: one network less, two pairs less.
        page.locator("[name=net0]").nth(1).uncheck()
        expect(page.locator("[name=pair]")).to_have_count(2)
        page.locator("[name=net0]").nth(1).check()
        expect(page.locator("[name=pair]")).to_have_count(4)
        expect(page.locator("[name=pair]:not(:checked)")).to_have_count(1)
        g.select_option("[name=adv-hash]", "384")
        g.fill("[name=adv-ports]", "tcp 443, UDP/5060-5061")
        page.locator("#sv-ports-hint").scroll_into_view_if_needed()
        shot("25-advanced-ports")
        phone(g, shot, "25-advanced-ports-phone")
        g.fill("[name=adv-ports]", "tcp/443, smtp")
        g.click("#sv-body button[type=submit]")
        expect(page).to_contain_text('"smtp" is not a port')
        g.fill("[name=adv-ports]", "tcp 443, UDP/5060-5061")
        g.click("#sv-body button[type=submit]")
        expect(page).to_contain_text("Only these networks reach each other")
        expect(page).to_contain_text("Only TCP 443 and UDP 5060-5061 pass")
        expect(page).to_contain_text(
            "Encryption with AES-256 and SHA-384 in both phases"
        )
        expect(page).to_contain_text("renewed every 4 hours")
        shot("22-review-advanced")
        phone(g, shot, "22-review-advanced-phone")
        g.click("#sv-body button[type=submit]")
        expect(page).to_contain_text("The tunnel is built", timeout=30000)
        first = stored()[0]["name"]
        assert len(forti.tables[fg.TWO]) == 3 and forti.tables[fg.ONE][0]["keylife"] == 14400  # fmt: skip
        assert forti.tables[fg.SERVICE][0]["tcp-portrange"] == "443"
        assert forti.tables[fg.ONE][0]["proposal"] == "aes256-sha384"
        # Changing it: taken away, and the wizard comes back with what it had.
        g.click("[data-sv=change]")
        expect(page).to_contain_text("Remove it and choose again")
        shot("23-change")
        g.click("[data-sv=rebuild]")
        expect(page.locator("#sv-advanced")).to_be_visible(timeout=30000)
        assert not stored() and not forti.tables[fg.ONE]
        expect(page.locator("[name=pair]:not(:checked)")).to_have_count(1)
        expect(page.locator("[name=adv-ike]")).to_have_value("4")
        expect(page.locator("[name=adv-ports]")).to_have_value("tcp/443, udp/5060-5061")
        expect(page.locator("[name=adv-hash]")).to_have_value("384")
        assert not forti.tables[fg.SERVICE]
        page.locator("[name=pair]:not(:checked)").check()
        shot("24-change-again")
        g.click("#sv-body button[type=submit]")
        expect(page).to_contain_text("Nothing has been changed yet")
        expect(page).not_to_contain_text("Only these networks reach each other")
        g.click("#sv-body button[type=submit]")
        expect(page).to_contain_text("The tunnel is built", timeout=30000)
        assert (
            stored()[0]["name"] != first and forti.tables[fg.ONE][0]["keylife"] == 14400
        )
        assert fits(g)
