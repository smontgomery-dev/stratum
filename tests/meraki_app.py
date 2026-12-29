"""Adding Cisco Meraki, from an API key to a running site, in Chromium, against a real
server and a simulated Meraki dashboard. The same steps for a site with only an MX and
for a site with the whole stack.

    python -m pytest -q tests/meraki_app.py

CHROMIUM names another browser binary, SHOTS a folder for screenshots.
"""

from firewall_quarantine_app import console, shooter, side
from playwright.sync_api import expect

import port_config
import receiver_ports
from meraki_lab import KEY, WRITE_KEY
from test_meraki_networks import fresh, lab, poll_now  # noqa: F401

PHONE = {"width": 390, "height": 844}
DESK = {"width": 1376, "height": 900}


def fits(g):
    return g.evaluate(
        "document.documentElement.scrollWidth<=innerWidth && "
        "[...document.querySelectorAll('dialog[open]')].every(d=>d.scrollWidth<=d.clientWidth)"
    )


def polled(client, times):
    side.submit(poll_now, client, times).result()


def add_device(g, kind):
    g.evaluate("navigate('devices')")
    g.evaluate("enroll()")
    g.click(f"#enroll-kinds [data-kind={kind}]")
    g.click("#enroll-vendors [data-vendor=meraki]")
    # One choice, wherever an administrator looks for it.
    expect(g.locator("#enroll-profiles button")).to_have_count(1)


def test_a_firewall_then_a_whole_stack(client, lab, monkeypatch):  # noqa: F811
    box, detail = "#mk-body", "#detail"
    with console() as g:
        shot = shooter(g)
        body = g.locator(box)

        add_device(g, "switch")
        add_device(g, "firewall")
        shot("01-add-device")
        g.click("#save")
        expect(body).to_contain_text("Paste a Meraki Dashboard API key")
        g.fill("#mk-secret", KEY)
        shot("02-api-key")
        body.locator("button.primary").click()
        expect(body).to_contain_text("Which site does each Meraki network belong to?")

        # Only the network with a firewall.
        g.select_option(
            "[aria-label='Stratum site for Summit Law - appliance, Summit Law']",
            "::new::",
        )
        expect(body.locator("button.primary")).to_contain_text(
            "Add 1 network to 1 site"
        )
        shot("03-choose-site")
        body.locator("button.primary").click()
        expect(body).to_contain_text("Waiting for the first read")
        polled(client, 1)
        expect(body).to_contain_text("The last step adds syslog and SNMP", timeout=9000)
        expect(body.locator(".uh-counts")).to_contain_text("Firewall")
        # It is not described by what it does not have.
        expect(body.locator(".uh-counts")).not_to_contain_text("Switches")
        expect(body.locator(".uh-counts")).not_to_contain_text("Access points")
        shot("04-firewall-read")
        # The setup goes on to syslog and SNMP, and says what they need.
        body.locator("[data-mk=report]").click()
        expect(body).to_contain_text("needs a Stratum Relay to receive them")
        expect(body.locator("[data-mk-relay]")).to_be_visible()
        shot("04b-syslog-and-snmp-without-relay")
        body.locator("[data-mk=finish]").click()

        # The firewall is on Devices like any other firewall.
        card = g.locator(".fw-card")
        expect(card).to_have_count(1)
        expect(card).to_contain_text("Online")
        expect(card).to_contain_text("VPN tunnels up")
        shot("05-devices")
        card.click()
        expect(g.locator(detail)).to_contain_text("Security events are read")
        expect(g.locator(detail)).to_contain_text("VPN tunnels down")
        shot("06-firewall")
        g.set_viewport_size(PHONE)
        assert fits(g)
        shot("07-firewall-phone")
        g.set_viewport_size(DESK)
        g.locator(f"{detail} [data-goto-vpn]").click()
        main = g.locator("main")
        expect(main).to_contain_text("Billing provider")
        expect(main).to_contain_text("Auto VPN")
        expect(g.locator("#firewall-strip")).to_be_hidden()
        shot("08-vpn")
        g.evaluate("navigate('firewall')")
        expect(main).to_contain_text("1 of 1 receiving")
        expect(main).to_contain_text("From the dashboard", use_inner_text=False)
        g.locator("[data-open=security]").first.click()
        expect(main).to_contain_text("SERVER-WEBAPP JBoss")
        expect(main).not_to_contain_text("No Stratum Relay")
        shot("09-security-events")

        # The next customer has a whole stack. The steps are the same, without the key.
        add_device(g, "controller")
        g.click("#save")
        expect(body).to_contain_text("Which site does each Meraki network belong to?")
        assert g.locator("#mk-secret").count() == 0
        expect(body).to_contain_text("Already read as")
        body.locator("[data-mk=none]").click()
        g.select_option(
            "[aria-label='Stratum site for Harbor Dental, Harbor Dental']", "::new::"
        )
        shot("10-next-site")
        g.set_viewport_size(PHONE)
        assert fits(g)
        shot("11-next-site-phone")
        g.set_viewport_size(DESK)
        body.locator("button.primary").click()
        expect(body).to_contain_text("Waiting for the first read")
        polled(client, 2)
        expect(body).to_contain_text("The last step adds syslog and SNMP", timeout=9000)
        expect(body.locator(".uh-counts")).to_contain_text("Switches")
        shot("12-stack-read")
        body.locator("[data-mk=close]").first.click()

        # The site gets a Stratum Relay: the firewall's page guides through both.
        there = {
            "name": "Summit relay",
            "address": "172.16.5.20",
            "syslog": {"port": 514, "ready": True, "text": "Ready"},
        }
        monkeypatch.setattr(receiver_ports, "receivers", lambda *a, **k: [there])
        monkeypatch.setenv("MANAGEMENT_CIDRS", "172.16.5.0/24")
        side.submit(networks).result()
        polled(client, 2)
        firewall = side.submit(mx).result()
        guide = g.locator("#guide")

        def open_guide():
            g.evaluate(f"inspect('{firewall}',true)")
            g.locator(f"{detail} [data-mk-reporting]").click()

        # With device changes off, Stratum gives the steps and checks them.
        monkeypatch.setattr(port_config, "enabled", lambda c: False)
        open_guide()
        expect(guide).to_contain_text("Add a syslog server")
        expect(guide).to_contain_text("AES-128")
        shot("13-by-hand")
        guide.locator("[data-cancel]").click()

        monkeypatch.setattr(port_config, "enabled", lambda c: True)
        open_guide()
        expect(guide).to_contain_text("172.16.5.20:514")
        expect(guide).to_contain_text("Stratum turns on SNMPv3")
        assert not lab.syslog and not lab.snmp
        shot("14-review")
        guide.locator("button.primary").click()
        expect(guide).to_contain_text("may only read")
        shot("15-full-key")
        guide.locator("[name=key]").fill(WRITE_KEY)
        guide.locator("button.primary").click()
        expect(guide).to_contain_text("Done. Stratum read it back from Meraki")
        assert lab.syslog["N_3001"][0]["host"] == "172.16.5.20"
        assert lab.snmp["N_3001"]["access"] == "users"
        shot("16-done")
        g.set_viewport_size(PHONE)
        assert fits(g)
        shot("17-done-phone")
        g.set_viewport_size(DESK)
        guide.locator("button.primary").click()

        # One firewall, not two, with a way to its interfaces.
        g.evaluate(f"inspect('{firewall}',true)")
        expect(g.locator(detail)).to_contain_text("Waiting for the first SNMP answer")
        expect(g.locator(detail)).to_contain_text("Interfaces and traffic")
        g.evaluate("document.getElementById('detail').close();navigate('devices')")
        expect(g.locator(".fw-card")).to_have_count(1)


def networks():
    from test_meraki_networks import sql

    sql("UPDATE sites SET networks='172.16.5.0/24' WHERE name='Summit Law'")


def mx():
    from test_meraki_networks import sql

    return sql(
        """SELECT id FROM devices WHERE platform='meraki-mx' AND site='Summit Law'"""
    )[0]["id"]


def test_add_firewall_leads_to_the_same_setup(client, lab):  # noqa: F811
    site(client)
    with console() as g:
        g.evaluate("navigate('firewall')")
        g.click("#firewall-add")
        g.select_option("#guide [name=vendor]", "meraki")
        g.locator("#guide button", has_text="Set up Cisco Meraki").click()
        expect(g.locator("#mk-body")).to_contain_text("Paste a Meraki Dashboard")


def site(client):
    assert client.post("/sites", json={"name": "Office"}).status_code in (200, 201)


def test_one_full_key_sets_up_every_site(client, lab, monkeypatch):  # noqa: F811
    """Give Stratum the administrator's key once. It sets up the rest, and its own key."""
    box, guide = "#mk-body", "#guide"
    lab.logs_default = False
    lab.rules["N_3001"] = [
        {"comment": "Guests", "policy": "allow", "protocol": "tcp", "srcPort": "Any", "srcCidr": "10.0.9.0/24", "destPort": "443", "destCidr": "Any", "syslogEnabled": False}
    ]  # fmt: skip
    monkeypatch.setattr(port_config, "enabled", lambda c: True)
    monkeypatch.setenv("MANAGEMENT_CIDRS", "172.16.5.0/24,10.10.1.0/24")

    def receivers(c, tenant, site, *a, **k):
        address = {"Summit Law": "172.16.5.20", "Harbor Dental": "10.10.1.20"}.get(site)
        return [
            {
                "name": f"{site} relay",
                "address": address,
                "syslog": {"port": 514, "ready": True, "text": "Ready"},
            }
        ]

    monkeypatch.setattr(receiver_ports, "receivers", receivers)
    side.submit(sites).result()
    with console() as g:
        shot = shooter(g)
        body = g.locator(box)
        add_device(g, "firewall")
        g.click("#save")
        g.fill("#mk-secret", WRITE_KEY)
        shot("20-full-key")
        body.locator("button.primary").click()
        expect(body).to_contain_text("Which site does each Meraki network belong to?")
        body.locator("[data-mk=none]").click()
        for name, site_ in (
            ("Summit Law - appliance, Summit Law", "Summit Law"),
            ("Harbor Dental, Harbor Dental", "Harbor Dental"),
        ):
            g.select_option(f"[aria-label='Stratum site for {name}']", site_)
        body.locator("button.primary").click()
        expect(body).to_contain_text("Waiting for the first read")
        polled(client, 2)
        body.locator("[data-mk=report]").click(timeout=12000)
        # One review and one click for both.
        go = body.locator("[data-mk=set]")
        expect(go).to_have_text("Set up 2 networks", timeout=20000)
        expect(body).to_contain_text("Turn on logging for 2 outbound rules")
        assert not lab.syslog and not lab.snmp
        shot("21-review-all")
        g.set_viewport_size(PHONE)
        assert fits(g)
        shot("22-review-all-phone")
        g.set_viewport_size(DESK)
        go.click()
        expect(body).to_contain_text("Syslog and SNMP are set up", timeout=20000)
        shot("23-all-done")
        assert set(lab.syslog) == set(lab.snmp) == {"N_3001", "L_1001"}
        assert lab.rules["N_3001"][0]["syslogEnabled"] is True
        shot("23-all-done")
        body.locator("[data-mk=finish]").click()

        # From here on Stratum looks after its logins.
        firewall = side.submit(mx).result()
        g.evaluate(f"inspect('{firewall}',true)")
        g.locator("#detail [data-mk-access]").click()
        expect(g.locator(guide)).to_contain_text("Pasted by an administrator")
        expect(g.locator(guide)).to_contain_text("SNMP login")
        shot("24-access")
        g.locator(f"{guide} [name=revoke]").check()
        lab.waiting = {"100003"}
        g.locator(f"{guide} [data-renew=key]").click()
        expect(g.locator(guide)).to_contain_text("changes over by itself")
        shot("25-key-on-its-way")
        lab.waiting = set()
        assert side.submit(later).result() == 1
        assert WRITE_KEY not in lab.keys[WRITE_KEY]
        g.locator(f"{guide} footer button").click()
        g.evaluate(f"inspect('{firewall}',true)")
        g.locator("#detail [data-mk-access]").click()
        expect(g.locator(guide)).to_contain_text("Made by Stratum")
        g.locator(f"{guide} [data-renew=snmp]").click()
        expect(g.locator(guide)).to_contain_text("Meraki has the new password")
        shot("26-access-managed")
        g.set_viewport_size(PHONE)
        assert fits(g)
        shot("27-access-phone")


def later():
    import meraki_access

    return meraki_access.run_due(meraki_access.now() + 120)


def sites():
    from test_meraki_networks import sql

    for name, lan in (("Summit Law", "172.16.5.0/24"), ("Harbor Dental", "10.10.1.0/24")):  # fmt: skip
        sql(
            """INSERT INTO sites(tenant,name,networks) SELECT id,:n,:l FROM organizations
            WHERE id=(SELECT MIN(id) FROM organizations)""",
            n=name,
            l=lan,
        )
