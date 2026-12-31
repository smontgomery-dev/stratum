"""Stratum Flare in Chromium against a real server: the plugin card, the page of an
administrator and of another client, the steps for a firewall, and never listing one.

    python -m pytest -q tests/flare_app.py

CHROMIUM names another browser binary, SHOTS a folder for screenshots.
"""

import asyncio
import os
import socket
import threading
import time

import httpx
import uvicorn
from playwright.sync_api import expect, sync_playwright

import api
import connection_checks
import db
import firewall_feeds as ff
import flare
import flare_link
import flare_meraki
import fortigate_setup
import meraki
import meraki_lab
import meraki_networks
import plugins
import poll
import port_config
import reports
from conftest import site_exchange
from meraki_lab import WRITE_KEY
from test_connectors import EMPTY, SITE
from test_flare import (
    ATTACKER,
    GUESSER,
    SCANNER,
    attack,
    bravo,
    flow,
    guesses,
    plug,
    scan,
    told,
)
from test_flare_fortigate import ACCOUNT, Forti
from test_flare_meraki import OWN
from test_flare_paloalto import ACCOUNT as PALO
from test_flare_paloalto import Palo
from test_meraki_networks import OFFICE, poll_now
from test_meraki_networks import add as add_network
from test_receiver_ports import paired

SHOTS = os.getenv("SHOTS")
expect.set_options(timeout=8000)


def test_flare(client, monkeypatch):
    monkeypatch.setattr(flare_link, "origin", lambda: "https://stratum.example.net")
    _, identity = paired(client)
    firewall = client.post(
        "/firewalls", json={"site": SITE, "name": "FG", "address": "192.0.2.1"}
    ).json()["id"]
    lines = [*guesses(GUESSER, 9, 7), *[attack(ATTACKER)] * 12, *scan(SCANNER)]
    for n in range(6):
        lines += scan(f"185.220.101.{20 + n}", range(20, 27 + n))
    other = bravo(client)
    secret = "only-for-testing"
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(api.app, port=port, log_level="error"))
    threading.Thread(target=server.run, daemon=True).start()
    while not server.started:
        time.sleep(0.05)
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=os.getenv("CHROMIUM") or None)
        errors = []

        def page(name, **size):
            g = browser.new_context(viewport={"width": 1376, "height": 900} | size).new_page()  # fmt: skip
            g.on("pageerror", lambda e: errors.append(str(e)))
            g.goto(f"http://127.0.0.1:{port}")
            g.fill("#username", name)
            g.fill("#password", secret)
            g.click("#enter")
            expect(g.locator("#shell")).to_be_visible()
            if g.locator("#release-notes").is_visible():
                g.evaluate("document.getElementById('release-notes').close()")
            return g

        def shot(what, name):
            if SHOTS:
                what.screenshot(path=f"{SHOTS}/{name}.png")

        g = page("admin")
        assert not g.evaluate("accessible('flare')")
        g.evaluate("navigate('plugins')")
        card = g.locator("[data-card=flare]")
        expect(card).to_contain_text("every firewall with Flare knows the address")
        shot(card, "flare-plugin")
        card.locator("[data-add]").click()
        # Nothing is chosen beforehand, and there is no "every site".
        choose = g.locator("#guide")
        expect(choose).to_contain_text("New sites do not get it by themselves")
        expect(choose.locator("[name=where]")).to_have_count(0)
        assert choose.locator(".plugin-sites input:checked").count() == 0
        shot(choose, "flare-choose")
        choose.locator("footer button.primary, footer [type=submit]").first.click()
        expect(choose).to_contain_text("Choose at least one site")
        choose.locator(".plugin-sites label", has_text=SITE).locator("input").check()
        choose.locator("footer button.primary, footer [type=submit]").first.click()
        expect(card).to_contain_text("On at 1 of")
        card.locator("[data-go]").click()
        view = g.locator("#operations-view")
        expect(view).to_contain_text("The first list is ready within a few minutes")

        plug(other, "Bravo HQ")
        told(firewall, lines)
        flow("Bravo HQ", GUESSER, "10.4.0.9", 443, tenant=other)
        flare.make()
        ff.run_due()
        known = {"now": db.now(), "port": 6516, "held": {}, "readers": [], "knows": ["flare"]}  # fmt: skip
        said = EMPTY | {"lan": "192.0.2.5", "config": None, "feeds": known}
        site_exchange(identity, said)
        item = site_exchange(identity, said)["config"]["feeds"]["lists"]["flare"]
        known["held"] = {"flare": {"sha256": item["sha256"], "items": 9, "at": db.now()}}  # fmt: skip
        site_exchange(identity, said)

        g.evaluate("showOperation()")
        mine = view.locator("section.panel", has=g.locator("h2:text-is('Reported by your firewalls')"))  # fmt: skip
        now = view.locator("section.panel", has=g.locator("h2:text-is('Address database')"))  # fmt: skip
        sites = view.locator("section.panel", has=g.locator("h2:text-is('Your sites')"))
        for where in (mine, now):
            expect(where).to_contain_text(GUESSER)
            expect(where).to_contain_text("Port scan")
        expect(now).to_contain_text(f"› {SITE}")
        row = sites.locator("tr", has=g.locator(f"text={SITE}"))
        expect(row).to_contain_text("Reports")
        expect(row).to_contain_text("One step left")
        shot(g, "flare")

        row.locator("[data-steps]").click()
        guide = g.locator("#guide")
        guide.locator("[data-brand]").select_option("fortigate")
        expect(guide).to_contain_text('resource "https://192.0.2.5:6516/feeds/flare.txt"')  # fmt: skip
        expect(guide).to_contain_text("set refresh-rate 5")
        expect(guide).not_to_contain_text("stratum-ips")
        shot(guide, "flare-fortigate")
        guide.locator("[data-brand]").select_option("paloalto")
        expect(guide).to_contain_text("Every Five Minutes")
        guide.locator("[data-brand]").select_option("other")
        expect(guide).to_contain_text("Cisco ASA, Meraki MX")
        shot(guide, "flare-other")
        g.evaluate("document.getElementById('guide').close()")

        # A site without a Stratum Relay reads the list from this server.
        with db.engine.begin() as c:
            db.run(c, "INSERT INTO sites(tenant,name) VALUES('default','Branch')")
            assert "Branch" not in plugins.sites(c, "default", "flare")
        plug("default", "Branch")
        g.evaluate("showOperation()")
        branch = sites.locator("tr", has=g.locator("text=Branch"))
        expect(branch).to_contain_text("Not set up")
        branch.locator("[data-steps]").click()
        expect(guide).to_contain_text("at a secret address")
        shot(guide, "flare-direct")
        guide.locator("footer [type=submit], footer button.primary").first.click()
        expect(guide).to_contain_text("Copy the address now")
        guide.locator("[data-brand]").select_option("fortigate")
        cli = guide.locator("pre").first.inner_text()
        assert 'resource "https://stratum.example.net/stratum/flare/' in cli
        shot(guide, "flare-direct-steps")
        guide.locator("[data-brand]").select_option("other")
        expect(guide).not_to_contain_text("a certificate of its own")
        g.evaluate("document.getElementById('guide').close()")
        expect(branch).to_contain_text("One step left")
        link = cli.split("stratum.example.net")[1].split('"')[0]
        assert GUESSER in g.request.get(f"http://127.0.0.1:{port}{link}").text()
        g.evaluate("showOperation()")
        expect(branch).to_contain_text("Reads the list")
        branch.locator("[data-steps]").click()
        expect(guide).to_contain_text("A new one ends the old one")
        shot(guide, "flare-direct-again")
        g.once("dialog", lambda d: d.accept())
        guide.locator("[data-end]").click()
        expect(branch).to_contain_text("Not set up")
        assert g.request.get(f"http://127.0.0.1:{port}{link}").status == 404

        # A FortiGate there with an API key: Stratum makes the list and the rules.
        gate, run = Forti(), fortigate_setup.run
        monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
        monkeypatch.setattr(port_config, "enabled", lambda c: True)
        monkeypatch.setattr(fortigate_setup, "run", lambda *a: run(*a, httpx.MockTransport(gate)))  # fmt: skip
        body = {"name": "edge-fw", "address": "192.0.2.200", "site": "Branch", "platform": "fortigate", "username": ACCOUNT[0], "password": ACCOUNT[1]}  # fmt: skip
        added = client.post("/devices", json=body)
        assert added.is_success, added.text
        done = threading.Event()

        def worker():
            while not done.is_set():
                asyncio.run(connection_checks.once())
                done.wait(0.1)

        threading.Thread(target=worker, daemon=True).start()
        g.evaluate("showOperation()")
        g.wait_for_timeout(500)
        branch.locator("[data-steps]").click()
        expect(guide).to_contain_text("You see every change first")
        guide.locator("[type=submit]").click()
        expect(guide).to_contain_text("Nothing has been changed yet")
        assert not gate.sent
        shot(guide, "flare-fortigate-review")
        guide.locator("[type=submit]").click()
        expect(guide).to_contain_text("Done. The FortiGate blocks from about 5 minutes on")  # fmt: skip
        shot(guide, "flare-fortigate-done")
        g.evaluate("document.getElementById('guide').close()")
        gate.refused = {("DELETE", "cmdb/firewall/policy")}
        branch.locator("[data-steps]").click()
        guide.locator("[data-remove]").click()
        expect(guide).to_contain_text("Delete the policy stratum-flare-in")
        guide.locator("[type=submit]").click()
        expect(guide).to_contain_text("Read/Write on Firewall")
        guide.locator("summary").click()
        expect(guide).to_contain_text("set fwgrp read-write")
        shot(guide, "flare-fortigate-refused")
        guide.locator("[data-hand]").click()
        expect(guide).to_contain_text("at a secret address")
        g.evaluate("document.getElementById('guide').close()")

        # A Palo Alto, which also has to commit.
        palo = Palo()
        both = {"192.0.2.200": gate, "192.0.2.201": palo}
        monkeypatch.setattr(fortigate_setup, "run", lambda *a: run(*a, httpx.MockTransport(both[a[0]])))  # fmt: skip
        with db.engine.begin() as c:
            db.run(c, "INSERT INTO sites(tenant,name) VALUES('default','Lab')")
            assert "Lab" not in plugins.sites(c, "default", "flare")
        plug("default", "Lab")
        body |= {"name": "pa-edge", "address": "192.0.2.201", "site": "Lab", "platform": "panos", "password": PALO[1]}  # fmt: skip
        added = client.post("/devices", json=body)
        assert added.is_success, added.text
        g.evaluate("showOperation()")
        lab = sites.locator("tr", has=g.locator("text=Lab"))
        lab.locator("[data-steps]").click()
        expect(guide).to_contain_text("pa-edge (Palo Alto firewall)")
        guide.locator("[type=submit]").click()
        expect(guide).to_contain_text("Nobody else has changes waiting")
        assert not palo.sent
        shot(guide, "flare-paloalto-review")
        guide.locator("[type=submit]").click()
        expect(guide).to_contain_text("is committing the changes")
        shot(guide, "flare-paloalto-commit")
        expect(guide).to_contain_text("Done. The Palo Alto firewall blocks from about 5 minutes on", timeout=20000)  # fmt: skip
        assert len(palo.names()[1]) == 4
        g.evaluate("document.getElementById('guide').close()")
        palo.outcome = "FAIL"
        lab.locator("[data-steps]").click()
        guide.locator("[data-remove]").click()
        expect(guide).to_contain_text("Delete the rule stratum-flare-in")
        guide.locator("[type=submit]").click()
        expect(guide).to_contain_text("refused the commit", timeout=20000)
        assert palo.names() == palo.names("candidate")
        shot(guide, "flare-paloalto-failed")
        palo.edited = True
        g.evaluate("document.getElementById('guide').close()")
        lab.locator("[data-steps]").click()
        guide.locator("[data-remove]").click()
        expect(guide).to_contain_text("Commit or revert them there first")
        g.evaluate("document.getElementById('guide').close()")
        done.set()

        # A Meraki MX, whose rules Stratum writes itself.
        lab = meraki_lab.Dashboard()
        lab.rules[OFFICE] = [dict(r) for r in OWN]
        monkeypatch.setattr(meraki_networks, "TRANSPORT", lab.transport())
        monkeypatch.setattr(flare_meraki, "TRANSPORT", lab.transport())
        monkeypatch.setitem(poll.DRIVERS, "meraki", lambda: meraki.Dashboard(lab.transport()))  # fmt: skip
        with db.engine.begin() as c:
            db.run(c, "INSERT INTO sites(tenant,name) VALUES('default','Clinic')")
            assert "Clinic" not in plugins.sites(c, "default", "flare")
            db.run(c, "UPDATE devices SET due=:n", n=db.now() + 9999)
        plug("default", "Clinic")
        add_network(client, site="Clinic")
        side = threading.Thread(target=poll_now, args=(client,))
        side.start()
        side.join()
        g.evaluate("showOperation()")
        clinic = sites.locator("tr", has=g.locator("text=Clinic"))
        clinic.locator("[data-steps]").click()
        expect(guide).to_contain_text("(Meraki MX)")
        expect(guide).to_contain_text("outbound only")
        guide.locator("[type=submit]").click()
        expect(guide).to_contain_text("Your 2 own rules below stay as they are")
        expect(guide).to_contain_text("Not blocked. Cisco documents no rule")
        shot(guide, "flare-meraki-review")
        guide.locator("[type=submit]").click()
        expect(guide).to_contain_text("The API key in Stratum may only read")
        shot(guide, "flare-meraki-key")
        guide.locator("[name=password]").fill(WRITE_KEY)
        guide.locator("[type=submit]").click()
        expect(guide).to_contain_text("Nothing has been changed yet")
        guide.locator("[type=submit]").click()
        expect(guide).to_contain_text("Done. The MX blocks these addresses outbound")
        g.evaluate("document.getElementById('guide').close()")
        expect(clinic).to_contain_text("Outbound only")
        assert lab.rules[OFFICE][-2:] == OWN and len(lab.rules[OFFICE]) == 3
        shot(sites, "flare-sites")

        known["readers"] = [{"address": "192.0.2.1", "lists": {"flare": db.now()}, "count": 3, "at": db.now(), "code": 200}]  # fmt: skip
        site_exchange(identity, said)
        g.evaluate("showOperation()")
        expect(row).to_contain_text("Reads the list")

        # The other lists are a choice of their own beside it.
        g.evaluate(f"document.getElementById('site').value='{SITE}'; navigate('threatintel')")  # fmt: skip
        lists = g.locator("#firewall-feeds .flow-site", has=g.locator(f"b:text-is('{SITE}')"))  # fmt: skip
        expect(lists).to_contain_text("Turn on more lists")
        expect(lists).to_contain_text("Stratum Flare")

        b = page("bravo-admin")
        b.evaluate("navigate('flare')")
        theirs = b.locator("#operations-view")
        expect(theirs).to_contain_text(GUESSER)
        expect(theirs).to_contain_text("Nothing yet. Your firewalls still get")
        expect(theirs.locator("[data-off]")).to_have_count(0)
        assert SITE not in theirs.inner_text()
        shot(b, "flare-another-client")
        b.evaluate("navigate('threatintel')")
        found = b.locator("section.panel", has=b.locator("h2:text-is('Seen on your network')"))  # fmt: skip
        expect(found).to_contain_text(GUESSER)
        expect(found).to_contain_text("Stratum Flare")

        phone = page("admin", width=390, height=844)
        phone.evaluate("navigate('flare')")
        expect(phone.locator("h2:text-is('Address database')")).to_be_visible()
        assert phone.evaluate("document.documentElement.scrollWidth") <= 390
        shot(phone, "flare-phone")

        g.evaluate("navigate('flare')")
        with db.engine.begin() as c:
            db.run(c, "UPDATE flare_reports SET listed=listed-90000")
        for n in range(4):
            for day in range(n + 1):
                at = db.now() - 60 - day * 86400
                flow(SITE, GUESSER, f"192.0.2.{30 + n}", 443, "block", at=at)
                flow(SITE, f"192.0.2.{30 + n}", ATTACKER, 443, "block", at=at)
        flow(SITE, SCANNER, "192.0.2.30", 25, at=db.now() - 60)
        flare.make()
        g.evaluate("showOperation()")
        hits = view.locator("section.panel", has=g.locator("h2:text-is('Hits on the list')"))  # fmt: skip
        expect(hits).to_contain_text("of the 9 addresses on the list now had a hit")
        expect(hits).to_contain_text("4 devices inside tried to reach it")
        expect(hits).to_contain_text("2 connections got through")
        hits.locator("summary").click()
        shot(hits, "flare-hits")
        hits.locator("[data-days='1']").click()
        expect(hits.locator("[data-days='1']")).to_have_attribute(
            "aria-pressed", "true"
        )
        expect(hits.locator("details")).to_have_count(0)
        shot(g, "flare-page")
        hits.locator(f"[data-address='{ATTACKER}']").click()
        expect(guide).to_contain_text("On the list: Attack on a firewall")
        expect(guide).to_contain_text("What it tried")
        expect(guide).to_contain_text("192.0.2.33")
        shot(guide, "flare-address")
        g.evaluate("document.getElementById('guide').close()")
        now.locator("[data-address='185.220.101.9']").click()
        expect(guide).to_contain_text("Remote Desktop")
        shot(guide, "flare-tried")
        g.evaluate("document.getElementById('guide').close()")
        hits.locator(f"[data-address='{ATTACKER}']").click()
        expect(guide).to_contain_text("What it tried")
        guide.locator("[data-off]").click()
        guide.locator("[name=note]").fill("Our web shop's payment provider")
        shot(guide, "flare-false")
        guide.locator("[type=submit], footer button.primary").first.click()
        expect(guide).to_contain_text("off the list and stays off")
        g.evaluate("document.getElementById('guide').close()")
        expect(now).not_to_contain_text(ATTACKER)
        # The database: search, levels, and from which one the firewalls block.
        now.locator("[data-search] input").fill("185.220.101.2")
        now.locator("[data-search] button").click()
        expect(now).not_to_contain_text(GUESSER)
        now.locator("[data-search] input").fill("")
        now.locator("[data-search] button").click()
        expect(now).to_contain_text(GUESSER)
        now.locator("[data-level=high]").click()
        expect(now).to_contain_text("No address matches")
        now.locator("[data-level='']").click()
        expect(now).to_contain_text(GUESSER)
        # The settings of one site.
        g.evaluate("window.scrollTo(0, 0)")
        view.locator("[data-settings]").first.click()
        expect(guide).to_contain_text("These settings are for")
        shot(guide, "flare-settings")
        guide.locator("[name=level]").select_option("medium")
        guide.locator("[name=days]").select_option("14")
        guide.locator("footer button.primary, footer [type=submit]").first.click()
        expect(view).to_contain_text("off after 14 days not seen")
        expect(now).to_contain_text("Blocked at 3 of 4 sites")  # and the others as before
        shot(now, "flare-database")
        view.locator("[data-settings]").first.click()
        guide.locator("[name=level]").select_option("low")
        guide.locator("footer button.primary, footer [type=submit]").first.click()
        expect(now).not_to_contain_text("Blocked at 3 of 4 sites")
        # A site that got Flare with "every site", before each was chosen by itself.
        with db.engine.begin() as c:
            db.run(c, "UPDATE flare_sites SET unchosen=1 WHERE site=:s", s=SITE)
        g.evaluate("showOperation()")
        expect(view).to_contain_text("Is Flare meant to be on here?")
        shot(g, "flare-unchosen")
        view.locator("[data-keep]").first.click()
        expect(view).not_to_contain_text("Is Flare meant to be on here?")
        # A trial at one site, and a rule that somebody turned off.
        client.post("/flare/site", json={"site": SITE, "trial": 3})
        with db.engine.begin() as c:
            db.run(
                c,
                """INSERT INTO flare_guard(tenant,site,thing,device,name,first,last,reads,since,missing,why)
                SELECT tenant,site,id || :w,id,name,:n,:n,1,:n,:n,'off' FROM devices WHERE name='edge-fw'""",
                n=db.now() - 1800,
                w=":inbound",
            )
        g.evaluate("showOperation()")
        gone = view.locator("section.panel", has=g.locator("h2:text-is('No longer protected')"))  # fmt: skip
        expect(gone).to_contain_text("edge-fw no longer blocks Stratum Flare's addresses inbound")  # fmt: skip
        trial = view.locator(".flare-trial")
        expect(trial).to_contain_text("Nothing is blocked here until")
        expect(trial).to_contain_text("that Flare would have blocked")
        shot(g, "flare-trial")
        gone.locator("[data-intended]").click()
        expect(gone).to_have_count(0)
        trial.locator("[data-begin]").click()
        expect(trial).to_have_count(0)
        off = view.locator("section.panel", has=g.locator("h2:text-is('Taken off as false positives')"))  # fmt: skip
        expect(off).to_contain_text("payment provider")
        shot(off, "flare-removed")
        phone.evaluate("showOperation()")
        phone.wait_for_timeout(500)
        assert phone.evaluate("document.documentElement.scrollWidth") <= 390
        shot(phone, "flare-hits-phone")
        off.locator("[data-undo]").click()
        expect(off).to_have_count(0)
        flare.make()
        hits.locator("[name=address]").fill("not an address")
        hits.locator("[data-find] button").click()
        expect(guide).to_contain_text("Enter one public internet address")
        g.evaluate("document.getElementById('guide').close()")
        g.evaluate("showOperation()")
        expect(now).to_contain_text(ATTACKER)
        # The monthly report, beside the weekly ones.
        g.evaluate("navigate('reports')")
        expect(view.locator("[name=flare]")).to_be_visible()
        view.locator("[data-make-flare]").click()
        expect(view).to_contain_text("The report is being made")
        while reports.work():
            pass
        expect(view.locator("[data-pdf]")).to_be_visible(timeout=15000)
        expect(view).to_contain_text("Caught first at other clients")
        shot(g, "flare-reports")
        assert errors == []
        browser.close()
    server.should_exit = True
