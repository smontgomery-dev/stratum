"""Unusual behavior on Security › Suspicious clients in Chromium, against a real server.
Two weeks of an office are in the database. What happens now comes in as FortiGate lines,
the way a Stratum Relay sends them.

    python -m pytest -q tests/behavior_app.py

CHROMIUM names another browser binary, SHOTS a folder for screenshots.
"""

import os
import random
import socket
import threading
import time

import uvicorn
from playwright.sync_api import expect, sync_playwright

import api
import behavior
import db
from talkers import run_many
from test_connectors import SITE
from test_decrypted import site  # noqa: F401
from test_firewall_logs import FORTI
from test_intrusion_logs import firewall  # noqa: F401

SHOTS = os.getenv("SHOTS")
HOUR, DAY, MB = 3600, 86400, 10**6
CAMERA, PC = "10.20.5.20", "10.20.1.50"
SESSION = FORTI + (
    'logid="0000000013" type="traffic" subtype="forward" srcip={} srcport=5{} dstip={} '
    'dstport={} proto=6 action="{}" policyid=1 sentbyte={} rcvdbyte=2000'
)
expect.set_options(timeout=8000)


def office(t):
    """A camera that sends little all day, and two computers in the hours of an office."""
    r, rows = random.Random(4), {}
    with db.engine.begin() as c:
        for ip, mac, name, kind in (
            (CAMERA, "00:1b:21:aa:bb:01", "lobby-camera", "iot"),
            (PC, "00:1b:21:aa:bb:02", "frontdesk-pc", "computer"),
            ("10.20.1.51", "00:1b:21:aa:bb:03", "office-pc", "computer"),
        ):
            db.run(
                c,
                """INSERT INTO client_identities(tenant,site,mac,ip,hostname,category,source,first_seen,last_seen)
                VALUES('default',:s,:m,:i,:h,:k,'x',0,:t)""",
                s=SITE, m=mac, i=ip, h=name, k=kind, t=t,
            )  # fmt: skip
        fw = db.run(c, "SELECT id FROM firewalls WHERE site=:s", s=SITE).scalar()
        for h in range(14 * 24, 2, -1):
            at = t - h * HOUR
            at -= at % 600
            some = [(CAMERA, "1.1.1.1", 443, int(9 * MB * r.lognormvariate(0, 0.4)))]  # fmt: skip
            if 13 <= at // HOUR % 24 <= 22:
                for ip in (PC, "10.20.1.51"):
                    some.append((ip, "8.8.8.8", 443, int(20 * MB * r.lognormvariate(0, 0.7))))  # fmt: skip
                    some.append((ip, "10.20.9.1", 445, MB))
            for ip, to, port, sent in some:
                rows[at, ip, to] = {"f": fw, "s": SITE, "b": at, "a": ip, "z": to, "p": port, "n": sent + MB, "u": sent}  # fmt: skip
        run_many(
            c,
            """INSERT INTO firewall_flows(tenant,site,firewall,bucket,src,dst,dport,proto,action,hits,bytes,sent)
            VALUES('default',:s,:f,:b,:a,:z,:p,'tcp','allow',1,:n,:u)""",
            list(rows.values()),
        )


def test_page(firewall):  # noqa: F811
    _, _, _, send = firewall
    t = db.now()
    office(t)
    behavior.work(t)
    send(
        SESSION.format(CAMERA, 1000, "9.9.9.9", 443, "close", 4200 * MB),
        *[
            SESSION.format(
                PC, 2000 + n, f"10.20.1.{n}", 445, "close" if n < 70 else "deny", 0
            )
            for n in range(60, 160)
        ],
    )
    behavior.work(t + behavior.EVERY)
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(api.app, port=port, log_level="error"))
    threading.Thread(target=server.run, daemon=True).start()
    while not server.started:
        time.sleep(0.05)
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=os.getenv("CHROMIUM") or None)
        g = browser.new_page(viewport={"width": 1376, "height": 1000})
        errors = []
        g.on("pageerror", lambda e: errors.append(str(e)))

        def shot(name, **more):
            if SHOTS:
                g.wait_for_timeout(400)
                g.screenshot(path=f"{SHOTS}/{name}.png", **more)

        g.set_default_timeout(6000)
        g.goto(f"http://127.0.0.1:{port}")
        g.fill("#username", "admin")
        g.fill("#password", "only-for-testing")
        g.click("#enter")
        expect(g.locator("#shell")).to_be_visible()
        if g.locator("#release-notes").is_visible():
            g.evaluate("document.getElementById('release-notes').close()")
        g.evaluate(f"document.getElementById('site').value='{SITE}'; document.getElementById('site').dispatchEvent(new Event('change'))")  # fmt: skip
        g.evaluate("navigate('suspicious')")

        # Both are on the page, by name.
        upload = g.locator("details.suspect").filter(has_text="lobby-camera").first
        expect(upload).to_contain_text("Unusual upload to the internet")
        shot("1-findings")
        upload.locator("summary").first.click()
        expect(upload).to_contain_text("4.2 GB sent to the internet in one hour")
        expect(upload).to_contain_text("9.9.9.9")
        bars = upload.locator(".behavior-chart")
        expect(bars).to_be_visible()
        assert bars.locator("path.odd").get_attribute("d").count("M") == 1
        bars.focus()
        g.keyboard.press("ArrowLeft")
        expect(bars.locator(".net-tip")).to_contain_text("4.2 GB")
        shot("2-upload")
        many = g.locator("details").filter(has_text="frontdesk-pc").first
        many.locator("summary").first.click()
        expect(many).to_contain_text("100 addresses inside the network")
        many.scroll_into_view_if_needed()
        shot("3-many")

        # The panel, and turning it off.
        panel = g.locator(".suspect-behavior")
        expect(panel).to_contain_text("Watching")
        panel.scroll_into_view_if_needed()
        shot("4-panel")
        panel.locator("select").select_option("off")
        expect(g.locator(".suspect-behavior .badge")).to_have_text("Off")
        assert g.locator("details").filter(has_text="Unusual upload").count() == 0
        g.locator(".suspect-behavior select").select_option("high")
        expect(g.locator(".suspect-behavior .badge")).to_have_text("Watching")

        for theme in ("stratum", "daylight"):
            g.evaluate(f"document.documentElement.dataset.theme='{theme}'")
            g.set_viewport_size({"width": 390, "height": 844})
            box = g.locator("details").filter(has_text="Unusual upload").first
            if box.get_attribute("open") is None:
                box.locator("summary").first.click()
            expect(box.locator(".behavior-chart")).to_be_visible()
            box.scroll_into_view_if_needed()
            assert g.evaluate("document.documentElement.scrollWidth<=innerWidth")
            g.evaluate("document.activeElement.blur()")
            shot(f"5-phone-{theme}")
        assert not errors, errors
        browser.close()
    server.should_exit = True
