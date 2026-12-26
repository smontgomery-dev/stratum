"""Staying signed in and passkeys (signin.js), clicked through in Chromium: the console
and the phone app against a real server, with the browser's own simulated fingerprint
reader.

    python -m pytest -q tests/signin_app.py

CHROMIUM and SHOTS as in phone_app.py.
"""

import pytest
from phone_app import Phone, off, url  # noqa: F401
from playwright.sync_api import expect, sync_playwright

import db

PASSWORD = "only-for-testing"


@pytest.fixture
def app(url):  # noqa: F811
    with sync_playwright() as p:
        x = Phone(p, url, "iPhone 15")
        cdp = x.ctx.new_cdp_session(x.page)
        cdp.send("WebAuthn.enable")
        cdp.send(
            "WebAuthn.addVirtualAuthenticator",
            {
                "options": {
                    "protocol": "ctap2",
                    "transport": "internal",
                    "hasResidentKey": True,
                    "hasUserVerification": True,
                    "isUserVerified": True,
                    "automaticPresenceSimulation": True,
                }
            },
        )
        # A refused change is an answer here, not a fault.
        yield x
        assert [e for e in x.errors if "403" not in e] == []
        x.b.close()


def away(seconds):
    with db.engine.begin() as c:
        db.run(c, "UPDATE sessions SET seen=seen-:s", s=seconds)


def test_phone_app_with_a_passkey(app):
    g = app.page
    g.goto(app.url + "/app")
    # From the phone app the choice starts with yes.
    expect(g.locator("#keep")).to_be_checked()
    expect(g.locator("#passkey-login")).to_be_hidden()
    app.shot("1-sign-in")
    app.sign_in()
    expect(g.locator("#ask-passkey")).to_contain_text("Sign in without a password")
    app.shot("2-offer")
    g.click("#ask-passkey [data-do=passkey]")
    expect(g.locator("#ask-passkey")).to_be_empty()
    g.click("nav a[data-tab=settings]")
    expect(g.locator("#view")).to_contain_text("This device · until")
    g.locator("text=Where you are signed in").scroll_into_view_if_needed()
    app.shot("3-settings")
    assert g.evaluate("document.documentElement.scrollWidth<=innerWidth")

    # Two days later it opens without a sign-in.
    off(away, 2 * 86400)
    g.goto(app.url + "/app")
    expect(g.locator("#title")).to_have_text("Alerts")
    # The first change asks for the passkey, then goes through by itself.
    g.evaluate("void (window.sent = api('account/profile', {display_name:'Sam'}))")
    expect(g.locator(".confirm-person")).to_contain_text("Is that you?")
    app.shot("4-is-that-you")
    g.click(".confirm-person [data-way=passkey]")
    expect(g.locator(".confirm-person")).to_have_count(0)
    assert g.evaluate("window.sent")["display_name"] == "Sam"
    # Not confirmed: nothing is changed.
    off(away, 7200)
    g.evaluate("void (window.sent = api('account/profile', {display_name:'No'}).catch(e => e.message))")  # fmt: skip
    g.click(".confirm-person [data-way=cancel]")
    assert "Nothing was changed" in g.evaluate("window.sent")

    # Signed out: the passkey signs in and leads back to the app.
    g.click("nav a[data-tab=settings]")
    g.click("[data-do=signout]")
    expect(g.locator("#passkey-login")).to_be_visible()
    app.shot("5-sign-in-with-passkey")
    g.click("#passkey-login")
    expect(g.locator("nav a[data-tab=alerts]")).to_be_visible()
    expect(g.locator("#title")).to_have_text("Alerts")


def test_console_account_and_settings(app):
    g = app.page
    g.set_viewport_size({"width": 1376, "height": 1000})
    g.goto(app.url)
    expect(g.locator("#keep-row")).to_contain_text("for 14 days")
    expect(g.locator("#keep")).not_to_be_checked()
    g.check("#keep")
    app.shot("6-console-sign-in")
    g.fill("#username", "admin")
    g.fill("#password", PASSWORD)
    g.click("#enter")
    expect(g.locator("#shell")).to_be_visible()
    expect(g.locator("#release-notes")).to_be_visible()
    g.evaluate("document.getElementById('release-notes').close()")
    off(away, 7200)
    g.evaluate("navigate('account')")
    g.click("#passkey-add")
    expect(g.locator(".confirm-person")).to_be_visible()
    app.shot("7-console-confirm")
    g.fill(".confirm-person input", "wrong-password-here")
    g.click(".confirm-person form button")
    expect(g.locator(".confirm-person .error")).to_contain_text("not correct")
    g.fill(".confirm-person input", PASSWORD)
    g.click(".confirm-person form button")
    expect(g.locator(".account-note")).to_contain_text("Passkey added")
    expect(g.locator("[data-passkey]")).to_have_count(1)
    app.shot("8-account")
    g.evaluate("settingsTab='authentication'; navigate('settings')")
    g.select_option("#auth-stay select", "7")
    expect(g.locator(".auth-note")).to_contain_text("Saved")
    g.locator("#auth-stay").scroll_into_view_if_needed()
    app.shot("9-setting")
    g.evaluate("navigate('account')")
    g.click("[data-passkey]")
    expect(g.locator(".account-note")).to_contain_text("Passkey removed")
