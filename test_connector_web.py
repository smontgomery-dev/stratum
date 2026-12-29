"""The page a Stratum Relay serves to its own site on TCP 447, and its sign-in."""

import asyncio
import functools
import hashlib
import json
import re
import ssl
import time
from contextlib import asynccontextmanager

import pytest

import connector_web
import db
import feed_serve
from conftest import site_exchange
from test_app import login
from test_connectors import EMPTY, SITE
from test_delegation import grant
from test_receiver_ports import paired

UID = "0123456789abcdef0123456789abcdef"


def sync(test):
    """Runs a test that waits, with the fixtures it names."""

    @functools.wraps(test)
    def run(*args, **kwargs):
        asyncio.run(test(*args, **kwargs))

    return run


SEED = b"s" * 32


# ------------------------------------------------------------------------ the passwords


def test_a_password_can_be_read_out_and_changes_every_12_hours():
    first = connector_web.password(SEED, 0, 100)
    assert re.fullmatch(r"([A-HJ-NP-Z2-9]{5}-){3}[A-HJ-NP-Z2-9]{5}", first)
    assert connector_web.password(SEED, 0, 100) == first
    others = {
        connector_web.password(SEED, 0, 101),
        connector_web.password(SEED, 1, 100),
        connector_web.password(b"t" * 32, 0, 100),
    }
    assert len(others) == 3 and first not in others
    assert feed_serve.page_window(43200 * 7 - 1) == 6
    assert feed_serve.page_window(43200 * 7) == 7
    # Typed in small letters, with spaces or without dashes, it is the same password.
    assert feed_serve.page_fingerprint(UID, 100, first) == feed_serve.page_fingerprint(
        UID, 100, " " + first.lower().replace("-", " ")
    )
    # And it only fits the relay and the window it was made for.
    assert feed_serve.page_fingerprint(UID, 100, first) != feed_serve.page_fingerprint(
        UID, 101, first
    )
    assert feed_serve.page_fingerprint(UID, 100, first) != feed_serve.page_fingerprint(
        "f" * 32, 100, first
    )


def test_the_relay_takes_only_settings_it_understands():
    good = {"on": True, "id": UID, "name": "Relay", "site": "West", "serial": "", "url": "https://stratum.example.net", "org": "main", "keys": {"5": "a" * 64}}  # fmt: skip
    assert feed_serve.page_settings(None) is None
    assert feed_serve.page_settings({"on": False}) is None
    kept = feed_serve.page_settings(good)
    assert kept["keys"] == {5: "a" * 64} and kept["url"] == "https://stratum.example.net"  # fmt: skip
    for wrong in (
        {"url": "http://stratum.example.net"},  # a sign-in is never sent over HTTP
        {"url": "https://stratum.example.net/?next=https://elsewhere.example"},
        {"url": "javascript:alert(1)"},
        {"id": "../../etc"},
        {"keys": {"5": "password"}},
        {"keys": {str(n): "a" * 64 for n in range(200)}},
        {"org": "a&relay=b"},
    ):
        with pytest.raises(ValueError):
            feed_serve.page_settings(good | wrong)
    with pytest.raises(ValueError):
        feed_serve.page_settings("on")


# -------------------------------------------------------------------------- at the site


class Host(feed_serve.Quiet):
    def __init__(self):
        self.up, self.asked = True, []

    def linked(self):
        return self.up

    def lan(self):
        return "127.0.0.1"

    def about(self):
        return {"state": "connected"}

    async def test(self):
        return [{"name": "Stratum", "ok": True, "text": "Reached."}]

    def restart(self, what):
        if what == "computer":
            raise ValueError("Only a relay from Stratum's own image can do that.")
        self.asked.append(what)
        return "The relay software restarts."

    def log(self):
        return [{"t": 1, "l": "info", "m": "Started."}]


class Browser:
    """Keeps cookies like a browser does, and talks to the page over its TLS."""

    def __init__(self, page):
        self.page, self.cookies = page, {}

    async def ask(self, method, path, data=None, *, host=None, headers=None, raw=None):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
        reader, writer = await asyncio.open_connection(
            "127.0.0.1", self.page.listening, ssl=context
        )
        shown = writer.get_extra_info("ssl_object").getpeercert(binary_form=True)
        assert hashlib.sha256(shown).hexdigest() == self.page.print_
        body = raw if raw is not None else json.dumps(data).encode() if data is not None else b""  # fmt: skip
        lines = [
            f"{method} {path} HTTP/1.1",
            f"Host: {host or '127.0.0.1:' + str(self.page.listening)}",
            f"Content-Length: {len(body)}",
        ]
        if method == "POST" and headers is None:
            headers = {"X-Stratum-Relay": "1"}
        lines += [f"{k}: {v}" for k, v in (headers or {}).items()]
        if self.cookies:
            lines.append("Cookie: " + "; ".join(f"{k}={v}" for k, v in self.cookies.items()))  # fmt: skip
        writer.write("\r\n".join(lines).encode() + b"\r\n\r\n" + body)
        answer = await reader.read()
        writer.close()
        head, _, text = answer.partition(b"\r\n\r\n")
        first, *rest = head.decode().split("\r\n")
        self.headers = [line.partition(": ") for line in rest]
        for key, _, value in self.headers:
            if key == "Set-Cookie":
                name, _, kept = value.split(";")[0].partition("=")
                assert "Secure" in value and "HttpOnly" in value and "Path=/" in value
                self.cookies[name] = kept
                if not kept:
                    del self.cookies[name]
        self.text = text.decode()
        return int(first.split()[1])

    def json(self):
        return json.loads(self.text)


def settings(clock, generation=0, **more):
    window = feed_serve.page_window(clock[0])
    keys = {
        str(w): feed_serve.page_fingerprint(
            UID, w, connector_web.password(SEED, generation, w)
        )
        for w in range(window - 1, window + 61)
    }
    return feed_serve.page_settings(
        {
            "on": True,
            "id": UID,
            "name": "Relay West",
            "site": "West",
            "serial": "SR-1",
            "url": "https://stratum.example.net",
            "org": "main",
            "keys": keys,
        }
        | more
    )


def now_password(clock, generation=0):
    return connector_web.password(SEED, generation, feed_serve.page_window(clock[0]))


@asynccontextmanager
async def serving(tmp_path, monkeypatch, at=43200 * 40000 + 7200):
    async def soon(_):
        pass

    clock, host = [at], Host()
    page = feed_serve.Page(clock=lambda: clock[0], port=0)
    monkeypatch.setattr(feed_serve.asyncio, "sleep", soon)
    page.configure(settings(clock))
    await page.start(tmp_path, host)
    assert page.trouble is None and page.listening
    page.public = page.listening
    try:
        yield page, clock, host
    finally:
        page.close()


async def signed_in(page, clock):
    browser = Browser(page)
    assert await browser.ask("POST", "/api/sign-in", {"user": "relay", "password": now_password(clock)}) == 200  # fmt: skip
    return browser


@sync
async def test_the_page_shows_nothing_before_a_sign_in(tmp_path, monkeypatch):
    async with serving(tmp_path, monkeypatch) as (page, _clock, _):
        browser = Browser(page)
        assert await browser.ask("GET", "/") == 200
        sent = {k: v for k, _, v in browser.headers}
        assert "default-src 'none'" in sent["Content-Security-Policy"]
        assert "frame-ancestors 'none'" in sent["Content-Security-Policy"]
        assert sent["X-Frame-Options"] == "DENY" and sent["Cache-Control"] == "no-store"
        assert "<script src=" in browser.text and "onclick" not in browser.text
        for path in ("/page.js", "/page.css"):
            assert await browser.ask("GET", path) == 200
        assert await browser.ask("GET", "/api/state") == 200
        assert browser.json() == {"signed": False, "name": "Relay West", "site": "West", "linked": True, "stratum": True, "own": True, "locked": 0}  # fmt: skip
        assert await browser.ask("GET", "/api/log") == 401
        for path in ("/api/test", "/api/settings", "/api/restart"):
            assert await browser.ask("POST", path, {"what": "software"}) == 401
        assert await browser.ask("GET", "/../etc/passwd") == 404
        assert await browser.ask("PUT", "/") == 405
        assert not page.sessions and not list(page.events)


@sync
async def test_the_relays_own_sign_in(tmp_path, monkeypatch):
    async with serving(tmp_path, monkeypatch) as (page, clock, host):
        password = now_password(clock)
        browser = Browser(page)
        assert await browser.ask("POST", "/api/sign-in", {"user": "relay", "password": "AAAAA-AAAAA-AAAAA-AAAAA"}) == 403  # fmt: skip
        assert await browser.ask("POST", "/api/sign-in", {"user": "admin", "password": password}) == 403  # fmt: skip
        assert await browser.ask("POST", "/api/sign-in", {"user": "relay", "password": ["x"]}) == 403  # fmt: skip
        assert not browser.cookies
        assert await browser.ask("POST", "/api/sign-in", {"user": "Relay", "password": password.lower()}) == 200  # fmt: skip
        assert list(browser.cookies) == ["__Host-stratum-relay"]
        [(_, _, cookie)] = [h for h in browser.headers if h[0] == "Set-Cookie"]
        assert "SameSite=Strict" in cookie
        # The relay keeps a fingerprint of the session, not what the browser holds.
        assert browser.cookies["__Host-stratum-relay"] not in page.sessions
        assert await browser.ask("GET", "/api/state") == 200
        shown = browser.json()
        assert shown["signed"] and shown["how"] == "own" and shown["serial"] == "SR-1"
        assert shown["print"] == page.print_
        assert password not in browser.text
        assert await browser.ask("GET", "/api/log") == 200
        assert await browser.ask("POST", "/api/test", {}) == 200
        assert browser.json()["steps"][0]["ok"]
        assert await browser.ask("POST", "/api/restart", {"what": "software"}) == 200
        assert host.asked == ["software"]
        assert await browser.ask("POST", "/api/restart", {"what": "computer"}) == 409
        assert await browser.ask("POST", "/api/restart", {"what": "everything"}) == 422
        assert await browser.ask("POST", "/api/sign-out", {}) == 200
        assert not browser.cookies and not page.sessions
        assert await browser.ask("GET", "/api/log") == 401
        kinds = [e["kind"] for e in page.events]
        assert kinds == ["wrong", "wrong", "wrong", "signed-in", "restart-software", "signed-out"]  # fmt: skip
        # Nothing the relay holds or says is the password.
        held = json.dumps([page.wanted, list(page.events), page.message()], default=str)
        assert password not in held and password.replace("-", "") not in held


@sync
async def test_a_password_ends_after_12_hours_with_half_an_hour_to_spare(tmp_path, monkeypatch):  # fmt: skip
    start = 43200 * 40000
    async with serving(tmp_path, monkeypatch, at=start + 600) as (page, clock, _):
        old = connector_web.password(SEED, 0, 40000 - 1)
        now = connector_web.password(SEED, 0, 40000)
        coming = connector_web.password(SEED, 0, 40001)
        assert page.own("relay", old) and page.own("relay", now)
        assert not page.own("relay", coming)
        clock[0] = start + 1801
        assert not page.own("relay", old) and page.own("relay", now)
        clock[0] = start + 43200 - 1799
        assert page.own("relay", coming)
        clock[0] = start + 43200 + 1801
        assert not page.own("relay", now) and page.own("relay", coming)
        # Without Stratum it goes on for 30 days with what it has, then no longer.
        clock[0] = start + 29 * 86400
        late = connector_web.password(SEED, 0, feed_serve.page_window(clock[0]))
        assert page.own("relay", late)
        clock[0] = start + 32 * 86400
        late = connector_web.password(SEED, 0, feed_serve.page_window(clock[0]))
        assert not page.own("relay", late)


@sync
async def test_wrong_passwords_lock_an_address_out(tmp_path, monkeypatch):
    async with serving(tmp_path, monkeypatch) as (page, clock, _):
        browser, password = Browser(page), now_password(clock)
        for _ in range(5):
            assert await browser.ask("POST", "/api/sign-in", {"user": "relay", "password": "wrong"}) == 403  # fmt: skip
        # Now also the right password has to wait.
        assert await browser.ask("POST", "/api/sign-in", {"user": "relay", "password": password}) == 429  # fmt: skip
        assert await browser.ask("GET", "/api/state") == 200
        assert browser.json()["locked"] > 0
        assert [e["kind"] for e in page.events][-1] == "locked"
        clock[0] += 601
        assert await browser.ask("POST", "/api/sign-in", {"user": "relay", "password": password}) == 200  # fmt: skip


@sync
async def test_another_site_cannot_use_a_session(tmp_path, monkeypatch):
    async with serving(tmp_path, monkeypatch) as (page, clock, host):
        browser = await signed_in(page, clock)
        body = {"what": "software"}
        # A form on another site cannot set the header, and a script there says where
        # it is from.
        assert await browser.ask("POST", "/api/restart", body, headers={}) == 403
        assert await browser.ask("POST", "/api/restart", body, headers={"X-Stratum-Relay": "1", "Origin": "https://elsewhere.example"}) == 403  # fmt: skip
        assert await browser.ask("POST", "/api/restart", body, headers={"X-Stratum-Relay": "1", "Origin": f"https://127.0.0.1:{page.listening}"}) == 200  # fmt: skip
        # A name that was pointed at the relay from outside gets no page.
        assert await browser.ask("GET", "/api/state", host="relay.elsewhere.example") == 421  # fmt: skip
        assert await browser.ask("GET", "/", host="relay.elsewhere.example:447") == 421
        assert await browser.ask("POST", "/api/restart", raw=b"[1]") == 400
        assert await browser.ask("POST", "/api/restart", raw=b"x" * 20000) == 413
        assert host.asked == ["software"]
        # The session belongs to the address it was made for.
        [session] = page.sessions.values()
        session["address"] = "192.168.1.77"
        assert await browser.ask("GET", "/api/log") == 401


@sync
async def test_only_addresses_inside_a_site_get_an_answer(tmp_path, monkeypatch):
    assert feed_serve._private("192.168.1.9") and feed_serve._private("10.2.3.4")
    assert feed_serve._private("::ffff:172.16.0.1") and feed_serve._private("127.0.0.1")
    for outside in ("8.8.8.8", "2001:4860:4860::8888", "::ffff:8.8.8.8", "", "x"):
        assert not feed_serve._private(outside)
    async with serving(tmp_path, monkeypatch) as (page, clock, _):
        monkeypatch.setattr(feed_serve, "_private", lambda address: False)
        browser = Browser(page)
        assert await browser.ask("GET", "/") == 403
        assert await browser.ask("POST", "/api/sign-in", {"user": "relay", "password": now_password(clock)}) == 403  # fmt: skip
        assert not page.sessions


@sync
async def test_sessions_end(tmp_path, monkeypatch):
    async with serving(tmp_path, monkeypatch) as (page, clock, _):
        browser = await signed_in(page, clock)
        clock[0] += 14 * 60
        assert await browser.ask("GET", "/api/log") == 200
        clock[0] += 16 * 60  # nothing for more than 15 minutes
        assert await browser.ask("GET", "/api/log") == 401
        browser = await signed_in(page, clock)
        for _ in range(25):  # in use all the time, and still over after 4 hours
            clock[0] += 10 * 60
            answer = await browser.ask("GET", "/api/log")
        assert answer == 401
        # New passwords for everybody end the sessions that used the old ones.
        browser = await signed_in(page, clock)
        page.configure(settings(clock, generation=1))
        assert await browser.ask("GET", "/api/log") == 401
        assert await browser.ask("POST", "/api/sign-in", {"user": "relay", "password": now_password(clock)}) == 403  # fmt: skip
        assert await browser.ask("POST", "/api/sign-in", {"user": "relay", "password": now_password(clock, 1)}) == 200  # fmt: skip
        # A list that only moved on by 12 hours ends nothing.
        clock[0] += 43200
        page.configure(settings(clock, generation=1))
        assert len(page.sessions) == 1
        # Turned off in Stratum: nobody is signed in and nothing listens.
        page.configure(None)
        await page.start(tmp_path)
        assert not page.sessions and page.server is None


@sync
async def test_settings_from_the_page(tmp_path, monkeypatch):
    monkeypatch.setenv("CONNECTOR_PROXY", "http://installed.example:3128")
    monkeypatch.delenv("CONNECTOR_LAN_ADDRESS", raising=False)
    monkeypatch.setattr(feed_serve, "_INSTALLED", {})
    async with serving(tmp_path, monkeypatch) as (page, clock, _):
        browser = await signed_in(page, clock)
        for wrong in (
            {"proxy": "http://user:secret@proxy.example:3128"},
            {"proxy": "file:///etc/passwd"},
            {"lan": "8.8.8.8"},
            {"lan": "127.0.0.1"},
            {"lan": "relay.example"},
        ):
            assert await browser.ask("POST", "/api/settings", wrong) == 422
        assert not (tmp_path / feed_serve.PAGE_SETTINGS).exists()
        chosen = {"proxy": "http://proxy.example.net:3128", "lan": "192.168.1.20"}
        assert await browser.ask("POST", "/api/settings", chosen) == 200
        assert feed_serve.local_read(tmp_path) == chosen
        assert await browser.ask("GET", "/api/state") == 200
        assert browser.json()["settings"] == chosen
        assert [e["kind"] for e in page.events][-1] == "settings"
    # They count from the next start on, and what the install said comes back after.
    feed_serve.local_start(tmp_path)
    import os

    assert os.environ["CONNECTOR_PROXY"] == "http://proxy.example.net:3128"
    assert os.environ["CONNECTOR_LAN_ADDRESS"] == "192.168.1.20"
    feed_serve.local_save(tmp_path, {"proxy": None, "lan": None})
    feed_serve.local_start(tmp_path)
    assert os.environ["CONNECTOR_PROXY"] == "http://installed.example:3128"
    assert "CONNECTOR_LAN_ADDRESS" not in os.environ


@sync
async def test_the_certificate_stays_and_names_the_relay(tmp_path, monkeypatch):
    from cryptography import x509

    async with serving(tmp_path, monkeypatch) as (page, _clock, _):
        first = page.print_
        folder = tmp_path / feed_serve.PAGE_TLS
        assert (folder / "key.pem").stat().st_mode & 0o077 == 0
        cert = x509.load_pem_x509_certificate((folder / "cert.pem").read_bytes())
        names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        assert "127.0.0.1" in [str(a) for a in names.value.get_values_for_type(x509.IPAddress)]  # fmt: skip
        page.stop()
        await page.start(tmp_path)
        assert page.print_ == first
        # Plain HTTP on the port gets no page.
        reader, writer = await asyncio.open_connection("127.0.0.1", page.listening)
        writer.write(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        assert b"Stratum" not in await reader.read()
        writer.close()
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
        context.maximum_version = ssl.TLSVersion.TLSv1_1
        with pytest.raises((ssl.SSLError, OSError)):
            await asyncio.open_connection("127.0.0.1", page.listening, ssl=context)


@sync
async def test_a_taken_port_is_said_and_tried_again(tmp_path, monkeypatch):
    async with serving(tmp_path, monkeypatch) as (page, clock, _):
        other = feed_serve.Page(clock=lambda: clock[0], port=page.listening)
        other.configure(settings(clock))
        await other.start(tmp_path / "other", Host())
        assert other.server is None and "could not be opened" in other.trouble
        said = other.message()
        assert said["listening"] is False and said["trouble"] == other.trouble
        page.stop()
        await other.start(tmp_path / "other")
        assert other.server is not None and other.trouble is None
        other.close()


# ------------------------------------- the network address of a relay from the image

CARDS = [
    {"name": "enp1s0", "cable": True, "mac": "52:54:00:00:00:01"},
    {"name": "enp2s0", "cable": False, "mac": "52:54:00:00:00:02"},
]
FIXED = {"mode": "fixed", "card": "enp1s0", "address": "192.168.1.20", "mask": "255.255.255.0", "router": "192.168.1.1", "dns": "192.168.1.1, 9.9.9.9"}  # fmt: skip


class Box(Host):
    """A relay from Stratum's image: the program behind its screen sets the network."""

    def __init__(self):
        super().__init__()
        self.said = {
            "able": True,
            "now": {
                "card": "enp1s0",
                "address": "192.168.1.57/24",
                "router": "192.168.1.1",
                "dns": ["192.168.1.1"],
                "fixed": False,
            },
            "cards": CARDS,
            "order": {},
        }
        self.requests = []

    def network(self):
        return self.said

    def network_ask(self, chosen):
        self.requests.append(chosen)
        return "ab" * 16


def test_a_network_address_is_checked_like_at_the_relays_screen():
    cards = ["enp1s0", "enp2s0"]
    assert feed_serve.network_check(FIXED, cards) == {"mode": "fixed", "card": "enp1s0", "address": "192.168.1.20/24", "mask": "", "router": "192.168.1.1", "dns": "192.168.1.1 9.9.9.9"}  # fmt: skip
    assert feed_serve.network_check(FIXED | {"address": "192.168.1.20/25", "mask": ""}, cards)["address"] == "192.168.1.20/25"  # fmt: skip
    assert feed_serve.network_check(FIXED | {"mask": "/23"}, cards)["address"] == "192.168.1.20/23"  # fmt: skip
    # Whatever else is typed with it, an automatic address is only that.
    assert feed_serve.network_check({"mode": "automatic", "address": "; reboot"}, cards) == {"mode": "automatic"}  # fmt: skip
    for wrong, words in (
        ({"address": "192.168.1.20; reboot"}, "Address: type four numbers"),
        ({"address": "192.168.1.255"}, "is not for a device"),
        ({"address": "127.0.0.1"}, "cannot be used here"),
        ({"address": "169.254.1.1"}, "cannot be used here"),
        ({"mask": "255.0.255.0"}, "Subnet mask"),
        ({"mask": "31"}, "Subnet mask"),
        ({"router": "192.168.2.1"}, "is not in the relay's network"),
        ({"router": "192.168.1.20"}, "the relay's own address"),
        ({"dns": ""}, "DNS server"),
        ({"dns": "1.1.1.1 8.8.8.8 9.9.9.9"}, "DNS server"),
        ({"dns": "dns.example"}, "DNS server"),
        ({"card": "docker0"}, "Choose a network socket"),
        ({"card": ["enp1s0"]}, "Choose a network socket"),
        ({"mode": "bridge"}, "Choose an automatic or a fixed address"),
    ):
        with pytest.raises(ValueError, match=re.escape(words)):
            feed_serve.network_check(FIXED | wrong, cards)
    with pytest.raises(ValueError):
        feed_serve.network_check("fixed", cards)


@sync
async def test_the_page_asks_the_box_for_a_network_address(tmp_path, monkeypatch):
    async with serving(tmp_path, monkeypatch) as (page, clock, _):
        box = page.host = Box()
        # Not without a sign-in, and not from another site.
        assert await Browser(page).ask("POST", "/api/network", FIXED) == 401
        browser = await signed_in(page, clock)
        assert await browser.ask("POST", "/api/network", FIXED, headers={}) == 403
        assert await browser.ask("GET", "/api/state") == 200
        assert browser.json()["network"] == box.said
        assert await browser.ask("POST", "/api/network", FIXED | {"router": "10.0.0.1"}) == 422  # fmt: skip
        assert "is not in the relay" in browser.text and not box.requests
        assert await browser.ask("POST", "/api/network", FIXED) == 200
        assert browser.json() == {"ok": True, "id": "ab" * 16, "address": "192.168.1.20/24"}  # fmt: skip
        assert box.requests == [feed_serve.network_check(FIXED, ["enp1s0", "enp2s0"])]
        assert [e["kind"] for e in page.events][-1] == "network"
        # One at a time: not while the box tries the settings, nor right after.
        assert await browser.ask("POST", "/api/network", {"mode": "automatic"}) == 409
        clock[0] += 91
        box.said["order"] = {"id": "ab" * 16, "state": "taken", "why": "", "at": 1}
        assert await browser.ask("POST", "/api/network", {"mode": "automatic"}) == 409
        box.said["order"]["state"] = "undone"
        assert await browser.ask("POST", "/api/network", {"mode": "automatic"}) == 200
        assert box.requests[-1] == {"mode": "automatic"}
        # A box that is still being set up, or whose screen program is silent.
        clock[0] += 91
        box.said["able"] = False
        assert await browser.ask("POST", "/api/network", FIXED) == 409
        # Ubuntu and Windows: the network is the computer's own.
        page.host = Host()
        assert await browser.ask("POST", "/api/network", FIXED) == 409
        assert "belongs to its computer" in browser.text
        assert await browser.ask("GET", "/api/state") == 200
        assert browser.json()["network"] is None
        assert len(box.requests) == 2


def test_the_relay_reads_and_asks_the_screen_program_through_files(tmp_path, monkeypatch):  # fmt: skip
    import connector

    updater, state = tmp_path / "updater", tmp_path / "state"
    updater.mkdir()
    state.mkdir()
    monkeypatch.setenv("OUTER_STATUS", str(updater / "status.json"))
    monkeypatch.setitem(connector.STATE, "path", state)
    host = connector.PageHost("hub.example", tmp_path, None, None)
    assert host.network() is None  # Ubuntu, Windows, and a box with an older install
    said = {"v": 1, "at": int(time.time()), "able": True, "cards": CARDS, "order": {"id": "cd" * 16, "at": 5, "state": "undone", "why": "The relay did not reach Stratum: Stratum Core does not answer (N5)."}, "now": {"card": "enp1s0", "address": "192.168.1.57/24", "router": "192.168.1.1", "dns": ["192.168.1.1"], "fixed": False}}  # fmt: skip
    place = updater / connector.NETWORK_SAID
    place.write_text(json.dumps(said))
    shown = host.network()
    assert shown == {k: said[k] for k in ("able", "now", "cards", "order")}
    # What it says is from another program: only what has the right shape is shown.
    place.write_text(json.dumps(said | {"at": int(time.time()) - 600}))
    assert host.network()["able"] is False  # nothing would hear a request
    odd = said | {"cards": [*CARDS, {"name": "<script>", "cable": True, "mac": ""}], "now": said["now"] | {"address": "x" * 500, "router": 7}}  # fmt: skip
    place.write_text(json.dumps(odd))
    shown = host.network()
    assert [c["name"] for c in shown["cards"]] == ["enp1s0", "enp2s0"]
    assert len(shown["now"]["address"]) == 18 and shown["now"]["router"] == ""
    for broken in ("", "[]", "{}", '{"now": 1, "able": true, "at": 1}', "x" * 9000):
        place.write_text(broken)
        assert host.network() is None
    # The request holds values only, in the shape box_screen.asked() takes.
    chosen = feed_serve.network_check(FIXED, ["enp1s0", "enp2s0"])
    number = host.network_ask(chosen)
    request = json.loads((state / connector.NETWORK_ASKED).read_text())
    assert request.pop("id") == number and re.fullmatch(r"[0-9a-f]{32}", number)
    assert abs(request.pop("at") - time.time()) < 5
    assert request == chosen
    assert all(isinstance(v, str) and len(v) <= 64 for v in request.values())
    assert len((state / connector.NETWORK_ASKED).read_bytes()) < 2000
    assert host.network_ask({"mode": "automatic"}) != number


def test_where_the_page_listens_in_each_install(monkeypatch):
    for name in ("CONNECTOR_KIND", "CONNECTOR_WEB_PORT", "CONNECTOR_WEB_PUBLISHED"):
        monkeypatch.delenv(name, raising=False)
    # Windows and a relay that runs without a container: 447 itself.
    assert feed_serve.page_published() == (True, 447, 447)
    monkeypatch.setenv("CONNECTOR_WEB_PORT", "9447")
    assert feed_serve.page_published() == (True, 447, 9447)
    monkeypatch.setenv("CONNECTOR_WEB_PORT", "many")
    assert feed_serve.page_published() == (True, 447, 447)
    # In a container the install has to publish it. One from before the page does not.
    monkeypatch.delenv("CONNECTOR_WEB_PORT")
    monkeypatch.setenv("CONNECTOR_KIND", "docker")
    assert feed_serve.page_published() == (False, 447, 8447)
    for unreachable in ("127.0.0.1:", "127.0.0.1:447", "0.0.0.0:", "x"):
        monkeypatch.setenv("CONNECTOR_WEB_PUBLISHED", unreachable)
        assert feed_serve.page_published()[0] is False
    for published in ("0.0.0.0:447", "192.168.1.20:447", ":447"):
        monkeypatch.setenv("CONNECTOR_WEB_PUBLISHED", published)
        assert feed_serve.page_published() == (True, 447, 8447)

    async def unpublished():
        page = feed_serve.Page()
        page.configure(settings([43200 * 40000]))
        monkeypatch.setenv("CONNECTOR_WEB_PUBLISHED", "127.0.0.1:")
        await page.start("/nonexistent", Host())
        assert page.server is None and "does not open TCP 447" in page.trouble
        assert page.message()["listening"] is False

    asyncio.run(unpublished())


# ------------------------------------------------- a sign-in with a Stratum account


async def start_at_stratum(page):
    browser = Browser(page)
    assert await browser.ask("POST", "/api/stratum", {}) == 200
    url = browser.json()["url"]
    found = re.fullmatch(r"https://stratum\.example\.net/#/relay-sign-in\?relay=([0-9a-f]{32})&request=([0-9a-f]{64})&org=main", url)  # fmt: skip
    assert found and found[1] == UID
    [(_, _, cookie)] = [h for h in browser.headers if h[0] == "Set-Cookie"]
    assert "SameSite=Lax" in cookie and "Max-Age=300" in cookie
    return browser, found[2]


def yes(page, request, code="c" * 43, user="sam"):
    page.apply({"have": 0, "grants": [{"request": request, "code": hashlib.sha256(code.encode()).hexdigest(), "user": user}]})  # fmt: skip
    return code


@sync
async def test_sign_in_with_a_stratum_account(tmp_path, monkeypatch):
    async with serving(tmp_path, monkeypatch) as (page, clock, _):
        browser, request = await start_at_stratum(page)
        # While it waits for the answer, the relay asks Stratum on every exchange.
        assert page.message() is not None and page.message() is not None
        code = yes(page, request)
        assert await browser.ask("GET", f"/signed-in?request={request}&code={code}") == 200  # fmt: skip
        assert 'http-equiv="refresh"' in browser.text and code not in browser.text
        assert set(browser.cookies) == {"__Host-stratum-relay"}
        assert await browser.ask("GET", "/api/state") == 200
        assert browser.json()["user"] == "sam" and browser.json()["how"] == "stratum"
        # The code counted once.
        again = Browser(page)
        again.cookies = dict(browser.cookies)
        assert await Browser(page).ask("GET", f"/signed-in?request={request}&code={code}") == 403  # fmt: skip
        assert len(page.sessions) == 1 and not page.asks and not page.grants
        event = next(e for e in page.events if e["kind"] == "signed-in")
        assert event["user"] == "sam" and event["how"] == "stratum"
        # Changing the relay's own passwords does not end a Stratum session.
        page.configure(settings(clock, generation=3))
        assert await browser.ask("GET", "/api/log") == 200


@sync
async def test_a_yes_only_counts_for_the_browser_that_asked(tmp_path, monkeypatch):
    monkeypatch.setattr(feed_serve, "GRANT_WAIT", 0)
    async with serving(tmp_path, monkeypatch) as (page, clock, host):
        # Somebody starts a sign-in and gets an administrator to say yes to it: the
        # code comes back in the administrator's browser, which did not ask.
        attacker, request = await start_at_stratum(page)
        code = yes(page, request)
        administrator = Browser(page)
        assert await administrator.ask("GET", f"/signed-in?request={request}&code={code}") == 403  # fmt: skip
        # And who asked never learns the code.
        assert await attacker.ask("GET", f"/signed-in?request={request}&code={'d' * 43}") == 403  # fmt: skip
        assert await attacker.ask("GET", f"/signed-in?request={request}&code={code}") == 403  # fmt: skip
        assert not page.sessions

        # A yes for a sign-in that was never started here is not kept.
        yes(page, "e" * 64)
        assert not page.grants
        # No answer from Stratum: no sign-in.
        browser, request = await start_at_stratum(page)
        assert await browser.ask("GET", f"/signed-in?request={request}&code={'c' * 43}") == 403  # fmt: skip
        # An answer that comes too late does not count either.
        browser, request = await start_at_stratum(page)
        clock[0] += 301
        code = yes(page, request)
        assert await browser.ask("GET", f"/signed-in?request={request}&code={code}") == 403  # fmt: skip
        # A yes counts for two minutes.
        browser, request = await start_at_stratum(page)
        code = yes(page, request)
        clock[0] += 121
        assert await browser.ask("GET", f"/signed-in?request={request}&code={code}") == 403  # fmt: skip
        assert not page.sessions

        # Stratum only ever sends a browser to the relay's own address: a sign-in
        # that was started under another one is moved there first.
        other = Browser(page)
        assert await other.ask("POST", "/api/stratum", {}, host="localhost:" + str(page.listening)) == 200  # fmt: skip
        assert other.json() == {"move": f"https://127.0.0.1:{page.listening}/"}
        # Without Stratum in reach the page says so, and the own sign-in still works.
        host.up = False
        assert await other.ask("POST", "/api/stratum", {}) == 409
        assert "own sign-in" in other.text
        assert await other.ask("GET", "/api/state") == 200
        assert other.json()["stratum"] is False and other.json()["own"] is True
        await signed_in(page, clock)


def test_events_are_sent_until_stratum_has_them(tmp_path):
    clock = [43200 * 40000]
    page = feed_serve.Page(clock=lambda: clock[0])
    page.configure(settings(clock))
    page.note("signed-in", "192.168.1.9", "relay", "own")
    first = page.message()
    assert [e["kind"] for e in first["events"]] == ["signed-in"]
    assert page.message() is None  # nothing new, and said a moment ago
    page.note("settings", "192.168.1.9", "relay", "own")
    assert len(page.message()["events"]) == 2  # the answer to the first was lost
    page.apply({"have": first["events"][0]["n"]})
    page.fresh = True
    assert [e["kind"] for e in page.message()["events"]] == ["settings"]
    # After a start it counts on above what Stratum has.
    clock[0] += 60
    later = feed_serve.Page(clock=lambda: clock[0])
    later.configure(settings(clock))
    later.note("signed-in", "192.168.1.9", "relay", "own")
    assert later.message()["events"][0]["n"] > first["events"][0]["n"] + 1


# -------------------------------------------------------------------------- in Stratum


def said(identity, **more):
    web = {"now": db.now(), "port": 447, "listening": True, "print": "ab" * 32, "trouble": None, "sessions": 0, "events": []} | more  # fmt: skip
    return site_exchange(identity, EMPTY | {"lan": "192.0.2.5", "web": web})


def held(sql, **values):
    with db.engine.connect() as c:
        return db.run(c, sql, **values).all()


def config(identity):
    return site_exchange(identity, EMPTY | {"lan": "192.0.2.5", "config": ""})[
        "config"
    ]["web"]


def test_the_relay_gets_fingerprints_and_never_a_password(client, monkeypatch):
    uid, identity = paired(client)
    monkeypatch.setattr(
        connector_web.security, "public_url", lambda: "https://stratum.example.net"
    )
    web = config(identity)
    assert web["on"] is True and web["id"] == uid and web["site"] == SITE
    assert web["url"] == "https://stratum.example.net"
    assert len(web["keys"]) == 62
    window = feed_serve.page_window(db.now())
    assert set(web["keys"]) == {str(w) for w in range(window - 1, window + 61)}
    shown = client.post(f"/connectors/{uid}/page/reveal").json()
    assert shown["user"] == "relay" and shown["address"] == "https://192.0.2.5:447"
    assert shown["until"] == (window + 1) * 43200
    # What the relay got lets exactly this password in, and what it got is not it.
    assert web["keys"][str(window)] == feed_serve.page_fingerprint(uid, window, shown["password"])  # fmt: skip
    sent = json.dumps(
        site_exchange(identity, EMPTY | {"lan": "192.0.2.5", "config": ""})
    )
    assert shown["password"] not in sent and shown["password"].replace("-", "") not in sent  # fmt: skip
    # Nor is it in the database: only the seed is, and that is encrypted.
    [row] = held("SELECT seed,revealed_by FROM connector_web")
    assert row.revealed_by == "admin" and row.seed.startswith("gAAAA")
    assert connector_web.password(db.vault().decrypt(row.seed.encode()), 0, window) == shown["password"]  # fmt: skip
    page = feed_serve.Page()
    page.configure(feed_serve.page_settings(web))
    assert page.own("relay", shown["password"]) and not page.own("relay", "AAAAA-AAAAA-AAAAA-AAAAA")  # fmt: skip
    # It is in the audit log that somebody looked, without the password.
    audit = json.dumps(client.get("/audit").json())
    assert "show relay page sign-in" in audit and shown["password"] not in audit
    assert client.get(f"/connectors/{uid}/health").json()["web"]["revealed"]["by"] == "admin"  # fmt: skip


def test_change_now_and_turn_off(client):
    uid, identity = paired(client)
    said(identity)
    before = config(identity)["keys"]
    old = client.post(f"/connectors/{uid}/page/reveal").json()["password"]
    assert client.post(f"/connectors/{uid}/page/renew").json() == {"online": True}
    after = config(identity)["keys"]
    assert before.keys() == after.keys() and all(before[w] != after[w] for w in before)
    new = client.post(f"/connectors/{uid}/page/reveal").json()["password"]
    assert new != old
    shown = client.get(f"/connectors/{uid}/health").json()["web"]
    assert shown["on"] and shown["listening"] and shown["print"] == "ab" * 32
    assert shown["address"] == "https://192.0.2.5:447"
    assert client.post(f"/connectors/{uid}/page", json={"on": False}).is_success
    assert config(identity) == {"on": False}
    assert client.post(f"/connectors/{uid}/page/reveal").status_code == 409
    assert client.post(f"/connectors/{uid}/page/sign-in", json={"request": "a" * 64}).status_code == 409  # fmt: skip
    assert client.get(f"/connectors/{uid}/health").json()["web"]["on"] is False
    assert client.post(f"/connectors/{uid}/page", json={"on": True}).is_success
    assert config(identity)["keys"] == after


def test_who_may_see_the_sign_in_and_say_yes(client):
    uid, identity = paired(client)
    said(identity)
    assert client.post("/sites", json={"name": "Elsewhere"}).is_success
    assert grant(client, "site-admin", "admin", SITE).is_success
    assert grant(client, "other-admin", "admin", "Elsewhere").is_success
    assert grant(client, "site-viewer", "viewer", SITE).is_success
    yes = {"request": "a" * 64}
    for name in ("viewer", "site-viewer", "other-admin"):
        login(client, name)
        assert client.post(f"/connectors/{uid}/page/reveal").status_code == 403
        assert client.post(f"/connectors/{uid}/page/renew").status_code == 403
        assert client.post(f"/connectors/{uid}/page", json={"on": False}).status_code == 403  # fmt: skip
        assert client.get(f"/connectors/{uid}/page/sign-in").status_code == 403
        assert client.post(f"/connectors/{uid}/page/sign-in", json=yes).status_code == 403  # fmt: skip
    # An administrator of the relay's site signs in there, and no more than that.
    login(client, "site-admin")
    assert client.post(f"/connectors/{uid}/page/reveal").status_code == 403
    assert client.post(f"/connectors/{uid}/page", json={"on": False}).status_code == 403
    asked = client.get(f"/connectors/{uid}/page/sign-in").json()
    assert asked["site"] == SITE and asked["address"] == "https://192.0.2.5:447" and asked["online"]  # fmt: skip
    assert client.post(f"/connectors/{uid}/page/sign-in", json=yes).is_success
    client.post("/logout")
    assert client.post(f"/connectors/{uid}/page/sign-in", json=yes).status_code == 401
    assert client.post(f"/connectors/{uid}/page/reveal").status_code == 401
    login(client)
    assert client.get("/connectors/" + "0" * 32 + "/page/sign-in").status_code == 404
    assert not held("SELECT 1 FROM connector_web WHERE revealed IS NOT NULL")
    assert [r.username for r in held("SELECT username FROM connector_web_grants")] == ["site-admin"]  # fmt: skip


def test_a_yes_goes_to_the_relay_and_the_browser_to_its_address(client):
    uid, identity = paired(client)
    request = "a" * 64
    # Before the relay said where its page is, there is nowhere to send a browser.
    assert client.post(f"/connectors/{uid}/page/sign-in", json={"request": request}).status_code == 409  # fmt: skip
    said(identity)
    for wrong in ("a" * 63, "A" * 64, "a" * 64 + "&x=1", ""):
        assert client.post(f"/connectors/{uid}/page/sign-in", json={"request": wrong}).status_code == 422  # fmt: skip
    url = client.post(f"/connectors/{uid}/page/sign-in", json={"request": request}).json()["url"]  # fmt: skip
    found = re.fullmatch(r"https://192\.0\.2\.5:447/signed-in\?request=a{64}&code=([\w-]{43})", url)  # fmt: skip
    assert found
    # The relay hears the fingerprint of the code, and who said yes.
    [grant_] = said(identity)["web"]["grants"]
    assert grant_ == {"request": request, "code": hashlib.sha256(found[1].encode()).hexdigest(), "user": "admin"}  # fmt: skip
    assert found[1] not in json.dumps(said(identity))
    assert found[1] not in json.dumps([tuple(r) for r in held("SELECT * FROM connector_web_grants")])  # fmt: skip
    # The same request cannot be answered twice, which would make a second code.
    assert client.post(f"/connectors/{uid}/page/sign-in", json={"request": request}).status_code == 409  # fmt: skip
    # After two minutes it is gone.
    with db.engine.begin() as c:
        db.run(c, "UPDATE connector_web_grants SET created=created-121")
    assert "grants" not in said(identity)["web"]
    assert not held("SELECT 1 FROM connector_web_grants")
    assert "approve relay page sign-in" in json.dumps(client.get("/audit").json())


def test_the_browser_only_goes_to_a_private_address_the_relay_reported(client):
    uid, identity = paired(client)
    said(identity)
    for address in ("8.8.8.8", "evil.example", "127.0.0.1", None):
        with db.engine.begin() as c:
            db.run(c, "UPDATE site_connectors SET lan_address=:a", a=address)
        assert client.post(f"/connectors/{uid}/page/sign-in", json={"request": "b" * 64}).status_code == 409  # fmt: skip
        assert client.get(f"/connectors/{uid}/health").json()["web"]["address"] is None
    assert not held("SELECT 1 FROM connector_web_grants")
    # A relay that is not connected cannot hear the answer.
    with db.engine.begin() as c:
        db.run(c, "UPDATE site_connectors SET lan_address='192.0.2.5',last_seen=last_seen-3600")  # fmt: skip
    r = client.post(f"/connectors/{uid}/page/sign-in", json={"request": "b" * 64})
    assert r.status_code == 409 and "own sign-in" in r.json()["detail"]
    # Its own sign-in can still be looked up.
    assert client.post(f"/connectors/{uid}/page/reveal").is_success


def test_what_happened_at_the_page_is_kept_once(client):
    uid, identity = paired(client)
    events = [
        {
            "n": 11,
            "at": db.now(),
            "kind": "wrong",
            "address": "192.0.2.77",
            "user": "",
            "how": "",
        },
        {
            "n": 12,
            "at": db.now(),
            "kind": "locked",
            "address": "192.0.2.77",
            "user": "",
            "how": "",
        },
        {
            "n": 13,
            "at": db.now(),
            "kind": "signed-in",
            "address": "192.0.2.9",
            "user": "relay",
            "how": "own",
        },
        {
            "n": 14,
            "at": db.now(),
            "kind": "restart-software",
            "address": "192.0.2.9",
            "user": "sam",
            "how": "stratum",
        },
    ]
    for _ in range(2):  # the answer to the first was lost
        assert said(identity, events=events)["web"] == {"have": 14}
    texts = [e["text"] for e in client.get(f"/connectors/{uid}/health").json()["log"]]
    assert sum("Too many wrong passwords at its page from 192.0.2.77" in t for t in texts) == 1  # fmt: skip
    assert sum("signed in at the relay's page, from 192.0.2.9" in t for t in texts) == 1
    audit = client.get("/audit").json()
    rows = audit["entries"] if isinstance(audit, dict) else audit
    actions = [(r["actor"], r["action"]) for r in rows if "relay page" in r["action"] or "at its page" in r["action"]]  # fmt: skip
    assert sorted(actions) == [("relay sign-in", "sign in at relay page"), ("sam", "restart relay software at its page")]  # fmt: skip
    # What a relay says is checked: a broken report changes nothing and breaks nothing.
    reply = site_exchange(identity, EMPTY | {"web": {"now": 1, "port": 447, "listening": "yes", "sessions": -1, "events": [{"kind": "<script>"}]}})  # fmt: skip
    assert "web" not in reply
    network = {"n": 16, "at": db.now(), "kind": "network", "address": "192.0.2.9", "user": "sam", "how": "stratum"}  # fmt: skip
    assert said(identity, events=[network])["web"] == {"have": 16}
    texts = [e["text"] for e in client.get(f"/connectors/{uid}/health").json()["log"]]
    assert any("sam asked for a new network address of the relay on its page, from 192.0.2.9" in t for t in texts)  # fmt: skip
    assert "change relay network address at its page" in json.dumps(client.get("/audit").json())  # fmt: skip
    reply = said(identity, events=[{"n": 17, "at": 1, "kind": "signed-in", "address": "not an address <b>", "user": "x\x00y", "how": "stratum"}])  # fmt: skip
    assert reply["web"] == {"have": 17}
    texts = [e["text"] for e in client.get(f"/connectors/{uid}/health").json()["log"]]
    assert any("from an unknown address" in t for t in texts)
    assert not any("<b>" in t or "\x00" in t for t in texts)


def test_removing_a_relay_takes_its_page_along(client):
    uid, identity = paired(client)
    said(identity)
    client.post(f"/connectors/{uid}/page/reveal")
    assert client.post(f"/connectors/{uid}/page/sign-in", json={"request": "c" * 64}).is_success  # fmt: skip
    assert client.post(f"/connectors/{uid}/remove", json={"now": True}).is_success
    assert not held("SELECT 1 FROM connector_web") and not held("SELECT 1 FROM connector_web_grants")  # fmt: skip
    assert client.post(f"/connectors/{uid}/page/reveal").status_code == 404


# ------------------------------------------------------------------------- both together


def test_the_real_relay_opens_its_page_and_lets_the_shown_sign_in_in(client, tmp_path, monkeypatch):  # fmt: skip
    """The relay's own loop against Stratum's exchange: the page opens when Stratum's
    settings arrive, the sign-in Stratum shows opens it, and Stratum hears who came."""
    import socket

    import connector
    import connector_runtime
    import site_box

    uid, identity = paired(client)

    class Link:
        def __init__(self):
            self.replies = ["paired"]

        async def send(self, text):
            if text.startswith("{"):
                reply = await asyncio.to_thread(site_exchange, identity, json.loads(text))  # fmt: skip
                self.replies.append(json.dumps(reply))

        async def recv(self):
            while not self.replies:
                await asyncio.sleep(0.01)
            return self.replies.pop(0)

    @asynccontextmanager
    async def outbound(*_args, **_kw):
        yield Link()

    with socket.socket() as free:
        free.bind(("127.0.0.1", 0))
        port = free.getsockname()[1]
    monkeypatch.setattr(connector, "outbound", outbound)
    monkeypatch.setattr(connector, "context_for", lambda folder: None)
    monkeypatch.setattr(connector, "PERIOD", 0.05)
    monkeypatch.setattr(connector, "WEB", feed_serve.Page())
    service = [False]  # a real one would end the whole program, and this test with it
    monkeypatch.setattr(site_box, "by_service", lambda: service[0])
    monkeypatch.setattr(feed_serve, "_INSTALLED", {})
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    monkeypatch.setenv("CONNECTOR_INTAKE", "")
    monkeypatch.setenv("CONNECTOR_UPDATES", "0")
    monkeypatch.setenv("CONNECTOR_WEB_PORT", str(port))
    monkeypatch.setenv("CONNECTOR_LAN_ADDRESS", "192.0.2.5")
    folder = tmp_path / "site"
    folder.mkdir()
    runtime = connector_runtime.Runtime(tmp_path / "state")
    runtime.version, runtime.mode = None, "installed"
    seen = {}

    async def visit():
        page = connector.WEB
        for _ in range(400):
            if page.server is not None:
                break
            await asyncio.sleep(0.05)
        assert page.server is not None, page.trouble
        shown = (await asyncio.to_thread(client.post, f"/connectors/{uid}/page/reveal")).json()  # fmt: skip
        browser = Browser(page)
        assert await browser.ask("POST", "/api/sign-in", {"user": "relay", "password": shown["password"]}) == 200  # fmt: skip
        assert await browser.ask("GET", "/api/state") == 200
        seen["state"] = browser.json()
        assert await browser.ask("GET", "/api/log") == 200
        seen["log"] = browser.json()["lines"]
        assert await browser.ask("POST", "/api/test", {}) == 200
        seen["test"] = browser.json()["steps"]
        assert await browser.ask("POST", "/api/restart", {"what": "computer"}) == 409
        for _ in range(200):
            health = (await asyncio.to_thread(client.get, f"/connectors/{uid}/health")).json()  # fmt: skip
            if any("signed in at the relay's page" in e["text"] for e in health["log"]):
                break
            await asyncio.sleep(0.05)
        seen["health"] = health
        assert await browser.ask("POST", "/api/restart", {"what": "software"}) == 409
        assert "started by hand" in browser.text
        service[0] = True
        assert await browser.ask("POST", "/api/restart", {"what": "software"}) == 200
        service[0] = False

    async def life():
        relay = asyncio.create_task(connector.run("hub.example", folder, runtime=runtime))  # fmt: skip
        visitor = asyncio.create_task(visit())
        done, _ = await asyncio.wait({relay, visitor}, timeout=40, return_when=asyncio.FIRST_EXCEPTION)  # fmt: skip
        if visitor in done:
            visitor.result()
        try:
            await asyncio.wait_for(relay, 15)
        finally:
            visitor.cancel()

    # Restarting the software from the page ends the program the way a restart from
    # Stratum does: whatever started it starts it again.
    with pytest.raises(connector_runtime.Restart):
        asyncio.run(life())
    state = seen["state"]
    assert state["signed"] and state["how"] == "own" and state["site"] == SITE
    assert state["about"]["hub"] == "hub.example" and state["about"]["lan"] == "192.0.2.5"  # fmt: skip
    assert state["about"]["state"] == "connected" and state["about"]["box"] is False
    assert seen["test"][0] == {"name": "This relay has a network address", "ok": True, "text": "192.0.2.5"}  # fmt: skip
    assert any("started" in line["m"] for line in seen["log"])
    web = seen["health"]["web"]
    assert web["listening"] and web["supported"] and web["sessions"] == 1
    # Wherever it listens inside its install, people reach it on 447.
    assert web["address"] == "https://192.0.2.5:447"
    assert re.fullmatch(r"[0-9a-f]{64}", web["print"])
    # Nothing that came through the page or stayed on the relay is a secret of it.
    kept = "".join(p.read_text("utf-8", "replace") for p in (tmp_path / "state").rglob("*") if p.is_file() and p.parent.name != feed_serve.PAGE_TLS)  # fmt: skip
    password = client.post(f"/connectors/{uid}/page/reveal").json()["password"]
    assert password not in kept and password.replace("-", "") not in kept
    assert password not in json.dumps(seen)
