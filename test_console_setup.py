"""Console access set up on the device page: confirm the SSH key, choose the login."""

import asyncio
import json
from contextlib import asynccontextmanager
from types import SimpleNamespace

import asyncssh
import pytest

import config_save
import db
import gateway
from test_app import device, login


@pytest.fixture
def switch_key(monkeypatch):
    key = asyncssh.generate_private_key("ssh-ed25519")

    async def host_key(address, port=22):
        assert address == device["address"]
        return key

    monkeypatch.setattr(gateway, "host_key", host_key)
    return key


def fake_ssh(monkeypatch, seen):
    @asynccontextmanager
    async def connect(host, **options):
        seen.update(options, host=host)

        @asynccontextmanager
        async def process(**kwargs):
            queue = asyncio.Queue()

            async def read(n):
                return await queue.get()

            def write(block):
                queue.put_nowait("switch# ")

            yield SimpleNamespace(
                stdin=SimpleNamespace(write=write, drain=lambda: asyncio.sleep(0)),
                stdout=SimpleNamespace(read=read),
                change_terminal_size=lambda x, y: None,
            )

        yield SimpleNamespace(create_process=process)

    monkeypatch.setattr(gateway.asyncssh, "connect", connect)


def console_writes(client, enabled):
    response = client.post(
        "/settings/device-writes", json={"name": "console", "enabled": enabled}
    )
    assert response.is_success, response.text


def enrolled(client, console=True, **extra):
    login(client)
    body = {**device, "platform": "iosxe", **extra}
    uid = client.post("/devices", json=body).json()["id"]
    # Configure-mode console is a device write (Settings, Device writes).
    console_writes(client, console)
    return uid


def test_setup_with_the_monitoring_login_opens_the_terminal(
    client, switch_key, monkeypatch
):
    uid = enrolled(client, username=f"monitor;pin={'a' * 64}")
    status = client.get(f"/devices/{uid}/access").json()
    assert status == {
        "access": None,
        "expires": None,
        "expired": False,
        "max_days": 90,
        "setup": None,
        "configured": False,
        "blocked": None,
        "configure_allowed": True,
        "approval": None,
        "configure_help": None,
        "monitoring_login": True,
    }
    key = client.post(f"/devices/{uid}/console-setup/key", json={}).json()
    assert key["fingerprint"] == switch_key.get_fingerprint("sha256")
    wrong = {"fingerprint": "SHA256:other"}
    assert client.post(f"/devices/{uid}/console-setup", json=wrong).status_code == 409
    done = client.post(
        f"/devices/{uid}/console-setup", json={"fingerprint": key["fingerprint"]}
    )
    assert done.json()["access"] == "configure"
    status = client.get(f"/devices/{uid}/access").json()
    assert status["access"] == "configure" and status["configured"]
    # Saved access lasts 30 days unless the administrator chose otherwise.
    assert status["expires"] == done.json()["expires"]
    assert 29 * 86400 < status["expires"] - db.now() <= 30 * 86400

    seen = {}
    fake_ssh(monkeypatch, seen)
    ticket = client.post(f"/devices/{uid}/console", json={"purpose": "configure"})
    ws = f"wss://test/devices/{uid}/console"
    with client.websocket_connect(ws, headers={"origin": "https://test"}) as stream:
        stream.send_json(ticket.json())
        assert stream.receive_json()["ready"] is True
    # The monitoring login without its certificate pin, and the confirmed key only.
    assert seen["username"] == "monitor" and seen["password"] == device["password"]
    pinned = seen["known_hosts"]
    assert isinstance(pinned, asyncssh.SSHKnownHosts)
    assert pinned.match(device["address"], "", None)[0][0].get_fingerprint(
        "sha256"
    ) == switch_key.get_fingerprint("sha256")
    log = client.get("/audit").text
    assert "console access set configure" in log and device["password"] not in log


def test_setup_with_another_login_and_remove(client, switch_key):
    uid = enrolled(client)
    fingerprint = switch_key.get_fingerprint("sha256")
    path = f"/devices/{uid}/console-setup"
    half = {"fingerprint": fingerprint, "username": "netops"}
    assert client.post(path, json=half).status_code == 422
    body = {**half, "password": "console-only", "access": "observe"}
    assert client.post(path, json=body).is_success
    with db.engine.connect() as c:
        stored = db.run(c, "SELECT secret FROM console_access").scalar()
    assert "console-only" not in stored
    assert json.loads(db.vault().decrypt(stored.encode())) == ["netops", "console-only"]
    assert client.get(f"/devices/{uid}/access").json()["access"] == "observe"
    assert client.post(path + "/remove", json={}).is_success
    assert client.get(f"/devices/{uid}/access").json()["access"] is None


def test_other_collectors_and_viewers_cannot_set_up(client, switch_key, monkeypatch):
    uid = enrolled(client)
    monkeypatch.setenv("COLLECTOR", "site-a")
    status = client.get(f"/devices/{uid}/access").json()
    assert "another Stratum server" in status["setup"]
    assert client.post(f"/devices/{uid}/console-setup/key", json={}).status_code == 409
    monkeypatch.delenv("COLLECTOR")
    client.post("/logout")
    login(client, "viewer")
    assert client.post(f"/devices/{uid}/console-setup/key", json={}).status_code == 403


def test_console_can_be_turned_off_for_the_server(client, switch_key, monkeypatch):
    uid = enrolled(client)
    fingerprint = switch_key.get_fingerprint("sha256")
    client.post(f"/devices/{uid}/console-setup", json={"fingerprint": fingerprint})
    monkeypatch.setenv("STRATUM_CONSOLE", "off")
    status = client.get(f"/devices/{uid}/access").json()
    assert status["access"] is None and "turned off" in status["setup"]


def test_offboard_and_replace_forget_the_key(client, switch_key):
    uid = enrolled(client)
    fingerprint = switch_key.get_fingerprint("sha256")
    client.post(f"/devices/{uid}/console-setup", json={"fingerprint": fingerprint})
    deleted = client.post(
        f"/devices/{uid}/offboard", json={"history": "delete", "confirm": "lab"}
    )
    assert deleted.is_success
    with db.engine.connect() as c:
        assert db.run(c, "SELECT COUNT(*) FROM console_access").scalar() == 0


def test_first_open_turns_the_console_on_without_questions(
    client, switch_key, monkeypatch
):
    uid = enrolled(client)
    auto = f"/devices/{uid}/console-setup/auto"
    monkeypatch.setenv("STRATUM_CONSOLE_AUTO", "off")
    assert client.post(auto, json={}).status_code == 409
    monkeypatch.delenv("STRATUM_CONSOLE_AUTO")
    assert client.post(auto, json={}).json() == {"access": "configure"}
    with db.engine.connect() as c:
        line, secret = db.run(c, "SELECT host_key,secret FROM console_access").first()
    # The key the switch presented is pinned and SSH uses the monitoring login.
    assert secret is None and line.split()[0] == device["address"]
    assert "key trusted on first use" in client.get("/audit").text
    # A second open keeps what was set up, including a narrower choice.
    fingerprint = switch_key.get_fingerprint("sha256")
    body = {"fingerprint": fingerprint, "access": "observe"}
    # Observe never uses the monitoring login: it needs a read-only one.
    assert client.post(f"/devices/{uid}/console-setup", json=body).status_code == 409
    body |= {"username": "viewer", "password": "read-only-login"}
    assert client.post(f"/devices/{uid}/console-setup", json=body).is_success
    assert client.post(auto, json={}).json() == {"access": "observe"}

    seen = {}
    fake_ssh(monkeypatch, seen)
    ticket = client.post(f"/devices/{uid}/console", json={"purpose": "observe"})
    ws = f"wss://test/devices/{uid}/console"
    with client.websocket_connect(ws, headers={"origin": "https://test"}) as stream:
        stream.send_json(ticket.json())
        assert stream.receive_json()["ready"] is True
    # Password login only: no Kerberos from the account the service runs as.
    assert seen["gss_host"] is None
    client.post("/logout")
    login(client, "viewer")
    assert client.post(auto, json={}).status_code == 403


def test_configure_console_follows_device_writes(client, switch_key, monkeypatch):
    """Turned off: no automatic setup, no configure grant, and Observe only
    with its own login. Turning the setting off again stops a saved configure grant."""
    uid = enrolled(client, console=False, username=f"monitor;pin={'a' * 64}")
    status = client.get(f"/devices/{uid}/access").json()
    assert status["configure_allowed"] is False and status["access"] is None
    auto = client.post(f"/devices/{uid}/console-setup/auto", json={})
    assert auto.status_code == 409 and "Device writes" in auto.json()["detail"]
    fingerprint = switch_key.get_fingerprint("sha256")
    refused = client.post(
        f"/devices/{uid}/console-setup",
        json={"fingerprint": fingerprint, "access": "configure"},
    )
    assert refused.status_code == 409 and "Device writes" in refused.text
    monitoring = client.post(
        f"/devices/{uid}/console-setup",
        json={"fingerprint": fingerprint, "access": "observe"},
    )
    assert monitoring.status_code == 409 and "read-only" in monitoring.text
    observe = client.post(
        f"/devices/{uid}/console-setup",
        json={
            "fingerprint": fingerprint,
            "access": "observe",
            "username": "viewer",
            "password": "read-only-login",
        },
    )
    assert observe.is_success, observe.text
    assert client.get(f"/devices/{uid}/access").json()["access"] == "observe"
    assert (
        client.post(
            f"/devices/{uid}/console", json={"purpose": "configure"}
        ).status_code
        == 403
    )

    # With the setting on, applying a plan moves saved Observe access to Configure
    # without a key step: the pinned key stays and the monitoring login is used.
    console_writes(client, True)
    assert client.post(auto.request.url.path, json={}).json() == {"access": "observe"}
    moved = client.post(auto.request.url.path, json={"configure": True})
    assert moved.json() == {"access": "configure"}
    assert client.get(f"/devices/{uid}/access").json()["access"] == "configure"
    assert "console access set configure" in client.get("/audit").text
    console_writes(client, False)
    assert (
        client.post(auto.request.url.path, json={"configure": True}).status_code == 409
    )

    # A configure grant saved while it was on stops when it is turned off.
    console_writes(client, True)
    assert client.post(
        f"/devices/{uid}/console-setup",
        json={"fingerprint": fingerprint, "access": "configure"},
    ).is_success
    assert client.get(f"/devices/{uid}/access").json()["access"] == "configure"
    console_writes(client, False)
    status = client.get(f"/devices/{uid}/access").json()
    assert status["access"] is None and "Device writes" in status["blocked"]
    assert (
        client.post(
            f"/devices/{uid}/console", json={"purpose": "configure"}
        ).status_code
        == 403
    )


def test_session_survives_a_dropped_browser_and_resumes(
    client, switch_key, monkeypatch
):
    """A lost browser connection keeps the SSH session; the browser gets what it missed."""
    import time

    uid = enrolled(client)
    key = client.post(f"/devices/{uid}/console-setup/key", json={}).json()
    client.post(
        f"/devices/{uid}/console-setup", json={"fingerprint": key["fingerprint"]}
    )
    fake_ssh(monkeypatch, {})
    ticket = client.post(f"/devices/{uid}/console", json={"purpose": "configure"})
    ws = f"wss://test/devices/{uid}/console"
    origin = {"origin": "https://test"}
    with client:  # one event loop for every connection below, as in the server
        with client.websocket_connect(ws, headers=origin) as stream:
            stream.send_json(ticket.json())
            hello = stream.receive_json()
            assert hello["ready"] is True and hello["at"] == 0 and hello["grace"] > 0
            assert hello["idle"] >= 60 and hello["limit"] > hello["idle"]
            stream.send_json({"data": "conf t\r"})
            first = stream.receive_json()
            assert first == {"data": "switch# ", "at": 8}
            # Typed just before the link dropped: its answer is never received.
            stream.send_json({"data": "vlan 20\r"})
            time.sleep(0.3)
        # The browser is gone, the switch session is not.
        assert "console closed" not in client.get("/audit").text
        with client.websocket_connect(ws, headers=origin) as stream:
            stream.send_json({**ticket.json(), "resume": first["at"]})
            again = stream.receive_json()
            assert again["ready"] is True and again["resumed"] is True
            assert "reset" not in again
            assert stream.receive_json() == {"data": "switch# ", "at": 16}
            stream.send_json({"data": "name users\r"})
            assert stream.receive_json() == {"data": "switch# ", "at": 24}
        # Coming back with nothing (a reloaded page lost count) replays what is kept.
        with client.websocket_connect(ws, headers=origin) as stream:
            stream.send_json({**ticket.json(), "resume": 10**9})
            again = stream.receive_json()
            assert again["resumed"] is True and again["reset"] is True
            assert stream.receive_json()["data"] == "switch# " * 3
            # Closing the terminal ends the session on the switch as well.
            stream.send_json({"bye": True})
            assert stream.receive_json() == {"ended": "user"}
        deadline = time.monotonic() + 5
        while "console closed" not in client.get("/audit").text:
            assert time.monotonic() < deadline
            time.sleep(0.05)
        # Nothing is kept afterwards, and another ticket cannot pick a session up.
        with client.websocket_connect(ws, headers=origin) as stream:
            stream.send_json({**ticket.json(), "resume": 0})
            assert stream.receive_json() == {"resume": False}
        # A session left behind by a closed tab gives way when the same sign-in
        # opens the console again, instead of holding the switch for the grace time.
        ticket = client.post(f"/devices/{uid}/console", json={"purpose": "configure"})
        with client.websocket_connect(ws, headers=origin) as stream:
            stream.send_json(ticket.json())
            assert stream.receive_json()["ready"] is True
        fresh = client.post(f"/devices/{uid}/console", json={"purpose": "configure"})
        assert fresh.status_code == 200
        with client.websocket_connect(ws, headers=origin) as stream:
            stream.send_json({**ticket.json(), "resume": 0})
            assert stream.receive_json() == {"resume": False}
        with client.websocket_connect(ws, headers=origin) as stream:
            stream.send_json(fresh.json())
            assert stream.receive_json()["ready"] is True
            # A second tab of the same sign-in takes the console over; the first
            # terminal is told why instead of the second one hearing "reserved".
            second = client.post(
                f"/devices/{uid}/console", json={"purpose": "configure"}
            )
            assert second.status_code == 200
            frame = stream.receive_json()
            while frame.get("alive"):
                frame = stream.receive_json()
            assert frame == {"ended": "replaced"}
        with client.websocket_connect(ws, headers=origin) as stream:
            stream.send_json(second.json())
            assert stream.receive_json()["ready"] is True
            stream.send_json({"bye": True})
            assert stream.receive_json() == {"ended": "user"}


def test_console_access_expires_and_is_renewed(client, switch_key, monkeypatch):
    uid = enrolled(client)
    fingerprint = switch_key.get_fingerprint("sha256")
    path = f"/devices/{uid}/console-setup"
    too_long = {"fingerprint": fingerprint, "days": 91}
    assert client.post(path, json=too_long).status_code == 422
    done = client.post(path, json={"fingerprint": fingerprint, "days": 7}).json()
    assert 6 * 86400 < done["expires"] - db.now() <= 7 * 86400
    assert "for 7 days" in client.get("/audit").text

    # Once it runs out no ticket is issued and the first-open setup does not
    # quietly approve it again: an administrator renews it.
    with db.engine.begin() as c:
        db.run(c, "UPDATE console_access SET expires=:t", t=db.now() - 1)
    status = client.get(f"/devices/{uid}/access").json()
    assert status["access"] is None and status["expired"] and status["configured"]
    assert "expired" in status["blocked"]
    refused = client.post(f"/devices/{uid}/console", json={"purpose": "configure"})
    assert refused.status_code == 403
    assert client.post(path + "/auto", json={}).json() == {"access": "configure"}
    assert client.get(f"/devices/{uid}/access").json()["access"] is None

    client.post("/logout")
    login(client, "viewer")
    assert client.post(path + "/renew", json={"days": 30}).status_code == 403
    client.post("/logout")
    login(client)
    assert client.post(path + "/renew", json={"days": 0}).status_code == 422
    renewed = client.post(path + "/renew", json={"days": 30}).json()
    assert renewed["access"] == "configure"
    status = client.get(f"/devices/{uid}/access").json()
    assert status["access"] == "configure" and not status["expired"]
    assert "console access renewed configure for 30 days" in client.get("/audit").text
    # The same pinned key: nothing was read from the switch again.
    with db.engine.connect() as c:
        assert db.run(c, "SELECT COUNT(*) FROM console_access").scalar() == 1


def test_console_session_ends_when_access_expires(client, switch_key, monkeypatch):
    uid = enrolled(client)
    fingerprint = switch_key.get_fingerprint("sha256")
    client.post(f"/devices/{uid}/console-setup", json={"fingerprint": fingerprint})
    ticket = client.post(f"/devices/{uid}/console", json={"purpose": "configure"})
    assert ticket.is_success
    with db.engine.begin() as c:
        db.run(c, "UPDATE console_access SET expires=:t", t=db.now() - 1)
    # The ticket was issued before expiry; connecting checks the grant again.
    with pytest.raises(PermissionError):
        gateway.authorize(
            uid, ticket.json()["ticket"], client.cookies["__Host-session"], True
        )


def test_renew_needs_saved_access(client, switch_key):
    uid = enrolled(client)
    response = client.post(f"/devices/{uid}/console-setup/renew", json={})
    assert response.status_code == 404


@pytest.mark.parametrize(
    "public,only,origin,host,accepted",
    [
        ("https://a.example", "", "https://a.example", "a.example", True),
        # A second hostname for the same server (another Cloudflare address).
        ("https://a.example", "", "https://b.example", "b.example", True),
        ("https://a.example", "", "https://evil.example", "a.example", False),
        ("https://a.example", "", "https://evil.example", "b.example", False),
        ("https://a.example", "", "http://b.example", "b.example", False),
        ("https://a.example", "", "", "a.example", False),
        ("https://a.example", "", "null", "a.example", False),
        # An explicit console origin stays the only one.
        (
            "https://a.example",
            "https://a.example",
            "https://b.example",
            "b.example",
            False,
        ),
        (
            "https://a.example",
            "https://b.example",
            "https://b.example",
            "b.example",
            True,
        ),
    ],
)
def test_terminal_origin(monkeypatch, public, only, origin, host, accepted):
    from types import SimpleNamespace

    import gateway

    monkeypatch.setenv("STRATUM_PUBLIC_URL", public)
    monkeypatch.setenv("STRATUM_CONSOLE_ORIGIN", only)
    ws = SimpleNamespace(headers={"origin": origin, "host": host})
    assert gateway.trusted_origin(ws) is accepted


def test_configure_help_names_what_blocks_this_person(client):
    """The console says why someone cannot turn configure mode on, instead of a
    general note: a customer's Access address, or an organization administrator."""
    import gateway

    with db.engine.begin() as c:
        db.run(
            c,
            """INSERT INTO access_apps(id,tenant,internal,hostname,team_domain,created,updated)
            VALUES('a1','default',0,'app.example.net','team',1,1)""",
        )
        platform = {"platform_admin": True}
        assert gateway.configure_help(c, {}, platform) is None
        org = {"platform_admin": False}
        via = gateway.configure_help(
            c, {"access_app": "a1", "app_tenant": "default"}, org
        )
        assert "app.example.net" in via and "Internal management" in via
        assert "organization administrator" in gateway.configure_help(c, {}, org)
    # A Global administrator signed in with a password gets the button, not a reason.
    login(client)
    uid = enrolled(client, console=False)
    assert client.get(f"/devices/{uid}/access").json()["configure_help"] is None


def test_configure_console_is_on_until_turned_off(client):
    """A new installation opens the console in configure mode with no setting to
    change; a platform administrator can still turn it off."""
    login(client)
    writes = client.get("/settings/device-writes").json()["writes"]
    assert writes["console"]["enabled"] is True
    assert not any(
        w["enabled"] for n, w in writes.items() if n not in config_save.DEFAULT_ON
    )
    uid = client.post("/devices", json={**device, "platform": "iosxe"}).json()["id"]
    assert client.get(f"/devices/{uid}/access").json()["configure_allowed"] is True
    console_writes(client, False)
    assert client.get(f"/devices/{uid}/access").json()["configure_allowed"] is False
