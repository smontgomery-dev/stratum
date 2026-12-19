"""Console access set up on the device page: confirm the SSH key, choose the login."""

import asyncio
import json
from contextlib import asynccontextmanager
from types import SimpleNamespace

import asyncssh
import pytest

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
        "setup": None,
        "configured": False,
        "blocked": None,
        "configure_allowed": True,
        "monitoring_login": True,
    }
    key = client.post(f"/devices/{uid}/console-setup/key", json={}).json()
    assert key["fingerprint"] == switch_key.get_fingerprint("sha256")
    wrong = {"fingerprint": "SHA256:other"}
    assert client.post(f"/devices/{uid}/console-setup", json=wrong).status_code == 409
    done = client.post(
        f"/devices/{uid}/console-setup", json={"fingerprint": key["fingerprint"]}
    )
    assert done.json() == {"access": "configure"}
    status = client.get(f"/devices/{uid}/access").json()
    assert status["access"] == "configure" and status["configured"]

    seen = {}
    fake_ssh(monkeypatch, seen)
    ticket = client.post(f"/devices/{uid}/console", json={"purpose": "configure"})
    ws = f"wss://test/devices/{uid}/console"
    with client.websocket_connect(ws, headers={"origin": "https://test"}) as stream:
        stream.send_json(ticket.json())
        assert stream.receive_json() == {"ready": True}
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
        assert stream.receive_json() == {"ready": True}
    # Password login only: no Kerberos from the account the service runs as.
    assert seen["gss_host"] is None
    client.post("/logout")
    login(client, "viewer")
    assert client.post(auto, json={}).status_code == 403


def test_configure_console_follows_device_writes(client, switch_key, monkeypatch):
    """Off by default: no automatic setup, no configure grant, and Observe only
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
