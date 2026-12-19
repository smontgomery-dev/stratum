"""Self-signed switch certificates: report the fingerprint, pin it, poll through the pin."""

import asyncio
import base64
import json

import httpx
import pytest

import api
import db
import drivers
import remote_results
import unifi_lab
from test_app import device, login

PASSWORD = "fixture-secret"


class Restconf:
    """Records each request. Every RESTCONF path answers 404: enough to show that
    the requests got past TLS and which login they carried."""

    def __init__(self):
        self.requests = []

    def __call__(self, request):
        self.requests.append(request)
        return httpx.Response(404)


def loopback(monkeypatch, port):
    # The test server listens on 127.0.0.1:<port>, which production never permits.
    monkeypatch.setattr(drivers, "permitted", lambda address, networks=None: True)
    read = drivers.certificate_fingerprint

    async def fingerprint(address, _port, timeout=5.0):
        return await read(address.split(":")[0], port, timeout)

    monkeypatch.setattr(drivers, "certificate_fingerprint", fingerprint)


def login_of(request):
    header = request.headers["authorization"].removeprefix("Basic ")
    return base64.b64decode(header).decode().split(":")[0]


def test_account_keeps_the_pin_away_from_the_login():
    pin = "ab" * 32
    assert drivers.account("admin") == ("admin", None)
    assert drivers.account(f"admin;pin={pin}") == ("admin", pin)
    assert drivers.account("odd;pin=short") == ("odd;pin=short", None)
    assert drivers.with_pin(f"admin;pin={'c' * 64}", pin) == f"admin;pin={pin}"


def test_self_signed_catalyst_is_pinned_and_polled(monkeypatch):
    async def scenario():
        handler = Restconf()
        async with unifi_lab.Server(handler) as server:
            loopback(monkeypatch, server.port)
            address = f"127.0.0.1:{server.port}"
            # The built-in certificate fails verification. Nothing is sent, and the
            # poll reports the fingerprint to confirm.
            first = await drivers.observe("iosxe", address, ("admin", PASSWORD), False)
            assert first["status"] == "error"
            assert first["reason"] == drivers.UNTRUSTED
            assert first["fingerprint"] == server.pin
            assert handler.requests == []
            assert remote_results.normalize(first, "iosxe")["fingerprint"] == server.pin
            # Test connection says the same before any password is sent.
            check = drivers.ConnectionMonitor("iosxe")
            tested = await check.collect(address, "admin", PASSWORD)
            assert tested["fingerprint"] == server.pin
            assert "self-signed" in tested["reason"] and handler.requests == []
            assert remote_results.Check.model_validate(tested)
            # Pinned: the request passes TLS and carries only the login.
            pinned = drivers.with_pin("admin", server.pin)
            ok = await drivers.observe("iosxe", address, (pinned, PASSWORD), False)
            assert ok["reason"] == "Check credentials, platform and API support"
            assert handler.requests and {login_of(r) for r in handler.requests} == {
                "admin"
            }
            # A different certificate is refused before any request.
            before = len(handler.requests)
            wrong = drivers.with_pin("admin", "0" * 64)
            changed = await drivers.observe("iosxe", address, (wrong, PASSWORD), False)
            assert changed["reason"] == drivers.CHANGED
            assert changed["fingerprint"] == server.pin
            assert len(handler.requests) == before

    asyncio.run(asyncio.wait_for(scenario(), 20))


def test_self_signed_wireless_controller_reports_its_fingerprint(monkeypatch):
    async def scenario():
        handler = Restconf()
        async with unifi_lab.Server(handler) as server:
            loopback(monkeypatch, server.port)
            address = f"127.0.0.1:{server.port}"
            first = await drivers.observe("c9800", address, ("admin", PASSWORD), False)
            assert first["reason"] == drivers.UNTRUSTED
            assert first["fingerprint"] == server.pin and handler.requests == []
            assert remote_results.normalize(first, "c9800")["fingerprint"] == server.pin
            pinned = drivers.with_pin("admin", server.pin)
            await drivers.observe("c9800", address, (pinned, PASSWORD), False)
            assert handler.requests
            assert {login_of(r) for r in handler.requests} == {"admin"}

    asyncio.run(asyncio.wait_for(scenario(), 20))


def test_refused_port_says_so(monkeypatch):
    monkeypatch.setattr(drivers, "permitted", lambda address, networks=None: True)

    async def scenario():
        holder = await asyncio.start_server(lambda r, w: None, "127.0.0.1", 0)
        port = holder.sockets[0].getsockname()[1]
        holder.close()
        await holder.wait_closed()
        return await drivers.observe(
            "iosxe", f"127.0.0.1:{port}", ("admin", PASSWORD), False
        )

    result = asyncio.run(scenario())
    assert result["reason"].startswith("Connection refused on port 443")
    assert "fingerprint" not in result


def test_ssh_login_never_carries_the_pin(monkeypatch):
    seen = {}

    def connect(*args, **kwargs):
        seen.update(kwargs)

    import asyncssh

    monkeypatch.setattr(asyncssh, "connect", connect)
    drivers.ssh_connect("192.0.2.20", username=f"admin;pin={'d' * 64}")
    assert seen["username"] == "admin"


def stored_account(uid):
    with db.engine.connect() as c:
        secret = db.run(c, "SELECT secret FROM devices WHERE id=:i", i=uid).scalar()
    return json.loads(api.vault().decrypt(secret.encode()))


def report(uid, sample):
    with db.engine.begin() as c:
        db.run(
            c,
            "UPDATE devices SET latest=:l,due=99 WHERE id=:i",
            l=json.dumps(sample),
            i=uid,
        )


def test_trusting_the_reported_certificate_stores_the_pin(client):
    login(client)
    uid = client.post("/devices", json={**device, "platform": "iosxe"}).json()["id"]
    pin = "e" * 64
    path = f"/devices/{uid}/certificate"
    # Nothing reported yet: nothing to trust.
    assert client.post(path, json={"fingerprint": pin}).status_code == 409
    report(uid, {"status": "error", "reason": drivers.UNTRUSTED, "fingerprint": pin})
    assert client.post(path, json={"fingerprint": "f" * 64}).status_code == 409
    assert client.post(path, json={"fingerprint": "nothex"}).status_code == 422
    assert client.post(path, json={"fingerprint": pin}).is_success
    assert stored_account(uid) == [f"monitor;pin={pin}", PASSWORD]
    with db.engine.connect() as c:
        assert db.run(c, "SELECT due FROM devices WHERE id=:i", i=uid).scalar() == 0
    # A replaced certificate replaces the pin instead of adding a second one.
    report(uid, {"status": "error", "reason": drivers.CHANGED, "fingerprint": "1" * 64})
    assert client.post(path, json={"fingerprint": "1" * 64}).is_success
    assert stored_account(uid) == [f"monitor;pin={'1' * 64}", PASSWORD]


@pytest.mark.parametrize("role", ["viewer"])
def test_only_administrators_trust_certificates(client, role):
    login(client)
    uid = client.post("/devices", json={**device, "platform": "iosxe"}).json()["id"]
    client.post("/logout")
    login(client, role)
    assert (
        client.post(f"/devices/{uid}/certificate", json={"fingerprint": "e" * 64})
    ).status_code == 403


def test_classic_ios_has_no_certificate_to_pin(client):
    login(client)
    uid = client.post("/devices", json={**device, "platform": "ios"}).json()["id"]
    report(uid, {"status": "error", "fingerprint": "e" * 64})
    assert (
        client.post(f"/devices/{uid}/certificate", json={"fingerprint": "e" * 64})
    ).status_code == 422
