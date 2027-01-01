"""A UniFi console that sends its logs to the Stratum Relay after it was added
(unifi_logs.py), against unifi_lab's simulated console."""

import asyncio
import json
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

import db
import fortigate_setup
import unifi_lab
import unifi_logs
from test_app import login
from test_approvals import people, require
from test_connectors import SITE
from test_receiver_ports import paired, report

AIM = {"address": "192.0.2.5", "port": 5514}


def go(monkeypatch, console, account=("default", unifi_lab.KEY)):
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    task = {"op": "unifilogs-apply", "syslog": AIM}
    found = asyncio.run(fortigate_setup.run("192.0.2.1", account, task, console.transport()))  # fmt: skip
    assert "x_ssh_password" not in json.dumps(found)
    (line,) = found["setup"]
    return line["state"], line["detail"]


def test_the_logs_go_to_the_relay(monkeypatch):
    console = unifi_lab.Console()
    console.book.syslog |= {"debug": True, "contents": ["vpn"]}
    state, text = go(monkeypatch, console)
    assert state == "done" and "192.0.2.5, UDP 5514" in text
    now = console.book.syslog
    assert (now["enabled"], now["ip"], now["port"]) == (True, "192.0.2.5", 5514)
    assert now["debug"] and now["contents"][0] == "vpn"
    assert set(now["contents"]) == set(unifi_logs.KINDS)
    written = len(console.book.writes)
    assert "already" in go(monkeypatch, console)[1]
    assert len(console.book.writes) == written


def test_a_syslog_server_in_use_stays(monkeypatch):
    console = unifi_lab.Console()
    console.book.syslog |= {"enabled": True, "ip": "192.0.2.77"}
    state, text = go(monkeypatch, console)
    assert state == "skip" and "192.0.2.77" in text and not console.book.writes


def test_what_the_console_refuses(monkeypatch):
    console = unifi_lab.Console()
    console.book.read_only = True
    state, text = go(monkeypatch, console)
    assert state == "fail" and "may not change" in text and "CyberSecure" in text
    console = unifi_lab.Console()
    console.book.ignore = {"ip"}
    state, text = go(monkeypatch, console)
    assert state == "fail" and "did not keep" in text
    assert console.book.syslog["enabled"] is False  # as it was


@pytest.fixture
def added(client, monkeypatch):
    """A console in the inventory, whose jobs run in place."""
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    login(client)
    at = SimpleNamespace(console=unifi_lab.Console(), busy=False)

    async def run_check(user, session, data, request, device=None, task=None):
        if at.busy:
            return {"status": "error", "reason": "Connection timed out."}
        account = (data.username, data.password.get_secret_value())
        return await fortigate_setup.run(data.address, account, task, at.console.transport())  # fmt: skip

    monkeypatch.setattr(unifi_logs.connection_checks, "run_check", run_check)

    def add(address="192.0.2.1"):
        r = client.post("/devices", json={"name": "console", "address": address, "site": SITE, "platform": "unifi", "username": "default", "password": unifi_lab.KEY})  # fmt: skip
        assert r.is_success, r.text
        return f"/devices/{r.json()['id']}/unifi-logs"

    return client, at, add


def test_the_way_from_the_page(added):
    client, at, add = added
    _, identity = paired(client)
    report(identity)
    path = add()
    at.busy = True
    assert client.post(path).json()["state"] == "fail"
    at.busy = False
    made = client.post(path).json()
    assert made["state"] == "done" and at.console.book.syslog["ip"] == "192.0.2.5", made
    with db.engine.connect() as c:
        row = db.run(c, "SELECT address,vendor FROM firewalls").one()
        assert tuple(row) == ("192.0.2.1", "unifi")
        assert db.run(c, "SELECT count(*) FROM audit WHERE action='UniFi logs set up by Stratum'").scalar_one() == 1  # fmt: skip
    assert client.post(path).json()["state"] == "done"  # once more
    assert client.post("/devices/none/unifi-logs").status_code == 404
    people("second")
    require(client)
    assert client.post(path).status_code == 409
    login(client, "viewer")
    assert client.post(path).status_code == 403


def test_without_a_relay_and_at_a_hosted_controller(added):
    client, at, add = added
    path = add()
    assert client.post(path).json()["state"] == "none" and not at.console.book.writes
    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET address='unifi.example.com/default'")
    user = {"name": "admin", "role": "admin", "tenant": "default", "scope": ""}
    with db.engine.connect() as c:
        user["tenant"], uid = db.run(c, "SELECT tenant,id FROM devices").one()
    with pytest.raises(HTTPException, match="at the site"):
        unifi_logs._task(user, uid)
