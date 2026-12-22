"""A Meraki MS with no dashboard, read from its local status page (experimental).

The answers below are invented. Only config.node_name, client.port and client.vlan
are known from a public example of the page; the port table is a candidate shape
until a real switch is captured (see docs/meraki-local.md).
"""

import asyncio

import httpx
import pytest

import config_save
import db
import drivers
import meraki_local
import platforms
from test_app import login

ADDRESS = "192.0.2.60"
SERIAL = "Q2XX-FIXT-0001"
KNOWN = {
    "config": {"node_name": "lab-ms-01"},
    "client": {"ip": "192.0.2.99", "port": 5, "vlan": 2},
}
FULL = {
    "config": {
        "node_name": "lab-ms-01",
        "product_model": "MS220-8P",
        "serial": SERIAL,
        "firmware": "switch-14-33-1",
    },
    "uptime": 86400,
    "switch_ports": [
        {"port": 1, "enabled": True, "link": "1 Gbps", "vlan": 1},
        {"port": 2, "enabled": True, "link": "down", "vlan": 1},
        {"port": 3, "enabled": False, "link": "down", "vlan": 20},
        {"port": 4, "enabled": True, "link": True, "speed": "100 Mbps", "vlan": 9999},
        {"enabled": True},
        "junk",
    ],
}


def switch(data, need_login=False, seen=None):
    def answer(request):
        if seen is not None:
            seen.append(request)
        if request.url.path != "/index.json" or request.method != "GET":
            return httpx.Response(404)
        if need_login and "authorization" not in request.headers:
            return httpx.Response(
                401,
                headers={
                    "WWW-Authenticate": 'Digest realm="Meraki", nonce="abc", qop="auth"'
                },
            )
        return httpx.Response(200, json=data)

    return httpx.MockTransport(answer)


def collect(data, monkeypatch, **kw):
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    driver = drivers.MerakiLocal(switch(data, **kw))
    return asyncio.run(driver.collect(ADDRESS, "admin", SERIAL))


def test_known_fields_only_is_a_partial_read(monkeypatch):
    result = collect(KNOWN, monkeypatch)
    assert result["hostname"] == "lab-ms-01"
    assert result["status"] == "partial"
    assert result["reason"] == drivers.MerakiLocal.NO_PORTS
    assert result["ports"] is None and result["neighbors"] is None
    assert result["model"] is None and result["serial"] is None


def test_candidate_port_table(monkeypatch):
    result = collect(FULL, monkeypatch)
    assert result["status"] == "online"
    assert (result["model"], result["serial"]) == ("MS220-8P", SERIAL)
    assert result["uptime_seconds"] == 86400
    ports = {p["port"]: p for p in result["ports"]}
    assert list(ports) == ["Port 1", "Port 2", "Port 3", "Port 4"]
    assert ports["Port 1"]["state"] == "connected" and ports["Port 1"]["vlan"] == 1
    assert ports["Port 2"]["state"] == "down" and ports["Port 2"]["speed"] is None
    assert ports["Port 3"]["state"] == "disabled" and ports["Port 3"]["vlan"] == 20
    assert ports["Port 4"]["state"] == "connected" and ports["Port 4"]["vlan"] is None


def test_one_fixed_read_and_digest_only_when_asked(monkeypatch):
    seen = []
    collect(KNOWN, monkeypatch, seen=seen)
    assert [(r.method, r.url.scheme, r.url.path) for r in seen] == [
        ("GET", "http", "/index.json")
    ]
    assert "authorization" not in seen[0].headers
    seen = []
    assert collect(KNOWN, monkeypatch, need_login=True, seen=seen)["hostname"]
    assert len(seen) == 3  # no login, then the digest challenge and its answer
    sent = seen[-1].headers["authorization"]
    assert sent.startswith("Digest ") and SERIAL not in sent
    assert {r.url.path for r in seen} == {"/index.json"}


def test_refusals(monkeypatch):
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    outside = drivers.MerakiLocal(switch(KNOWN))
    with pytest.raises(PermissionError):
        asyncio.run(outside.collect("198.51.100.9", "admin", SERIAL))
    for bad in ([1, 2], "text"):
        with pytest.raises(ValueError):
            collect(bad, monkeypatch)
    moved = httpx.MockTransport(
        lambda r: httpx.Response(302, headers={"Location": "http://example.com/"})
    )
    result = asyncio.run(
        drivers.observe(
            "meraki-local",
            ADDRESS,
            ("admin", SERIAL),
            False,
            drivers.MerakiLocal(moved),
        )
    )
    assert result["status"] == "error" and "example" not in str(result)


def test_shape_report_holds_no_values():
    data = {
        **FULL,
        "client": {"ip": "192.0.2.99", "mac": "00:00:5e:00:53:09"},
        "clients": {"00:00:5e:00:53:09": {"name": "Sam laptop"}},
    }
    text = meraki_local.report(data)
    for secret in (SERIAL, "lab-ms-01", "192.0.2.99", "00:00:5e", "Sam", "MS220"):
        assert secret not in text
    assert ".config.node_name: text" in text
    assert ".switch_ports[].port: number" in text
    assert ".clients.*.name: text" in text
    assert "ports: 4 rows" in text and "serial: found" in text
    assert "ports: not found" in meraki_local.report(KNOWN)


def test_cli_refuses_public_addresses(capsys):
    with pytest.raises(SystemExit):
        meraki_local.main(["8.8.8.8"])
    with pytest.raises(SystemExit):
        meraki_local.main(["switch.meraki.com"])


def test_registered_read_only():
    spec = platforms.get("meraki-local")
    assert spec.role == "switch" and spec.capabilities == {platforms.POLL}
    assert "meraki-local" in platforms.ENROLLABLE
    assert config_save.support("meraki-local")[0] == "not_needed"


def enroll(client):
    return client.post(
        "/devices",
        json={
            "name": "lab-ms-01",
            "address": "192.0.2.60",
            "site": "sandbox",
            "username": "admin",
            "password": SERIAL,
            "platform": "meraki-local",
        },
    )


def test_off_until_a_platform_administrator_opts_in(client, monkeypatch):
    login(client)
    # ChangeGuard turning every device write on is not an opt-in.
    monkeypatch.setenv("STRATUM_CHANGEGUARD", "1")
    refused = enroll(client)
    assert refused.status_code == 403 and "experimental" in refused.json()["detail"]
    monkeypatch.delenv("STRATUM_CHANGEGUARD")
    assert not client.get("/settings/device-writes").json()["writes"]["meraki_local"][
        "enabled"
    ]
    on = client.post(
        "/settings/device-writes", json={"name": "meraki_local", "enabled": True}
    )
    assert on.json()["writes"]["meraki_local"]["enabled"]
    assert enroll(client).status_code == 201
    with db.engine.connect() as c:
        assert (
            db.run(
                c, "SELECT platform FROM devices WHERE name='lab-ms-01'"
            ).scalar_one()
            == "meraki-local"
        )
    off = client.post(
        "/settings/device-writes", json={"name": "meraki_local", "enabled": False}
    )
    assert not off.json()["writes"]["meraki_local"]["enabled"]
