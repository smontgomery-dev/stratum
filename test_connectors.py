"""Isolated controller, temporary PKI and a loopback-only WAN with simulated devices."""

import asyncio
import hashlib
import io
import json
import logging
import os
import ssl
from zipfile import ZipFile

import httpx
import pytest
from websockets.asyncio.client import connect
from websockets.exceptions import ConnectionClosed

import site_jobs
from conftest import site_exchange
from test_app import device, login

SITE = device["site"]
PAIR = {"name": "branch-1", "site": SITE}
STATUS = "/connectors?site=" + SITE
EMPTY = {"poll": None, "check": None}


def prepare(client):
    login(client)
    assert client.post(
        "/organizations/current", json={"name": "Main", "networks": "192.0.2.0/24"}
    ).is_success
    assert client.post(
        "/sites", json={"name": SITE, "networks": "192.0.2.0/25"}
    ).is_success
    assert client.post("/devices", json=device).is_success
    assert client.post(
        "/devices", json=dict(device, site="local", name="other", address="192.0.2.160")
    ).is_success
    pairing = client.post("/connectors", json=PAIR)
    assert pairing.is_success
    return pairing.json()


def test_connector_downloads(client, monkeypatch):
    import package_connector
    import site_install

    monkeypatch.setenv("CONNECTOR_TUNNEL", "0")
    catalog = "/connectors/downloads"
    prefix = "/connectors/download/"
    windows = prefix + "Stratum-Site-Connector-x64.msi"
    docker = prefix + "stratum-site-connector.zip"
    for path in (catalog, windows, docker):
        assert client.get(path).status_code == 401
    login(client)
    info = client.get(catalog).json()
    # The installer in the repository is the one the Windows sources describe:
    # the download once kept serving 0.4.0 after the sources moved to 0.5.0.
    from pathlib import Path

    import api
    import outer_version

    msi = Path("Stratum-Site-Connector-x64.msi").read_bytes()
    assert info["windows"] == hashlib.sha256(msi).hexdigest()
    source = Path("windows/installer_names.py").read_text(encoding="utf-8")
    assert "def msi_version" in source
    year, month, day, build = map(int, outer_version.WINDOWS.split("."))
    # What Windows Installer compares (installer_names.msi_version).
    version = f"{year - 2000}.{month}.{day * 1000 + build}"
    assert info["windows_version"] == outer_version.WINDOWS
    assert version.encode() in msi and outer_version.WINDOWS.encode() in msi
    # The DHCP/DNS Agent installer is built from the same sources and release.
    agent = Path(api.WINDOWS_AGENT).read_bytes()
    assert info["agent"] == hashlib.sha256(agent).hexdigest() != info["windows"]
    assert version.encode() in agent and b"Stratum DHCP/DNS Agent" in agent
    assert client.get(prefix + api.WINDOWS_AGENT).content == agent
    for path, kind in ((windows, "windows"), (docker, "docker")):
        response = client.get(path)
        assert response.status_code == 200
        assert "no-store" in response.headers["cache-control"]
        assert (
            response.headers["content-disposition"]
            == f'attachment; filename="{path.removeprefix(prefix)}"'
        )
        assert hashlib.sha256(response.content).hexdigest() == info[kind]
    assert response.content == package_connector.bundle()
    with ZipFile(io.BytesIO(response.content)) as archive:
        # Installed and updated by hand: it has no updater.
        updater = {
            "site-update.sh",
            "site-update.ps1",
            "site-service.sh",
            "outer_linux.py",
            # Only on a box that installed itself (box_kit.py).
            "box_guard.py",
            "box_screen.py",
            "box-setup.sh",
        }
        assert set(archive.namelist()) == (set(site_install.BUNDLE) - updater) | {
            ".dockerignore",
            "README.md",
            "docs/connectors.md",
            "docs/changeguard.md",
            "docs/connector.png",
            "docs/windows-connector.md",
            "docs/windows-connector.png",
            "docs/windows-tray.png",
            "docs/windows-tray-states.png",
        }
        assert archive.read(".dockerignore") == site_install.DOCKERIGNORE
    assert client.get(prefix + "db.py").status_code == 404
    # Through Cloudflare Tunnel both packages still work: the app pairs over it.
    monkeypatch.setenv("CONNECTOR_TUNNEL", "1")
    assert client.get(catalog).json() == dict(info, tunnel=True)
    assert client.get(windows).is_success
    assert client.get(docker).is_success
    login(client, "viewer")
    for path in (catalog, windows, docker):
        assert client.get(path).status_code == 403


def test_assignment(client, caplog):
    import connectors
    import db
    import poll

    pairing = prepare(client)
    assert pairing["code"] not in client.get(STATUS).text + client.get("/audit").text
    assert client.get(STATUS).json()["connectors"][0]["state"] == "pending"
    local = poll.claim()
    assert local["address"] == "192.0.2.160" and not poll.claim()
    assert (
        client.post("/sites?original=" + SITE, json={"name": SITE}).status_code == 409
    )
    assert client.post("/connectors/local", json={"name": SITE}).status_code == 409
    identity = connectors.authenticate("cert1", pairing["code"])
    with pytest.raises(PermissionError):
        connectors.authenticate("cert2", pairing["code"])
    other = client.post("/connectors", json=dict(PAIR, name="backup")).json()
    backup = connectors.authenticate("cert2", other["code"])
    job = site_exchange(identity, EMPTY)["poll"]
    assert job["address"] == device["address"]
    assert not site_exchange(backup, EMPTY)
    invalid = {
        "poll": {
            "id": job["id"],
            "result": {"status": "online", "raw": "vendor-output"},
        },
        "check": None,
    }
    # A result that does not match this version is dropped, never stored, and
    # the session goes on (so a connector update can still reach the site). The
    # log names the failing field, never its value.
    with caplog.at_level(logging.WARNING, logger="stratum.event"):
        assert isinstance(site_exchange(identity, invalid), dict)
    dropped = [
        r
        for r in caplog.records
        if getattr(r, "event", "") == "connector.result.rejected"
    ]
    assert len(dropped) == 1 and "raw:extra_forbidden" in dropped[0].fields["where"]
    assert "vendor-output" not in caplog.text
    with db.engine.begin() as c:
        assert not db.run(c, "SELECT 1 FROM samples").first()
    assert not site_exchange(backup, invalid)
    assert client.post(f"/connectors/{pairing['id']}/revoke", json={}).is_success
    with pytest.raises(PermissionError):
        site_exchange(identity, EMPTY)
    with pytest.raises(PermissionError):
        connectors.authenticate("cert1", "")
    assert client.post(f"/connectors/{other['id']}/revoke", json={}).is_success
    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET until_at=0 WHERE remote_owner IS NOT NULL")
        assert not db.run(c, "SELECT 1 FROM samples").first()
    assert not poll.claim()
    assert client.post("/connectors/local", json={"name": SITE}).is_success
    assert poll.claim()["address"] == device["address"]


def test_a_failed_poll_names_who_ran_it(client):
    """Two connectors can share a site, and a site without one is polled by the server."""
    import connectors
    import db
    import poll

    def latest():
        with db.engine.connect() as c:
            sql = "SELECT latest FROM devices WHERE site=:s"
            return json.loads(db.run(c, sql, s=SITE).scalar())

    pairing = prepare(client)
    identity = connectors.authenticate("cert1", pairing["code"])
    with db.engine.begin() as c:
        db.run(c, "UPDATE site_connectors SET lan_address='192.0.2.50'")
    job = site_exchange(identity, dict(EMPTY, lan="192.0.2.50"))["poll"]
    failed = {
        "status": "error",
        "reason": "No SNMP answer. Check that SNMP is enabled and allowed from the Stratum Relay",
    }
    report = dict(EMPTY, lan="192.0.2.50", poll={"id": job["id"], "result": failed})
    site_exchange(identity, report)
    seen = latest()
    assert seen["reason"] == failed["reason"]
    assert seen["polled_from"] == {"connector": PAIR["name"], "address": "192.0.2.50"}

    assert client.post(f"/connectors/{pairing['id']}/revoke", json={}).is_success
    assert client.post("/connectors/local", json={"name": SITE}).is_success
    with db.engine.begin() as c:
        # The other device of this server is not due, so this one is polled.
        db.run(c, "UPDATE devices SET due=:t WHERE site<>:s", t=2**31, s=SITE)
        db.run(c, "UPDATE devices SET due=0,until_at=0 WHERE site=:s", s=SITE)

    class Silent:
        async def collect(self, *_):
            return dict(failed)

    assert asyncio.run(poll.once(Silent()))
    seen = latest()
    assert seen["reason"].endswith("allowed from Stratum Core")
    assert seen["polled_from"] == {"connector": None, "address": None}


def test_permissions_and_expiry(client):
    import connectors
    import db

    pairing = prepare(client)
    with db.engine.begin() as c:
        db.run(c, "UPDATE site_connectors SET expires=0")
    with pytest.raises(PermissionError):
        connectors.authenticate("new", pairing["code"])
    assert client.get(STATUS).json()["connectors"][0]["state"] == "expired"
    assert (
        client.post(
            "/connectors", json={"name": "unscoped", "site": "local"}
        ).status_code
        == 422
    )
    org = client.post(
        "/organizations", json={"name": "Other", "collector": "east"}
    ).json()
    client.headers["X-Stratum-Organization"] = org["id"]
    assert client.get(STATUS).status_code == 404
    assert (
        client.post(f"/connectors/{pairing['id']}/revoke", json={}).status_code == 404
    )
    del client.headers["X-Stratum-Organization"]
    login(client, "viewer")
    assert client.get(STATUS).status_code == 403
    assert client.post("/connectors", json=PAIR).status_code == 403


def test_organization_administrators_manage_their_own(client):
    """Full organization access is enough. Site administrators, other organizations
    and read-only accounts are refused on every route."""
    import connectors
    import db

    first = prepare(client)
    connectors.authenticate("cert1", first["code"])
    secret = "only-for-testing"
    people = {
        "olivia": {"access": "full"},
        "sid": {"access": "none", "sites": [{"site": SITE, "privilege": "full"}]},
        "rita": {"access": "read"},
    }
    for name, access in people.items():
        body = {"username": name, "password": secret, **access}
        assert client.post("/members", json=body).is_success
    created = client.post(
        "/organizations",
        json={
            "name": "Other",
            "collector": "east",
            "networks": "",
            "administrator": {"username": "otto", "password": secret},
        },
    )
    assert created.is_success, created.text
    other = created.json()["id"]
    with db.engine.begin() as c:
        db.run(
            c,
            "INSERT INTO hub_status(name,certificate_expires,updated) VALUES('hub',9,9)",
        )
    assert client.get(STATUS).json()["hub"]["certificate_expires"] == 9

    def routes(uid):
        one = f"/connectors/{uid}/"
        return [
            ("/connectors", dict(PAIR, name="branch-9")),
            (one + "prefer", {}),
            (one + "rotate", {}),
            (one + "update", {}),
            (one + "ports", {"syslog": 5514}),
            ("/connectors/failover", {"site": SITE, "mode": "standby"}),
            ("/connectors/updates", {"site": SITE, "mode": "manual"}),
            ("/connectors/patch", {"site": SITE}),
            (one + "uninstall", {}),
            (one + "revoke", {}),
            (one + "forget", {}),
            ("/connectors/local", {"name": SITE}),
        ]

    def state():
        with db.engine.connect() as c:
            return [
                [tuple(r) for r in db.run(c, "SELECT * FROM " + table)]
                for table in ("site_connectors", "remote_sites")
            ]

    before = state()
    for name in ("sid", "rita"):
        login(client, name)
        assert client.get(STATUS).status_code == 403
        assert client.get("/connectors/overview").status_code == 403
        for path, body in routes(first["id"]):
            assert client.post(path, json=body).status_code == 403, (name, path)
    # Another organization's administrator: neither from their own organization nor
    # by asking for this one.
    login(client, "otto")
    assert client.get(STATUS).status_code == 404
    listed = client.get("/connectors/overview").json()
    assert listed["connectors"] == [] and listed["setup"]["server_networks"] == ""
    for path, body in routes(first["id"]):
        assert client.post(path, json=body).status_code == 404, path
        asked = client.post(
            path, json=body, headers={"X-Stratum-Organization": "default"}
        )
        assert asked.status_code == 403, path
    assert state() == before

    login(client, "olivia")
    seen = client.get(STATUS).json()
    assert [c["id"] for c in seen["connectors"]] == [first["id"]]
    # The Connectors page says the same as the site's own dialog, and nothing secret.
    listed = client.get("/connectors/overview").json()
    assert listed["setup"] == seen["setup"]
    (row,) = listed["connectors"]
    assert (row["site"], row["name"]) == (SITE, seen["connectors"][0]["name"])
    for key in ("id", "state", "version", "update", "update_note", "last_seen"):
        assert row[key] == seen["connectors"][0][key], key
    assert "cert1" not in str(row) and first["code"] not in str(row)
    # What belongs to the whole server stays with platform administrators.
    assert seen["hub"] == {"certificate_expires": None, "certificate": None}
    assert seen["setup"]["server_networks"] == ""
    assert seen["setup"]["organization_networks"] == "192.0.2.0/24"
    second = client.post("/connectors", json=dict(PAIR, name="branch-2"))
    assert second.is_success and second.json()["code"]
    assert client.post(f"/connectors/{second.json()['id']}/forget", json={}).is_success
    for path, body in routes(first["id"])[1:10]:
        done = client.post(path, json=body)
        assert done.is_success, (path, done.text)
    assert client.get(STATUS).json()["connectors"] == []
    assert client.post("/connectors/local", json={"name": SITE}).is_success
    assert "issue connector code" in client.get("/audit").text
    # A public network, or a very large one, still takes a platform administrator.
    for wide in ("8.8.8.0/24", "10.0.0.0/8"):
        wider = {"name": SITE, "networks": "192.0.2.0/25, " + wide}
        assert client.post("/sites?original=" + SITE, json=wider).status_code == 422
    asked = client.get(STATUS, headers={"X-Stratum-Organization": other})
    assert asked.status_code == 403


def test_loopback(client, monkeypatch, tmp_path):
    import connection_checks
    import connector
    import connector_hub
    import connector_lab
    import db
    import drivers
    import poll

    pairing = prepare(client)
    host = "127.0.0.1"
    root = tmp_path / "pki"
    connector_lab.generate(root, host, 2)
    site = root / "site"
    code = site / "pairing-code"
    code.write_text(pairing["code"])
    monkeypatch.setattr(connector, "PERIOD", 0.08)
    # Syslog intake at the site: a real UDP listener on a free port. Messages are
    # injected with the device's address (a test cannot send from 192.0.2.x).
    import site_receiver

    boxes = []

    class Box(site_receiver.Intake):
        def __init__(self):
            super().__init__(tmp_path / "intake", accept=lambda address: True)
            boxes.append(self)

        async def start(self, kinds=None, host="0.0.0.0", ports=None):
            return await super().start({"udp"}, "127.0.0.1", {"udp": 0})

    monkeypatch.setattr(site_receiver, "Intake", Box)
    monkeypatch.setenv("CONNECTOR_INTAKE", "udp")
    flows = connector.flow_collector.Collector(accept=lambda address: True)
    flows.host = "127.0.0.1"
    monkeypatch.setattr(connector, "FLOWS", flows)
    monkeypatch.setattr(connector.flow_collector, "EARLY", 0)
    calls = []
    version = {
        "chassis_id": "Lab-N9K",
        "proc_board_id": "SIM-20",
        "kickstart_ver_str": "10.3(4)",
        "unwanted": "vendor-output",
    }
    port = {"interface": "Eth1/1", "state": "connected", "vlan": "10", "speed": "10G"}

    def responder(request):
        command = json.loads(request.content)["ins_api"]["input"]
        calls.append((request.url.host, command))
        assert request.headers["authorization"].startswith("Basic ")
        body = (
            version
            if command == "show version"
            else {"TABLE_interface": {"ROW_interface": port}}
        )
        if command == "show port-security address":
            body = {
                "TABLE_eth_port_sec_mac_addrs": {
                    "ROW_eth_port_sec_mac_addrs": {
                        "if_index": "Ethernet1/1",
                        "mac_addr": "0200.0000.00cd",
                        "vlan_id": "10",
                        "type": "Sticky_Mac",
                    }
                }
            }
        if command == "show mac address-table":
            body = {
                "TABLE_mac_address": {
                    "ROW_mac_address": {
                        "disp_type": "dynamic",
                        "disp_vlan": "10",
                        "disp_port": "Eth1/1",
                        "disp_mac_addr": "0200.0000.00ab",
                    }
                }
            }
        if command == "show ip arp":
            body = {
                "TABLE_adj": {
                    "ROW_adj": {
                        "mac": "0200.0000.00ab",
                        "intf-out": "Vlan10",
                        "ip-addr-out": "192.0.2.99",
                    }
                }
            }
        return httpx.Response(
            200,
            json={"ins_api": {"outputs": {"output": {"body": body, "code": "200"}}}},
        )

    class Answering:
        def echo(self, timeout):
            return 0.0015

        def close(self):
            pass

    speed = {"down_mbps": 93.5, "bytes": 1, "server": "speed.example.net"}
    monkeypatch.setattr(connector.wan_speed.Test, "run", lambda self: speed)
    transport = httpx.MockTransport(responder)
    monkeypatch.setitem(drivers.DRIVERS, "nxos", lambda: drivers.Nexus(transport))
    monkeypatch.setattr(
        site_jobs,
        "ConnectionMonitor",
        lambda p: drivers.ConnectionMonitor(p, transport),
    )

    async def wait_for(fn):
        async with asyncio.timeout(15):
            while not fn():
                await asyncio.sleep(0.05)

    async def exercise():
        requested = int(os.getenv("STRATUM_TEST_CONNECTOR_PORT", "0"))
        async with connector_hub.listener(host, requested, root / "hub") as server:
            bound = server.sockets[0].getsockname()[1]
            assert not requested or bound == requested
            endpoint = f"wss://{host}:{bound}{connector.PATH}"
            # A code alone is insufficient. A trusted but unpaired certificate also fails.
            anonymous = ssl.create_default_context(cafile=site / "ca.pem")
            with pytest.raises((OSError, connector.WebSocketException, EOFError)):
                async with connect(endpoint, ssl=anonymous, proxy=None) as ws:
                    await ws.send(pairing["code"])
                    await ws.recv()
            monkeypatch.setattr(connector, "PORT", bound)
            await connector.probe(host, site)
            assert client.get(STATUS).json()["connectors"][0]["state"] == "pending"
            assert not calls
            agent = asyncio.create_task(connector.run(host, site, port=bound))
            try:
                await wait_for(lambda: len(calls) >= 12 or agent.done())
                if agent.done():
                    agent.result()
                assert calls == [
                    (device["address"], "show version"),
                    (device["address"], "show interface status"),
                    (device["address"], "show lldp neighbors detail"),
                    (device["address"], "show cdp neighbors detail"),
                    (device["address"], "show mac address-table"),
                    (device["address"], "show ip arp"),
                    (device["address"], "show port-security address"),
                    (device["address"], "show interface status err-disabled"),
                    # Cables and optics (drivers.LinkMonitor)
                    (device["address"], "show interface"),
                    (device["address"], "show interface transceiver details"),
                    # A VXLAN fabric (drivers.FabricMonitor)
                    (device["address"], "show nve interface nve 1"),
                    (device["address"], "show bgp l2vpn evpn summary"),
                ]
                code.unlink()
                # Lose the link before the first sample is acknowledged.
                for ws in list(server.connections):
                    await ws.close()

                def saved():
                    with db.engine.connect() as c:
                        return db.run(c, "SELECT COUNT(*) FROM samples").scalar() == 1

                await wait_for(saved)
                assert len(calls) == 12
                # Syslog from a site device reaches the hub inside the channel.
                boxes[0].syslog(
                    b"<187>%LINK-3-UPDOWN: Interface Ethernet1/1, changed state to down",
                    device["address"],
                    "udp",
                )

                def logged():
                    with db.engine.connect() as c:
                        return db.run(
                            c, "SELECT kind,subject,via FROM syslog_messages"
                        ).first()

                await wait_for(logged)
                assert tuple(logged()) == ("link_down", "Eth1/1", pairing["id"])
                # The connector drops its copy only after the hub's reply arrives.
                await wait_for(lambda: not boxes[0].buffer)
                assert boxes[0].status()["listening"]["udp"]
                # Flow analysis: the hub's setting opens the ports at the site, and what
                # a device sent comes back as sums per conversation.
                from test_flow_collector import free, v5

                ports = {"netflow_port": free(), "sflow_port": free()}
                on = {"site": SITE, "enabled": True, **ports}
                assert client.post("/flows/settings", json=on).is_success
                await wait_for(lambda: len(flows.open) == 2)

                def listening():
                    [row] = client.get("/flows?site=" + SITE).json()["sites"]
                    return row["connectors"][0]["state"] == "ready"

                await wait_for(listening)
                record = ("192.0.2.99", "198.51.100.1", 6, 50000, 443, 1, 2, 5000, 5)
                flows.receive(v5([record]), device["address"])
                await wait_for(lambda: client.get("/flows").json()["exporters"])
                [sender] = client.get("/flows").json()["exporters"]
                assert (sender["address"], sender["bytes"]) == (device["address"], 5000)
                await wait_for(lambda: not flows.queue)
                assert client.post("/flows/settings", json=on | {"enabled": False}).is_success  # fmt: skip
                await wait_for(lambda: not flows.open)
                # A synthetic check: added on the hub, run at the site, shown on the hub.
                # An address outside the management networks is refused right there.
                check = {"name": "Metadata", "kind": "http"}
                check["spec"] = {"url": "http://169.254.169.254/latest"}
                added = client.post("/synthetics", json=check)
                assert added.status_code == 201

                def judged():
                    [found] = client.get("/synthetics?site=" + SITE).json()["checks"]
                    return found["places"][0]["last"]

                await wait_for(judged)
                assert "management networks" in judged()["problem"]
                await wait_for(lambda: not connector.SYNTHETICS.results)
                uid = added.json()["id"]
                assert client.post(f"/synthetics/{uid}/remove", json={}).is_success
                await wait_for(lambda: not connector.SYNTHETICS.checks)
                # A speed test runs at the site and reports through the same channel.
                started = await asyncio.to_thread(
                    client.post, "/speedtests", json={"site": SITE}
                )
                assert started.status_code == 201, started.text

                def measured():
                    test = client.get("/speedtests?site=" + SITE).json()["tests"][0]
                    return test["result"]

                await wait_for(measured)
                assert measured()["down_mbps"] == 93.5
                # Like syslog, the report is dropped once the hub's reply arrives.
                await wait_for(lambda: connector.SPEED.message()["report"] is None)
                # A ping test: asked for on the hub, sent from the site.
                monkeypatch.setattr(
                    connector.PINGS,
                    "test",
                    lambda job, permitted, progress: connector.ping_probe.test(
                        job, permitted, progress, lambda *_: Answering(), every=0.01
                    ),
                )
                asked = {"site": SITE, "address": device["address"], "count": 5}
                asked = await asyncio.to_thread(client.post, "/pings", json=asked)
                assert asked.status_code == 201, asked.text

                def pinged():
                    return client.get("/pings?site=" + SITE).json()["tests"][0]

                await wait_for(lambda: pinged()["finished"])
                assert pinged()["state"] == "done" and pinged()["average_ms"] == 1.5
                await wait_for(lambda: connector.PINGS.message()["report"] is None)
                # An exposure scan: asked for on the hub, run at the site.
                probe = connector.site_scan_probe

                class Quiet(probe.Line):
                    async def knock(self, address, port):
                        return address == device["address"] and port == 23 or None

                    async def talk(self, address, port, say=None, **more):
                        return b"login: ", None

                def look(job, permitted, tell, found, stopped):
                    swap = {
                        "line": Quiet(probe.Pace(5000, 4, 4, 1, False)),
                        "ping": lambda address: None,
                        "ask": lambda *_: None,
                        "names": lambda address: None,
                        "neighbors": dict,
                    }
                    ports = (22, 23)
                    monkeypatch.setattr(probe, "KNOCK", ports)
                    monkeypatch.setattr(probe, "COMMON", ports)
                    scan = probe.Scan(job, permitted, tell, found, stopped, **swap)
                    return asyncio.run(scan.run())

                monkeypatch.setattr(connector.SCANS, "scan", look)
                asked = {"site": SITE, "kind": "network", "networks": "192.0.2.16/28"}
                asked = await asyncio.to_thread(client.post, "/site-scans", json=asked)
                assert asked.status_code == 201, asked.text

                def scanned():
                    return client.get("/site-scans?site=" + SITE).json()["scans"][0]

                await wait_for(lambda: scanned()["finished"])
                assert (scanned()["state"], scanned()["scanned"]) == ("done", 14)
                found = client.get("/site-scans/results?site=" + SITE).json()["hosts"]
                assert [h["address"] for h in found] == [device["address"]]
                assert found[0]["findings"][0]["title"] == "Telnet is on"
                await wait_for(lambda: connector.SCANS.message()["report"] is None)
                report = next(iter(client.get("/wired").json().values()))
                assert report["entries"][0]["ip"] == "192.0.2.99"
                assert "02:00:00:00:00:ab" not in client.get("/inventory").text
                assert (
                    client.get(STATUS).json()["connectors"][0]["state"] == "connected"
                )
                with pytest.raises(ConnectionClosed):
                    async with connect(
                        endpoint,
                        ssl=connector.tls(root / "site-2", server=False),
                        proxy=None,
                    ) as ws:
                        await ws.send(pairing["code"])
                        await ws.recv()
                test = dict(device, address="192.0.2.21", platform="nxos")
                del test["name"]
                response = await asyncio.to_thread(
                    client.post, "/devices/test-connection", json=test
                )
                assert response.is_success and response.json()["serial"] == "SIM-20"
                assert calls[-1] == ("192.0.2.21", "show version")
                assert not connection_checks.claim()
                inventory = client.get("/inventory")
                assert (
                    "vendor-output" not in inventory.text
                    and "fixture-secret" not in inventory.text
                )
                assert (
                    inventory.json()["devices"][0]["latest"]["ports"][0]["state"]
                    == "connected"
                )
                assert "02:00:00:00:00:cd" not in inventory.text
                uid = inventory.json()["devices"][0]["id"]
                assert (
                    client.get(f"/wired?device={uid}").json()[uid]["secure"][0]["mac"]
                    == "02:00:00:00:00:cd"
                )
                assert poll.claim()["address"] == "192.0.2.160"
                assert not poll.claim()
                assert client.post(
                    f"/connectors/{pairing['id']}/revoke", json={}
                ).is_success
                await wait_for(lambda: not server.connections)
            finally:
                agent.cancel()
                await asyncio.gather(agent, return_exceptions=True)

    asyncio.run(exercise())


def test_remote_controller_and_routes(client, monkeypatch):
    import connectors
    import db
    import drivers
    import routing
    from test_wireless import controller_responses

    pairing = prepare(client)
    monkeypatch.setenv("STRATUM_ROUTING", "1")
    identity = connectors.authenticate("lab", pairing["code"])
    job = site_exchange(identity, EMPTY)["poll"]
    # No SSH key confirmed yet; the connector then offers the one it is shown.
    assert job["routing"] is True and job["host_key"] is None
    tables = dict.fromkeys(routing.NX)
    tables["BGP"] = routing.normalize(
        "BGP", "192.0.2.2 4 64512 501 500 145 0 0 00:12:34 30"
    )
    sample = {"status": "online", "release": "10.3(4)", "_routing": tables}
    result = {"poll": {"id": job["id"], "result": sample}, "check": None}
    assert not site_exchange(identity, result)
    assert not site_exchange(identity, result)
    with db.engine.connect() as c:
        assert db.run(c, "SELECT COUNT(*) FROM samples").scalar_one() == 1
        uid = db.run(c, "SELECT id FROM devices WHERE name='lab'").scalar_one()
    routes = client.get(f"/devices/{uid}/routing").json()
    assert routes["tables"]["BGP"][0]["prefixes"] == 30

    fixtures = controller_responses()

    def respond(request):
        path = request.url.path.removeprefix("/restconf/data/")
        return httpx.Response(200, json=fixtures[path])

    monkeypatch.setitem(
        drivers.DRIVERS,
        "c9800",
        lambda: drivers.Catalyst9800(httpx.MockTransport(respond)),
    )
    ap_device = dict(device, name="wireless", address="192.0.2.22", platform="c9800")
    controller = client.post("/devices", json=ap_device).json()["id"]
    dispatched = site_exchange(identity, EMPTY)["poll"]
    assert dispatched["address"] == ap_device["address"]
    report = asyncio.run(site_jobs.perform("poll", dispatched))
    assert report["result"]["status"] == "online"
    assert not site_exchange(identity, {"poll": report, "check": None})
    inventory = client.get("/inventory")
    assert "_wlans" not in inventory.text and "Dormant" not in inventory.text
    assert (
        client.get("/wireless/ssids").json()[controller]["networks"][0]["ssid"]
        == " Quiet "
    )
    assert "_ap_reports" not in inventory.text
    ap = report["result"]["access_points"][0]["id"]
    private = client.get(f"/devices/{controller}/access-points/{ap}").json()
    assert private["ssids"] == ["Lab WiFi", "Unused network"]
    assert len(private["clients"][0]["id"]) == 32


def test_edge_scope(monkeypatch):

    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/25")
    assert (
        asyncio.run(site_jobs.execute("poll", {"address": "192.0.2.190"}))["reason"]
        == "Outside permitted ranges"
    )


def test_redundant_pair(client):
    """Two site hosts cover one site: shared work, then active/standby with failback."""
    import connectors
    import db

    first = prepare(client)
    assert client.post(
        "/devices", json=dict(device, name="lab-2", address="192.0.2.21")
    ).is_success
    second = client.post("/connectors", json=dict(PAIR, name="branch-2")).json()
    a = connectors.authenticate("cert-a", first["code"])
    view = client.get(STATUS).json()
    assert view["redundancy"] == "single" and view["failover"] == "shared"
    b = connectors.authenticate("cert-b", second["code"])

    # Shared: each connector leases a different device. Nothing is polled twice.
    one, two = site_exchange(a, EMPTY)["poll"], site_exchange(b, EMPTY)["poll"]
    assert {one["address"], two["address"]} == {"192.0.2.20", "192.0.2.21"}
    view = client.get(STATUS).json()
    assert view["redundancy"] == "redundant"
    assert [c["role"] for c in view["connectors"]] == ["sharing", "sharing"]
    assert (
        view["connectors"][0]["preferred"]
        and view["connectors"][0]["name"] == "branch-1"
    )
    done = {"status": "error", "reason": "Monitoring unavailable"}
    site_exchange(b, {"poll": {"id": two["id"], "result": done}, "check": None})
    assert client.get(STATUS).json()["connectors"][1]["results"] == 1

    # Standby: only the preferred connector claims. The standby still delivers its lease.
    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET until_at=0,due=0,lease=NULL,remote_owner=NULL")
        db.run(c, "UPDATE site_connectors SET connected_at=0")
    bad = {"site": SITE, "mode": "primary"}
    assert client.post("/connectors/failover", json=bad).status_code == 422
    assert client.post(
        "/connectors/failover", json={"site": SITE, "mode": "standby"}
    ).is_success
    assert site_exchange(b, EMPTY) == {"role": "standby"}
    job = site_exchange(a, EMPTY)
    assert job["role"] == "active" and job["poll"]
    view = client.get(STATUS).json()
    assert [c["role"] for c in view["connectors"]] == ["active", "standby"]

    # The active host goes away: the standby takes new work at once.
    connectors.disconnect(a)
    taken = site_exchange(b, EMPTY)
    assert (
        taken["role"] == "active" and taken["poll"]["address"] != job["poll"]["address"]
    )
    assert client.get(STATUS).json()["redundancy"] == "degraded"

    # It returns, but waits out the hold-down so a flapping link cannot bounce work.
    a = connectors.authenticate("cert-a", "")
    assert site_exchange(a, EMPTY) == {"role": "standby"}
    with db.engine.begin() as c:
        db.run(c, "UPDATE site_connectors SET connected_at=0")
    assert site_exchange(a, EMPTY)["role"] == "active"
    assert site_exchange(b, EMPTY) == {"role": "standby"}

    # An administrator can prefer the other host.
    assert client.post(f"/connectors/{second['id']}/prefer", json={}).is_success
    assert site_exchange(b, EMPTY)["role"] == "active"
    view = client.get(STATUS).json()
    assert (
        view["connectors"][0]["name"] == "branch-2"
        and view["connectors"][0]["preferred"]
    )
    assert "cert-a" in client.get(STATUS).text  # fingerprints only, never keys or codes
    assert first["code"] not in client.get(STATUS).text
    assert "prefer connector" in client.get("/audit").text

    # Another organization and non-administrators cannot change failover.
    org = client.post(
        "/organizations", json={"name": "Other", "collector": "east"}
    ).json()
    client.headers["X-Stratum-Organization"] = org["id"]
    assert client.post(f"/connectors/{first['id']}/prefer", json={}).status_code == 404
    assert (
        client.post(
            "/connectors/failover", json={"site": SITE, "mode": "shared"}
        ).status_code
        == 404
    )
    del client.headers["X-Stratum-Organization"]
    login(client, "viewer")
    assert client.post(f"/connectors/{first['id']}/prefer", json={}).status_code == 403
