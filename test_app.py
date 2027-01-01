import asyncio
import json
from pathlib import Path

import httpx
import pytest
import yaml

device = {
    "name": "lab",
    "address": "192.0.2.20",
    "site": "sandbox",
    "username": "monitor",
    "password": "fixture-secret",
}


def login(c, role="admin"):
    assert c.post(
        "/login", json={"username": role, "password": "only-for-testing"}
    ).is_success


def test_security(client):
    assert client.get("/inventory").status_code == 401
    assert client.post("/login", headers={"x-stratum": ""}).status_code == 403
    login(client, "viewer")
    assert client.post("/devices", json=device).status_code == 403
    assert client.get("/audit").status_code == 403
    client.post("/logout")
    assert client.get("/inventory").status_code == 401
    login(client)
    assert (
        client.post("/devices", json=dict(device, address="127.0.0.1")).status_code
        == 422
    )
    assert (
        "fixture-secret"
        not in client.post("/devices", json=dict(device, address="bad")).text
    )


@pytest.mark.parametrize("mode", ["single", "list", "partial", "timeout"])
def test_poll(client, mode):
    import db
    import poll
    from drivers import Nexus

    login(client)
    uid = client.post("/devices", json=device).json()["id"]
    assert client.post("/devices", json=device).status_code == 409
    calls = []

    def respond(req):
        calls.append((str(req.url), json.loads(req.content)["ins_api"]["input"]))
        if mode == "timeout":
            raise httpx.ReadTimeout("timeout")
        row = {
            "interface": "Eth1/1",
            "state": "connected",
            "speed": "10G",
            "vlan": "10",
        }
        version = {"chassis_id": "Nexus test", "kickstart_ver_str": "9.2( simulated )"}
        ports = {"TABLE_interface": {"ROW_interface": [row] if mode == "list" else row}}
        output = {
            "code": "400" if mode == "partial" and len(calls) == 2 else "200",
            "body": version if len(calls) == 1 else ports,
        }
        return httpx.Response(200, json={"ins_api": {"outputs": {"output": output}}})

    driver = Nexus(httpx.MockTransport(respond))
    assert asyncio.run(poll.once(driver))
    assert not asyncio.run(poll.once(driver))
    assert calls == [
        ("https://192.0.2.20/ins", s)
        for s in {
            "timeout": ["show version"],
            "partial": ["show version", "show interface status"],
        }.get(
            mode,
            # Cables and optics are read beside the first poll (drivers.LinkMonitor).
            [
                "show version",
                "show interface status",
                "show interface",
                "show interface transceiver details",
                # Whether it is part of a VXLAN fabric (drivers.FabricMonitor).
                "show nve interface nve 1",
                "show bgp l2vpn evpn summary",
            ],
        )
    ]
    inv = client.get("/inventory")
    assert "fixture-secret" not in inv.text
    latest = inv.json()["devices"][0]["latest"]
    assert latest["status"] == {"partial": "partial", "timeout": "error"}.get(
        mode, "online"
    )
    if mode in ("single", "list"):
        assert latest["ports"][0]["state"] == "connected"
    assert client.get(f"/devices/{uid}/history").json() == [latest]
    assert client.post(f"/devices/{uid}/refresh").is_success
    assert poll.claim() and not poll.claim()
    with db.engine.connect() as c:
        assert "fixture-secret" not in db.run(c, "SELECT secret FROM devices").scalar()


def test_specs():
    assert "api" in yaml.safe_load(Path("compose.yaml").read_text())["services"]
    assert {d["kind"] for d in yaml.safe_load_all(Path("k8s.yaml").read_text())} >= {
        "Deployment",
        "Service",
    }


def test_web(client):
    import re

    page = client.get("/")
    assert page.status_code == 200
    assert "frame-ancestors 'none'" in page.headers["content-security-policy"]
    js = "".join(
        client.get(p).text
        for p in (
            "/appearance.js",
            "/app.js",
            "/visuals.js",
            "/switch_models.js",
            "/ap.js",
            "/vpc.js",
            "/network.js",
            "/enroll.js",
            "/unifi_hosted.js",
            "/add_firewall.js",
            "/site_vpn.js",
            "/watchguard_setup.js",
            "/meraki_networks.js",
            "/switch.js",
            "/portconfig.js",
            "/switchsetup.js",
            "/firewallsetup.js",
            "/wirelesssetup.js",
            "/unifisetup.js",
            "/operations.js",
            "/diagram.js",
            "/diagram3d.js",
            "/scenes.js",
            "/race.js",
            "/monitor.js",
            "/discovery.js",
            "/siteclients.js",
            "/clientdetail.js",
            "/vlans.js",
            "/schedules.js",
            "/rollouts.js",
            "/workflows.js",
            "/settings.js",
            "/signin_setup.js",
            "/access_setup.js",
            "/administrators.js",
            "/onboarding.js",
            "/connectors.js",
            "/connector_stock.js",
            "/connector_features.js",
            "/connector_self.js",
            "/connector_web.js",
        )
    )
    assert client.get("/style.css").status_code == 200
    assert client.get("/appearance.css").status_code == 200
    refs = set(re.findall(r"\$\('([a-z-]+)'\)", js))
    assert refs <= set(re.findall(r'id="([a-z-]+)"', page.text + js))
    assert client.get("/openapi.json").status_code == 401
    login(client)
    assert "/devices" in client.get("/openapi.json").json()["paths"]
    assert client.get("/health").json()["ready"]


def test_branding(client):
    page = client.get("/").text
    assert page.count('src="./stratum.svg"') == 3
    assert 'rel="icon" type="image/svg+xml" href="./stratum.svg"' in page
    mark = client.get("/stratum.svg")
    assert mark.headers["content-type"].startswith("image/svg+xml")
    assert mark.content == Path("stratum.svg").read_bytes()
    # The Havron theme keeps the earlier logo.
    logo = client.get("/stratum.png")
    assert logo.status_code == 200
    assert logo.headers["content-type"] == "image/png"
    assert logo.content == Path("stratum.png").read_bytes()
    assert client.get("/security.png").content == Path("security.png").read_bytes()
    sheet = client.get("/navigation.png")
    assert sheet.headers["content-type"] == "image/png"
    assert sheet.content == Path("navigation.png").read_bytes()
    assert "./navigation.png" in client.get("/appearance.css").text
    assert "!navigation.png" in Path(".dockerignore").read_text().splitlines()
    assert "navigation.png" in Path("Dockerfile").read_text().split()
    wizards = client.get("/wizards.png")
    assert wizards.headers["content-type"] == "image/png"
    assert wizards.content == Path("wizards.png").read_bytes()
    assert "./wizards.png" in client.get("/appearance.css").text
    assert "!wizards.png" in Path(".dockerignore").read_text().splitlines()
    assert "wizards.png" in Path("Dockerfile").read_text().split()
    assert logo.content.startswith(b"\x89PNG\r\n\x1a\n")


def test_relative_assets(client, monkeypatch, tmp_path):
    import re
    from urllib.parse import urljoin

    monkeypatch.chdir(tmp_path)
    page = client.get("/index.html").text
    assert page == client.get("/").text
    assets = set(re.findall(r'(?:src|href)="(\./[^"]+)"', page))
    # Download links must resolve below the console prefix and require sign-in.
    downloads = set(re.findall(r'<a href="(\./[^"]+)" download\b', page))
    assert downloads == {
        "./connectors/download/Stratum-Site-Connector-x64.msi",
        "./connectors/download/Stratum-DHCP-DNS-Agent-x64.msi",
        "./connectors/download/stratum-site-connector.zip",
        "./connectors/box-kit",
    }
    for path in downloads:
        assert urljoin("/console/", path) == "/console/" + path[2:]
        assert client.get(path[1:]).status_code == 401
    assets -= downloads
    css = client.get("/style.css").text
    # A picture inside the stylesheet is no file.
    assets.update(re.findall(r'url\("(?!data:)([^"]+)"\)', css))
    assert assets == {
        "./stratum.svg",
        "./style.css",
        "./appearance.js",
        "./fabric.js",
        "./releases.js",
        "./platforms.js",
        "./appearance.css",
        "./app.js",
        "./ap.js",
        "./vpc.js",
        "./network.js",
        "./enroll.js",
        "./unifi_hosted.js",
        "./add_firewall.js",
        "./site_vpn.js",
        "./watchguard_setup.js",
        "./meraki_networks.js",
        "./switch.js",
        "./portconfig.js",
        "./switchsetup.js",
        "./firewallsetup.js",
        "./wirelesssetup.js",
        "./unifisetup.js",
        "./operations.js",
        "./diagram.js",
        "./diagram3d.js",
        "./scenes.js",
        "./race.js",
        "./motion.css",
        "./monitor.js",
        "./discovery.js",
        "./siteclients.js",
        "./clientdetail.js",
        "./vlans.js",
        "./ipam.js",
        "./lan_threats.js",
        "./firewall_feeds.js",
        "./lookalikes.js",
        "./dns_blocking.js",
        "./threat_feeds.js",
        "./security_overview.js",
        "./cables.js",
        "./timeline.js",
        "./incidents.js",
        "./wifi_health.js",
        "./quarantine.js",
        "./auto_quarantine.js",
        "./quarantine_network.js",
        "./service_accounts.js",
        "./rotation.js",
        "./replacement.js",
        "./netsearch.js",
        "./impact.js",
        "./notes.js",
        "./assets.js",
        "./schedules.js",
        "./rollouts.js",
        "./settings.js",
        "./signin_setup.js",
        "./access_setup.js",
        "./administrators.js",
        "./onboarding.js",
        "./local_ai.js",
        "./local_ai.css",
        "./workflows.css",
        "./workflows.js",
        "./config_backups.js",
        "./alerts.js",
        "./compliance.js",
        "./device_tests.js",
        "./packet_captures.js",
        "./pings.js",
        "./exposure.js",
        "./segmentation.js",
        "./approvals.js",
        "./audit_log.js",
        "./commands.js",
        "./syslog.js",
        "./firewall.js",
        "./flows.js",
        "./decrypted.js",
        "./port_mirror.js",
        "./intrusion.js",
        "./dns_lookups.js",
        "./decoys.js",
        "./flare.js",
        "./plugins.js",
        "./radius.js",
        "./synthetics.js",
        "./call_quality.js",
        "./traffic.js",
        "./connectors.js",
        "./connector_stock.js",
        "./connector_features.js",
        "./connector_self.js",
        "./connector_web.js",
        "./sensor.js",
        "./issues.js",
        "./recommendations.js",
        "./automations.js",
        "./automations.css",
        "./cves.js",
        "./suspicious.js",
        "./behavior.js",
        "./wireless_view.js",
        "./app_logos.js",
        "./app_icons.js",
        "./firewall_vendors.js",
        "./vpn.js",
        "./vpnclients.js",
        "./firewall_rules.js",
        "./ups.js",
        "./virtual.js",
        "./history.js",
        "./capacity.js",
        "./reports.js",
        "./setup_guide.js",
        "./account.js",
        "./signin.js",
        "./sitemap.js",
        "./wan.js",
        "./internet.js",
        "./outages.js",
        "./troubleshooting.js",
        "./offboard.js",
        "./vendor/xterm.js",
        "./vendor/addon-fit.js",
        "./vendor/xterm.css",
        "./visuals.js",
        "./switch_models.js",
        "./fabric.svg",
        "./inter.woff2",
    }
    for asset in assets:
        assert urljoin("/console/", asset) == "/console/" + asset[2:]
        assert client.get(asset[1:]).status_code == 200
    assert client.get("/fabric.svg").headers["content-type"] == "image/svg+xml"
    font = client.get("/inter.woff2")
    assert font.content.startswith(b"wOF2")
    assert font.headers["content-type"] == "font/woff2"
    assert "SIL Open Font License" in client.get("/INTER-LICENSE.txt").text


def test_activity(client, monkeypatch):
    import api
    import db

    assert client.get("/activity").status_code == 401
    login(client)
    end = db.now()
    monkeypatch.setattr(api, "now", lambda: end)
    uid = client.post("/devices", json=device).json()["id"]
    with db.engine.begin() as c:
        for age, status in [
            (0, "online"),
            (1, "error"),
            (3599, "partial"),
            (3600, "online"),
        ]:
            db.run(
                c,
                "INSERT INTO samples(device,stamp,payload) VALUES(:id, :t, :payload)",
                id=uid,
                t=end - age,
                payload=json.dumps({"status": status}),
            )
    login(client, "viewer")
    buckets = client.get("/activity?site=sandbox").json()["buckets"]
    assert len(buckets) == 24
    assert buckets[0]["partial"] == buckets[-1]["error"] == buckets[-1]["online"] == 1
    assert sum(b["online"] for b in buckets) == 1
    assert (
        sum(b["online"] for b in client.get("/activity?hours=24").json()["buckets"])
        == 2
    )
    assert client.get("/activity?site=other").json()["buckets"][-1]["online"] == 0
    assert client.get("/activity?hours=2").status_code == 422


def test_lease_recovery(client):
    import db
    import poll

    login(client)
    uid = client.post("/devices", json=device).json()["id"]
    prior = poll.claim()
    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET until_at=0")
    current = poll.claim()
    poll.record(prior, {"status": "error"})
    poll.record(current, {"status": "online"})
    samples = client.get(f"/devices/{uid}/history").json()
    assert [s["status"] for s in samples] == ["online"]


def test_cluster_rejects_sqlite(client, monkeypatch):
    from sqlalchemy import create_engine

    import db

    monkeypatch.setattr(db, "engine", create_engine("sqlite://"))
    monkeypatch.setenv("KUBERNETES_SERVICE_HOST", "test")
    with pytest.raises(RuntimeError, match="PostgreSQL"):
        db.init()


def test_enrollment_setting(client, monkeypatch):
    login(client)
    assert client.get("/inventory").json()["enrollment_enabled"]
    monkeypatch.setenv("MANAGEMENT_CIDRS", "")
    assert not client.get("/inventory").json()["enrollment_enabled"]
    assert client.post("/devices", json=device).status_code == 422


def test_release_receipt_is_personal(client):
    url = "/account/release-seen"
    receipt = {"previous": "", "release": "abcd01234567"}
    assert client.post(url, json=receipt).status_code == 401
    login(client, "viewer")
    assert client.get("/inventory").json()["release_seen"] == ""
    assert client.post(url, json=dict(receipt, release="unexpected")).status_code == 422
    assert client.post(url, json=dict(receipt, name="admin")).status_code == 422
    assert client.post(url, json=receipt).is_success
    assert client.post(url, json=dict(receipt, release="000000000001")).is_success
    assert client.get("/inventory").json()["release_seen"] == receipt["release"]
    login(client)
    assert client.get("/inventory").json()["release_seen"] == ""


def test_dockerfile_copies_only_files_the_build_context_keeps():
    """A file named in a COPY line but missing from .dockerignore fails the build."""
    import fnmatch
    import pathlib

    root = pathlib.Path(__file__).parent
    kept = [
        line[1:]
        for line in (root / ".dockerignore").read_text().split()
        if line.startswith("!")
    ]
    for name in ("Dockerfile", "Dockerfile.connector"):
        for line in (root / name).read_text().splitlines():
            if not line.startswith("COPY ") or "--from" in line:
                continue
            for item in line.split()[1:-1]:
                assert any(fnmatch.fnmatch(item, k) for k in kept), (name, item)
