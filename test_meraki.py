"""Cisco Meraki Dashboard API, syslog and SNMP traps with sanitized fixtures.

No DNS or Dashboard traffic: httpx.MockTransport answers in the shapes of the
Dashboard API v1 reference (developer.cisco.com/meraki/api-v1). Serials, MACs and
names are made up; addresses are documentation ranges.
"""

import asyncio
import json
import sys

import httpx
import pytest

import drivers
import meraki
import syslog_intake

KEY = "fixture-dashboard-key"
ORG = "549236"
HOST = "api.meraki.com"
NET_HQ, NET_BRANCH = "L_6463", "N_7741"
MS1, MS2, MX1 = "Q2HP-AAAA-0001", "Q2HP-AAAA-0002", "Q2KN-BBBB-0001"

ORGS = [
    {"id": ORG, "name": "Acme", "api": {"enabled": True}},
    {"id": "778899", "name": "Other Co", "api": {"enabled": True}},
]
NETWORKS = [
    {"id": NET_HQ, "name": "HQ", "productTypes": ["switch", "appliance"]},
    {"id": NET_BRANCH, "name": "Branch", "productTypes": ["switch"]},
]
INVENTORY = [
    {
        "name": "hq-core",
        "serial": MS1,
        "mac": "e0:55:3d:00:00:01",
        "networkId": NET_HQ,
        "productType": "switch",
        "model": "MS250-48FP",
        "lanIp": "192.0.2.31",
        "firmware": "switch-17-1-4",
        "tags": ["core"],
    },
    {
        "name": "branch-access",
        "serial": MS2,
        "mac": "e0:55:3d:00:00:02",
        "networkId": NET_BRANCH,
        "productType": "switch",
        "model": "MS120-8",
        "lanIp": None,
        "firmware": "switch-16-9",
        "tags": [],
    },
    {
        "name": "hq-edge",
        "serial": MX1,
        "mac": "e0:55:3d:00:00:03",
        "networkId": NET_HQ,
        "productType": "appliance",
        "model": "MX85",
        "lanIp": None,
        "firmware": "wired-18-211-2",
        "tags": [],
    },
    {
        "name": "camera",
        "serial": "Q2CV-CCCC-0001",
        "networkId": NET_HQ,
        "productType": "camera",
        "model": "MV12",
    },
]
AVAILABILITY = [
    {"serial": MS1, "status": "online", "productType": "switch"},
    {"serial": MS2, "status": "alerting", "productType": "switch"},
    {"serial": MX1, "status": "online", "productType": "appliance"},
]
STATUSES = [
    {"serial": MS2, "lanIp": "192.0.2.32", "status": "alerting"},
    {"serial": MX1, "lanIp": "192.0.2.1", "publicIp": "198.51.100.10"},
]
UPLINKS = [
    {
        "networkId": NET_HQ,
        "serial": MX1,
        "model": "MX85",
        "highAvailability": {"enabled": False, "role": "primary"},
        "uplinks": [
            {
                "interface": "wan1",
                "status": "active",
                "ip": "203.0.113.2",
                "gateway": "203.0.113.1",
                "publicIp": "198.51.100.10",
                "ipAssignedBy": "static",
            },
            {"interface": "wan2", "status": "failed", "ip": None},
        ],
    }
]
PORTS = [
    {
        "serial": MS1,
        "name": "hq-core",
        "model": "MS250-48FP",
        "network": {"id": NET_HQ, "name": "HQ"},
        "ports": [
            {
                "portId": "1",
                "enabled": True,
                "status": "Connected",
                "isUplink": False,
                "speed": "1 Gbps",
                "duplex": "full",
                "poe": {"isAllocated": True},
                "errors": [],
                "warnings": ["Port is on a different VLAN than its peer"],
                "securePort": {"active": False},
            },
            {
                "portId": "2",
                "enabled": True,
                "status": "Disconnected",
                "speed": "",
                "duplex": "",
                "poe": {"isAllocated": False},
            },
            {"portId": "3", "enabled": False, "status": "Disabled", "speed": ""},
        ],
    },
    {
        "serial": MS2,
        "name": "branch-access",
        "model": "MS120-8",
        "network": {"id": NET_BRANCH, "name": "Branch"},
        "ports": [
            {"portId": "8", "enabled": True, "status": "Connected", "speed": "10 Gbps"}
        ],
    },
]
PORT_CONFIG = [
    {
        "serial": MS1,
        "ports": [
            {"portId": "1", "name": "Printer", "type": "access", "vlan": 20},
            {"portId": "2", "name": None, "type": "trunk", "vlan": 1},
        ],
    }
]
ALERTS = [
    {
        "id": "a1",
        "categoryType": "connectivity",
        "network": {"id": NET_HQ, "name": "HQ"},
        "startedAt": "2026-12-19T17:00:00Z",
        "resolvedAt": None,
        "dismissedAt": None,
        "deviceType": "MS",
        "type": "port_down",
        "title": "Uplink port down",
        "severity": "critical",
        "scope": {"devices": [{"serial": MS1, "name": "hq-core"}]},
    },
    {
        "id": "a2",
        "categoryType": "configuration",
        "network": {"id": NET_HQ, "name": "HQ"},
        "deviceType": None,
        "title": "VLAN mismatch",
        "severity": "warning",
        "scope": {"devices": []},
    },
    {
        "id": "a3",
        "deviceType": "MR",
        "title": "AP offline",
        "severity": "critical",
        "scope": {"devices": [{"serial": "Q2MR-AP"}]},
    },
]
CLIENTS = {
    NET_HQ: [
        {
            "mac": "22:33:44:55:66:01",
            "ip": "192.0.2.101",
            "description": "front-printer",
            "recentDeviceSerial": MS1,
            "recentDeviceConnection": "Wired",
            "switchport": "1",
            "vlan": "20",
            "manufacturer": "Example Inc",
        },
        {
            "mac": "22:33:44:55:66:02",
            "ip": "192.0.2.102",
            "description": "laptop",
            "recentDeviceSerial": "Q2MR-AP",
            "recentDeviceConnection": "Wireless",
        },
    ],
    NET_BRANCH: [],
}


def dashboard(seen=None, *, page_size=None, limit_once=False, status=None):
    """A Dashboard API v1 for one organization. Records every request."""
    state = {"limited": False}

    def handler(request):
        if seen is not None:
            seen.append(request)
        assert request.headers["authorization"] == f"Bearer {KEY}"
        assert request.url.host == HOST
        if status:
            return httpx.Response(status, json={"errors": ["Invalid API key"]})
        path = request.url.path.removeprefix("/api/v1")
        if limit_once and not state["limited"]:
            state["limited"] = True
            return httpx.Response(429, headers={"Retry-After": "0.2"})
        root = f"/organizations/{ORG}"
        if path == "/organizations":
            return httpx.Response(200, json=ORGS)
        if path == root + "/networks":
            return httpx.Response(200, json=NETWORKS)
        if path == root + "/devices":
            kinds = request.url.params.get_list("productTypes[]")
            rows = [d for d in INVENTORY if not kinds or d["productType"] in kinds]
            if page_size:
                start = int(request.url.params.get("startingAfter") or 0)
                batch = rows[start : start + page_size]
                headers = {}
                if start + page_size < len(rows):
                    following = f"https://{HOST}/api/v1{root}/devices?startingAfter={start + page_size}"
                    headers["Link"] = f"<{following}>; rel=next"
                return httpx.Response(200, json=batch, headers=headers)
            return httpx.Response(200, json=rows)
        if path == root + "/devices/availabilities":
            return httpx.Response(200, json=AVAILABILITY)
        if path == root + "/devices/statuses":
            return httpx.Response(200, json=STATUSES)
        if path == root + "/appliance/uplink/statuses":
            return httpx.Response(200, json=UPLINKS)
        if path == root + "/devices/uplinksLossAndLatency":
            readings = [
                {"lossPercent": 0.0, "latencyMs": 18.0},
                {"lossPercent": 2.0, "latencyMs": 22.0},
                {"lossPercent": None, "latencyMs": None},
            ]
            bad = [{"lossPercent": 90.0, "latencyMs": 400.0}]
            common = {"networkId": NET_HQ, "serial": MX1, "uplink": "wan1"}
            return httpx.Response(
                200,
                json=[
                    common | {"ip": "198.51.100.8", "timeSeries": bad},
                    common | {"ip": "198.51.100.9", "timeSeries": readings},
                ],
            )
        if path == root + "/switch/ports/statuses/bySwitch":
            return httpx.Response(
                200, json={"items": PORTS, "meta": {"counts": {"items": {"total": 2}}}}
            )
        if path == root + "/switch/ports/bySwitch":
            return httpx.Response(200, json=PORT_CONFIG)
        if path == root + "/assurance/alerts":
            assert request.url.params["active"] == "true"
            return httpx.Response(200, json=ALERTS)
        for network, rows in CLIENTS.items():
            if path == f"/networks/{network}/clients":
                assert request.url.params["recentDeviceConnections[]"] == "Wired"
                return httpx.Response(200, json=rows)
        return httpx.Response(404, json={"errors": ["Not found"]})

    return httpx.MockTransport(handler)


def collect(transport, username="Acme", address=f"{HOST}/Acme"):
    return asyncio.run(meraki.Dashboard(transport).collect(address, username, KEY))


def test_organization_read_matches_the_dashboard():
    seen: list = []
    result = collect(dashboard(seen))
    assert {r.method for r in seen} == {"GET"}
    assert result["status"] == "online", result.get("reason")
    m = result["meraki"]
    assert m["organization"] == "Acme" and m["organization_id"] == ORG
    devices = {d["serial"]: d for d in m["devices"]}
    # Cameras and other products are left out.
    assert set(devices) == {MS1, MS2, MX1}
    core = devices[MS1]
    assert core["role"] == "switch" and core["network"] == "HQ"
    assert core["release"] == "17.1.4" and core["firmware"] == "switch-17-1-4"
    assert core["state"] == "online" and core["address"] == "192.0.2.31"
    first, second, third = core["ports"]
    assert first["port"] == "Port 1" and first["state"] == "connected"
    assert first["speed"] == "1G" and first["vlan"] == 20
    assert first["description"] == "Printer" and first["poe"]["state"] == "up"
    assert first["alerts"] == ["Port is on a different VLAN than its peer"]
    assert second["state"] == "notconnect" and second["speed"] is None
    assert third["state"] == "disabled"
    # The LAN address comes from the statuses read when the inventory has none.
    assert devices[MS2]["address"] == "192.0.2.32"
    assert devices[MS2]["state"] == "alerting"
    assert devices[MS2]["ports"][0]["speed"] == "10G"
    edge = devices[MX1]
    assert edge["role"] == "appliance" and edge["release"] == "18.211.2"
    assert edge["uplinks"][0] == {
        "name": "WAN 1",
        "status": "up",
        "ip": "203.0.113.2",
        "public_ip": "198.51.100.10",
        "gateway": "203.0.113.1",
        "assigned_by": "static",
        "main": True,
        # Two probed addresses: the better one, averaged over its readings.
        "latency_ms": 20.0,
        "loss_pct": 1.0,
        "source": "cloud",
    }
    assert edge["uplinks"][1]["status"] == "down"
    assert edge["address"] == "192.0.2.1"
    # Open dashboard alerts land on the device they name, or on the organization.
    assert [a["title"] for a in core["alerts"]] == ["Uplink port down"]
    assert core["alerts"][0]["severity"] == "critical"
    assert edge["alerts"] == []
    assert [a["title"] for a in m["alerts"]] == ["VLAN mismatch"]
    # Only wired clients, with the port and VLAN the dashboard reports.
    assert m["wired_clients"] == 1 and core["clients"] == 1
    assert result["_wired"][MS1] == [
        {
            "mac": "22:33:44:55:66:01",
            "name": "front-printer",
            "ip": "192.0.2.101",
            "port": "Port 1",
            "vlan": 20,
            "manufacturer": "Example Inc",
            "os": None,
        }
    ]


def test_pages_follow_the_link_header_and_429_is_retried():
    seen: list = []
    result = collect(dashboard(seen, page_size=2, limit_once=True))
    assert result["status"] == "online"
    assert len(result["meraki"]["devices"]) == 3
    inventory = [r for r in seen if r.url.path.endswith(f"/{ORG}/devices")]
    assert len(inventory) == 2


def test_organization_choice():
    with pytest.raises(meraki.MerakiProblem, match="sees 2 organizations"):
        collect(dashboard(), username="default")
    assert collect(dashboard(), username=ORG)["meraki"]["organization"] == "Acme"
    assert collect(dashboard(), username="acme")["status"] == "online"
    with pytest.raises(meraki.MerakiProblem, match="not found"):
        collect(dashboard(), username="Nobody")


def test_rejected_key_is_reported_without_detail():
    result = asyncio.run(
        drivers.observe(
            "meraki",
            f"{HOST}/Acme",
            ("Acme", KEY),
            True,
            meraki.Dashboard(dashboard(status=401)),
        )
    )
    assert result["status"] == "error"
    assert result["reason"].startswith("Meraki rejected the API key")
    assert "Invalid API key" not in result["reason"]
    # No routing read is tried for a cloud organization.
    assert "_routing" not in result


def test_the_key_never_leaves_meraki_hosts():
    seen: list = []

    def handler(request):
        seen.append(request.url.host)
        return httpx.Response(302, headers={"Location": "https://example.net/steal"})

    with pytest.raises(meraki.MerakiProblem, match="redirected"):
        collect(httpx.MockTransport(handler))
    assert seen == [HOST]

    def shard(request):
        seen.append(request.url.host)
        if request.url.host == HOST:
            return httpx.Response(
                307,
                headers={"Location": "https://n123.meraki.com/api/v1/organizations"},
            )
        return httpx.Response(401)

    with pytest.raises(meraki.MerakiProblem, match="rejected the API key"):
        collect(httpx.MockTransport(shard))
    assert seen[-1] == "n123.meraki.com"
    with pytest.raises(meraki.MerakiProblem):
        meraki.split_address("example.net/Acme")
    assert meraki.stored_address("API.Meraki.com", "Acme") == "api.meraki.com/Acme"
    with pytest.raises(ValueError):
        meraki.stored_address("api.meraki.com", "bad/org")


def test_missing_reads_make_a_partial_poll():
    def handler(request):
        if request.url.path.endswith("/switch/ports/statuses/bySwitch"):
            return httpx.Response(500)
        return dashboard().handle_request(request)

    result = collect(httpx.MockTransport(handler))
    assert result["status"] == "partial" and "switch ports" in result["reason"]


def test_firmware_names():
    assert meraki.release("switch-17-1-4") == "17.1.4"
    assert meraki.release("wired-18-211-2") == "18.211.2"
    assert meraki.release("switch-16-9") == "16.9"
    assert meraki.release("Not running configured version") == (
        "Not running configured version"
    )
    assert meraki.release(None) is None


def enroll(client, **extra):
    from test_app import login

    login(client)
    body = {
        "name": "acme-meraki",
        "address": HOST,
        "site": "HQ",
        "platform": "meraki",
        "username": "Acme",
        "password": KEY,
    }
    body.update(extra)
    return client.post("/devices", json=body)


def test_organization_poll_creates_switches_and_appliances(client, monkeypatch):
    import db
    import poll

    response = enroll(client)
    assert response.status_code == 201, response.text
    uid = response.json()["id"]
    client.post("/sites", json={"name": "Branch"})
    monkeypatch.setitem(poll.DRIVERS, "meraki", lambda: meraki.Dashboard(dashboard()))
    assert asyncio.run(poll.once())
    devices = {d["name"]: d for d in client.get("/inventory").json()["devices"]}
    org = devices["acme-meraki"]
    assert org["address"] == "api.meraki.com/Acme" and org["platform"] == "meraki"
    assert org["latest"]["status"] == "online"
    core, access, edge = (
        devices["hq-core"],
        devices["branch-access"],
        devices["hq-edge"],
    )
    assert core["platform"] == "meraki-ms" and core["parent"] == uid
    assert edge["platform"] == "meraki-mx" and edge["address"] == "192.0.2.1"
    # A Meraki network named like a Stratum site places its devices there.
    assert core["site"] == "HQ" and access["site"] == "Branch"
    assert core["latest"]["release"] == "17.1.4"
    assert core["latest"]["ports"][0]["description"] == "Printer"
    assert core["latest"]["meraki_member"]["network"] == "HQ"
    assert access["latest"]["status"] == "partial"
    assert edge["latest"]["meraki_member"]["uplinks"][0]["status"] == "up"
    assert edge["latest"]["ports"] is None
    wired = client.get("/wired").json()
    assert wired[core["id"]]["entries"][0]["mac"] == "22:33:44:55:66:01"
    with db.engine.connect() as c:
        stored = db.run(
            c, "SELECT encrypted FROM wired_reports WHERE device=:d", d=core["id"]
        ).scalar_one()
    assert "front-printer" not in stored
    # Children are read through the organization: never polled or refreshed alone.
    assert client.post(f"/devices/{core['id']}/refresh").status_code == 409
    assert not asyncio.run(poll.once())
    # A switch that leaves the organization goes stale on the next poll.
    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET due=0 WHERE id=:i", i=uid)
    gone = [d for d in INVENTORY if d["serial"] != MS2]
    monkeypatch.setattr(sys.modules[__name__], "INVENTORY", gone)
    assert asyncio.run(poll.once())
    devices = {d["name"]: d for d in client.get("/inventory").json()["devices"]}
    assert devices["branch-access"]["latest"]["status"] == "error"
    assert devices["hq-core"]["latest"]["status"] == "online"


def test_dashboard_alerts_open_and_close_issues(client, monkeypatch):
    import db
    import poll

    uid = enroll(client).json()["id"]
    monkeypatch.setitem(poll.DRIVERS, "meraki", lambda: meraki.Dashboard(dashboard()))
    assert asyncio.run(poll.once())

    def open_issues():
        with db.engine.connect() as c:
            return {
                (r.name, r.subject, r.severity)
                for r in db.run(
                    c,
                    """SELECT d.name,i.subject,i.severity FROM issues i JOIN devices d
                    ON d.id=i.device WHERE i.kind='meraki_alert' AND i.closed IS NULL""",
                )
            }

    assert open_issues() == {
        ("hq-core", "Uplink port down", "critical"),
        ("acme-meraki", "VLAN mismatch", "warning"),
    }
    # The dashboard resolves the port alert: the issue closes on the next poll.
    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET due=0 WHERE id=:i", i=uid)
    monkeypatch.setattr(sys.modules[__name__], "ALERTS", ALERTS[1:])
    assert asyncio.run(poll.once())
    assert open_issues() == {("acme-meraki", "VLAN mismatch", "warning")}


def test_enrollment_checks(client):
    assert enroll(client, address="example.net").status_code == 422
    assert enroll(client, username="a/b").status_code == 422
    assert enroll(client).status_code == 201
    # The same organization twice is refused.
    assert enroll(client, name="again").status_code == 409
    # Switches keep the IPv4 check.
    from test_app import device

    assert (
        client.post("/devices", json=dict(device, address="not-an-ip")).status_code
        == 422
    )
    assert client.post("/devices", json=device).status_code == 201


def test_connection_test_reads_the_organization(client, monkeypatch):
    from test_app import login

    login(client)
    real = meraki.Dashboard
    monkeypatch.setattr(meraki, "Dashboard", lambda transport=None: real(dashboard()))
    result = client.post(
        "/devices/test-connection",
        json={
            "address": HOST,
            "site": "HQ",
            "platform": "meraki",
            "username": "Acme",
            "password": KEY,
        },
    ).json()
    assert result["status"] == "online" and result["hostname"] == "Acme"
    assert result["meraki"] == {
        "organization": "Acme",
        "organization_id": ORG,
        "switches": 2,
        "appliances": 1,
    }


def test_connector_sites_leave_the_organization_to_the_hub(client, monkeypatch):
    """A Meraki organization at a site with a connector is still read by the hub."""
    import db
    import poll

    assert enroll(client).status_code == 201
    with db.engine.begin() as c:
        db.run(
            c,
            "INSERT INTO remote_sites(tenant,site) VALUES('default','HQ')",
        )
    claimed = poll.claim()
    assert claimed and claimed["platform"] == "meraki"


# ------------------------------------------------------------------ syslog


@pytest.mark.parametrize(
    ("line", "kind", "subject", "state"),
    [
        (
            "<134>1 1379967288.409907239 MS220_8P events port 3 status changed from 100fdx to down",
            "link_down",
            "Port 3",
            "down",
        ),
        (
            "<134>1 1379967288.409907239 MS220_8P events port 3 status changed from down to 1Gfdx",
            "link_up",
            "Port 3",
            "up",
        ),
        (
            "<134>1 1379970281.577982192 MS220_8P events Port 5 received an STP BPDU from 78:FE:3D:90:7F:43 so the port was blocked",
            "stp_change",
            "Port 5",
            None,
        ),
        (
            "<134>1 1379988354.643337272 MS220_8P events Blocked DHCP server response from 78:FE:3D:90:7F:48 on VLAN 100",
            "client_security",
            None,
            None,
        ),
        (
            "<134>1 1380653443.868786613 MS220_8P events type=8021x_eap_failure port='3' identity='user@example.com'",
            "auth_failure",
            "Port 3",
            None,
        ),
        (
            "<134>1 1379988354.643337272 MS320_24P events changed from VRRP passive to VRRP active",
            "redundancy",
            None,
            None,
        ),
        (
            "<134>1 1379988354.643337272 MS320_24P events Power supply xxxx-xxxx-xxxx was inserted into slot 1",
            "hardware",
            "power supply slot 1",
            None,
        ),
        (
            "<134>1 1380664922.583851938 MX84 events type=vpn_connectivity_change vpn_type='site-to-site' peer_contact='198.51.100.9:51856' peer_ident='2814ee002c075181bb1b7478ee073860' connectivity='false'",
            "neighbor_down",
            "Auto VPN 198.51.100.9:51856",
            None,
        ),
        (
            "<134>Dec 6 08:45:24 192.0.2.1 1 1386337535.803931423 MX84 events failover to wan1",
            "redundancy",
            None,
            None,
        ),
    ],
)
def test_meraki_syslog_lines(line, kind, subject, state):
    msg = syslog_intake.parse(line)
    assert msg.kind == kind, msg
    assert msg.subject == subject
    if state:
        assert msg.state == state
    assert msg.tag.startswith("meraki ")
    assert msg.host in ("MS220_8P", "MS320_24P", "MX84")
    # The message keeps the event text, not the epoch and category fields.
    assert not msg.text.startswith("1 ")


def test_other_syslog_still_parses_as_before():
    msg = syslog_intake.parse(
        "<187>Dec 19 05:00:00 sw1 %LINK-3-UPDOWN: Interface GigabitEthernet1/0/1, changed state to down"
    )
    assert msg.kind == "link_down" and msg.subject == "Gi1/0/1"


# ------------------------------------------------------------------ SNMP traps


def trap(number, **values):
    labels = {label: prefix for prefix, label in meraki.VARS}
    return {
        "oid": meraki.TRAP_ROOT + str(number),
        "vars": [
            [labels[k] + ("0" if k == "organizationName" else "1"), "string", v]
            for k, v in values.items()
        ],
    }


def test_meraki_traps_are_named_and_private_fields_hidden():
    msg = syslog_intake.trap_message(
        trap(
            17,
            organizationName="Acme",
            networkName="HQ",
            devMac="e0553d000001",
            devInterfaceDescription="port 7",
        )
    )
    assert msg.kind == "link_down" and msg.subject == "Port 7"
    assert msg.tag == "SNMP meraki portDisconnected"
    assert "devMac=e0:55:3d:00:00:01" in msg.text
    login = syslog_intake.trap_message(
        trap(24, organizationName="Acme", loginEmail="admin@example.com")
    )
    assert "admin@example.com" not in login.text and "loginEmail=***" in login.text
    vpn = syslog_intake.trap_message(
        trap(22, organizationName="Acme", vpnPeer="Branch", devStatus="down")
    )
    assert vpn.kind == "neighbor_down" and vpn.subject == "Auto VPN Branch"
    power = syslog_intake.trap_message(trap(28, powerSupplyNum="2"))
    assert power.kind == "hardware" and power.subject == "power supply 2"


def test_cloud_traps_are_kept_on_the_switch_they_name(client, monkeypatch):
    import db
    import poll

    assert enroll(client).status_code == 201
    monkeypatch.setitem(poll.DRIVERS, "meraki", lambda: meraki.Dashboard(dashboard()))
    assert asyncio.run(poll.once())
    core = next(
        d for d in client.get("/inventory").json()["devices"] if d["name"] == "hq-core"
    )
    directory = syslog_intake.site_directory({"tenant": "default", "site": "HQ"})
    records = [
        # From the Meraki cloud: matched by the MAC in the trap.
        {
            "source": "203.0.113.200",
            "trap": trap(
                17,
                organizationName="Acme",
                devMac="e0553d000001",
                devInterfaceDescription="port 1",
            ),
        },
        # From the organization, about no single device.
        {
            "source": "203.0.113.200",
            "trap": trap(20, organizationName="Acme", networkAdmin="ops@example.com"),
        },
        # Syslog from the switch's own LAN address.
        {
            "source": "192.0.2.31",
            "raw": "<134>1 1379967288.4 hq-core events port 2 status changed from 1Gfdx to down",
        },
        # Anything else from the internet stays unknown.
        {"source": "203.0.113.201", "raw": "<13>hello"},
    ]
    with db.engine.begin() as c:
        counts = syslog_intake.store(
            c, records, directory, "test", allowed=lambda a: a.startswith("192.0.2.")
        )
        rows = db.run(
            c, "SELECT device,kind,subject,message FROM syslog_messages ORDER BY kind"
        ).all()
    assert counts == {"kept": 3, "unknown": 1}
    by_kind = {r.kind: r for r in rows}
    assert by_kind["config_change"].device != core["id"]
    assert "ops@example.com" not in by_kind["config_change"].message
    assert {r.device for r in rows if r.kind == "link_down"} == {core["id"]}
    assert sorted(r.subject for r in rows if r.kind == "link_down") == [
        "Port 1",
        "Port 2",
    ]
    assert json.dumps([r.message for r in rows]).count("e0:55:3d:00:00:01") == 1
