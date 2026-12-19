"""Cisco ASA and FTD, Palo Alto and WatchGuard over SNMP, per-tunnel VPN state for
every polled firewall, and Network › VPN tunnels (2026-12-19).

The SNMP answers are built from the vendors' MIB definitions
(CISCO-IPSEC-FLOW-MONITOR-MIB, CISCO-FIREWALL-MIB, PAN-COMMON-MIB,
WATCHGUARD-SYSTEM-STATISTICS-MIB, WATCHGUARD-IPSEC-TUNNEL-MIB,
FORTINET-FORTIGATE-MIB), not captured from devices. Addresses are documentation ranges.
"""

import asyncio

import pytest

import drivers
import firewall_logs as fw
import remote_results
from test_connectors import SITE
from test_firewall_logs import site_with_firewall

SYS = "1.3.6.1.2.1.1."
IF = "1.3.6.1.2.1.2.2.1."
IFX = "1.3.6.1.2.1.31.1.1.1."


class Session:
    """GET and walk over a dict of OID -> value, like drivers.Query."""

    def __init__(self, data):
        self.data = data
        self.asked = []

    async def get(self, oids):
        oids = list(oids)
        self.asked += oids
        return {o: self.data[o] for o in oids if o in self.data}

    async def walk(self, prefix, limit=2048):
        self.asked.append(prefix)
        out = {
            o[len(prefix) + 1 :]: v
            for o, v in self.data.items()
            if o.startswith(prefix + ".")
        }
        return dict(sorted(out.items())[:limit])

    def close(self):
        pass


def interfaces(data, ports):
    for i, (name, up) in enumerate(ports, 1):
        data[f"{IFX}1.{i}"] = name.encode()
        data[f"{IF}8.{i}"] = 1 if up else 2
        data[f"{IF}7.{i}"] = 1
        data[f"{IFX}15.{i}"] = 1000
        data[f"{IFX}6.{i}"] = 1000 * i
        data[f"{IFX}10.{i}"] = 500 * i
    return data


def system(object_id, described, name="edge-fw"):
    return {
        SYS + "1.0": described.encode(),
        SYS + "2.0": object_id,
        SYS + "3.0": 360000,
        SYS + "5.0": name.encode(),
    }


def asa():
    ike = "1.3.6.1.4.1.9.9.171.1.2.3.1."
    sa = "1.3.6.1.4.1.9.9.171.1.3.2.1."
    data = system(
        "1.3.6.1.4.1.9.1.2313", "Cisco Adaptive Security Appliance Version 9.18(3)56"
    )
    data.update(
        {
            "1.3.6.1.2.1.47.1.1.1.1.13.1": b"FPR-1120",
            "1.3.6.1.2.1.47.1.1.1.1.11.1": b"JAD00000000",
            "1.3.6.1.4.1.9.9.147.1.2.2.2.1.5.40.6": 812,
            "1.3.6.1.4.1.9.9.147.1.2.1.1.1.2.6": b"Primary unit (this device)",
            "1.3.6.1.4.1.9.9.147.1.2.1.1.1.2.7": b"Secondary unit",
            "1.3.6.1.4.1.9.9.147.1.2.1.1.1.3.6": 9,
            "1.3.6.1.4.1.9.9.147.1.2.1.1.1.3.7": 10,
            "1.3.6.1.4.1.9.9.171.1.2.1.1.0": 2,
            "1.3.6.1.4.1.9.9.392.1.3.1.0": 14,
            "1.3.6.1.4.1.9.9.109.1.1.1.1.7.1": 12,
            "1.3.6.1.4.1.9.9.48.1.1.1.5.1": 300,
            "1.3.6.1.4.1.9.9.48.1.1.1.6.1": 700,
            # Two IKE tunnels up; the first carries two IPsec SAs.
            ike + "7.11": b"198.51.100.20",
            ike + "8.11": bytes([198, 51, 100, 20]),
            ike + "16.11": 720000,
            ike + "7.12": b"branch-2",
            ike + "8.12": bytes([203, 0, 113, 30]),
            ike + "16.12": 6000,
            sa + "2.1": 11,
            sa + "27.1": 1000,
            sa + "40.1": 2000,
            sa + "2.2": 11,
            sa + "27.2": 10,
            sa + "40.2": 20,
            sa + "2.3": 12,
            sa + "27.3": 5,
            sa + "40.3": 6,
        }
    )
    return interfaces(data, [("outside", True), ("inside", True)])


def paloalto():
    pan = "1.3.6.1.4.1.25461.2.1.2."
    data = system(
        "1.3.6.1.4.1.25461.2.3.38", "Palo Alto Networks PA-440 series firewall"
    )
    data.update(
        {
            pan + "1.1.0": b"11.1.4-h7",
            pan + "1.3.0": b"0123456789",
            pan + "1.11.0": b"active",
            pan + "1.13.0": b"active-passive",
            pan + "3.3.0": 4567,
            pan + "5.1.3.0": 9,
            "1.3.6.1.2.1.25.3.3.1.2.1": 20,
            "1.3.6.1.2.1.25.3.3.1.2.2": 35,
        }
    )
    return interfaces(
        data,
        [("ethernet1/1", True), ("tunnel.1", True), ("tunnel.2", False)],
    )


def watchguard():
    wg = "1.3.6.1.4.1.3097.6.5.1.2.1."
    data = system("1.3.6.1.4.1.3097.1.5.70", "WatchGuard Firebox T45")
    data.update(
        {
            "1.3.6.1.4.1.3097.6.3.1.0": b"12.11.2.B712345",
            "1.3.6.1.4.1.3097.6.3.77.0": 2345,
            "1.3.6.1.4.1.3097.6.3.80.0": 321,
            # Two SA pairs to one gateway, one to another.
            wg + "3.1": "198.51.100.40",
            wg + "17.1": 3600,
            wg + "28.1": 10,
            wg + "29.1": 20,
            wg + "3.2": "198.51.100.40",
            wg + "17.2": 60,
            wg + "28.2": 1,
            wg + "29.2": 1,
            wg + "3.3": "203.0.113.41",
            wg + "17.3": 10,
            wg + "28.3": 0,
            wg + "29.3": 0,
        }
    )
    return interfaces(data, [("External", True)])


def fortigate():
    vpn = "1.3.6.1.4.1.12356.101.12.2.2.1."
    data = system("1.3.6.1.4.1.12356.101.1.641", "FortiGate-60F")
    data.update(
        {
            "1.3.6.1.4.1.12356.101.4.1.1.0": b"v7.4.4,build2662,240514 (GA.F)",
            "1.3.6.1.4.1.12356.101.12.1.1.0": 1,
            vpn + "2.1": b"to-branch",
            vpn + "4.1": "198.51.100.50",
            vpn + "18.1": 100,
            vpn + "19.1": 200,
            vpn + "20.1": 2,
            vpn + "2.2": b"to-branch",
            vpn + "4.2": "198.51.100.50",
            vpn + "20.2": 1,
            vpn + "2.3": b"to-dc",
            vpn + "4.3": "203.0.113.51",
            vpn + "20.3": 1,
        }
    )
    return interfaces(data, [("wan1", True)])


def read(data, platform):
    session = Session(data)
    result = asyncio.run(drivers.SnmpFirewall().read(session))
    clean = remote_results.normalize(result, platform)
    return clean, session


def test_asa_identity_health_and_tunnels():
    clean, session = read(asa(), "asa")
    assert clean["status"] == "online"
    assert (clean["model"], clean["serial"], clean["release"]) == (
        "FPR-1120",
        "JAD00000000",
        "9.18(3)56",
    )
    h = clean["health"]
    assert (h["cpu"], h["memory"], h["sessions"]) == (12, 30, 812)
    assert (h["ha"], h["ha_role"], h["remote_users"]) == (
        "active-passive",
        "active",
        14,
    )
    assert (h["tunnels"], h["tunnels_down"]) == (2, 0)
    one, two = clean["_vpn"]
    assert one["name"] == "198.51.100.20" and one["peer"] == "198.51.100.20"
    assert (one["in_bytes"], one["out_bytes"], one["selectors"]) == (1010, 2020, 2)
    assert one["uptime_seconds"] == 7200 and one["status"] == "up"
    assert two["name"] == "branch-2" and two["peer"] == "203.0.113.30"
    assert (two["in_bytes"], two["selectors"]) == (5, 1)
    # Read only: GET and walks of fixed subtrees, nothing else.
    assert all(
        o.startswith(("1.3.6.1.2.1.", "1.3.6.1.4.1.9.9.")) for o in session.asked
    )


def test_ftd_release():
    data = asa()
    data[SYS + "1.0"] = (
        b"Cisco Firepower Threat Defense, Version 7.2.5 (Build 208), ASA Version 9.18(3)53"
    )
    clean, _ = read(data, "ftd")
    assert clean["release"] == "7.2.5"


def test_palo_alto_health_and_tunnel_interfaces():
    clean, _ = read(paloalto(), "panos")
    assert (clean["release"], clean["serial"]) == ("11.1.4-h7", "0123456789")
    assert clean["model"] == "PA-440"
    h = clean["health"]
    assert (h["cpu"], h["sessions"], h["remote_users"]) == (35, 4567, 9)
    assert (h["ha"], h["ha_role"]) == ("active-passive", "active")
    assert [(t["name"], t["status"], t["kind"]) for t in clean["_vpn"]] == [
        ("tunnel.1", "up", "interface"),
        ("tunnel.2", "down", "interface"),
    ]
    assert (h["tunnels"], h["tunnels_down"]) == (1, 1)


def test_watchguard_health_and_tunnels():
    clean, _ = read(watchguard(), "watchguard")
    assert clean["release"] == "12.11.2"
    h = clean["health"]
    assert (h["cpu"], h["sessions"]) == (23, 321)
    first, second = clean["_vpn"]
    assert (first["peer"], first["selectors"], first["uptime_seconds"]) == (
        "198.51.100.40",
        2,
        3600,
    )
    assert (first["in_bytes"], first["out_bytes"]) == (11 * 1024, 21 * 1024)
    assert second["peer"] == "203.0.113.41" and h["tunnels"] == 2


def test_fortigate_tunnels_by_phase_one():
    clean, _ = read(fortigate(), "fortigate")
    branch, dc = clean["_vpn"]
    assert (
        branch["name"],
        branch["status"],
        branch["selectors"],
        branch["selectors_up"],
    ) == (
        "to-branch",
        "up",
        2,
        1,
    )
    assert (branch["in_bytes"], branch["out_bytes"]) == (100, 200)
    assert (dc["name"], dc["status"]) == ("to-dc", "down")
    assert (clean["health"]["tunnels"], clean["health"]["tunnels_down"]) == (1, 1)


def test_other_vendor_reports_no_tunnel_list():
    data = interfaces(system("1.3.6.1.4.1.99999.1", "Some firewall"), [("lan", True)])
    clean, _ = read(data, "firewall")
    assert "_vpn" not in clean and clean["status"] == "online"


def test_bad_tunnel_rows_are_refused():
    result = asyncio.run(drivers.SnmpFirewall().read(Session(asa())))
    result["_vpn"][0]["status"] = "maybe"
    with pytest.raises(ValueError):
        remote_results.normalize(result, "asa")


@pytest.mark.parametrize(
    "line,src,dst,dport,action,size",
    [
        (
            (
                '<142>Dec 19 10:00:50 Firebox 801002AB6F123 (2026-12-19T10:00:50) firewall: msg_id="3000-0148" '
                "Allow 192.0.2.10 198.51.100.7 https/tcp 42973 443 3-Trusted 0-External Allowed 60 63 (HTTPS-proxy-00) "
                'proc_id="firewall" rc="100" src_ip_nat="203.0.113.5"'
            ),
            "192.0.2.10",
            "198.51.100.7",
            443,
            "allow",
            0,
        ),
        (
            (
                '<142>Dec 19 10:00:51 Firebox 801002AB6F123 firewall: msg_id="3000-0151" Deny 192.0.2.131 192.0.2.1 '
                'echo-request/icmp Trusted Firebox Denied 84 64 (Unhandled Internal Packet-00) proc_id="firewall" '
                'duration="0" sent_bytes="84" rcvd_bytes="0"'
            ),
            "192.0.2.131",
            "192.0.2.1",
            None,
            "block",
            84,
        ),
    ],
)
def test_watchguard_syslog(line, src, dst, dport, action, size):
    record = fw.parse(line)
    assert record["kind"] == "traffic"
    assert (record["src"], record["dst"], record["dport"], record["action"]) == (
        src,
        dst,
        dport,
        action,
    )
    assert record["bytes"] == size and "-00" not in (record["rule"] or "")


def test_vendor_logos_cover_every_firewall_platform():
    import pathlib
    import re

    import platforms

    text = pathlib.Path("firewall_vendors.js").read_text()
    keys = set(re.findall(r"^    (\w+): \[", text, re.MULTILINE))
    firewalls = {p.id for p in platforms.REGISTRY.values() if p.role == "firewall"}
    assert firewalls - {"firewall"} <= keys
    assert set(fw.VENDORS) - {"auto", "other"} <= keys


def test_polled_tunnels_reach_the_vpn_page(client, monkeypatch):
    """A poll's tunnels are stored, a vanished one turns down, and the page lists them."""
    import db
    import poll

    site_with_firewall(client)
    body = {
        "name": "edge-asa",
        "address": "192.0.2.90",
        "site": SITE,
        "platform": "asa",
        "username": "stratum",
        "password": "authentication-pw\nprivacy-password",
    }
    made = client.post("/devices", json=body)
    assert made.status_code == 201, made.text
    uid = made.json()["id"]
    logs = {
        f["address"]: f["vendor"] for f in client.get("/firewalls").json()["firewalls"]
    }
    assert logs["192.0.2.90"] == "asa"

    def poll_once(result):
        with db.engine.begin() as c:
            db.run(c, "UPDATE devices SET lease='L' WHERE id=:i", i=uid)
        poll.record({"id": uid, "lease": "L", "platform": "asa"}, result)

    sample = asyncio.run(drivers.SnmpFirewall().read(Session(asa())))
    poll_once(remote_results.normalize(sample, "asa"))
    page = client.get("/vpn/tunnels").json()
    assert sorted((t["name"], t["status"]) for t in page["tunnels"]) == [
        ("198.51.100.20", "up"),
        ("branch-2", "up"),
    ]
    assert page["firewalls"][0]["platform"] == "asa"
    import json

    with db.engine.connect() as c:
        latest = json.loads(
            db.run(c, "SELECT latest FROM devices WHERE id=:i", i=uid).scalar()
        )
    assert "_vpn" not in latest and latest["health"]["tunnels"] == 2

    # The ASA lists only live tunnels: branch-2 missing from the next poll means down.
    data = asa()
    for key in [k for k in data if k.endswith(".12")]:
        del data[key]
    poll_once(
        remote_results.normalize(
            asyncio.run(drivers.SnmpFirewall().read(Session(data))), "asa"
        )
    )
    tunnels = {t["name"]: t for t in client.get("/vpn/tunnels").json()["tunnels"]}
    assert tunnels["branch-2"]["status"] == "down" and tunnels["branch-2"]["last_up"]
    assert tunnels["198.51.100.20"]["status"] == "up"
    # A failed poll leaves the tunnels as they were, marked stale.
    poll_once({"status": "error", "reason": "No SNMP answer"})
    tunnels = client.get("/vpn/tunnels").json()["tunnels"]
    assert len(tunnels) == 2 and all(t["stale"] for t in tunnels)
    # Another site's scope sees nothing.
    assert (
        client.get("/vpn/tunnels", params={"site": "elsewhere"}).json()["tunnels"] == []
    )


def test_fortigate_uptime_is_counted_from_polls(client, monkeypatch):
    """FORTINET-FORTIGATE-MIB has no tunnel uptime: Stratum counts it from its polls."""
    import db
    import vpn_tunnels

    site_with_firewall(client)
    body = {
        "name": "edge-fgt",
        "address": "192.0.2.91",
        "site": SITE,
        "platform": "fortigate",
        "username": "stratum",
        "password": "authentication-pw\nprivacy-password",
    }
    uid = client.post("/devices", json=body).json()["id"]
    device = {"id": uid, "tenant": "default", "site": SITE}
    clean, _ = read(fortigate(), "fortigate")
    with db.engine.connect() as c:
        tenant = db.run(c, "SELECT tenant FROM devices WHERE id=:i", i=uid).scalar()
    device["tenant"] = tenant
    start = 1_800_000_000
    with db.engine.begin() as c:
        vpn_tunnels.sync(c, device, clean["_vpn"], start)
        # to-dc comes up at the next poll; to-branch was up from the first one.
        up = [dict(t, status="up") for t in clean["_vpn"]]
        vpn_tunnels.sync(c, device, up, start + 120)
    monkeypatch.setattr(vpn_tunnels, "now", lambda: start + 3720)
    tunnels = {t["name"]: t for t in client.get("/vpn/tunnels").json()["tunnels"]}
    branch, dc = tunnels["to-branch"], tunnels["to-dc"]
    assert (branch["uptime"], branch["uptime_at_least"]) == (3720, True)
    assert (dc["uptime"], dc["uptime_at_least"], dc["uptime_observed"]) == (
        3600,
        False,
        True,
    )
    # ASA reports its own uptime: that value stands.
    with db.engine.connect() as c:
        stored = db.run(
            c, "SELECT uptime FROM firewall_tunnels WHERE name='to-dc'"
        ).scalar()
    assert stored == 0
