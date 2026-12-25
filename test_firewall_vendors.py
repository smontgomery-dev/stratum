"""Cisco ASA and FTD, Palo Alto and WatchGuard over SNMP, per-tunnel VPN state for
every polled firewall, and Network › VPN tunnels (2026-12-19).

The SNMP answers are built from the vendors' MIB definitions
(CISCO-IPSEC-FLOW-MONITOR-MIB, CISCO-FIREWALL-MIB, PAN-COMMON-MIB,
WATCHGUARD-SYSTEM-STATISTICS-MIB, WATCHGUARD-IPSEC-TUNNEL-MIB,
FORTINET-FORTIGATE-MIB), not captured from devices. Addresses are documentation ranges.
"""

import asyncio
import json
import shutil
import subprocess
from pathlib import Path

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


# Firewall routing over SNMP (IP-FORWARD-MIB, BGP4-MIB, OSPF-MIB) and interface
# addresses (IP-MIB), 2026-12-19.
INET = "1.3.6.1.2.1.4.24.7.1."
CIDR = "1.3.6.1.2.1.4.24.4.1."
OLD = "1.3.6.1.2.1.4.21.1."
BGP = "1.3.6.1.2.1.15."
OSPF = "1.3.6.1.2.1.14."
ADDR = "1.3.6.1.2.1.4.20.1."


def inet_index(dest, length, hop):
    def part(address):
        import ipaddress

        raw = ipaddress.ip_address(address).packed
        kind = 1 if len(raw) == 4 else 2
        return f"{kind}.{len(raw)}." + ".".join(str(b) for b in raw)

    # Policy zeroDotZero is an OID index part: its length (2), then 0.0.
    return f"{part(dest)}.{length}.2.0.0.{part(hop)}"


def routed_fortigate():
    data = fortigate()
    interfaces(data, [("wan1", True), ("internal", True), ("ipsec-dc", True)])
    routes = [
        ("0.0.0.0", 0, "198.51.100.1", 1, 3, 0),
        ("192.0.2.0", 24, "0.0.0.0", 2, 2, 0),
        ("10.20.0.0", 16, "192.0.2.2", 2, 13, 20),
        ("10.30.0.0", 16, "169.254.0.2", 3, 14, 0),
        ("2001:db8:1::", 64, "::", 2, 2, 0),
    ]
    for dest, length, hop, ifindex, proto, metric in routes:
        i = inet_index(dest, length, hop)
        data[INET + "7." + i] = ifindex
        data[INET + "9." + i] = proto
        data[INET + "12." + i] = metric
    data.update(
        {
            BGP + "2.0": 65010,
            BGP + "3.1.2.169.254.0.2": 6,
            BGP + "3.1.9.169.254.0.2": 65020,
            BGP + "3.1.2.169.254.0.6": 3,
            BGP + "3.1.9.169.254.0.6": 65030,
            OSPF + "1.2.0": 1,
            OSPF + "10.1.6.192.0.2.2.0": 8,
            OSPF + "10.1.6.192.0.2.3.0": 2,
            ADDR + "2.192.0.2.1": 2,
            ADDR + "3.192.0.2.1": "255.255.255.0",
            ADDR + "2.198.51.100.10": 1,
            ADDR + "3.198.51.100.10": "255.255.255.248",
            ADDR + "2.127.0.0.1": 9,
            ADDR + "3.127.0.0.1": "255.0.0.0",
        }
    )
    return data


def read_routing(data, platform="fortigate"):
    driver = drivers.SnmpFirewall()
    driver.routing_wanted = True
    result = asyncio.run(driver.read(Session(data)))
    return remote_results.normalize(result, platform, routing_enabled=True)


def test_firewall_routes_and_neighbors_over_snmp():
    clean = read_routing(routed_fortigate())
    tables = clean["_routing"]
    assert set(tables) == {"IPv4", "IPv6", "BGP", "OSPF"}
    v4 = {r["prefix"]: r for r in tables["IPv4"]}
    assert v4["0.0.0.0/0"]["protocol"] == "Static"
    assert v4["0.0.0.0/0"]["next_hop"] == "198.51.100.1"
    assert v4["0.0.0.0/0"]["interface"] == "wan1"
    assert v4["192.0.2.0/24"]["protocol"] == "Connected"
    assert v4["192.0.2.0/24"]["next_hop"] is None
    assert (v4["10.20.0.0/16"]["protocol"], v4["10.20.0.0/16"]["metric"]) == (
        "OSPF",
        20,
    )
    assert v4["10.30.0.0/16"]["interface"] == "ipsec-dc"
    assert [r["prefix"] for r in tables["IPv6"]] == ["2001:db8:1::/64"]
    bgp = {p["peer"]: p for p in tables["BGP"]}
    assert (bgp["169.254.0.2"]["state"], bgp["169.254.0.2"]["asn"]) == (
        "Established",
        "65020",
    )
    assert bgp["169.254.0.6"]["state"] == "Active"
    ospf = {p["peer"]: p["state"] for p in tables["OSPF"]}
    assert ospf == {"192.0.2.2": "FULL", "192.0.2.3": "ATTEMPT"}
    # Interface addresses fill in the Network column; loopback is left out.
    ports = {p["port"]: p for p in clean["ports"]}
    assert ports["wan1"]["address"] == "198.51.100.10/29"
    assert ports["internal"]["address"] == "192.0.2.1/24"
    assert ports["ipsec-dc"].get("address") is None


def test_firewall_routing_falls_back_to_older_route_tables():
    data = fortigate()
    data.update(
        {
            CIDR + "7.10.40.0.0.255.255.0.0.0.192.0.2.9": 14,
            CIDR + "5.10.40.0.0.255.255.0.0.0.192.0.2.9": 1,
            CIDR + "11.10.40.0.0.255.255.0.0.0.192.0.2.9": 0,
        }
    )
    tables = read_routing(data)["_routing"]
    assert [
        (r["prefix"], r["protocol"], r["next_hop"], r["interface"])
        for r in tables["IPv4"]
    ] == [("10.40.0.0/16", "BGP", "192.0.2.9", "wan1")]
    # Without inetCidrRouteTable, IPv6 cannot be read; BGP4-MIB and OSPF-MIB are silent.
    assert tables["IPv6"] is None and tables["BGP"] is None and tables["OSPF"] is None

    data = fortigate()
    data.update(
        {
            OLD + "9.10.50.0.0": 13,
            OLD + "2.10.50.0.0": 1,
            OLD + "7.10.50.0.0": "192.0.2.7",
            OLD + "11.10.50.0.0": "255.255.0.0",
            OLD + "3.10.50.0.0": 110,
            BGP + "2.0": 65010,
            OSPF + "1.2.0": 2,
        }
    )
    tables = read_routing(data)["_routing"]
    assert tables["IPv4"] == [
        {
            "vrf": "default",
            "prefix": "10.50.0.0/16",
            "next_hop": "192.0.2.7",
            "interface": "wan1",
            "protocol": "OSPF",
            "distance": None,
            "metric": 110,
        }
    ]
    # The MIBs answer with nothing configured: empty lists, not unavailable.
    assert tables["BGP"] == [] and tables["OSPF"] == []


def test_firewall_routing_only_when_asked():
    result = asyncio.run(drivers.SnmpFirewall().read(Session(routed_fortigate())))
    assert "_routing" not in result
    with pytest.raises(ValueError):
        # A connector cannot send routing tables the server did not ask for.
        driver = drivers.SnmpFirewall()
        driver.routing_wanted = True
        sample = asyncio.run(driver.read(Session(routed_fortigate())))
        remote_results.normalize(sample, "fortigate", routing_enabled=False)


def test_firewall_routing_reaches_the_routing_page(client):
    import db
    import poll

    site_with_firewall(client)
    body = {
        "name": "edge-fgt-routing",
        "address": "192.0.2.92",
        "site": SITE,
        "platform": "fortigate",
        "username": "stratum",
        "password": "authentication-pw\nprivacy-password",
    }
    made = client.post("/devices", json=body)
    assert made.status_code == 201, made.text
    uid = made.json()["id"]
    before = client.get(f"/devices/{uid}/routing").json()
    assert before["supported"] is True and before["ssh"] is None
    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET lease='L' WHERE id=:i", i=uid)
    poll.record(
        {"id": uid, "lease": "L", "platform": "fortigate"},
        read_routing(routed_fortigate()),
    )
    view = client.get(f"/devices/{uid}/routing").json()
    assert view["stamp"] and view["supported"]
    assert len(view["tables"]["IPv4"]) == 4
    assert {p["peer"] for p in view["tables"]["BGP"]} == {"169.254.0.2", "169.254.0.6"}


# FortiOS REST API for routing (read-only token), 2026-12-19. Response shapes follow
# the FortiOS monitor API (router/ipv4, router/bgp/neighbors, router/ospf/neighbors).
TOKEN = "f3q9h1x7m5n0p8r6t4w2"


def fortios_api(seen, status=200, missing=()):
    import httpx

    replies = {
        "/api/v2/monitor/router/ipv4": [
            {
                "ip_version": 4,
                "type": "connect",
                "ip_mask": "192.0.2.0/24",
                "distance": 0,
                "metric": 0,
                "gateway": "0.0.0.0",
                "interface": "internal",
            },
            {
                "ip_version": 4,
                "type": "bgp",
                "ip_mask": "10.30.0.0/16",
                "distance": 20,
                "metric": 0,
                "gateway": "169.254.0.2",
                "interface": "MTX-Fabric",
            },
            {
                "ip_version": 4,
                "type": "ospf",
                "ip_mask": "10.20.0.0/16",
                "distance": 110,
                "metric": 20,
                "gateway": "192.0.2.2",
                "interface": "internal",
                "vrf": 0,
            },
            {"type": "static", "ip_mask": "not-a-prefix"},
        ],
        "/api/v2/monitor/router/ipv6": [],
        "/api/v2/monitor/router/bgp/neighbors": [
            {
                "neighbor_ip": "169.254.0.2",
                "local_ip": "169.254.0.1",
                "remote_as": 65020,
                "admin_status": True,
                "state": "Established",
                "type": "ipv4",
            },
            {"neighbor_ip": "169.254.0.6", "remote_as": 65030, "state": "Active"},
        ],
        "/api/v2/monitor/router/ospf/neighbors": [
            {
                "neighbor_ip": "192.0.2.2",
                "router_id": "10.255.0.2",
                "state": "Full",
                "priority": 1,
            }
        ],
    }

    def respond(request):
        seen.append(request)
        if status != 200:
            return httpx.Response(status)
        if request.url.path in missing:
            return httpx.Response(404)
        if request.url.path not in replies:
            return httpx.Response(404)  # No FortiSwitches or FortiAPs.
        return httpx.Response(
            200, json={"status": "success", "results": replies[request.url.path]}
        )

    return httpx.MockTransport(respond)


def read_with_api(transport, data=None, pin=None):
    driver = drivers.SnmpFirewall()
    driver.routing_wanted = True
    driver.api_transport = transport
    driver.host = "192.0.2.92"
    driver.rest = (TOKEN, 443, pin)
    result = asyncio.run(driver.read(Session(data or fortigate())))
    return remote_results.normalize(result, "fortigate", routing_enabled=True)


def test_fortigate_routing_from_the_rest_api(monkeypatch):
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    seen = []
    clean = read_with_api(fortios_api(seen))
    assert clean["api_read"]["state"] == "ok"
    tables = clean["_routing"]
    assert [
        (r["prefix"], r["protocol"], r["next_hop"], r["distance"])
        for r in tables["IPv4"]
    ] == [
        ("192.0.2.0/24", "Connected", None, 0),
        ("10.30.0.0/16", "BGP", "169.254.0.2", 20),
        ("10.20.0.0/16", "OSPF", "192.0.2.2", 110),
    ]
    assert tables["IPv4"][1]["interface"] == "MTX-Fabric"
    assert tables["IPv6"] == []
    assert [(p["peer"], p["state"], p["asn"]) for p in tables["BGP"]] == [
        ("169.254.0.2", "Established", "65020"),
        ("169.254.0.6", "Active", "65030"),
    ]
    assert [(p["peer"], p["state"]) for p in tables["OSPF"]] == [("192.0.2.2", "Full")]
    # Read only: GET with the token as a bearer header, never in the URL.
    assert {r.method for r in seen} == {"GET"}
    assert all(r.headers["authorization"] == "Bearer " + TOKEN for r in seen)
    assert all(TOKEN not in str(r.url) for r in seen)


def test_fortigate_rest_api_falls_back_to_snmp(monkeypatch):
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    # A refused token: SNMP tables stand and the panel says why.
    clean = read_with_api(fortios_api([], status=403), routed_fortigate())
    assert clean["api_read"]["state"] == "denied"
    assert len(clean["_routing"]["IPv4"]) == 4 and len(clean["_routing"]["BGP"]) == 2
    # A monitor this release lacks is filled from SNMP.
    clean = read_with_api(
        fortios_api([], missing=("/api/v2/monitor/router/ospf/neighbors",)),
        routed_fortigate(),
    )
    assert clean["api_read"]["state"] == "ok"
    assert {p["state"] for p in clean["_routing"]["OSPF"]} == {"FULL", "ATTEMPT"}
    assert len(clean["_routing"]["IPv4"]) == 3
    # No token: nothing is sent over HTTPS.
    seen = []
    driver = drivers.SnmpFirewall()
    driver.routing_wanted = True
    driver.api_transport = fortios_api(seen)
    driver.host, driver.rest = "192.0.2.92", (None, 443, None)
    result = asyncio.run(driver.read(Session(routed_fortigate())))
    assert seen == [] and "api_read" not in result


def test_api_token_rides_with_the_snmp_login():
    port, login = drivers.snmp_login(
        "stratum;https=8443", "auth-password\npriv-password\n" + TOKEN
    )
    assert port == 161 and login["credentials"]
    assert drivers.api_login(
        "stratum;https=8443", "auth-password\npriv-password\n" + TOKEN
    ) == (
        TOKEN,
        8443,
        None,
    )
    assert drivers.api_login("stratum", "auth-password\npriv-password") == (
        None,
        443,
        None,
    )
    assert drivers.snmp_login("v2c", "public\n\n" + TOKEN)[1] == {"community": "public"}


def test_fortigate_api_token_is_set_in_device_edit(client):
    import json

    import db

    site_with_firewall(client)
    body = {
        "name": "edge-fgt-api",
        "address": "192.0.2.93",
        "site": SITE,
        "platform": "fortigate",
        "username": "stratum",
        "password": "authentication-pw\nprivacy-password",
    }
    uid = client.post("/devices", json=body).json()["id"]

    def stored():
        with db.engine.connect() as c:
            secret = db.run(c, "SELECT secret FROM devices WHERE id=:i", i=uid).scalar()
        return json.loads(db.vault().decrypt(secret.encode()))

    def release():
        with db.engine.begin() as c:
            db.run(c, "UPDATE devices SET until_at=0 WHERE id=:i", i=uid)

    edit = f"/devices/{uid}/edit"
    assert client.post(edit, json={"api_token": "short"}).status_code == 422
    release()
    made = client.post(edit, json={"api_token": TOKEN, "api_port": 8443})
    assert made.is_success, made.text
    assert stored() == [
        "stratum;https=8443",
        "authentication-pw\nprivacy-password\n" + TOKEN,
    ]
    # New SNMP passwords keep the token; the token never appears in the audit log.
    release()
    assert client.post(edit, json={"password": "new-auth-pw\nnew-priv-pw"}).is_success
    assert stored()[1] == "new-auth-pw\nnew-priv-pw\n" + TOKEN
    assert TOKEN not in client.get("/audit").text
    release()
    assert client.post(edit, json={"api_token_clear": True, "api_port": 443}).is_success
    assert stored() == ["stratum", "new-auth-pw\nnew-priv-pw"]
    # Only firewalls with an API Stratum reads take one.
    other = client.post(
        "/devices",
        json=dict(body, name="edge-asa", address="192.0.2.94", platform="asa"),
    ).json()["id"]
    assert (
        client.post(f"/devices/{other}/edit", json={"api_token": TOKEN}).status_code
        == 422
    )


# SonicWall, Sophos, Check Point, Juniper SRX, MikroTik, pfSense, OPNsense and
# Barracuda (2026-12-19). Answers follow the vendors' MIBs, not captures.
def test_sonicwall_health_and_tunnels():
    sa = "1.3.6.1.4.1.8741.1.3.2.1.1.1."
    data = system("1.3.6.1.4.1.8741.1", "SonicWALL TZ 370 (SonicOS 7.1.1-7058)")
    data.update(
        {
            "1.3.6.1.4.1.8741.2.1.1.1.0": b"TZ 370",
            "1.3.6.1.4.1.8741.2.1.1.2.0": b"2CB8ED000000",
            "1.3.6.1.4.1.8741.2.1.1.3.0": b"SonicOS 7.1.1-7058",
            "1.3.6.1.4.1.8741.1.3.1.2.0": 420,
            "1.3.6.1.4.1.8741.1.3.1.3.0": 9,
            "1.3.6.1.4.1.8741.1.3.1.4.0": 44,
            sa + "2.1": "198.51.100.60",
            sa + "9.1": 1000,
            sa + "11.1": 500,
            sa + "14.1": b"to-branch",
            sa + "2.2": "198.51.100.60",
            sa + "9.2": 10,
            sa + "11.2": 5,
            sa + "14.2": b"to-branch",
        }
    )
    clean, _ = read(interfaces(data, [("X1", True)]), "sonicwall")
    assert (clean["model"], clean["release"]) == ("TZ 370", "7.1.1-7058")
    h = clean["health"]
    assert (h["cpu"], h["memory"], h["sessions"], h["tunnels"]) == (9, 44, 420, 1)
    (tunnel,) = clean["_vpn"]
    assert (tunnel["name"], tunnel["peer"], tunnel["selectors"]) == (
        "to-branch",
        "198.51.100.60",
        2,
    )
    assert (tunnel["in_bytes"], tunnel["out_bytes"]) == (505, 1010)


def test_sophos_connections_up_down_and_switched_off():
    vpn = "1.3.6.1.4.1.2604.5.1.6.1.1.1.1."
    data = system("1.3.6.1.4.1.2604.5", "Sophos Firewall")
    data.update(
        {
            "1.3.6.1.4.1.2604.5.1.1.2.0": b"XGS2100",
            "1.3.6.1.4.1.2604.5.1.1.3.0": b"SFOS 21.0.1 MR-1-Build277",
            "1.3.6.1.4.1.2604.5.1.1.4.0": b"X21000000000000",
            "1.3.6.1.4.1.2604.5.1.2.4.2.0": 31,
            "1.3.6.1.4.1.2604.5.1.2.5.2.0": 58,
            vpn + "2.1": b"HQ-to-Branch",
            vpn + "9.1": 1,
            vpn + "10.1": 1,
            vpn + "2.2": b"HQ-to-DC",
            vpn + "9.2": 0,
            vpn + "10.2": 1,
            vpn + "2.3": b"Old",
            vpn + "9.3": 0,
            vpn + "10.3": 0,
        }
    )
    clean, _ = read(interfaces(data, [("Port1", True)]), "sophos")
    assert (clean["model"], clean["release"]) == ("XGS2100", "21.0.1")
    assert (clean["health"]["memory"], clean["health"]["disk"]) == (58, 31)
    assert [(t["name"], t["status"]) for t in clean["_vpn"]] == [
        ("HQ-to-Branch", "up"),
        ("HQ-to-DC", "down"),
    ]


def test_check_point_health_and_tunnel_table():
    vpn = "1.3.6.1.4.1.2620.500.9002.1."
    data = system("1.3.6.1.4.1.2620.1.6.123.1.49", "Linux cp-gw 3.10.0 x86_64")
    data.update(
        {
            "1.3.6.1.4.1.2620.1.6.4.1.0": b"R81.20",
            "1.3.6.1.4.1.2620.1.6.7.2.4.0": 17,
            "1.3.6.1.4.1.2620.1.6.7.4.3.0": 8000,
            "1.3.6.1.4.1.2620.1.6.7.4.5.0": 2000,
            "1.3.6.1.4.1.2620.1.1.25.3.0": 5150,
            vpn + "1.198.51.100.70.0": "198.51.100.70",
            vpn + "2.198.51.100.70.0": b"branch-gw",
            vpn + "3.198.51.100.70.0": 3,
            vpn + "1.203.0.113.71.0": "203.0.113.71",
            vpn + "2.203.0.113.71.0": b"dc-gw",
            vpn + "3.203.0.113.71.0": 131,
        }
    )
    clean, _ = read(interfaces(data, [("eth0", True)]), "checkpoint")
    h = clean["health"]
    assert clean["release"] == "R81.20"
    assert (h["cpu"], h["memory"], h["sessions"]) == (17, 75, 5150)
    assert {t["name"]: t["status"] for t in clean["_vpn"]} == {
        "branch-gw": "up",
        "dc-gw": "down",
    }


def test_juniper_srx_sessions_and_st0_tunnels():
    spu = "1.3.6.1.4.1.2636.3.39.1.12.1.1.1."
    data = system(
        "1.3.6.1.4.1.2636.1.1.1.2.133",
        "Juniper Networks, Inc. srx340 internet router, kernel JUNOS 22.4R3-S2.11, Build date: 2024",
    )
    data.update({spu + "4.0": 12, spu + "5.0": 60, spu + "6.0": 900})
    clean, _ = read(
        interfaces(data, [("ge-0/0/0", True), ("st0.0", True), ("st0.1", False)]), "srx"
    )
    assert (clean["release"], clean["model"]) == ("22.4R3-S2.11", "SRX340")
    h = clean["health"]
    assert (h["cpu"], h["memory"], h["sessions"]) == (12, 60, 900)
    assert [(t["name"], t["status"]) for t in clean["_vpn"]] == [
        ("st0.0", "up"),
        ("st0.1", "down"),
    ]


def test_mikrotik_pfsense_and_generic_reads():
    data = system("1.3.6.1.4.1.14988.1", "RouterOS RB5009UG+S+")
    data.update(
        {
            "1.3.6.1.4.1.14988.1.1.4.4.0": b"7.16.2",
            "1.3.6.1.4.1.14988.1.1.7.3.0": b"HEX00000000",
            "1.3.6.1.2.1.25.3.3.1.2.1": 10,
            "1.3.6.1.2.1.25.3.3.1.2.2": 20,
        }
    )
    clean, _ = read(interfaces(data, [("ether1", True)]), "mikrotik")
    assert (clean["release"], clean["serial"], clean["health"]["cpu"]) == (
        "7.16.2",
        "HEX00000000",
        15,
    )
    data = system(
        "1.3.6.1.4.1.12325.1.1.2.1.1",
        "pfSense edge.example 2.7.2-RELEASE FreeBSD 14.0-CURRENT amd64",
    )
    data["1.3.6.1.4.1.12325.1.200.1.3.1.0"] = 777
    clean, _ = read(interfaces(data, [("em0", True)]), "pfsense")
    assert (clean["release"], clean["health"]["sessions"]) == ("2.7.2", 777)
    assert "_vpn" not in clean
    # OPNsense with Net-SNMP and Barracuda read as any firewall does.
    for platform, oid in (
        ("opnsense", "1.3.6.1.4.1.8072.3.2.8"),
        ("barracuda", "1.3.6.1.4.1.10704.1"),
    ):
        clean, _ = read(interfaces(system(oid, "edge"), [("lan", True)]), platform)
        assert clean["status"] == "online" and clean["ports"][0]["port"] == "lan"


@pytest.mark.parametrize(
    "line,src,dst,dport,action,size",
    [
        (
            '<14>1 2026-12-19T10:00:00Z srx RT_FLOW - RT_FLOW_SESSION_CLOSE [junos@2636.1.1.1.2.129 reason="TCP FIN" source-address="192.0.2.10" source-port="51234" destination-address="198.51.100.20" destination-port="443" service-name="junos-https" protocol-id="6" policy-name="trust-to-untrust" bytes-from-client="1200" bytes-from-server="5400" application="SSL"]',
            "192.0.2.10",
            "198.51.100.20",
            443,
            "allow",
            6600,
        ),
        (
            "<14>Dec 19 10:00:00 srx RT_FLOW: RT_FLOW_SESSION_DENY: session denied 192.0.2.10/51234->198.51.100.20/23 0x0 junos-telnet 6(0) deny-all trust untrust UNKNOWN UNKNOWN N/A(N/A) ge-0/0/1.0 No",
            "192.0.2.10",
            "198.51.100.20",
            23,
            "block",
            0,
        ),
        (
            '<134>1 2026-12-19T10:00:00Z cp-gw CheckPoint 1234 - [action:"Drop"; ifdir:"inbound"; origin:"192.0.2.1"; product:"VPN-1 & FireWall-1"; rule_name:"Cleanup"; src:"198.51.100.9"; dst:"192.0.2.50"; proto:"6"; s_port:"40000"; service:"3389"]',
            "198.51.100.9",
            "192.0.2.50",
            3389,
            "block",
            0,
        ),
        (
            '<134>1 2026-12-19T10:00:00Z cp-gw CheckPoint 1234 - [action:"Accept"; product:"VPN-1 & FireWall-1"; src:"192.0.2.50"; dst:"198.51.100.9"; proto:"17"; s_port:"40000"; service:"53"; sent_bytes:"100"; received_bytes:"300"]',
            "192.0.2.50",
            "198.51.100.9",
            53,
            "allow",
            400,
        ),
    ],
)
def test_srx_and_check_point_syslog(line, src, dst, dport, action, size):
    record = fw.parse(line)
    assert (record["src"], record["dst"], record["dport"]) == (src, dst, dport)
    assert (record["action"], record["bytes"]) == (action, size)


def test_every_firewall_platform_is_registered_everywhere():
    import config_save
    import platforms
    import routing

    firewalls = {k for k, p in platforms.REGISTRY.items() if p.role == "firewall"}
    assert {
        "sonicwall",
        "sophos",
        "pfsense",
        "opnsense",
        "checkpoint",
        "srx",
        "mikrotik",
        "barracuda",
    } <= firewalls
    for key in firewalls:
        assert drivers.DRIVERS[key] is drivers.SnmpFirewall, key
        assert key in routing.FIREWALLS and key in config_save.NOT_NEEDED, key
        assert key in drivers.SAVE_NOT_NEEDED, key
        assert fw.LOG_FORMAT.get(key, "auto") in fw.VENDORS, key
    from pathlib import Path

    enroll = Path("enroll.js").read_text()
    page = Path("index.html").read_text()
    marks = Path("firewall_vendors.js").read_text()
    for key in firewalls:
        vendor = __import__("re").search(
            rf"\n    {key}:\{{vendor:'(\w+)',kind:'firewall'", enroll
        )
        assert vendor, key
        assert f'data-vendor="{vendor[1]}"' in page, key
        if vendor[1] != "other":
            assert __import__("re").search(rf"\b{vendor[1]}: ", marks), vendor[1]


@pytest.mark.skipif(not shutil.which("node"), reason="node is not available")
def test_a_failed_poll_does_not_ask_for_a_stored_api_token():
    """The API is read after SNMP answers: a failed poll says nothing about the token."""
    source = Path("firewall.js").read_text("utf-8")
    start = source.index("  // The API is only read after SNMP answers")
    body = source[start : source.index("  document.addEventListener('click'", start)]
    script = (
        "const esc=String,admin=true,trustApi=()=>'';"
        + body
        + "const show=s=>[routingApi({latest:{status:s}}),panosApi({latest:{status:s}})];"
        "console.log(JSON.stringify([show('error'),show('online')]))"
    )
    done = subprocess.run(
        ["node", "-e", script], capture_output=True, text=True, check=True, timeout=30
    )
    failed, answered = json.loads(done.stdout)
    assert all("kept" in text and "Add a" not in text for text in failed)
    assert "even while SNMP does not answer" in failed[0]
    assert "only after SNMP answers" in failed[1]
    assert "Add a REST API token" in answered[0] and "Add a PAN-OS" in answered[1]


@pytest.mark.skipif(not shutil.which("node"), reason="node is not available")
def test_the_panel_shows_snmp_and_rest_as_two_problems():
    source = Path("firewall.js").read_text("utf-8")
    start = source.index("  // What the REST API token brought in")
    body = source[start : source.index("  document.addEventListener('click'", start)]
    script = (
        "const esc=String,admin=true,polledFrom=()=>'FROM',$=()=>0;"
        + body
        + "const pin='ab'.repeat(32);console.log(JSON.stringify(["
        "restApi({platform:'fortigate',latest:{status:'partial',reason:'Read over the REST API only. SNMP: silent',"
        "api_read:{state:'ok',devices:'ok'}}}),"
        "restApi({platform:'fortigate',latest:{status:'error',reason:'silent',"
        "api_read:{state:'untrusted',devices:'untrusted',fingerprint:pin}}})]))"
    )
    done = subprocess.run(
        ["node", "-e", script], capture_output=True, text=True, check=True, timeout=30
    )
    read, waiting = json.loads(done.stdout)
    assert "SNMP: silent" in read and "FROM" in read and "over SNMP" not in read
    assert "Trust this certificate and poll again" in waiting
    assert "nothing is read until you trust it" in waiting
