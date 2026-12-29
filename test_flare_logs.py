"""What Stratum Flare gets from the logs of a UniFi gateway and a WatchGuard Firebox.

The UniFi lines have the form of Network 11.0 (CEF) as others published them; the Fireware
lines follow WatchGuard's log catalog 12.11. Addresses and names are replaced."""

import db
import firewall_logs as fw
from test_flare import SCANNER, firewall, listed, told

__all__ = ["firewall"]
PORTS = (21, 22, 23, 110, 135, 139, 445, 1433, 3306, 3389, 5900, 8080)


def unifi(name="Blocked by Firewall", severity=4, **more):
    fields = {
        "UNIFIcategory": "Security",
        "UNIFIhost": "gw",
        "proto": "TCP",
        "spt": 50646,
        "dpt": 22,
        "src": SCANNER,
        "dst": "192.0.2.1",
        "act": "blocked",
        "app": "DNS over TLS",
        "UNIFIrisk": "low",
        "UNIFIpolicyName": "Block all from outside",
        "UNIFIsrcZone": "External",
        "UNIFItotalBytes": 64,
        "msg": "x was blocked by the policy act=allowed",
    } | more
    text = " ".join(f"{k}={v}" for k, v in fields.items() if v is not None)
    return f"<134>Nov 30 21:57:31 gw CEF:0|Ubiquiti|UniFi Network|11.0.104|203|{name}|{severity}|{text}"  # fmt: skip


def firebox(src=SCANNER, port=22, why="(Unhandled External Packet-00)", proto="tcp"):
    return (
        '<140>Dec 19 10:00:51 Firebox 801002AB6F123 firewall: msg_id="3000-0148" Deny 0-External '
        f'Firebox 52 {proto} 20 127 {src} 192.0.2.1 62443 {port} offset 8 S 1234 win 32 {why} proc_id="firewall" rc="101"'
    )


def test_unifi_blocked_connections():
    seen = fw.parse(unifi())
    assert (seen["kind"], seen["src"], seen["dst"], seen["dport"]) == ("traffic", SCANNER, "192.0.2.1", 22)  # fmt: skip
    assert (seen["action"], seen["proto"], seen["bytes"]) == ("block", "tcp", 64)
    assert (seen["rule"], seen["app"]) == ("Block all from outside", "DNS over TLS")
    # A client and the gateway itself, which Network names and gives no src and dst for.
    inside = fw.parse(unifi(src=None, dst=None, UNIFIsrcClientIp="192.168.20.215", UNIFIdstDeviceIp="192.168.10.1"))  # fmt: skip
    assert (inside["src"], inside["dst"]) == ("192.168.20.215", "192.168.10.1")
    ping = fw.parse(unifi(proto="ICMP", spt=None, dpt=None))
    assert (ping["proto"], ping["dport"]) == ("icmp", None)
    assert fw.parse(unifi("Allowed by Firewall", act="allowed"))["action"] == "allow"


def test_unifi_threats():
    seen = fw.parse(unifi("Threat Detected and Blocked", 7, UNIFIrisk="high", UNIFIipsSignature="ET EXPLOIT Something", UNIFIdirection="incoming"))  # fmt: skip
    assert (seen["category"], seen["type"], seen["severity"], seen["action"]) == ("threat", "ips", "high", "block")  # fmt: skip
    assert (seen["src"], seen["name"]) == (SCANNER, "ET EXPLOIT Something")
    # The answer of a web server to a client is not an attack on the site.
    out = fw.parse(unifi("Threat Detected and Blocked", 7, UNIFIrisk="high", UNIFIdirection="outgoing"))  # fmt: skip
    assert out["severity"] == "medium"
    scan = {"UNIFIipsSignature": "ET SCAN Potential SSH Scan"}
    assert fw.parse(unifi("Threat Detected", 7, **scan))["type"] == "anomaly"
    assert fw.parse(unifi("Threat Detected", 7, proto="UDP", **scan))["type"] == "ips"
    # The name of the event counts, not a word in its text.
    changed = fw.parse(unifi("Config Modified", 5, UNIFIsettingsEntry="Threat Detected", act=None))  # fmt: skip
    assert not changed or changed["kind"] == "event" and changed["type"] != "ips"


def test_unifi_scans_reach_the_list(firewall):
    told(firewall, [unifi(dpt=p) for p in PORTS])
    assert set(listed("scan")) == {SCANNER}


def test_firebox_lines_with_the_interfaces_first():
    seen = fw.parse(firebox())
    assert (seen["kind"], seen["src"], seen["dst"], seen["dport"]) == ("traffic", SCANNER, "192.0.2.1", 22)  # fmt: skip
    assert (seen["action"], seen["proto"], seen["rule"]) == ("block", "tcp", "Unhandled External Packet")  # fmt: skip
    seen = fw.parse(firebox(why="(blocked sites (Internal Policy))"))
    assert seen["rule"] == "blocked sites"
    assert fw.parse(firebox(proto="icmp"))["dport"] is None


def test_firebox_scans_reach_the_list(firewall):
    told(firewall, [firebox(port=p) for p in PORTS])
    assert set(listed("scan")) == {SCANNER}


def test_a_firebox_alarm_is_shown_and_lists_nobody_alone(firewall):
    """It does not say the protocol, and anybody can write a sender on UDP."""
    line = f'<140>Dec 19 10:00:51 Firebox 801002AB6F123 firewall: msg_id="3000-0159" PORT scan attack against 192.0.2.1 from {SCANNER} detected.'  # fmt: skip
    seen = fw.parse(line)
    assert (seen["category"], seen["type"], seen["src"], seen["dst"]) == ("threat", "anomaly", SCANNER, "192.0.2.1")  # fmt: skip
    told(firewall, [line] * 30)
    assert not listed()
    with db.engine.connect() as c:
        assert db.run(c, "SELECT name FROM firewall_events").scalar() == "Port scan (TCP or UDP)"  # fmt: skip


def test_long_lines_are_read_quickly():
    import time

    start = time.monotonic()
    fw.parse(unifi(msg="a=" * 4000))
    fw.parse(firebox(why="( " * 4000))
    fw.parse('msg_id="3000-0148" ' + "Deny 1 tcp 2 3 " * 500)
    assert time.monotonic() - start < 1
