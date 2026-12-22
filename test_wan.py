"""Internet links from firewalls, and the stability figures on Network-wide."""

import asyncio
import json

import db
import drivers
import poll
import remote_results
import wan
from test_app import login
from test_firewall_vendors import INET, Session, fortigate, inet_index, interfaces

ADDR = "1.3.6.1.2.1.4.20.1"
SLA = drivers.SnmpFirewall.FORTI_SLA
MONITOR = drivers.SnmpFirewall.FORTI_MONITOR


def edge(data=None, wan1=True):
    """A FortiGate with two internet links, wan1 on the cheaper default route."""
    data = data or fortigate()
    interfaces(data, [("wan1", wan1), ("internal", True), ("wan2", True)])
    for i, ip in ((1, "8.8.4.10"), (2, "192.0.2.1"), (3, "10.9.0.2")):
        data[f"{ADDR}.2.{ip}"] = i
        data[f"{ADDR}.3.{ip}"] = "255.255.255.0"
    data[INET + "7." + inet_index("0.0.0.0", 0, "8.8.4.1")] = 1
    return data


def sla(data, rows):
    for i, (port, state, latency, jitter, loss) in enumerate(rows, 1):
        for column, value in (
            (4, state),
            (5, latency),
            (6, jitter),
            (9, loss),
            (14, port),
        ):
            data[f"{SLA}.{column}.{i}"] = value
    return data


def read(data):
    result = asyncio.run(drivers.SnmpFirewall().read(Session(data)))
    return remote_results.normalize(result, "fortigate")


def test_fortigate_links_from_route_and_sla():
    rows = [
        ("wan1", 0, b"12.345", b"1.200", b"0.000"),
        ("wan1", 1, b"0.000", b"0.000", b"100.000"),  # one dead target of two
        ("wan2", 0, b"48.100", b"9.000", b"7.500"),
    ]
    first, second = read(sla(edge(), rows))["wan"]
    assert (first["name"], first["main"], first["status"]) == ("wan1", True, "up")
    assert (first["ip"], first["gateway"], first["source"]) == (
        "8.8.4.10",
        "8.8.4.1",
        "sla",
    )
    assert (first["latency_ms"], first["jitter_ms"], first["loss_pct"]) == (
        12.35,
        1.2,
        0,
    )
    # wan2 has no default route in use: listed as the other link. internal is not.
    assert (second["name"], second["main"], second["loss_pct"]) == ("wan2", False, 7.5)


def test_dead_probe_and_single_link_monitor():
    data = fortigate()
    interfaces(data, [("wan1", True)])
    data.update({f"{MONITOR}.2.1": b"to-internet", f"{MONITOR}.3.1": 1})
    data.update({f"{MONITOR}.4.1": b"0.000", f"{MONITOR}.8.1": b"100.000"})
    (link,) = read(data)["wan"]
    # The port has link, but the FortiGate cannot reach its probe target.
    assert (link["status"], link["source"], link["latency_ms"]) == (
        "down",
        "monitor",
        None,
    )


def test_link_state_only_without_probes():
    (link, _) = read(edge(wan1=False))["wan"]
    assert (link["name"], link["status"], link["source"]) == ("wan1", "down", "link")


def test_unifi_and_meraki_links():
    unifi = {"unifi": {"wan": [
        {"name": "WAN", "status": "down", "ip": None, "isp": "Fiber Co", "site": None},
        {"name": "WAN2", "status": "up", "ip": "9.9.9.10", "latency_ms": 9},
    ]}}  # fmt: skip
    main, other = wan.links(unifi)
    assert (main["name"], main["public"], main["latency"]) == ("WAN2", "9.9.9.10", 90)
    assert other["status"] == "down"
    meraki = {"wan": [
        {"name": "WAN 1", "status": "up", "ip": "192.168.1.5", "public_ip": "8.8.8.9", "main": True, "loss_pct": 6},
        {"name": "WAN 2", "status": "standby", "ip": "9.9.9.11", "main": False},
        {"name": "CELLULAR", "status": "not connected"},
    ]}  # fmt: skip
    one, two = wan.links(meraki)
    assert (one["status"], one["public"], two["status"]) == (
        "degraded",
        "8.8.8.9",
        "up",
    )


def sample(status="up", **figures):
    link = {"name": "wan1", "status": status, "ip": "8.8.4.10", "main": True}
    return {"status": "online", "wan": [link | figures]}


def firewall(client):
    login(client)
    assert client.post("/sites", json={"name": "HQ"}).is_success
    body = {
        "name": "edge",
        "address": "192.0.2.90",
        "site": "HQ",
        "platform": "fortigate",
        "username": "stratum",
        "password": "authentication-pw\nprivacy-password",
    }
    made = client.post("/devices", json=body)
    assert made.status_code == 201, made.text
    return made.json()["id"]


def test_stability_counts_drops_loss_and_gaps(client):
    uid = firewall(client)
    end = db.now()
    base = end - end % 600 - 3600
    # Up for 20 minutes, 10 minutes down, 10 minutes without an answer, up again.
    plan = [
        (0, sample(latency_ms=10, loss_pct=0)),
        (300, sample(latency_ms=30, loss_pct=1)),
        (600, sample(latency_ms=20, loss_pct=0)),
        (1200, sample("down", latency_ms=500)),
        (1500, sample("down")),
        (1800, {"status": "error", "reason": "No SNMP answer"}),
        (2400, sample(latency_ms=20, loss_pct=0)),
        (3000, sample(latency_ms=20, loss_pct=0)),
    ]
    with db.engine.begin() as c:
        for after, result in plan:
            wan.record(c, uid, result, base + after)
    page = client.get("/wan?site=HQ&hours=24").json()
    (link,) = page["links"]
    assert (link["public_ip"], link["main"], link["status"]) == ("8.8.4.10", True, "up")
    assert link["since"] == base + 2400
    # Five of seven answers were up; the unanswered poll is a gap, not an outage.
    assert (link["availability"], link["drops"]) == (71.43, 1)
    assert link["gap_seconds"] == 600
    assert (link["latency_ms"], link["latency_max_ms"]) == (20, 30)
    assert link["loss_pct"] == 0.2
    steps = {s["at"]: s for s in link["timeline"]}
    assert (steps[base]["polls"], steps[base]["up"]) == (2, 2)
    assert (steps[base + 1200]["polls"], steps[base + 1200]["up"]) == (2, 0)
    assert steps[base + 1800]["polls"] == 0
    week = client.get("/wan?site=HQ&hours=168").json()["links"][0]
    assert (
        len(week["timeline"]) <= 170 and sum(s["polls"] for s in week["timeline"]) == 7
    )
    assert "timeline" not in client.get("/wan").json()["links"][0]
    assert client.get("/wan?hours=0").status_code == 422


def test_poll_records_links_and_hides_addresses(client):
    uid = firewall(client)
    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET lease='L' WHERE id=:i", i=uid)
    poll.record({"id": uid, "lease": "L", "platform": "fortigate"}, read(edge()))
    (main, other) = client.get("/wan").json()["links"]
    assert (main["name"], main["ip"], other["name"]) == ("wan1", "8.8.4.10", "wan2")
    # A private address is not presented as the public one.
    assert other["ip"] == "10.9.0.2" and other["public_ip"] is None
    with db.engine.connect() as c:
        latest = db.run(c, "SELECT latest FROM devices WHERE id=:i", i=uid).scalar()
    assert json.loads(latest)["wan"][0]["name"] == "wan1"
    body = {"username": "watcher", "password": "only-for-testing", "access": "none"}
    made = client.post("/members", json=body | {"sites": [{"site": "HQ", "privilege": "monitor"}]})
    assert made.is_success, made.text
    client.post("/logout")
    login(client, "watcher")
    for link in client.get("/wan").json()["links"]:
        assert link["ip"] is link["public_ip"] is link["gateway"] is None
