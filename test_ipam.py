"""Network › IP addresses (ipam.py): scopes from the DHCP/DNS agent, subnets, use and
conflicts, on simulated reports. Addresses are documentation ranges only."""

import json
import subprocess
from types import SimpleNamespace

import pytest

import db
import dhcp_role
import ipam
from test_app import device, login

SITE = "HQ"
A, B, C = "00:11:22:00:00:0a", "00:11:22:00:00:0b", "00:11:22:00:00:0c"
SCOPE = {
    "scope": "198.51.100.0",
    "mask": "255.255.255.0",
    "first": "198.51.100.10",
    "last": "198.51.100.109",
    "name": "Users",
    "state": "Active",
    "superscope": "",
    "partner": None,
    "lease": 691200,
    "free": 88,
    "used": 2,
    "reserved": 1,
    "pending": 0,
    "excluded": [["198.51.100.100", "198.51.100.109"]],
    "declined": [],
    "reservations": [{"ip": "198.51.100.20", "mac": "001122000020", "name": "printer"}],
    "gateway": "198.51.100.1",
}
LEASE = {
    "ip": "198.51.100.30",
    "mac": A,
    "hostname": "desk-a",
    "state": "Active",
    "expires": 4102444800,
    "scope": "198.51.100.0",
}


class Server:
    """What PowerShell answers on a Windows DHCP server."""

    def __init__(self, scopes=(SCOPE,), leases=(LEASE,)):
        self.scopes, self.leases, self.scripts = list(scopes), list(leases), []

    def __call__(self, script):
        self.scripts.append(script)
        if "DhcpServer" not in script:
            return {"dns": True, "names": []}
        rows = [dict(s) for s in self.scopes]
        if "$deep = $false" in script:
            for r in rows:
                r.pop("reservations", None)
                r.pop("gateway", None)
        return {
            "dhcp": True,
            "scopes": [s["scope"] for s in self.scopes],
            "details": rows,
            "leases": self.leases,
            "problem": None,
        }


@pytest.fixture
def hq(client, tmp_path):
    """A site with one core switch and one DHCP/DNS agent."""
    login(client)
    assert client.post("/sites", json={"name": SITE}).is_success
    uid = client.post("/devices", json=dict(device, name="core", site=SITE)).json()[
        "id"
    ]
    server = client.post("/dhcp-servers", json={"site": SITE, "name": "dc01"}).json()
    start = db.now()
    with db.engine.begin() as c:
        db.run(c, "UPDATE dhcp_servers SET paired=:t", t=start)
    windows = Server()
    clock = SimpleNamespace(t=start)
    collector = dhcp_role.Collector(
        tmp_path / "agent",
        run=windows,
        clock=lambda: clock.t,
        classes=lambda *_: {},
    )

    def report():
        """The agent's reports, through the hub's own intake."""
        import client_identity

        for part in collector.reports():
            with db.engine.begin() as c:
                client_identity.ingest(
                    c,
                    {
                        "id": server["id"],
                        "tenant": "default",
                        "site": SITE,
                        "name": "dc01",
                    },
                    client_identity.Report.model_validate(part),
                    "connector",
                )
        collector.commit()

    def arp(*pairs, at=None):
        """The switch's client report: (IP, MAC) pairs."""
        t = at or db.now()
        body = json.dumps(
            {"entries": [{"port": "Gi1/0/1", "mac": m, "ip": ip} for ip, m in pairs]}
        )
        with db.engine.begin() as c:
            db.run(c, "DELETE FROM wired_reports")
            db.run(
                c,
                "INSERT INTO wired_reports(device,stamp,expires,encrypted) VALUES(:d,:t,:e,:b)",
                d=uid,
                t=t,
                e=t + 10**6,
                b=db.vault().encrypt(body.encode()).decode(),
            )
            db.run(c, "UPDATE devices SET due=:t", t=t + 10**6)

    def alive(t):
        with db.engine.begin() as c:
            db.run(c, "UPDATE dhcp_servers SET last_seen=:t", t=t)

    def rounds(*offsets):
        for s in offsets:
            alive(start + s)
            ipam.work(start + s)
        alive(db.now())

    def kinds():
        return {(x["ip"], x["kind"]) for x in client.get("/ipam").json()["conflicts"]}

    return SimpleNamespace(
        client=client,
        uid=uid,
        server=server["id"],
        windows=windows,
        clock=clock,
        collector=collector,
        report=report,
        arp=arp,
        rounds=rounds,
        kinds=kinds,
        start=start,
    )


def test_collector_sends_scopes_when_they_change(tmp_path):
    windows = Server(
        leases=[LEASE, dict(LEASE, ip="198.51.100.31", mac="ff00112233000100")]
    )
    clock = [1_000_000.0]
    collector = dhcp_role.Collector(
        tmp_path, run=windows, clock=lambda: clock[0], classes=lambda *_: {}
    )

    def details():
        parts = collector.reports()
        collector.commit()
        return [d for p in parts for d in p.get("details", [])]

    first = details()
    assert "$deep = $true" in windows.scripts[0]
    assert first[0]["reservations"] == [
        {"ip": "198.51.100.20", "mac": "001122000020", "name": "printer"}
    ]
    # A client without a MAC address in its identifier still holds an address.
    assert first[0]["others"] == ["198.51.100.31"]
    clock[0] += 120
    assert details() == []
    # Usage changed: sent again, with the reservations of the hourly read.
    windows.scopes = [dict(SCOPE, used=3, free=87)]
    clock[0] += 120
    again = details()
    assert "$deep = $false" in [x for x in windows.scripts if "DhcpServer" in x][-1]
    assert again[0]["used"] == 3 and again[0]["gateway"] == "198.51.100.1"
    assert len(again[0]["reservations"]) == 1
    clock[0] += 3600
    assert len(details()) == 1  # everything, once an hour


def test_powershell_gets_an_empty_line_at_the_end(monkeypatch):
    # Without it PowerShell never runs a block it reads from standard input.
    sent = []

    def communicate(input=None, timeout=None):
        sent.append(input)
        return b'{"dhcp":false}\n', b""

    monkeypatch.setattr(
        subprocess,
        "Popen",
        lambda *_, **__: SimpleNamespace(returncode=0, communicate=communicate),
    )
    assert dhcp_role.powershell(dhcp_role.LEASES_PS) == {"dhcp": False}
    assert sent[0].endswith(b"\n\n\n")


def test_scope_use_and_subnets(hq):
    hq.report()
    hq.arp(("198.51.100.30", A), ("198.51.100.200", B))
    with db.engine.begin() as c:
        routes = {
            "IPv4": [
                {
                    "vrf": "default",
                    "prefix": "203.0.113.0/25",
                    "protocol": "Connected",
                    "interface": "Vlan20",
                },
                {
                    "vrf": "default",
                    "prefix": "203.0.113.1/32",
                    "protocol": "Local",
                    "interface": "Vlan20",
                },
                {
                    "vrf": "default",
                    "prefix": "203.0.113.252/30",
                    "protocol": "Connected",
                    "interface": "Gi1/0/48",
                },
                {
                    "vrf": "default",
                    "prefix": "0.0.0.0/0",
                    "protocol": "Static",
                    "interface": None,
                },
            ]
        }
        db.run(
            c,
            "INSERT INTO routing_views(device,stamp,current_view) VALUES(:d,:t,:v)",
            d=hq.uid,
            t=hq.start,
            v=json.dumps(routes),
        )
    hq.rounds(0)
    data = hq.client.get("/ipam", params={"site": SITE}).json()
    users, vlan = data["subnets"]
    assert (users["prefix"], users["name"], users["gateway"]) == (
        "198.51.100.0/24",
        "Users",
        "198.51.100.1",
    )
    # Lease, reservation, one seen address and the gateway.
    assert (users["used"], users["size"], users["percent"]) == (4, 254, 1.6)
    scope = users["scopes"][0]
    assert (scope["used"], scope["size"], scope["percent"]) == (2, 90, 2.2)
    assert scope["server_name"] == "dc01" and not scope["full"]
    # The link to the router (/30) is no client subnet.
    assert (vlan["prefix"], vlan["vlan"], vlan["gateway"]) == (
        "203.0.113.0/25",
        20,
        "203.0.113.1",
    )
    assert vlan["routers"] == ["core Vlan20"]
    one = hq.client.get(f"/ipam/subnets/{users['id']}").json()
    states = {a["ip"]: a["states"] for a in one["addresses"]}
    assert states == {
        "198.51.100.1": ["gateway"],
        "198.51.100.20": ["reserved"],
        "198.51.100.30": ["leased", "seen"],
        "198.51.100.200": ["seen"],
    }
    assert one["used"] == users["used"]
    # The first address outside the DHCP range that nothing uses.
    assert one["next_free"] == "198.51.100.2"
    use = hq.client.get(
        "/ipam/usage", params={"server": hq.server, "scope": "198.51.100.0"}
    ).json()
    assert [(p["used"], p["size"]) for p in use["points"]] == [(2, 90)]
    # A scope that is gone from the server is gone here.
    hq.windows.scopes = []
    hq.report()
    assert hq.client.get("/ipam").json()["subnets"][0]["scopes"] == []


def test_static_address_in_a_dhcp_range(hq):
    hq.report()
    # A has its lease. B sits in the range without one, C in an excluded part.
    hq.arp(("198.51.100.30", A), ("198.51.100.40", B), ("198.51.100.105", C))
    hq.rounds(0)
    assert hq.kinds() == set()  # not yet: it may be a lease that is on its way
    hq.rounds(300, 600)
    assert hq.kinds() == {("198.51.100.40", "static")}
    # The lease arrives, so it is over after a while.
    hq.windows.leases.append(dict(LEASE, ip="198.51.100.40", mac=B, hostname="desk-b"))
    hq.report()
    hq.rounds(900, 3000)
    assert hq.kinds() == set()


def test_two_devices_with_one_address(hq):
    hq.report()
    # The address is leased to A but B answers.
    hq.arp(("198.51.100.30", B))
    hq.rounds(0, 600)
    assert hq.kinds() == {("198.51.100.30", "mismatch")}
    # Both at once, outside the DHCP range.
    hq.arp(("198.51.100.200", B), ("198.51.100.200", C))
    hq.rounds(700, 1300)
    assert ("198.51.100.200", "duplicate") in hq.kinds()
    # C is really at another address: the first entry is only old.
    hq.arp(("198.51.100.200", B), ("198.51.100.200", C), ("198.51.100.201", C))
    hq.rounds(1400, 4000)
    assert hq.kinds() == set()


def test_an_address_that_moves_back_and_forth(hq):
    # One switch shows one MAC address at a time.
    for i, mac in enumerate((A, B, A, B)):
        hq.arp(("198.51.100.210", mac))
        hq.rounds(i * 300)
    assert hq.kinds() == set()
    for i, mac in enumerate((A, B)):
        hq.arp(("198.51.100.210", mac))
        hq.rounds(1200 + i * 300)
    assert hq.kinds() == {("198.51.100.210", "duplicate")}
    detail = hq.client.get("/ipam").json()["conflicts"][0]["detail"]
    assert detail == {"how": "alternating", "times": 4}


def test_no_reports_do_not_end_a_conflict(hq):
    hq.report()
    hq.arp(("198.51.100.200", B), ("198.51.100.200", C))
    hq.rounds(0, 600)
    with db.engine.begin() as c:
        db.run(c, "DELETE FROM wired_reports")
    hq.rounds(9000)
    assert hq.kinds() == {("198.51.100.200", "duplicate")}
    hq.arp(("198.51.100.200", B))
    hq.rounds(9300)
    assert hq.kinds() == set()


def test_bad_addresses_ignore_and_alerts(hq):
    import alerts

    for kind in ("scope", "address"):
        assert hq.client.post(
            "/alerts", json={"site": SITE, "kind": kind, "channels": ["email"]}
        ).is_success

    def messages():
        with db.engine.begin() as c:
            db.run(c, "UPDATE alert_rules SET due=0")
        alerts.evaluate()
        events = hq.client.get("/alerts").json()["events"]
        return sorted(e["message"] for e in events)

    hq.windows.scopes = [dict(SCOPE, declined=["198.51.100.50"], used=85, free=5)]
    hq.report()
    hq.arp(("198.51.100.50", C))
    hq.rounds(0)
    found = hq.client.get("/ipam").json()["conflicts"]
    assert [(x["kind"], x["macs"]) for x in found] == [("declined", [C])]
    assert messages() == [
        "DHCP scope Users on dc01 · almost full, 5 of 90 addresses left",
        "IP address 198.51.100.50 · marked bad by the dhcp server",
    ]
    assert len(messages()) == 2
    body = {"site": SITE, "ip": "198.51.100.50", "kind": "declined"}
    assert hq.client.post("/ipam/conflicts", json=body).is_success
    assert hq.client.get("/ipam").json()["conflicts"][0]["ignored"]
    # 88 percent is not yet room again.
    hq.windows.scopes = [dict(SCOPE, used=79, free=11)]
    hq.report()
    assert not any("room again" in m for m in messages())
    hq.windows.scopes = [dict(SCOPE, used=60, free=30)]
    hq.report()
    assert any("room again, 30 of 90" in m for m in messages())


def test_reported_by_a_device(hq):
    with db.engine.begin() as c:
        db.run(
            c,
            """INSERT INTO syslog_messages(id,tenant,site,device,source,transport,via,stamp,kind,severity,message)
            VALUES('m1','default',:s,:d,'192.0.2.20','udp','connector',:t,'duplicate_address',4,
            '%IP-4-DUPADDR: Duplicate address 198.51.100.1 on Vlan10, sourced by 0011.2200.000c')""",
            s=SITE,
            d=hq.uid,
            t=hq.start,
        )
    hq.rounds(0)
    assert hq.kinds() == {("198.51.100.1", "reported")}


def test_changes_and_access(hq):
    c = hq.client
    save = {"site": SITE, "prefix": "203.0.113.5/24", "name": "Servers", "vlan": 30}
    uid = c.post("/ipam/subnets", json=save).json()["id"]
    assert c.post("/ipam/subnets", json=save).status_code == 409
    for bad in ("203.0.113.0", "203.0.113.0/31", "2001:db8::/64", "x"):
        assert c.post("/ipam/subnets", json=dict(save, prefix=bad)).status_code == 422
    wrong = dict(save, id=uid, prefix="203.0.113.0/24", gateway="198.51.100.1")
    assert c.post("/ipam/subnets", json=wrong).status_code == 422
    note = {"site": SITE, "ip": "203.0.113.9", "name": "New NAS", "note": "rack 4"}
    assert c.post("/ipam/addresses", json=note).is_success
    one = c.get(f"/ipam/subnets/{uid}").json()
    assert one["prefix"] == "203.0.113.0/24" and one["used"] == 1
    assert one["addresses"][0]["label"] == "New NAS"
    assert c.post("/ipam/addresses", json=dict(note, name="", note="")).is_success
    assert c.get(f"/ipam/subnets/{uid}").json()["used"] == 0
    # A subnet that is still found stays away once removed.
    hq.report()
    hq.arp(("198.51.100.200", B))
    hq.rounds(0)
    found = c.get("/ipam").json()["subnets"][0]
    assert c.post(f"/ipam/subnets/{found['id']}/remove").is_success
    hq.rounds(300)
    assert [s["id"] for s in c.get("/ipam").json()["subnets"]] == [uid]
    again = {"site": SITE, "prefix": found["prefix"]}
    assert c.post("/ipam/subnets", json=again).json()["id"] == found["id"]
    login(c, "viewer")
    view = c.get(f"/ipam/subnets/{found['id']}").json()
    macs = [a["mac"] for a in view["addresses"] if a.get("mac")]
    assert macs and all(m.startswith("••") for m in macs)
    for path, body in (
        ("/ipam/subnets", save),
        (f"/ipam/subnets/{uid}/remove", None),
        ("/ipam/addresses", note),
        ("/ipam/conflicts", {"site": SITE, "ip": "198.51.100.50", "kind": "static"}),
    ):
        assert c.post(path, json=body).status_code == 403


def test_the_agent_is_named_as_the_source(hq):
    c = hq.client

    def servers():
        return {s["name"]: s for s in c.get("/ipam").json()["servers"]}

    # Paired and one that still has to be set up.
    assert c.post("/dhcp-servers", json={"site": SITE, "name": "dc02"}).is_success
    # Just paired: its first report is on its way. It has not stopped reporting.
    assert servers()["dc01"]["state"] == "starting"
    assert servers()["dc02"]["state"] == "waiting"
    listed = {s["name"]: s for s in c.get("/dhcp-servers").json()["servers"]}
    assert listed["dc01"]["state"] == "starting"
    with db.engine.begin() as x:
        db.run(x, "UPDATE dhcp_servers SET paired=paired-1000 WHERE name='dc01'")
    assert servers()["dc01"]["state"] == "quiet"
    hq.report()
    hq.rounds(0)
    with db.engine.begin() as x:
        db.run(
            x,
            """INSERT INTO client_dns_names(tenant,site,ip,name,server,last_seen)
            VALUES('default',:s,'198.51.100.2','old-server.example.test',:v,:t)""",
            s=SITE,
            v=hq.server,
            t=hq.start,
        )
    agent = servers()["dc01"]
    assert (agent["state"], agent["scopes"], agent["leases"]) == ("reporting", 1, 1)
    assert not agent["old"]
    uid = c.get("/ipam").json()["subnets"][0]["id"]
    one = c.get(f"/ipam/subnets/{uid}").json()
    assert [s["name"] for s in one["servers"]] == ["dc01", "dc02"]
    rows = {a["ip"]: a for a in one["addresses"]}
    assert rows["198.51.100.30"]["dhcp"] == rows["198.51.100.20"]["dhcp"] == "dc01"
    # A DNS name alone is no use of the address, but it is not offered as free.
    dns = rows["198.51.100.2"]
    assert (dns["states"], dns["dns_from"]) == ([], "dc01")
    assert one["next_free"] == "198.51.100.3"
    # An agent that names its scopes without details is an old one.
    with db.engine.begin() as x:
        db.run(x, "DELETE FROM dhcp_scopes")
    assert servers()["dc01"]["old"]
