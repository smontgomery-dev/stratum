"""Security › DHCP and ARP (lan_threats.py): rogue DHCP servers and ARP spoofing on
simulated reports and switch messages. Addresses are documentation ranges only."""

import base64
import json
import secrets

import pytest

import alerts
import client_identity
import db
import ipam
import lan_threats
import remote_results
import syslog_intake
from drivers import arp_addresses, aruba_tables
from test_app import device, login
from test_ipam import LEASE, SITE, A, B, C, hq  # noqa: F401

GW, GW_MAC = "198.51.100.1", "00:11:22:00:00:01"
EVIL = "00:11:22:00:00:ee"
OFFER = (
    "<189>1: *Dec 22 01:12:47.149: %DHCP_SNOOPING-5-DHCP_SNOOPING_UNTRUSTED_PORT: "
    "DHCP_SNOOPING drop message on untrusted port: GigabitEthernet1/0/7, message type: "
    "DHCPOFFER, MAC sa: 0011.2200.00ee, vlan 20, server IP: 198.51.100.66"
)


def say(line, uid, stamp=None):
    """One switch message through the real parser and classifier."""
    msg = syslog_intake.parse(line)
    with db.engine.begin() as c:
        db.run(
            c,
            """INSERT INTO syslog_messages(id,tenant,site,device,stamp,source,severity,tag,kind,subject,message,transport,via)
            VALUES(:i,'default',:s,:d,:t,'192.0.2.10',:sev,:tag,:k,:sub,:m,'udp','x')""",
            i=secrets.token_hex(8),
            s=SITE,
            d=uid,
            t=stamp or db.now(),
            sev=msg.severity,
            tag=msg.tag,
            k=msg.kind,
            sub=msg.subject,
            m=msg.text,
        )  # fmt: skip
    return msg


def look(client):
    r = client.get("/lan-threats")
    assert r.is_success, r.text
    return r.json()


def gateway(client):
    assert client.post(
        "/ipam/subnets",
        json={"site": SITE, "prefix": "198.51.100.0/24", "name": "Users", "gateway": GW},
    ).is_success  # fmt: skip


def table(hq, *rows):  # noqa: F811
    """The switch's table: (port, MAC, addresses)."""
    body = {"entries": [
        {"port": p, "mac": m, "vlan": 20, "name": None, **arp_addresses(set(ips))}
        for p, m, ips in rows
    ]}  # fmt: skip
    hq.arp()
    with db.engine.begin() as c:
        db.run(
            c,
            "UPDATE wired_reports SET encrypted=:b",
            b=db.vault().encrypt(json.dumps(body).encode()).decode(),
        )


def request(server, mac=A):
    data = client_identity.make_packet(mac, kind=3, requested="198.51.100.30", server=server)  # fmt: skip
    raw = "<134>1 - - stratum-dhcp-packet - - - " + base64.b64encode(data).decode()
    with db.engine.begin() as c:
        rest = client_identity.split(
            c, {"tenant": "default", "site": SITE, "id": "x"}, [{"raw": raw}]
        )
    assert rest == []


@pytest.mark.parametrize(
    "line,ip,mac,vlan",
    [
        (OFFER, "198.51.100.66", EVIL, 20),
        (
            ("%DHCP_SNOOPING-5-DHCP_SNOOPING_UNTRUSTED_PORT: DHCP_SNOOPING drop message on "
            "untrusted port, message type: DHCPOFFER, MAC sa: 0011.2200.00ee"),
            None, EVIL, None,
        ),
        ("events Blocked DHCP server response from 00:11:22:00:00:EE on VLAN 100", None, EVIL, 100),
        (
            ("ESWD_DHCP_UNTRUSTED: 5 untrusted DHCPOFFER received, interface ge-0/0/0.0[65], "
            "vlan v1[10] server ip/mac 198.51.100.66/00:11:22:00:00:ee offer ip/client mac "
            "198.51.100.9/00:11:22:00:00:0a"),
            "198.51.100.66", EVIL, 10,
        ),
    ],
)  # fmt: skip
def test_switch_messages_about_dhcp_servers(line, ip, mac, vlan):
    assert lan_threats.parse_server(line) == (ip, mac, vlan)


def test_a_client_message_names_no_server():
    for line in (
        "DHCP_SNOOPING drop message on untrusted port, message type: DHCPREQUEST, MAC sa: 0011.2200.000a",
        "%DHCP_SNOOPING-5-DHCP_SNOOPING_MATCH_MAC_FAIL: chaddr doesn't match source mac, message type: DHCPINFORM",
        "%SW_DAI-4-DHCP_SNOOPING_DENY: 1 Invalid ARPs (Req) on Gi1/0/3, vlan 20.",
    ):
        assert lan_threats.parse_server(line) is None


def test_snooping_names_a_rogue_server_until_it_is_trusted(hq):  # noqa: F811
    assert say(OFFER, hq.uid).kind == "client_security"
    say(OFFER, hq.uid)
    lan_threats.work()
    data = look(hq.client)
    (s,) = data["servers"]
    assert (s["ip"], s["mac"], s["status"]) == ("198.51.100.66", EVIL, "unknown")
    assert s["blocked"]["times"] == 2 and s["blocked"]["by"] == "core"
    assert (s["place"]["name"], s["place"]["port"]) == ("core", "Gi1/0/7")
    assert data["counts"]["servers"] == 1
    lan_threats.work()  # the same messages again: nothing doubles
    assert look(hq.client)["servers"][0]["blocked"]["times"] == 2
    url = f"/lan-threats/servers/{s['id']}"
    assert hq.client.post(url, json={"trusted": True, "note": "Lab"}).is_success
    data = look(hq.client)
    assert data["servers"][0]["status"] == "trusted" and not data["counts"]["servers"]
    assert "trust DHCP server" in [a["action"] for a in hq.client.get("/audit").json()]
    # A copy of the trusted address on another MAC is not the trusted server.
    say(OFFER.replace("0011.2200.00ee", "0011.2200.00ef"), hq.uid)
    lan_threats.work()
    assert look(hq.client)["counts"]["servers"] == 1


def test_a_client_request_names_its_server(hq):  # noqa: F811
    gateway(hq.client)
    request("198.51.100.66", A)
    request("198.51.100.66", B)
    request(GW, C)
    servers = {s["ip"]: s for s in look(hq.client)["servers"]}
    assert servers["198.51.100.66"]["status"] == "unknown"
    assert servers["198.51.100.66"]["clients"] == 2
    assert servers[GW]["status"] == "known" and "Gateway" in servers[GW]["why"]
    # The ARP table adds the MAC address and the port; the switch's log is the same one.
    table(hq, ("Gi1/0/7", EVIL, ["198.51.100.66"]), ("Gi1/0/1", GW_MAC, [GW]))
    say(OFFER.replace(", server IP: 198.51.100.66", ""), hq.uid)
    lan_threats.work()
    hq.rounds(0)
    unknown = [s for s in look(hq.client)["servers"] if s["status"] == "unknown"]
    assert len(unknown) == 1
    assert unknown[0]["mac"] == EVIL and unknown[0]["place"]["port"] == "Gi1/0/7"
    assert unknown[0]["blocked"] and unknown[0]["clients"] == 2


def test_traffic_from_the_server_port(hq):  # noqa: F811
    t = db.now()
    with db.engine.begin() as c:
        db.run(
            c,
            """INSERT INTO firewalls(id,tenant,site,name,address,created,actor)
            VALUES('fw','default',:s,'edge','192.0.2.99',1,'x')""",
            s=SITE,
        )
        for src, port in (("198.51.100.66", 68), ("192.0.2.99", 68), ("198.51.100.9", 53)):  # fmt: skip
            db.run(
                c,
                """INSERT INTO firewall_flows(tenant,site,firewall,bucket,src,dst,dport,proto,action,hits,bytes) VALUES('default',:s,'fw',:b,:src,'198.51.100.30',:p,'udp','allow',1,1)""",
                s=SITE,
                b=t,
                src=src,
                p=port,
            )
        db.run(
            c,
            """INSERT INTO flow_exporters(id,tenant,site,address,kind,via,first_seen,last_seen)
            VALUES('ex','default',:s,'192.0.2.10','netflow','x',1,:t)""",
            s=SITE,
            t=t,
        )
        for server, up in (("198.51.100.67", 0), ("198.51.100.5", 1)):
            db.run(
                c,
                """INSERT INTO flow_usage VALUES('ex',300,:t,'198.51.100.30',:v,17,67,'',:u,1,2,0,1,1,1)""",
                t=t,
                v=server,
                u=up,
            )
    hq.rounds(0)
    found = {s["ip"]: s["status"] for s in look(hq.client)["servers"]}
    assert found == {
        "198.51.100.66": "unknown",
        "192.0.2.99": "known",
        "198.51.100.67": "unknown",
    }


def test_several_addresses_of_one_mac_reach_the_hub():
    result = aruba_tables(
        [{"port": "1"}],
        None,
        [("1", EVIL, 20)],
        [(EVIL, GW, 20), (EVIL, "198.51.100.77", 20)],
    )
    (row,) = result["_learned"]
    assert row["ip"] is None and row["ips"] == [GW, "198.51.100.77"]
    assert remote_results.Learned.model_validate(row).ips == row["ips"]


def test_another_device_answers_for_the_gateway(hq):  # noqa: F811
    gateway(hq.client)
    table(hq, ("Gi1/0/1", GW_MAC, [GW]), ("Gi1/0/2", A, ["198.51.100.30"]))
    hq.rounds(0)
    data = look(hq.client)
    assert data["threats"] == []
    assert (data["protected"][0]["ip"], data["protected"][0]["mac"]) == (GW, GW_MAC)
    # The attacker keeps its own address and adds the gateway's.
    table(
        hq,
        ("Gi1/0/1", GW_MAC, [GW]),
        ("Gi1/0/9", EVIL, [GW, "198.51.100.77"]),
        *(("Gi1/0/1", f"00:11:22:00:01:0{i}", []) for i in range(5)),
    )
    hq.rounds(300)
    (x,) = look(hq.client)["threats"]
    assert (x["kind"], x["severity"], x["ip"]) == ("claim", "high", GW)
    assert (x["mac"], x["expected"], x["both"]) == (EVIL, GW_MAC, True)
    assert x["place"]["port"] == "Gi1/0/9" and x["own"] == ["198.51.100.77"]
    # Over once the tables are clean again.
    table(hq, ("Gi1/0/1", GW_MAC, [GW]))
    hq.rounds(600)
    assert look(hq.client)["threats"]
    hq.rounds(300 + lan_threats.QUIET + 60)
    assert look(hq.client)["threats"] == []


def test_a_replaced_gateway_is_accepted(hq):  # noqa: F811
    gateway(hq.client)
    table(hq, ("Gi1/0/1", GW_MAC, [GW]))
    hq.rounds(0)
    table(hq, ("Gi1/0/1", B, [GW]))
    hq.rounds(300)
    (x,) = look(hq.client)["threats"]
    url = f"/lan-threats/arp/{x['id']}"
    assert hq.client.post(url, json={"action": "accept"}).is_success
    hq.rounds(600)
    data = look(hq.client)
    assert data["threats"] == [] and data["protected"][0]["mac"] == B
    # The old one coming back is now the odd one out.
    table(hq, ("Gi1/0/1", GW_MAC, [GW]))
    hq.rounds(900)
    (x,) = look(hq.client)["threats"]
    assert x["mac"] == GW_MAC
    url = f"/lan-threats/arp/{x['id']}"
    assert hq.client.post(url, json={"action": "ignore"}).is_success
    data = look(hq.client)
    assert data["threats"][0]["ignored"] and not data["counts"]["arp"]


def test_routers_and_redundancy_addresses_are_not_attackers(hq):  # noqa: F811
    gateway(hq.client)
    hq.client.post(
        "/devices", json=dict(device, name="edge", site=SITE, address="192.0.2.20")
    )
    table(
        hq,
        ("Gi1/0/1", "00:00:0c:07:ac:01", [GW]),
        ("Gi1/0/2", C, ["192.0.2.20"]),
    )
    hq.rounds(0)
    # A managed router answers for the gateway (failover) and for a client (proxy ARP).
    table(
        hq,
        ("Gi1/0/1", "00:00:0c:07:ac:01", [GW]),
        ("Gi1/0/2", C, ["192.0.2.20", GW, "198.51.100.30", "198.51.100.31"]),
    )
    hq.rounds(300, 600, 1200)
    assert look(hq.client)["threats"] == []


def test_one_client_takes_the_addresses_of_others(hq):  # noqa: F811
    hq.windows.leases = [LEASE, dict(LEASE, ip="198.51.100.31", mac=B)]
    hq.report()
    table(
        hq,
        ("Gi1/0/9", EVIL, ["198.51.100.77", "198.51.100.30", "198.51.100.31"]),
    )
    hq.rounds(0)
    assert look(hq.client)["threats"] == []  # not yet: it must last
    hq.rounds(300, 600)
    (x,) = look(hq.client)["threats"]
    assert (x["kind"], x["count"], x["own"]) == ("shared", 2, ["198.51.100.77"])
    assert dict(x["taken"]) == {"198.51.100.30": A, "198.51.100.31": B}


def test_an_old_arp_entry_is_not_an_attack(hq):  # noqa: F811
    # Desk A moved to .40; .30 was leased to B and an old entry still names A.
    hq.windows.leases = [dict(LEASE, ip="198.51.100.40"), dict(LEASE, mac=B)]
    hq.report()
    table(hq, ("Gi1/0/2", A, ["198.51.100.30", "198.51.100.40"]))
    hq.rounds(0, 300, 600, 900)
    assert look(hq.client)["threats"] == []


def test_blocked_and_logged_arp(hq):  # noqa: F811
    gateway(hq.client)
    table(hq, ("Gi1/0/1", GW_MAC, [GW]))
    hq.rounds(0)
    deny = (
        "%SW_DAI-4-DHCP_SNOOPING_DENY: 2 Invalid ARPs (Req) on Gi1/0/3, vlan 20."
        "([{mac}/{ip}/0000.0000.0000/198.51.100.30/01:02:03 UTC Tue Dec 22 2026])"
    )
    # A printer with a typed-in address is only noted.
    say(deny.format(mac="0011.2200.000b", ip="198.51.100.50"), hq.uid)
    # Somebody claims the gateway, and the router notices another one.
    say(deny.format(mac="0011.2200.00ee", ip=GW), hq.uid)
    dup = say(
        "%IP-4-DUPADDR: Duplicate address 198.51.100.1 on Vlan20, sourced by 0011.2200.000c",
        hq.uid,
    )
    assert dup.kind == "duplicate_address"
    hq.rounds(300)
    data = look(hq.client)
    found = {(x["kind"], x["mac"]): x for x in data["threats"]}
    assert set(found) == {("blocked", B), ("claim", EVIL), ("claim", C)}
    assert found["blocked", B]["severity"] == "low"
    assert found["claim", EVIL]["blocked"] and found["claim", EVIL]["times"] == 2
    assert found["claim", EVIL]["place"]["port"] == "Gi1/0/3"
    assert data["counts"]["arp"] == 2
    # Claiming one address after another is an attack.
    for i in range(3):
        say(deny.format(mac="0011.2200.000b", ip=f"198.51.100.5{i}"), hq.uid)
    hq.rounds(600)
    found = {(x["kind"], x["mac"]): x for x in look(hq.client)["threats"]}
    assert found["blocked", B]["severity"] == "high"


def test_nexus_duplicate_message_is_classified():
    msg = syslog_intake.parse(
        "<187>: 2026 Dec 22 01:02:03 UTC: %ARP-3-DUP_VADDR_SRC_IP:  arp [4242]  Source address "
        "of packet received from 0011.2200.00ee on Vlan20(port-channel1) is duplicate of "
        "local virtual ip, 198.51.100.1"
    )
    assert msg.kind == "duplicate_address"


def test_alerts_and_recovery(hq):  # noqa: F811
    c = hq.client
    rule = {"site": SITE, "kind": "lan", "channels": ["push"]}
    assert c.post("/alerts", json=rule).is_success

    def messages():
        with db.engine.begin() as conn:
            db.run(conn, "UPDATE alert_rules SET due=0")
        alerts.evaluate()
        return [e["message"] for e in c.get("/alerts").json()["events"]]

    say(OFFER, hq.uid)
    lan_threats.work()
    (sent,) = messages()
    assert (
        "Unknown DHCP server 198.51.100.66 · blocked by a switch, core Gi1/0/7" == sent
    )
    assert len(messages()) == 1  # once
    uid = look(c)["servers"][0]["id"]
    c.post(f"/lan-threats/servers/{uid}", json={"trusted": True})
    assert any("trusted or no longer seen" in m for m in messages())
    gateway(c)
    table(hq, ("Gi1/0/1", GW_MAC, [GW]))
    hq.rounds(0)
    table(hq, ("Gi1/0/9", EVIL, [GW]))
    hq.rounds(300)
    assert any(m.startswith(f"Possible ARP spoofing: Gateway address {GW}") for m in messages())  # fmt: skip


def test_who_may_see_and_decide(hq):  # noqa: F811
    c = hq.client
    say(OFFER, hq.uid)
    lan_threats.work()
    uid = look(c)["servers"][0]["id"]
    add = {"site": SITE, "ip": "198.51.100.5", "note": "Core DHCP"}
    assert c.post("/lan-threats/servers", json=dict(add, ip="nope")).status_code == 422
    new = c.post("/lan-threats/servers", json=add).json()["id"]
    login(c, "viewer")
    data = look(c)
    assert EVIL not in json.dumps(data)
    assert c.post("/lan-threats/servers", json=add).status_code == 403
    assert c.post(f"/lan-threats/servers/{uid}", json={"trusted": True}).status_code == 403  # fmt: skip
    login(c)
    # An entry that was only typed in goes away with the trust.
    assert c.post(f"/lan-threats/servers/{new}", json={"trusted": False}).is_success
    assert [s["id"] for s in look(c)["servers"]] == [uid]
    assert c.post("/lan-threats/arp/none", json={"action": "ignore"}).status_code == 404


def test_ipam_still_works_when_this_fails(hq, monkeypatch):  # noqa: F811
    monkeypatch.setattr(lan_threats, "compare", lambda *_: 1 / 0)
    hq.arp(("198.51.100.30", A))
    ipam.work(hq.start)
    with db.engine.connect() as c:
        assert db.run(c, "SELECT COUNT(*) FROM ip_sightings").scalar() == 1


def agent(address="198.51.100.5", **report):
    """One report of the agent on dc01, through the hub's own intake."""
    with db.engine.begin() as c:
        row = db.run(c, "SELECT id,tenant,site,name FROM dhcp_servers").mappings().one()
        client_identity.ingest(
            c,
            dict(row),
            client_identity.Report.model_validate(report),
            "connector",
            address,
        )


def head(dhcp, dns, **more):
    return {"head": True, "roles": {"dhcp": dhcp, "dns": dns}, **more}


def test_a_server_with_the_dhcp_role_is_trusted_by_itself(hq):  # noqa: F811
    client = hq.client
    seen = look(client)
    assert seen["servers"] == seen["dns"] == [] and not seen["coverage"]["agents"]
    agent(**head(True, True, complete=True, scopes=["198.51.100.0"]))
    seen = look(client)
    (server,), (dns,) = seen["servers"], seen["dns"]
    assert (server["ip"], server["status"]) == ("198.51.100.5", "known")
    assert server["agent"] == {"name": "dc01", "current": True, "scopes": 1}
    assert server["active"] and server["heard"] == [] and seen["counts"]["servers"] == 0
    assert (dns["ip"], dns["agent"]["name"]) == ("198.51.100.5", "dc01")
    assert seen["coverage"]["agents"] == 1
    # Heard as well: still one entry, still trusted.
    request("198.51.100.5")
    (server,) = look(client)["servers"]
    assert server["status"] == "known" and server["clients"] == 1 and server["agent"]
    # The role is gone, and the server still answers: now it is a stranger.
    agent(**head(False, True))
    seen = look(client)
    assert [s["status"] for s in seen["servers"]] == ["unknown"] and seen["dns"]
    assert not seen["coverage"]["agents"]


def test_a_read_that_fails_does_not_end_the_trust(hq):  # noqa: F811
    agent(**head(True, False, complete=True, scopes=["198.51.100.0"]))
    agent(head=True, problem="PowerShell could not read DHCP or DNS: access denied")
    assert [s["status"] for s in look(hq.client)["servers"]] == ["known"]


def test_the_dns_role_alone_does_not_approve_a_dhcp_server(hq):  # noqa: F811
    agent(**head(False, True))
    request("198.51.100.5")
    seen = look(hq.client)
    assert [s["status"] for s in seen["servers"]] == ["unknown"] and len(seen["dns"]) == 1  # fmt: skip


def test_another_device_on_the_address_of_a_trusted_server(hq):  # noqa: F811
    client = hq.client
    agent(**head(True, False, complete=True))
    table(hq, ("Gi1/0/4", C, ["198.51.100.5"]))
    ipam.work()
    assert look(client)["protected"][0]["role"] == "dhcp"
    say(OFFER.replace("198.51.100.66", "198.51.100.5"), hq.uid)
    lan_threats.work()
    found = {s["mac"]: s["status"] for s in look(client)["servers"]}
    assert found == {EVIL: "unknown", C: "known"}


def test_the_roles_of_an_older_agent():
    roles = lambda **x: client_identity._roles(client_identity.Report(**x))
    assert roles(head=True, complete=True, scopes=["198.51.100.0"]) == {"dhcp": True}
    assert roles(head=True) == {"dhcp": False}
    assert roles(head=True, problem="access denied") == {}
    assert roles(names=[{"name": "a.example", "ip": "198.51.100.9"}]) == {"dns": True}


def test_an_agent_beside_its_connector_has_the_address_of_the_connector():
    remote = {"lan_address": "192.0.2.20"}
    assert client_identity._address(remote, "127.0.0.1") == "192.0.2.20"
    assert client_identity._address(remote, "::1") == "192.0.2.20"
    assert client_identity._address(remote, "192.0.2.5") == "192.0.2.5"
    assert client_identity._address({}, "127.0.0.1") == ""


def test_a_firewall_does_not_count_as_a_switch_that_logs(hq):  # noqa: F811
    client = hq.client
    say(OFFER, hq.uid)
    assert look(client)["coverage"]["logs"] == 1
    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET platform='fortigate' WHERE id=:i", i=hq.uid)
        db.run(
            c,
            """INSERT INTO firewalls(id,tenant,site,name,address,created,actor,last_seen)
            VALUES('f','default',:s,'fw','192.0.2.1',:t,'admin',:t)""",
            s=SITE,
            t=db.now(),
        )
    seen = look(client)["coverage"]
    assert (seen["logs"], seen["firewalls"], seen["flows"]) == (0, 1, 0)
