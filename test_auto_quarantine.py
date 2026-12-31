"""Quarantine recommendations and acting without a person (auto_quarantine.py).
Simulated switches and lists only; addresses are documentation ranges."""

import json
import secrets
from pathlib import Path

import pytest

import alerts
import auto_quarantine as aq
import db
import lan_threats
import mobile
import port_config
import quarantine
import threat_feeds
from test_app import login
from test_approvals import people, require
from test_port_config import NX_ALL, Cli, fast, ready, run_poll  # noqa: F401
from test_quarantine import LAPTOP, PHONE, about, insert, place, row, site_of, sql

ROGUE = "10.0.0.50"  # the address test_quarantine.place() gives the client
GATEWAY, GATEWAY_MAC = "10.0.0.254", "00:00:5e:00:53:01"
C2 = "45.9.20.5"
SERVER = "10.0.9.9"


@pytest.fixture(autouse=True)
def reachable(monkeypatch):
    """This server is known by an address on the network."""
    monkeypatch.setenv("CONNECTOR_HOST", SERVER)
    aq._own.update(at=0, ips={}, named=False)
    yield
    aq._own.update(at=0, ips={}, named=False)


@pytest.fixture
def net(client):
    login(client)
    uid = ready(client)
    place(uid)
    return client, uid, Cli("nxos", "Ethernet1/5", NX_ALL)


def syslog(uid, text, *, port="Eth1/5", tag="DHCP_SNOOPING-5-UNTRUSTED", at=None):
    insert(
        "syslog_messages",
        id=secrets.token_hex(8),
        tenant="default",
        site=site_of(uid),
        device=uid,
        stamp=at or db.now(),
        source="192.0.2.20",
        severity=5,
        tag=tag,
        kind="client_security",
        subject=port,
        message=text,
        transport="udp",
        via="x",
    )


def offer(uid, mac=LAPTOP, **more):
    """DHCP snooping drops what this client answered."""
    raw = mac.replace(":", "")
    syslog(
        uid,
        "drop message on untrusted port, message type: DHCPOFFER, MAC sa: "
        f"{raw[:4]}.{raw[4:8]}.{raw[8:]}, vlan 10, server IP: {ROGUE}",
        **more,
    )
    lan_threats.work()


def claim(uid, mac=LAPTOP, **more):
    """ARP inspection drops a forged answer for the gateway."""
    raw = mac.replace(":", "")
    dotted = f"{raw[:4]}.{raw[4:8]}.{raw[8:]}"
    t = db.now()
    syslog(
        uid,
        f"1 Invalid ARPs (Req) on Eth1/5, vlan 10.([{dotted}/{GATEWAY}/0000.0000.0000/10.0.0.7])",
        tag="SW_DAI-4-DHCP_SNOOPING_DENY",
        **more,
    )
    insert(
        "arp_threats",
        id=secrets.token_hex(8),
        tenant="default",
        site=site_of(uid),
        kind="claim",
        severity="high",
        subject=f"{GATEWAY}/{mac}",
        mac=mac,
        ip=GATEWAY,
        detail=json.dumps(
            {
                "role": "gateway",
                "label": "Users",
                "expected": GATEWAY_MAC,
                "blocked": True,
                "times": 1,
                "logged_by": uid,
            }
        ),
        first_seen=t,
        last_seen=t,
    )


def listed(monkeypatch, lists=None):
    index = threat_feeds.Index(lists or {"feodo": [{"ip": C2, "label": "QakBot"}]}, {})
    monkeypatch.setattr(threat_feeds, "load", lambda c, extra=None: index)
    monkeypatch.setattr(threat_feeds, "enabled", lambda: True)


def firewall(uid):
    if not sql("SELECT 1 FROM firewalls WHERE id='fw'"):
        insert(
            "firewalls",
            id="fw",
            tenant="default",
            site=site_of(uid),
            name="edge",
            address="192.0.2.99",
            created=1,
            actor="x",
        )


def flow(uid, src=ROGUE, dst=C2, ago=0, hits=3, action="allow", dport=443):
    firewall(uid)
    insert(
        "firewall_flows",
        tenant="default",
        site=site_of(uid),
        firewall="fw",
        bucket=(db.now() - ago) // 600 * 600,
        src=src,
        dst=dst,
        dport=dport,
        proto="tcp",
        action=action,
        hits=hits,
        bytes=100,
    )


def sighted(uid, ip=ROGUE, mac=LAPTOP, since=7200):
    t = db.now()
    insert(
        "ip_sightings",
        tenant="default",
        site=site_of(uid),
        ip=ip,
        mac=mac,
        since=t - since,
        last_seen=t,
        source="arp",
    )


def advice(client):
    r = client.get("/quarantine/advice")
    assert r.is_success, r.text
    return r.json()["items"]


def why(client, aid):
    r = client.get(f"/quarantine/advice/{aid}")
    assert r.is_success, r.text
    return r.json()


def turn_on(client, uid, *kinds, ok=True, vlan=30, **more):
    site = site_of(uid)
    assert client.post(
        "/quarantine/settings", json={"site": site, "vlan": vlan}
    ).is_success
    r = client.post(
        "/quarantine/auto",
        json={"site": site, "kinds": list(kinds or ("dhcp", "arp")), **more},
    )
    assert r.is_success == ok, r.text
    # Threats from the same second count as newer.
    return r.json()


def acts(client, uid, switch):
    """Two looks with the switch answering in between."""
    aq.work()
    run_poll(uid, switch.nxapi)
    aq.work()
    run_poll(uid, switch.nxapi)
    aq.work()
    return sql("SELECT id,state,actor,method,vlan,hours FROM quarantines")


# ---------------------------------------------------------------- recommending


def test_a_rogue_dhcp_server_is_recommended_and_explained(net):
    client, uid, switch = net
    offer(uid)
    aq.work()
    (x,) = advice(client)
    assert (x["kind"], x["state"], x["severity"]) == ("dhcp", "open", "medium")
    assert (x["name"], x["mac"], x["ip"]) == ("dana-mbp", LAPTOP, ROGUE)
    assert x["place"]["port"] == "Eth1/5" and x["method"] == "shut"
    assert x["clear"] and not x["automatic"]
    more = why(client, x["id"])
    assert ["DHCP server address", ROGUE] in more["reasons"]
    assert any("Blocked by DHCP snooping" == k for k, _ in more["reasons"])
    assert "DHCPOFFER" in more["messages"][0]["text"]
    assert "Trust in Security" in more["harmless"]
    assert "off for this kind" in more["alone"]
    # Off by default: nothing is read, queued or sent.
    assert switch.sent == []
    assert sql("SELECT 1 FROM port_jobs") == [] == sql("SELECT 1 FROM quarantines")
    # Trusting the server settles it.
    source = client.get("/lan-threats").json()["servers"][0]["id"]
    client.post(f"/lan-threats/servers/{source}", json={"trusted": True})
    aq.work()
    assert advice(client) == []


def test_arp_spoofing_names_what_was_taken(net):
    client, uid, _ = net
    claim(uid)
    aq.work()
    (x,) = advice(client)
    assert x["kind"] == "arp" and x["severity"] == "high" and x["clear"]
    assert GATEWAY in x["summary"] and "gateway" in x["summary"]
    reasons = dict(map(tuple, why(client, x["id"])["reasons"]))
    assert reasons["That address belongs to"] == GATEWAY_MAC


def test_a_client_on_a_botnet_list(net, monkeypatch):
    client, uid, _ = net
    listed(monkeypatch)
    sighted(uid)
    flow(uid, hits=4)
    aq.work()
    (x,) = advice(client)
    assert (x["kind"], x["severity"], x["clear"]) == ("address", "high", False)
    assert C2 in x["summary"]
    more = why(client, x["id"])
    assert more["listed"][0]["lists"][0]["name"]
    assert more["traffic"][0]["to"] == C2 and more["traffic"][0]["port"] == "tcp/443"
    # It keeps calling.
    flow(uid, ago=1200, hits=4)
    aq.work()
    assert advice(client)[0]["clear"]
    # Marked as expected in Suspicious clients: no recommendation.
    monkeypatch.setattr(
        "suspicious._expected",
        lambda c, t: {f"threat_destination:{site_of(uid)}:{ROGUE}": 1},
    )
    aq.work()
    assert advice(client) == []


def test_an_address_that_changed_hands_blames_nobody(net, monkeypatch):
    client, uid, _ = net
    listed(monkeypatch)
    # The laptop only got this address after the traffic.
    sighted(uid, since=60)
    flow(uid, ago=5000)
    aq.work()
    assert advice(client) == []


def test_many_clients_on_one_listed_address_is_not_clear(net, monkeypatch):
    client, uid, _ = net
    listed(monkeypatch)
    sighted(uid)
    for src in (ROGUE, "10.0.0.51", "10.0.0.52"):
        flow(uid, src=src, hits=9)
        flow(uid, src=src, ago=1200, hits=9)
    aq.work()
    (x,) = advice(client)
    assert not x["clear"]


def test_the_network_itself_is_never_recommended(net, monkeypatch):
    client, uid, _ = net
    listed(monkeypatch)
    sighted(uid)
    flow(uid)
    # The laptop's address turns out to be the firewall's.
    sql("UPDATE firewalls SET address=:a", a=ROGUE)
    aq.work()
    assert advice(client) == []


def test_not_a_threat_and_back(net):
    client, uid, _ = net
    offer(uid)
    aq.work()
    (x,) = advice(client)
    url = f"/quarantine/advice/{x['id']}"
    assert client.post(url + "/dismiss", json={"note": "Lab router"}).is_success
    aq.work()
    (x,) = advice(client)
    assert (x["state"], x["note"]) == ("dismissed", "Lab router")
    assert client.get("/mobile/home").json()["threats"] == []
    assert client.post(url + "/dismiss", json={}).status_code == 409
    assert client.post(url + "/watch").is_success
    assert advice(client)[0]["state"] == "open"
    actions = [a["action"] for a in client.get("/audit").json()]
    assert "Quarantine recommendation dismissed" in actions


def test_a_quarantine_by_hand_is_followed(net):
    client, uid, switch = net
    offer(uid)
    aq.work()
    from test_quarantine import hold

    qid, _ = hold(client, uid, switch)
    aq.work()
    (x,) = advice(client)
    assert x["state"] == "held" and not x["auto"]
    assert x["quarantine"]["id"] == qid
    assert (
        client.post(f"/quarantine/advice/{x['id']}/dismiss", json={}).status_code == 409
    )
    client.post(f"/quarantine/{qid}/release", json={})
    run_poll(uid, switch.nxapi)
    assert row(qid)["state"] == "released"
    aq.work()
    assert advice(client) == []


def test_who_may_see_it(net):
    client, uid, _ = net
    offer(uid)
    aq.work()
    (x,) = advice(client)
    # Another organization knows nothing of it.
    with pytest.raises(Exception, match="gone"):
        aq.explain({**aq.robot("other", ""), "monitor_only": False}, x["id"])
    viewer = {**aq.robot("default", ""), "role": "viewer"}
    for ask in (
        lambda: aq.listing(viewer),
        lambda: aq.explain(viewer, x["id"]),
        lambda: aq.dismiss(viewer, x["id"], aq.Dismiss()),
        lambda: aq.save_settings(viewer, aq.Auto(site=site_of(uid), kinds={"dhcp"})),
    ):
        with pytest.raises(Exception) as stopped:
            ask()
        assert stopped.value.status_code == 403
    elsewhere = aq.robot("default", "Elsewhere")
    assert aq.listing(elsewhere)["items"] == []


# ---------------------------------------------------------------- acting alone


def test_stratum_holds_a_clear_case_by_itself(net):
    client, uid, switch = net
    turn_on(client, uid, "dhcp", hours=8)
    offer(uid, at=db.now() + 1)
    ((qid, state, actor, method, vlan, hours),) = acts(client, uid, switch)
    # The port is shut, although the site has a quarantine VLAN.
    assert (state, actor, method, vlan, hours) == ("active", "stratum", "shut", None, 8)
    assert switch.sent == ["shutdown"]
    (x,) = advice(client)
    assert x["state"] == "held" and x["auto"] and x["quarantine"]["id"] == qid
    assert why(client, x["id"])["alone"] == "Stratum quarantined this client by itself."
    actions = [(a["actor"], a["action"]) for a in client.get("/audit").json()]
    assert ("stratum", "Client quarantined automatically") in actions
    # A person lets it go: Stratum does not take it again, but keeps recommending.
    assert client.post(f"/quarantine/{qid}/release", json={}).is_success
    run_poll(uid, switch.nxapi)
    assert row(qid)["state"] == "released" and switch.sent[-1] == "no shutdown"
    aq.work()
    offer(uid, at=db.now() + 60)
    assert len(acts(client, uid, switch)) == 1
    (x,) = advice(client)
    assert x["state"] == "open" and "released this client" in x["problem"]


def test_a_site_can_keep_its_vlan(net):
    client, uid, switch = net
    # Before 199.sql the VLAN was the preset. Afterwards it is a choice.
    turn_on(client, uid, "dhcp", method="vlan")
    sql((Path(aq.__file__).parent / "199.sql").read_text())
    (site,) = client.get("/quarantine/advice").json()["sites"]
    assert (site["method"], site["vlan"], site["kinds"]) == ("shut", 30, ["dhcp"])
    turn_on(client, uid, "dhcp", method="vlan")
    offer(uid, at=db.now() + 1)
    ((_, state, _, method, vlan, _),) = acts(client, uid, switch)
    assert (state, method, vlan) == ("active", "vlan", 30)
    assert "switchport access vlan 30" in switch.sent


def test_not_a_port_with_a_phone(net):
    client, uid, switch = net
    phone = {
        "port": "Eth1/5",
        "remote_name": "desk-phone",
        "capabilities": ["bridge", "telephone"],
    }
    latest = json.dumps({"ports": [{"port": "Eth1/5"}], "neighbors": [phone]})
    sql("UPDATE devices SET latest=:l WHERE id=:i", l=latest, i=uid)
    turn_on(client, uid, "dhcp")
    offer(uid, at=db.now() + 1)
    assert acts(client, uid, switch) == [] and not switch.sent
    (x,) = advice(client)
    assert x["state"] == "open" and "A phone is on the same port" in x["problem"]


def test_it_ends_by_itself_and_comes_back_only_with_the_threat(net, monkeypatch):
    client, uid, switch = net
    turn_on(client, uid, "dhcp", hours=1)
    offer(uid, at=db.now() + 1)
    ((qid, *_),) = acts(client, uid, switch)
    later = db.now() + 3700
    for module in (quarantine, port_config, aq):
        monkeypatch.setattr(module, "now", lambda: later)
    quarantine.work(later, watch=False)
    run_poll(uid, switch.nxapi)
    assert row(qid)["released_by"] == "timer"
    aq.work(later)
    assert advice(client) == [] and len(sql("SELECT 1 FROM quarantines")) == 1


def test_arp_and_addresses_too(net, monkeypatch):
    client, uid, switch = net
    listed(monkeypatch)
    turn_on(client, uid, "address", method="shut", vlan=None)
    claim(uid)
    sighted(uid)
    aq.work()
    assert advice(client)[0]["kind"] == "arp" and switch.sent == []
    flow(uid, hits=4)
    flow(uid, ago=1200, hits=4)
    sql("UPDATE quarantine_settings SET auto_since=1")
    ((_, state, _, method, _, _),) = acts(client, uid, switch)
    assert (state, method) == ("active", "shut")
    # Both recommendations are about the one client that is held now.
    assert {x["kind"]: (x["state"], x["auto"]) for x in advice(client)} == {
        "arp": ("held", False),
        "address": ("held", True),
    }


def refuses(client, uid, switch, words):
    """Stratum recommends, says why it does nothing, and sends nothing."""
    assert acts(client, uid, switch) == []
    assert switch.sent == []
    (x,) = advice(client)
    assert x["state"] == "open"
    assert words in why(client, x["id"])["alone"], why(client, x["id"])["alone"]


def test_not_what_began_before(net):
    client, uid, switch = net
    offer(uid, at=db.now() - 600)
    aq.work()
    turn_on(client, uid, "dhcp")
    refuses(client, uid, switch, "before this was turned on")


def test_not_the_other_kinds(net):
    client, uid, switch = net
    turn_on(client, uid, "arp")
    offer(uid, at=db.now() + 1)
    refuses(client, uid, switch, "off for this kind")


def test_not_when_caught_on_another_port(net):
    """Somebody else can send packets with the laptop's address."""
    client, uid, switch = net
    turn_on(client, uid, "dhcp")
    offer(uid, port="Eth1/9", at=db.now() + 1)
    refuses(client, uid, switch, "not certain enough")


def test_not_when_caught_on_two_ports(net):
    client, uid, switch = net
    turn_on(client, uid, "dhcp")
    offer(uid, at=db.now() + 1)
    offer(uid, port="Eth1/9", at=db.now() + 1)
    refuses(client, uid, switch, "not certain enough")


def test_not_an_old_message(net):
    client, uid, switch = net
    turn_on(client, uid, "dhcp")
    sql("UPDATE quarantine_settings SET auto_since=1")
    offer(uid, at=db.now() - 2 * aq.RECENT)
    refuses(client, uid, switch, "not certain enough")


def test_not_a_port_with_others(net):
    client, uid, switch = net
    turn_on(client, uid, "dhcp")
    place(uid, mac=PHONE, ip="10.0.0.51", name="desk-phone")
    offer(uid, at=db.now() + 1)
    refuses(client, uid, switch, "same port")


def test_not_an_uplink(net):
    client, uid, switch = net
    turn_on(client, uid, "dhcp")
    latest = json.loads(sql("SELECT latest FROM devices WHERE id=:i", i=uid)[0][0])
    latest["neighbors"] = [
        {"port": "Eth1/5", "remote_name": "access-2", "capabilities": ["bridge"]}
    ]
    sql("UPDATE devices SET latest=:l WHERE id=:i", l=json.dumps(latest), i=uid)
    offer(uid, at=db.now() + 1)
    assert acts(client, uid, switch) == [] and switch.sent == []


@pytest.mark.parametrize("what", ["server", "never", "mac", "connector", "radius"])
def test_not_what_the_network_needs(net, monkeypatch, what):
    client, uid, switch = net
    site = site_of(uid)
    never = {"never": [ROGUE], "mac": [LAPTOP.upper()]}.get(what, [])
    turn_on(client, uid, "dhcp", never=never)
    if what == "server":
        monkeypatch.setenv("CONNECTOR_HOST", ROGUE)
        aq._own["at"] = 0
    if what == "connector":
        insert(
            "site_connectors",
            id="c1",
            tenant="default",
            site=site,
            name="probe",
            expires=1,
            certificate="x",
            lan_address=ROGUE,
        )
    if what == "radius":
        monkeypatch.setattr(
            aq,
            "_server_addresses",
            lambda t: {ROGUE: "RADIUS server dc01"},
        )
        aq._own["named"] = True
    offer(uid, at=db.now() + 1)
    assert acts(client, uid, switch) == [] and switch.sent == []
    if what in ("never", "mac"):
        assert "leave alone" in why(client, advice(client)[0]["id"])["alone"]
    else:
        assert advice(client) == []


def test_not_next_to_a_connector_it_cannot_place(net):
    client, uid, switch = net
    turn_on(client, uid, "dhcp")
    insert(
        "site_connectors",
        id="c1",
        tenant="default",
        site=site_of(uid),
        name="probe",
        expires=1,
        certificate="x",
    )
    offer(uid, at=db.now() + 1)
    refuses(client, uid, switch, "Stratum Relay probe")


def test_a_server_that_cannot_tell_its_own_address(net, monkeypatch):
    client, uid, _ = net
    monkeypatch.delenv("CONNECTOR_HOST")
    aq._own["at"] = 0
    said = turn_on(client, uid, "dhcp", ok=False)
    assert "Never quarantine" in said["detail"]
    turn_on(client, uid, "dhcp", never=["10.0.9.9"])


def test_the_settings_are_checked(net):
    client, uid, _ = net
    r = turn_on(client, uid, "dhcp", ok=False, vlan=None, method="vlan")
    assert "VLAN" in r["detail"]
    # A site that only ever set its VLAN starts with the port, too.
    (site,) = client.get("/quarantine/advice").json()["sites"]
    assert site["method"] == "shut"
    assert turn_on(client, uid, "dhcp", vlan=None)["method"] == "shut"
    turn_on(client, uid, "dhcp", ok=False, never=["not an address"])
    turn_on(client, uid, "nonsense", ok=False)
    turn_on(client, uid, "dhcp", ok=False, hours=0)
    people("second")
    require(client)
    assert "second administrator" in turn_on(client, uid, "dhcp", ok=False)["detail"]


def test_not_past_a_second_administrator(net):
    client, uid, switch = net
    turn_on(client, uid, "dhcp")
    people("second")
    require(client)
    offer(uid, at=db.now() + 1)
    refuses(client, uid, switch, "second administrator")


def test_not_more_than_the_limit(net):
    client, uid, switch = net
    turn_on(client, uid, "dhcp", limit=1)
    insert(
        "quarantines",
        id="old",
        tenant="default",
        site=site_of(uid),
        mac="3c:22:fb:00:00:99",
        device=uid,
        device_name="x",
        method="shut",
        slot="old",
        state="released",
        actor="stratum",
        created=db.now() - 60,
    )
    offer(uid, at=db.now() + 1)
    aq.work()
    assert switch.sent == [] and "limit of 1" in advice(client)[0]["problem"]


def test_everything_is_checked_again_after_the_read(net):
    client, uid, switch = net
    turn_on(client, uid, "dhcp")
    offer(uid, at=db.now() + 1)
    aq.work()
    assert advice(client)[0]["state"] == "acting"
    assert (
        client.post(
            f"/quarantine/advice/{advice(client)[0]['id']}/dismiss", json={}
        ).status_code
        == 409
    )
    # A phone is plugged in while the switch answers.
    place(uid, mac=PHONE, ip="10.0.0.51", name="desk-phone")
    run_poll(uid, switch.nxapi)
    aq.work()
    assert switch.sent == [] and sql("SELECT 1 FROM quarantines") == []
    assert advice(client)[0]["state"] == "open"


def test_turned_off_while_it_reads(net):
    client, uid, switch = net
    turn_on(client, uid, "dhcp")
    offer(uid, at=db.now() + 1)
    aq.work()
    client.post("/quarantine/auto", json={"site": site_of(uid), "kinds": []})
    run_poll(uid, switch.nxapi)
    aq.work()
    assert switch.sent == [] and sql("SELECT 1 FROM quarantines") == []


def test_a_trunk_is_found_when_the_port_is_read(net):
    client, uid, _ = net
    trunk = Cli("nxos", "Ethernet1/5", [*NX_ALL, "switchport mode trunk"])
    turn_on(client, uid, "dhcp")
    offer(uid, at=db.now() + 1)
    assert acts(client, uid, trunk) == [] and trunk.sent == []


def test_a_switch_that_never_answers(net):
    client, uid, _ = net
    turn_on(client, uid, "dhcp")
    offer(uid, at=db.now() + 1)
    aq.work()
    aq.advance(db.now() + aq.READING + 1)
    aq.advance(
        db.now() + 2 * port_config.WAIT
        if hasattr(port_config, "WAIT")
        else db.now() + 9999
    )
    ((state, tries),) = sql("SELECT state,tries FROM quarantine_advice")
    assert (state, tries) == ("open", 1)


def test_a_failed_check_counts_as_a_no(net, monkeypatch):
    client, uid, switch = net
    turn_on(client, uid, "dhcp")
    offer(uid, at=db.now() + 1)
    monkeypatch.setattr(aq, "_unsafe", lambda *a: 1 / 0)
    refuses(client, uid, switch, "could not check")


def test_port_changes_turned_off(net, monkeypatch):
    client, uid, switch = net
    turn_on(client, uid, "dhcp")
    offer(uid, at=db.now() + 1)
    monkeypatch.setattr(port_config, "enabled", lambda c: False)
    assert acts(client, uid, switch) == [] and switch.sent == []


# ---------------------------------------------------------------- telling people


def told(client):
    sql("UPDATE alert_rules SET due=0")
    alerts.evaluate()
    return [e["message"] for e in client.get("/alerts").json()["events"]]


def test_alerts_and_the_phone(net):
    client, uid, _ = net
    rule = {"site": site_of(uid), "kind": "threat", "channels": ["push"]}
    assert client.post("/alerts", json=rule).is_success
    told(client)
    offer(uid)
    aq.work()
    (sent,) = told(client)
    assert sent.startswith("Unknown DHCP server: dana-mbp · quarantine recommended")
    home = client.get("/mobile/home").json()
    (x,) = home["threats"]
    (p,) = home["problems"]
    assert p["advice"] == x["id"] and p["title"] == mobile.TITLES["threat"][0]
    client.post(f"/quarantine/advice/{x['id']}/dismiss", json={})
    assert any("dismissed" in m for m in told(client))
    assert client.get("/mobile/home").json()["problems"] == []


def test_people_hear_what_stratum_did(net):
    client, uid, switch = net
    rule = {"site": site_of(uid), "kind": "threat", "channels": ["push"]}
    client.post("/alerts", json=rule)
    turn_on(client, uid, "dhcp")
    offer(uid, at=db.now() + 1)
    aq.work()
    assert told(client) == []  # Not while it is on its way.
    acts(client, uid, switch)
    (sent,) = told(client)
    assert "Stratum quarantined it by itself" in sent
    (p,) = client.get("/mobile/home").json()["problems"]
    assert p["kind"] == "threat"


def test_an_escaped_client_reaches_the_phone(net):
    """Alerts about a quarantine were missing from the app."""
    assert "quarantine" in mobile.TITLES and "quarantine" in mobile.WATCHED
    assert set(mobile.WATCHED) <= set(mobile.TITLES)
    assert about(net[0], net[1])["mac"] == LAPTOP
    assert quarantine.OPEN
