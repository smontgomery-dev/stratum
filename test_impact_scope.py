"""The Change impact tab: networks, services and ports a change affects (impact_scope.py),
on simulated networks. Documentation addresses only, and nothing is sent to a device."""

import json

import pytest

import db
import impact
import impact_scope
import port_config
from test_impact import Net, names, net  # noqa: F401
from test_switch_config import acl, iface, route, rule

EMPTY = {
    "vlans": [],
    "interfaces": [],
    "routes": [],
    "lags": [],
    "ports": [],
    "stp": None,
    "acls": [],
    "vrfs": [],
    "routing": True,
    "gateway": True,
}
GUESTS = iface("Vlan20", address="198.51.100.1/25", relays=["203.0.113.5"])
SERVERS = iface("Vlan10", address="203.0.113.1/24")


def add(table, **row):
    with db.engine.begin() as c:
        db.run(
            c,
            f"INSERT INTO {table}({','.join(row)}) VALUES({','.join(':' + k for k in row)})",
            **row,
        )


def configured(net, name, **state):  # noqa: F811
    """What the Configure page last read from a switch."""
    result = {"settings": {**EMPTY, **state}}
    with db.engine.begin() as c:
        seq = db.run(c, "SELECT COUNT(*) FROM port_jobs").scalar()
        add_job = {
            "id": f"j{seq}",
            "device": net.ids[name],
            "port": port_config.SWITCH,
            "result": json.dumps(result),
            "seq": seq,
        }
        db.run(
            c,
            """INSERT INTO port_jobs(id,device,port,kind,job,state,requested,actor,code,result,finished,seq)
            VALUES(:id,:device,:port,'read','{}','done',1,'admin','read',:result,1,:seq)""",
            **add_job,
        )


def change(net, name, topic, before=None, after=None, port=None, status=200):  # noqa: F811
    target = {"device": net.ids[name]} | ({"port": port} if port else {})
    r = net.client.post(
        "/impact",
        json={
            "targets": [target],
            "effect": "change",
            "change": {"topic": topic, "before": before or {}, "after": after or {}},
        },
    )
    assert r.status_code == status, r.text
    return r.json()


def said(found, group="services"):
    return {i["name"]: i["state"] for i in found[group]["items"]}


@pytest.fixture
def routed(net):  # noqa: F811
    """core routes VLAN 10 (servers) and 20 (guests). Servers sit on spare, guests on
    access and far."""
    configured(
        net,
        "core",
        vlans=[{"id": 10, "name": "SERVERS"}, {"id": 20, "name": "GUESTS"}],
        interfaces=[SERVERS, GUESTS],
        routes=[route(next_hop="203.0.113.254")],
    )
    for n in range(3):
        net.client_at("access", f"Gi1/0/{n}", vlan=20, ip=f"198.51.100.{n + 10}")
    net.client_at("far", "Gi0/2", vlan=20, ip="198.51.100.30", name="far-pc")
    net.client_at("spare", "Gi1/0/5", vlan=10, ip="203.0.113.5", name="dc1")
    net.client_at("spare", "Gi1/0/6", vlan=10, ip="203.0.113.6", name="files")
    add(
        "dhcp_servers",
        id="d1",
        tenant="default",
        site="HQ",
        name="DC1",
        address="203.0.113.5",
        token_hash="x",
        token_hint="x",
        created=1,
        actor="admin",
        names=12,
    )
    add(
        "dhcp_scopes",
        server="d1",
        scope="s",
        tenant="default",
        prefix="198.51.100.0/25",
        name="Guests",
        first_ip="198.51.100.10",
        last_ip="198.51.100.99",
        details="{}",
        updated=1,
    )
    add(
        "radius_servers",
        id="r1",
        tenant="default",
        site="HQ",
        name="NPS",
        address="203.0.113.5",
        kind="nps",
        created=1,
        actor="admin",
    )
    return net


def flows(net, *rows):  # noqa: F811
    add(
        "flow_exporters",
        id="e1",
        tenant="default",
        site="HQ",
        address="192.0.2.99",
        kind="netflow9",
        via="k",
        first_seen=1,
        last_seen=net.t,
    )
    for client, server, port in rows:
        add(
            "flow_usage",
            exporter="e1",
            step=3600,
            bucket=net.t // 3600 * 3600,
            client=client,
            server=server,
            proto=6,
            port=port,
            app="",
            up=1,
            in_if=1,
            out_if=2,
            echo=0,
            bytes=100,
            packets=1,
            flows=1,
        )


def test_services_go_with_the_switch_their_server_is_on(routed):
    found = routed.ask("spare")
    assert said(found) == {
        "DHCP on DC1": "lost",
        "DNS on DC1": "lost",
        "RADIUS on NPS": "lost",
    }
    assert "Gives addresses to Guests" in found["services"]["items"][0]["where"]
    assert found["level"] == "high"
    # Ports at both ends, each once.
    assert said(found, "ports") == {"spare · Te1/1/1": "lost", "core · Te1/0/3": "lost"}
    # Another switch takes no service with it.
    assert said(routed.ask("far")) == {}


def test_flow_records_name_more_services(routed):
    found = routed.ask("spare")
    assert any("No device here sends flow records" in n for n in found["notes"])
    flows(
        routed,
        ("198.51.100.10", "203.0.113.6", 445),
        ("198.51.100.11", "203.0.113.6", 445),
        ("198.51.100.11", "203.0.113.5", 53),
        ("198.51.100.11", "203.0.113.6", 51234),
        ("198.51.100.11", "192.0.2.200", 443),
    )
    found = routed.ask("spare")
    items = {i["name"]: i["where"] for i in found["services"]["items"]}
    assert items["SMB file sharing on files"] == "203.0.113.6 · used by 2 clients today"
    assert items["DNS on DC1"].endswith("used by 1 client today")
    # A port without a known service, and a server elsewhere, are left out.
    assert len(items) == 4
    assert not any("flow records" in n for n in found["notes"])


def test_a_restarting_gateway_takes_its_networks_along(routed):
    # The guests' other switch hangs on the firewall directly: connected, no gateway.
    routed.cable("fw", "port2", "access", "Te1/1/2")
    found = routed.ask("core")
    assert said(found, "networks") == {
        "VLAN 10 SERVERS": "lost",
        "VLAN 20 GUESTS": "lost",
    }
    assert any(
        "lose their gateway. 4 more clients stay connected but reach only" in a
        for a in found["alerts"]
    )
    states = {i["name"]: i["state"] for i in found["clients"]["items"]}
    assert states["far-pc"] == "may" and states["dc1"] == "lost"


def test_a_second_gateway_can_take_over(routed):
    shared = {**GUESTS, "other": ["standby 1 ip 198.51.100.1"]}
    configured(routed, "core", interfaces=[shared])
    found = routed.ask("core")
    assert said(found, "networks") == {"VLAN 20": "may"}


def test_the_address_plan_names_the_gateway_too(net):  # noqa: F811
    """Without a configuration read lately: what ipam.py keeps from routing tables."""
    keep = lambda **found: add(
        "ipam_subnets",
        id=found["gateway"],
        tenant="default",
        site="HQ",
        prefix=found["gateway"] + "/28",
        source="found",
        found=json.dumps(found),
        created=1,
    )
    keep(routers=["core Vlan20"], vlan=20, gateway="198.51.100.1")
    keep(routers=["core Vlan30", "fw Vlan30"], vlan=30, gateway="198.51.100.17")
    found = net.ask("core")
    assert said(found, "networks") == {"VLAN 20": "lost", "VLAN 30": "may"}
    assert "fw can take over" in str(found["networks"])


def test_removing_a_gateway(routed):
    found = change(routed, "core", "interfaces", GUESTS)
    assert found["level"] == "high" and found["clients"]["total"] == 4
    assert found["alerts"] == [
        "VLAN 20 GUESTS loses its gateway. Its 4 clients can then reach only their own network."
    ]
    assert said(found, "networks") == {"VLAN 20 GUESTS": "lost"}
    # Nothing is unplugged, so the clients are affected and not disconnected.
    assert {i["state"] for i in found["clients"]["items"]} == {"may"}
    # The servers' gateway: their services can no longer be reached from elsewhere.
    found = change(
        routed, "core", "interfaces", SERVERS, {**SERVERS, "address": "203.0.113.2/24"}
    )
    assert said(found) == {
        "DHCP on DC1": "may",
        "DNS on DC1": "may",
        "RADIUS on NPS": "may",
    }
    # A new description affects nobody.
    found = change(
        routed, "core", "interfaces", GUESTS, {**GUESTS, "description": "Lobby"}
    )
    assert found["level"] == "none" and found["networks"]["total"] == 0
    assert (
        found["summary"]
        == "Stratum sees nothing else that loses its connection from this."
    )


def test_taking_the_dhcp_server_away(routed):
    found = change(routed, "core", "interfaces", GUESTS, {**GUESTS, "relays": []})
    assert said(found) == {"DHCP for VLAN 20 GUESTS": "lost"}
    assert found["services"]["items"][0]["where"] == "No longer asks DC1 (203.0.113.5)"
    assert "get no address" in found["alerts"][0]


def test_an_access_list_is_compared_with_the_services_in_use(routed):
    flows(
        routed,
        ("198.51.100.10", "203.0.113.6", 445),
        ("198.51.100.10", "192.0.2.77", 443),
    )
    listed = acl(
        "GUESTS-IN",
        rule(10, protocol="udp", destination="203.0.113.5/32", port="53"),
        rule(20, "deny", destination="203.0.113.0/24"),
        rule(30),
    )
    configured(
        routed,
        "core",
        interfaces=[SERVERS, GUESTS],
        acls=[listed],
    )
    found = change(
        routed, "core", "interfaces", GUESTS, {**GUESTS, "acl_in": "GUESTS-IN"}
    )
    assert said(found) == {"SMB file sharing on files": "lost"}
    assert found["alerts"] == [
        "GUESTS-IN blocks SMB file sharing on files for VLAN 20."
    ]
    # Without the last rule nothing else passes: no addresses and no internet.
    tight = acl("GUESTS-IN", *listed["rules"][:2])
    configured(
        routed,
        "core",
        interfaces=[SERVERS, {**GUESTS, "acl_in": "GUESTS-IN"}],
        acls=[listed],
    )
    found = change(routed, "core", "acls", listed, tight)
    assert set(said(found)) == {"DHCP", "Internet (HTTPS)", "HTTPS on 192.0.2.77"}
    # The same list, not used anywhere.
    configured(routed, "core", interfaces=[SERVERS, GUESTS], acls=[listed])
    found = change(routed, "core", "acls", listed, tight)
    assert (
        found["level"] == "none"
        and "No IP interface of core uses GUESTS-IN" in found["notes"][0]
    )


def test_what_a_rule_does():
    n = impact_scope.network
    inside, server = n("10.0.20.0/24"), n("10.0.10.5/32")
    ask = lambda *rules, port=53: impact_scope.verdict(
        rules, inside, server, "udp", port
    )
    assert ask() == "deny"
    assert ask(rule(1)) == "permit"
    assert ask(rule(1, protocol="tcp")) == "deny"
    assert ask(rule(1, protocol="udp", port="50-60")) == "permit"
    assert ask(rule(1, protocol="udp", port="54")) == "deny"
    assert ask(rule(1, source="10.0.20.0/25")) == "part"
    assert ask(rule(1, "deny", source="10.0.20.0/25"), rule(2)) == "part"
    assert ask(rule(1, "deny", source="10.0.20.0/25")) == "deny"
    assert ask(rule(1, destination="10.0.10.0/24"), rule(2, "deny")) == "permit"
    assert ask(rule(1, protocol="tcp", established=True)) == "deny"


def test_removing_a_vlan(routed):
    for n in range(3):
        routed.ports["access"][f"Gi1/0/{n}"] = {
            "port": f"Gi1/0/{n}",
            "state": "connected",
            "vlan": "20",
        }
    routed.write("access")
    found = change(routed, "access", "vlans", {"id": 20, "name": "GUESTS"})
    states = {i["name"]: i["state"] for i in found["clients"]["items"]}
    assert states.pop("far-pc") == "may" and set(states.values()) == {"lost"}
    assert found["alerts"] == ["3 clients in VLAN 20 on access lose their connection."]
    assert names(found) == ["far"]  # it gets the VLAN over a trunk
    assert said(found, "ports")["access · Gi1/0/0"] == "lost"
    assert said(found, "ports")["access · Te1/1/1"] == "may"
    # Adding or renaming one interrupts nothing.
    found = change(routed, "access", "vlans", {}, {"id": 30, "name": "X"})
    assert found["level"] == "none"


def test_routes(routed):
    default = route(next_hop="203.0.113.254")
    found = change(routed, "core", "routes", default)
    assert found["alerts"] == [
        "core loses its way out, and with it 2 networks behind it."
    ]
    assert said(found) == {"Internet and every other network": "lost"}
    # A second default route stays.
    configured(
        routed,
        "core",
        interfaces=[SERVERS, GUESTS],
        routes=[default, route(next_hop="203.0.113.253", distance=250)],
    )
    found = change(routed, "core", "routes", default)
    assert said(found) == {"Internet and every other network": "may"}
    assert "Goes to 203.0.113.253 instead" in found["services"]["items"][0]["where"]
    # A backup route that is not in use changes nothing.
    found = change(
        routed, "core", "routes", route(next_hop="203.0.113.253", distance=250)
    )
    assert found["level"] == "none"


def test_a_route_to_one_network(routed):
    add(
        "ipam_subnets",
        id="n1",
        tenant="default",
        site="HQ",
        prefix="10.9.8.0/24",
        name="Lab",
        source="manual",
        created=1,
    )
    lab = route(prefix="10.9.0.0/16", next_hop="203.0.113.7")
    configured(routed, "core", interfaces=[SERVERS, GUESTS], routes=[lab])
    found = change(routed, "core", "routes", lab)
    assert said(found, "networks") == {"10.9.8.0/24 Lab": "lost"} and said(found) == {}


def test_routing_off_and_spanning_tree(routed):
    found = change(routed, "core", "routing", {"enabled": True}, {"enabled": False})
    assert found["level"] == "high" and found["networks"]["total"] == 2
    stp = {"mode": "pvst", "priority": 32768, "vlans": []}
    found = change(routed, "core", "stp", stp, {**stp, "mode": "rapid-pvst"})
    assert names(found) == ["access", "far", "spare"]
    assert (
        "3 other switches and 6 clients can pause for up to 30 seconds"
        in found["summary"]
    )


def test_port_channels(routed):
    lag = {
        "id": 5,
        "description": "",
        "lacp": "active",
        "members": ["Te1/0/2"],
        "mode": "trunk",
        "access_vlan": 1,
        "native_vlan": 1,
        "allowed_vlans": "all",
    }
    found = change(routed, "core", "lags", lag)
    assert names(found) == ["access", "far"] and found["effect"] == "shut"
    # Shutting the port-channel itself takes the cables of its ports.
    configured(routed, "core", lags=[lag])
    found = routed.ask(("core", "Port-channel5"), effect="shut")
    assert names(found) == ["access", "far"]
    assert not any("does not know which cables" in n for n in found["notes"])
    found = change(routed, "core", "lags", lag, {**lag, "description": "x"})
    assert found["level"] == "none"


PORT = {
    "description": None,
    "enabled": True,
    "mode": "trunk",
    "access_vlan": 1,
    "native_vlan": 1,
    "allowed_vlans": "all",
    "voice_vlan": "off",
    "edge": None,
    "bpdu_guard": None,
    "speed": "auto",
    "duplex": "auto",
    "poe": None,
    "storm": None,
    "channel": None,
}


def test_only_the_vlans_a_trunk_loses_count(routed):
    routed.client_at("far", "Gi0/3", vlan=10, name="printer")
    ask = lambda **new: change(
        routed, "core", "port", PORT, {**PORT, **new}, port="Te1/0/2"
    )
    found = ask(allowed_vlans="1-9,11-4094")
    assert names(found, "clients") == ["printer"] and found["devices"]["total"] == 0
    assert not any("goes offline" in a for a in found["alerts"])
    assert ask(description="Uplink")["level"] == "none"
    assert ask(mode="access")["devices"]["total"] == 2
    assert ask(enabled=False)["effect"] == "shut"


def test_command_lines_show_what_relies_on_the_device(routed):
    found = routed.ask("access", effect="depends")
    assert found["alerts"] == [] and found["level"] == "some"
    assert found["summary"].startswith("1 switch and 4 clients rely on access.")
    assert {i["state"] for i in found["clients"]["items"]} == {"may"}


def test_a_change_is_checked(routed):
    change(routed, "core", "interfaces", {"name": "Vlan20"}, status=422)
    change(routed, "core", "interfaces", status=422)
    change(routed, "core", "port", PORT, PORT, status=422)
    change(routed, "core", "vlans", {"id": 20, "name": "x"}, port="Te1/0/2", status=422)


def test_names_of_other_sites_stay_hidden(routed):
    routed.site("Branch")
    routed.add("b-sw", site="Branch")
    routed.hears("access", "Gi1/0/47", "b-sw", "Gi0/1", "bridge", address="192.0.2.15")
    routed.hears("b-sw", "Gi0/1", "access", "Gi1/0/47", "bridge", address="192.0.2.12")
    add(
        "radius_servers",
        id="r2",
        tenant="default",
        site="Branch",
        name="SECRET",
        address="203.0.113.222",
        created=1,
        actor="admin",
    )
    user = {"tenant": "default", "scope": "", "sites": ["HQ"], "role": "admin"}
    with db.engine.connect() as c:
        found = impact.assess(c, user, [(routed.ids["access"], None)])
    text = json.dumps(found)
    assert "b-sw" not in text and "SECRET" not in text
