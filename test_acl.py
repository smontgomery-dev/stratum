"""Vendor-neutral ACLs: parsers on sanitized real-world fixtures, renderers and round trips."""

import json
from pathlib import Path

import pytest

import acl
import config_reader
import platforms

FIXTURES = Path(__file__).parent / "tests" / "fixtures" / "acl"


def backup(name, platform):
    """The text Config backups would store for this fixture."""
    text = (FIXTURES / name).read_text()
    if name.endswith(".json"):
        data = json.loads(text)
        if platform == "junos":  # config_reader.read keeps the configuration node
            data = data["configuration"]
        text = "\n".join(config_reader.flatten(data))
    return config_reader.sanitize(text)


def lists(name, platform):
    return {(a.name, a.family): a for a in acl.parse(platform, backup(name, platform))}


def texts(a):
    return [r.text(a.family) for r in a.rules]


def test_nxos_fixture():
    found = lists("nxos.txt", "nxos")
    assert set(found) == {("MGMT-IN", "ipv4"), ("V6-EDGE", "ipv6"), ("CAMERAS", "mac")}
    mgmt = found["MGMT-IN", "ipv4"]
    assert texts(mgmt) == [
        "10 remark Management stations only",
        "20 permit tcp 192.0.2.0/24 any eq 22",
        "30 permit udp host 192.0.2.10 any eq 161",
        "40 permit tcp 198.51.100.0/24 range 1024 65535 10.0.0.0/8 eq 443",
        "50 permit icmp any any echo",
        "60 deny ip any any log",
    ]
    assert mgmt.bindings == [("Ethernet1/1", "in"), ("Vlan20", "out")]
    assert not any(r.partial for a in found.values() for r in a.rules)
    assert found["V6-EDGE", "ipv6"].bindings == [("Vlan20", "in")]
    assert texts(found["CAMERAS", "mac"])[0] == "10 permit host 00:11:22:33:44:55 any"
    # "ip access-list match-local-traffic" is a global command, not a list.
    assert ("match-local-traffic", "ipv4") not in found


def test_eos_fixture():
    found = lists("eos.txt", "eos")
    std = found["SNMP-RO", "ipv4"]
    assert std.kind == "standard" and texts(std) == [
        "10 permit ip host 192.0.2.25 any",
        "20 permit ip 192.0.2.128/25 any",
    ]
    edge = found["EDGE-IN", "ipv4"]
    assert texts(edge)[0] == "10 permit tcp 10.20.0.0/16 any eq 22 443"
    assert edge.rules[2].established
    assert edge.bindings == [("Ethernet3", "in"), ("Vlan100", "out")]


def test_classic_ios_fixture():
    found = lists("ios.txt", "ios")
    guest = found["GUEST-IN", "ipv4"]
    # Catalyst IOS shows no sequence numbers for named lists.
    assert [r.seq for r in guest.rules] == [None] * 4
    assert texts(guest)[2] == "deny ip any 10.0.0.0/8"
    assert guest.bindings == [("GigabitEthernet1/0/1", "in")]
    assert found["110", "ipv4"].bindings == [("Vlan12", "in")]
    assert texts(found["10", "ipv4"]) == ["permit ip host 192.0.2.5 any"]
    assert found["VTY-ONLY", "ipv4"].bindings == [("line vty 0 4", "in")]


def test_iosxe_native_fixture():
    found = lists("iosxe.json", "iosxe")
    user = found["USER-IN", "ipv4"]
    assert texts(user) == [
        "5 remark DHCP and DNS",
        "10 permit udp any any eq 67",
        "20 permit udp 10.30.0.0/16 host 10.1.1.53 eq 53",
        "30 permit tcp any any established",
        "40 deny ip any 10.0.0.0/8 log",
        "50 permit tcp host 192.0.2.9 any range 8000 8080",
    ]
    assert user.bindings == [("GigabitEthernet1/0/10", "in"), ("Vlan30", "out")]
    assert texts(found["SNMP-HOSTS", "ipv4"]) == [
        "10 permit ip 192.0.2.0/24 any",
        "20 deny ip any any",
    ]


def test_junos_fixture():
    found = lists("junos.json", "junos")
    re_filter = found["PROTECT-RE", "ipv4"]
    assert [r.name for r in re_filter.rules] == ["ssh", "dns-ntp", "web", "deny-rest"]
    assert texts(re_filter) == [
        "permit tcp 192.0.2.0/24 any eq 22",
        "permit udp any eq 53 123 any count",
        "permit tcp any host 10.1.1.10 range 8000 8080",
        "deny ip any any log",
    ]
    assert re_filter.bindings == [("lo0.0", "in")]
    l2 = found["CAM-L2", "mac"]
    assert texts(l2) == ["permit host 00:11:22:33:44:55 any"]
    assert l2.bindings == [("ge-0/0/5.0", "in")]


def test_os10_aoscx_aoss_fixtures():
    os10 = lists("os10.txt", "os10")
    assert (
        texts(os10["MGMT", "ipv4"])[0] == "10 permit tcp 192.0.2.0/24 any eq 22 count"
    )
    assert texts(os10["V6", "ipv6"]) == ["10 permit ip 2001:db8::/32 any"]
    assert os10["V6", "ipv6"].bindings == [("vlan10", "out")]
    cx = lists("aoscx.txt", "aoscx")
    mgmt = cx["MGMT", "ipv4"]
    assert texts(mgmt) == [
        "10 remark Jump hosts",
        "20 permit tcp 192.0.2.0/24 any eq 22",
        "30 permit udp any host 10.0.0.53 eq 53 count",
        "40 deny ip any any log",
    ]
    assert mgmt.bindings == [
        ("vlan 30", "in"),
        ("1/1/1", "in"),
        ("vlan 30", "routed-in"),
    ]
    aoss = lists("aoss.txt", "aoss")
    users = aoss["USERS", "ipv4"]
    assert texts(users)[0] == "10 permit udp any any eq 67"
    assert texts(users)[3] == "40 permit ip any any"
    assert users.bindings == [("1", "in"), ("vlan 20", "in")]
    assert texts(aoss["V6", "ipv6"]) == ["10 permit tcp 2001:db8::/32 any eq 22"]
    assert not any(r.partial for a in aoss.values() for r in a.rules)


def test_sonic_fixture():
    found = lists("sonic.json", "sonic")
    data = found["DATAACL", "ipv4"]
    assert texts(data) == [
        "10 permit tcp 10.0.0.0/24 any eq 22",
        "20 deny udp any 10.9.0.0/16 range 1024 2048",
        "30 deny ip any any",
    ]
    assert data.bindings == [("Ethernet0", "in")]
    mirror = found["EVERFLOW", "ipv4"]
    assert [r.seq for r in mirror.rules] == [9999, 9000]  # priority order
    assert mirror.bindings == [("Ethernet4", "in"), ("Ethernet8", "in")]


def test_unifi_fixture():
    found = lists("unifi.json", "unifi")
    rules = found["Default · switch ACL rules", "ipv4"]
    assert texts(rules)[0] == "0 permit tcp 192.0.2.0/24 host 10.0.0.1 eq 22 443"
    # A network reference cannot be shown as an address: kept, flagged as partial.
    assert rules.rules[1].partial and "network" in rules.rules[1].text()
    assert found["Default · switch MAC ACL rules", "mac"].rules[0].action == "deny"
    assert (
        found["Default · firewall policies", "ipv4"]
        .rules[0]
        .raw.startswith("Block IoT to LAN")
    )


def test_project_shape():
    data = acl.project("nxos", backup("nxos.txt", "nxos"))
    first = data["lists"][0]
    assert data["dialect"] == "nxos"
    assert first["bindings"][0] == {"interface": "Ethernet1/1", "direction": "in"}
    assert first["rules"][1]["text"] == "20 permit tcp 192.0.2.0/24 any eq 22"
    assert first["entries"][1] == "20 permit tcp 192.0.2.0/24 any eq 22"
    assert first["partial"] == 0


RULES = """remark Jump hosts
permit tcp 192.0.2.0/24 any eq 22
permit udp host 192.0.2.10 any eq 161
permit tcp any 10.1.0.0/16 range 8000 8080
permit tcp any any established
deny ip 10.0.0.0/8 any log"""


def neutral(a):
    """Compare rules without vendor details that do not change behavior."""
    return [r.text(a.family) for r in a.rules if r.action != "remark"]


@pytest.mark.parametrize("platform", ["nxos", "eos", "ios", "iosxe", "os10", "aoscx"])
def test_cli_round_trip(platform):
    planned = acl.AccessList("MGMT-IN", "ipv4", acl.parse_rules(RULES, "ipv4"))
    lines, _ = acl.render(platform, planned, [("Vlan20", "in")])
    found = {
        a.name: a for a in acl.PARSERS[platforms.get(platform).acl]("\n".join(lines))
    }
    back = found["MGMT-IN"]
    assert neutral(back) == neutral(planned)
    assert len(back.bindings) == 1 and back.bindings[0][1] == "in"


def test_aoss_round_trip_and_limits():
    text = "\n".join(RULES.splitlines()[:4] + ["deny ip 10.0.0.0/8 any log"])
    planned = acl.AccessList("USERS", "ipv4", acl.parse_rules(text, "ipv4"))
    lines, _ = acl.render("aoss", planned, [("vlan 20", "in")])
    assert lines[
        0
    ] == 'ip access-list extended "USERS"' and '   remark "Jump hosts"' in "\n".join(
        lines
    ).replace("10 ", "")
    back = acl.parse_cli("\n".join(lines), "aoss")[0]
    assert neutral(back) == neutral(planned) and back.bindings == [("vlan 20", "in")]
    with pytest.raises(acl.InvalidRule, match="established"):
        acl.render(
            "aoss", acl.AccessList("X", "ipv4", acl.parse_rules(RULES, "ipv4")), []
        )


@pytest.mark.parametrize(
    "family,rules",
    [
        ("ipv6", "permit tcp 2001:db8::/32 any eq 443\ndeny ip any any"),
        ("mac", "permit host 00:11:22:33:44:55 any\ndeny any any"),
    ],
)
@pytest.mark.parametrize("platform", ["nxos", "eos", "iosxe", "os10", "aoscx"])
def test_other_families_round_trip(platform, family, rules):
    planned = acl.AccessList("L", family, acl.parse_rules(rules, family))
    lines, _ = acl.render(platform, planned, [])
    back = acl.PARSERS[platforms.get(platform).acl]("\n".join(lines))[0]
    assert back.family == family and neutral(back) == neutral(planned)


def test_render_specific_syntax():
    planned = acl.AccessList("MGMT-IN", "ipv4", acl.parse_rules(RULES, "ipv4"))
    nx, notes = acl.render(
        "nxos", planned, [("Ethernet1/1", "in"), ("Ethernet1/2", "out")]
    )
    assert "  ip port access-group MGMT-IN in" in nx
    assert any("inbound only" in n for n in notes)
    xe, _ = acl.render("iosxe", planned, [("GigabitEthernet1/0/1", "in")])
    assert " 20 permit tcp 192.0.2.0 0.0.0.255 any eq 22" in xe
    os10, _ = acl.render("os10", planned, [("ethernet1/1/1", "in")])
    assert (
        " seq 20 permit tcp 192.0.2.0/24 any eq 22" in os10
        and " remark Jump hosts" in os10
    )
    cx, _ = acl.render("aoscx", planned, [("1/1/1", "in")])
    assert (
        "    10 comment Jump hosts" in cx and "    60 deny any 10.0.0.0/8 any log" in cx
    )
    junos, notes = acl.render("junos", planned, [("ge-0/0/1.0", "in")])
    assert (
        "set firewall family inet filter MGMT-IN term t50 from tcp-established" in junos
    )
    assert (
        "set firewall family inet filter MGMT-IN term t40 from destination-port 8000-8080"
        in junos
    )
    assert (
        junos[-1] == "set interfaces ge-0/0/1 unit 0 family inet filter input MGMT-IN"
    )
    assert any("commit confirmed" in n for n in notes)
    v6 = acl.AccessList("V6", "ipv6", acl.parse_rules("permit icmp any any", "ipv6"))
    xe6, _ = acl.render("iosxe", v6, [])
    assert xe6 == ["ipv6 access-list V6", " sequence 10 permit icmp any any"]


def test_sonic_renders_acl_loader_file():
    planned = acl.AccessList(
        "DATA",
        "ipv4",
        acl.parse_rules(
            "permit tcp 10.0.0.0/24 any range 1024 2048\ndeny ip any any", "ipv4"
        ),
    )
    lines, _ = acl.render("sonic", planned, [("Ethernet0", "in"), ("Ethernet4", "in")])
    assert (
        lines[0]
        == "sudo config acl add table DATA L3 -p Ethernet0,Ethernet4 -s ingress"
    )
    start, end = (
        lines.index("cat > /tmp/stratum-acl-DATA.json <<'EOF'"),
        lines.index("EOF"),
    )
    body = json.loads("\n".join(lines[start + 1 : end]))
    entries = body["acl"]["acl-sets"]["acl-set"]["DATA"]["acl-entries"]["acl-entry"]
    assert entries["1"]["ip"]["config"] == {
        "protocol": "IP_TCP",
        "source-ip-address": "10.0.0.0/24",
    }
    assert entries["1"]["transport"]["config"]["destination-port"] == "1024..2048"
    assert entries["2"]["actions"]["config"]["forwarding-action"] == "DROP"
    # The file reads back through the OpenConfig parser.
    back = acl.parse_openconfig(
        {
            "acl": {
                "acl-sets": {
                    "acl-set": [
                        {
                            "name": "DATA",
                            "acl-entries": {
                                "acl-entry": [
                                    dict(v, **{"sequence-id": int(k)})
                                    for k, v in entries.items()
                                ]
                            },
                        }
                    ]
                }
            }
        }
    )
    assert neutral(back[0]) == [
        "1 permit tcp 10.0.0.0/24 any range 1024 2048",
        "2 deny ip any any",
    ]
    with pytest.raises(acl.InvalidRule, match="one stage"):
        acl.render("sonic", planned, [("Ethernet0", "in"), ("Ethernet4", "out")])


def test_unifi_request_bodies():
    planned = acl.AccessList(
        "MGMT",
        "ipv4",
        acl.parse_rules(
            "permit tcp 192.0.2.0/24 any eq 22 443\ndeny ip any any", "ipv4"
        ),
    )
    lines, notes = acl.render(
        "unifi-device", planned, [], device_ids=["7c1e2a40-0000-4000-8000-0000000000aa"]
    )
    assert lines[0] == "POST /v1/sites/{siteId}/acl-rules"
    first = json.loads(lines[1])
    assert first == {
        "type": "IPV4",
        "name": "MGMT 10",
        "description": "Stratum MGMT",
        "enabled": True,
        "action": "ALLOW",
        "sourceFilter": {
            "type": "IP_ADDRESSES_OR_SUBNETS",
            "ipAddressesOrSubnets": ["192.0.2.0/24"],
        },
        "destinationFilter": {"type": "PORTS", "portFilter": [22, 443]},
        "protocolFilter": ["TCP"],
        "enforcingDeviceFilter": {
            "type": "DEVICES",
            "deviceIds": ["7c1e2a40-0000-4000-8000-0000000000aa"],
        },
    }
    assert json.loads(lines[3])["protocolFilter"] is None
    assert any("implicit allow" in n for n in notes)
    existing = acl.AccessList(
        "site",
        "ipv4",
        [acl.Rule("permit", name="MGMT 10"), acl.Rule("deny", name="MGMT 30")],
    )
    edit, _ = acl.render("unifi", planned, [], existing)
    assert (
        edit[0].startswith("PUT ")
        and edit[2].startswith("POST ")
        and "DELETE" in edit[-1]
    )
    with pytest.raises(acl.InvalidRule, match="TCP, UDP"):
        acl.render(
            "unifi",
            acl.AccessList("X", "ipv4", acl.parse_rules("permit icmp any any", "ipv4")),
            [],
        )


def test_in_place_edit_by_sequence():
    existing = lists("nxos.txt", "nxos")["MGMT-IN", "ipv4"]
    wanted = acl.parse_rules(
        "10 remark Management stations only\n20 permit tcp 192.0.2.0/24 any eq 22\n30 permit udp 192.0.2.0/24 any eq 161\n60 deny ip any any log",
        "ipv4",
    )
    lines, notes = acl.render(
        "nxos", acl.AccessList("MGMT-IN", "ipv4", wanted), [], existing
    )
    assert lines == [
        "ip access-list MGMT-IN",
        "  no 30",
        "  30 permit udp 192.0.2.0/24 any eq 161",
        "  no 40",
        "  no 50",
    ]
    assert any("in place" in n for n in notes)
    ios = lists("ios.txt", "ios")["GUEST-IN", "ipv4"]
    lines, notes = acl.render(
        "ios",
        acl.AccessList(
            "GUEST-IN", "ipv4", acl.parse_rules("permit ip any any", "ipv4")
        ),
        [],
        ios,
    )
    assert (
        lines[1] == " no permit udp any any eq bootps"
        and lines[-1] == " 10 permit ip any any"
    )
    assert any("out-of-band" in n for n in notes)


def test_wizard_rule_validation():
    rules = acl.parse_rules(
        "permit tcp any any eq 22; 15 deny udp any any\n\npermit ip any any", "ipv4"
    )
    assert [r.seq for r in rules] == [10, 15, 25]
    for bad, message in [
        ("allow tcp any any", "permit, deny or remark"),
        ("permit tcp any any eq notaport", "not recognized"),
        ("permit icmp any any eq 22", "not recognized"),
        ("permit tcp 2001:db8::/32 any", "mixes"),
        ("10 permit ip any any\n10 deny ip any any", "unique"),
        ("", "1–200"),
    ]:
        with pytest.raises(acl.InvalidRule, match=message):
            acl.parse_rules(bad, "ipv4")
    with pytest.raises(acl.InvalidRule, match="no ACL plan"):
        acl.render("c9800", acl.AccessList("X", "ipv4", rules), [])
    with pytest.raises(acl.InvalidRule, match="IPv4, IPv6"):
        acl.render(
            "sonic",
            acl.AccessList("X", "mac", acl.parse_rules("deny any any", "mac")),
            [],
        )


def test_every_acl_platform_has_parser_and_renderer():
    for p in platforms.REGISTRY.values():
        if p.has(platforms.ACL_READ):
            assert p.acl in acl.PARSERS, p.id
        if p.has(platforms.ACL_PLAN):
            assert p.acl in acl.RENDERERS and p.acl_families, p.id


def test_unflatten_inverts_flatten():
    doc = {"a": {"b": [{"c": 1}, {"c": [None]}], "d:e": "x"}, "z": [[1, 2]]}
    assert acl.unflatten("\n".join(config_reader.flatten(doc))) == doc


def test_acl_wizard_plans(client):
    import poll
    from test_app import login
    from test_workflows import enroll

    login(client)
    xe = enroll(client)
    nx = enroll(client, "nxos", name="leaf", address="192.0.2.21")
    # Save an NX-OS configuration that already has MGMT-IN, keeping the port inventory.
    base = f"/devices/{nx}/backups"
    assert client.post(base, json={"hours": 6, "immediate": True}).json()["queued"]
    d = poll.claim()
    poll.record(
        d,
        {
            "status": "online",
            "release": "10.3(4a)",
            "model": "N9K",
            "ports": [
                {"port": "Ethernet1/1", "vlan": "10"},
                {"port": "Vlan20", "vlan": "20"},
            ],
            "_config": backup("nxos.txt", "nxos"),
        },
    )

    def send(fields, members, **kw):
        return client.post(
            "/change-plans",
            json=dict(site="sandbox", kind="acl", fields=fields, members=members, **kw),
        )

    fields = {
        "name": "MGMT-IN",
        "family": "IPv4",
        "direction": "in",
        "rules": "10 remark Management stations only\n20 permit tcp 192.0.2.0/24 any eq 22\n30 permit udp 192.0.2.0/24 any eq 161\n60 deny ip any any log",
    }
    plan = send(fields, {xe: ["Gi1"], nx: ["Ethernet1/1"]}).json()
    lab, leaf = plan["devices"]
    assert lab["lines"] == [] and leaf["lines"] == []  # applied by hand
    assert lab["reference"][:2] == [
        "ip access-list extended MGMT-IN",
        " 10 remark Management stations only",
    ]
    assert lab["reference"][-2:] == ["interface Gi1", " ip access-group MGMT-IN in"]
    assert "No MGMT-IN in the newest backup" in lab["before"]
    # The saved NX-OS list is edited in place by sequence number.
    assert leaf["reference"][:5] == [
        "ip access-list MGMT-IN",
        "  no 30",
        "  30 permit udp 192.0.2.0/24 any eq 161",
        "  no 40",
        "  no 50",
    ]
    assert leaf["reference"][-1] == "  ip port access-group MGMT-IN in"
    assert "6 entries" in leaf["before"] and "Ethernet1/1 in" in leaf["before"]
    assert any("in place" in n for n in leaf["notes"])
    assert (
        send(fields, {xe: ["Gi1"], nx: ["Ethernet1/1"]}, approve=plan["digest"]).json()[
            "state"
        ]
        == "rehearsed"
    )
    # Validation reaches the operator as a 422 with the reason.
    bad = send(dict(fields, rules="permit tcp any any eq nope"), {xe: []})
    assert bad.status_code == 422 and "not recognized" in bad.text
    assert send(dict(fields, name="1bad"), {xe: []}).status_code == 422
    assert send(dict(fields, direction="both"), {xe: []}).status_code == 422
    assert send(fields, {xe: ["Gi9"]}).status_code == 422
    # Viewers plan without reading saved configurations.
    login(client, "viewer")
    viewer = send(fields, {nx: []}).json()["devices"][0]
    assert viewer["reference"][1] == "  10 remark Management stations only"
    assert any("Only administrators" in n for n in viewer["notes"])


def test_an_entry_that_moves_is_removed_before_it_is_added_again():
    existing = lists("nxos.txt", "nxos")["MGMT-IN", "ipv4"]
    was = {r.seq: r.raw for r in existing.rules}
    moving = acl.cisco_entry(existing.rules[1], "nxos", "ipv4").split(" ", 1)[1]
    wanted = acl.parse_rules(f"5 {moving}", "ipv4")
    lines, _ = acl.render(
        "nxos", acl.AccessList("MGMT-IN", "ipv4", wanted), [], existing
    )
    gone = lines.index(f"  no {existing.rules[1].seq}")
    assert gone < lines.index(f"  5 {moving}"), (was, lines)


def test_sonic_plan_for_a_table_that_exists():
    existing = acl.AccessList(
        "DATA", "ipv4", acl.parse_rules("deny ip any any", "ipv4")
    )
    for rules in ("remark nothing yet", "deny ip any any"):
        planned = acl.AccessList("DATA", "ipv4", acl.parse_rules(rules, "ipv4"))
        lines, notes = acl.render("sonic", planned, [("Ethernet0", "in")], existing)
        assert not any("add table" in x for x in lines)
        assert any("already exists" in n for n in notes)


def test_a_standard_list_is_not_rewritten_as_extended():
    existing = acl.parse(
        "ios", "ip access-list standard MGMT\n permit 192.0.2.0 0.0.0.255\n"
    )[0]
    planned = acl.AccessList(
        "MGMT", "ipv4", acl.parse_rules("permit ip any any", "ipv4")
    )
    with pytest.raises(acl.InvalidRule, match="standard ACL"):
        acl.render("ios", planned, [], existing)
