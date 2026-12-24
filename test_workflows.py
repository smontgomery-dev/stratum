import db
import poll
from test_app import device, login


def enroll(client, platform="iosxe", name="lab", address="192.0.2.20"):
    uid = client.post(
        "/devices", json=dict(device, platform=platform, name=name, address=address)
    ).json()["id"]
    d = poll.claim()
    assert d["id"] == uid
    poll.record(
        d,
        {
            "status": "online",
            "release": "17.12",
            "model": "C9300",
            "ports": [
                {"port": "Gi1", "speed": "1G", "vlan": "10"},
                {"port": "Gi2", "vlan": "trunk"},
            ],
        },
    )
    return uid


def test_guard(client):
    login(client)
    a = enroll(client)
    b = enroll(client, name="other", address="192.0.2.21")

    def send(k, fields, members, **kw):
        return client.post(
            "/change-plans",
            json=dict(site="sandbox", kind=k, fields=fields, members=members, **kw),
        )

    fields = {"vlan": "125", "svi": "192.0.2.1/24", "gateway": a}
    plan = send("vlan", fields, {}).json()
    assert len(plan["devices"]) == 2 and "Gi2" in plan["devices"][0]["after"]
    assert (
        send("vlan", fields, {}, approve=plan["digest"]).json()["state"] == "rehearsed"
    )
    assert (
        send("vlan", dict(fields, vlan="200"), {}, approve=plan["digest"]).status_code
        == 409
    )
    assert send("lacp", {"channel": "1"}, {a: ["Gi1"], b: ["Gi1"]}).is_success
    assert send("lacp", {"channel": "200"}, {a: ["Gi1"], b: ["Gi1"]}).status_code == 422
    assert (
        send(
            "profile", {"vlan": "1", "mode": "Access", "fast": "Enable"}, {a: ["Gi2"]}
        ).status_code
        == 422
    )
    assert send("neighbors", {"protocols": "LLDP"}, {a: []}).is_success
    assert send("firmware", {"version": "17.13", "batch": "1"}, {a: []}).is_success
    assert len(client.get("/change-plans").json()) == 1
    with db.engine.begin() as c:
        # With the quotes: the stored text is encrypted, and random letters can spell Gi2.
        assert '"Gi2"' not in db.run(c, "SELECT plan FROM change_plans").scalar()
    login(client, "viewer")
    assert send("vlan", fields, {}, approve=plan["digest"]).status_code == 403


def test_wireless_and_site_onboarding(client):
    login(client)
    uid = enroll(client, "c9800")
    request = {
        "kind": "wireless",
        "site": "sandbox",
        "members": {uid: []},
        "fields": {"ssid": "Fixture", "group": "North", "vlan": "123"},
    }
    plan = client.post("/change-plans", json=request).json()
    assert plan["devices"][0]["after"] == "SSID Fixture → VLAN 123 · AP group North"
    assert client.post(
        "/organizations/current", json={"name": "Main", "networks": "192.0.2.0/24"}
    ).is_success
    site = {
        "kind": "bootstrap",
        "site": "Branch",
        "fields": {"networks": "192.0.2.128/25", "location": "Lab"},
    }
    plan = client.post("/change-plans", json=site).json()
    assert not any(
        s["name"] == "Branch" for s in client.get("/inventory").json()["sites"]
    )
    assert (
        client.post("/change-plans", json=dict(site, approve=plan["digest"])).json()[
            "state"
        ]
        == "created"
    )
    assert any(s["name"] == "Branch" for s in client.get("/inventory").json()["sites"])
    assert client.post("/change-plans", json=site).status_code == 422
    # An overlapping subnet is refused when validating, not at approval.
    overlap = dict(site, site="Branch-2", fields=dict(site["fields"]))
    response = client.post("/change-plans", json=overlap)
    assert response.status_code == 409 and "another site" in response.json()["detail"]
    assert not any(
        s["name"] == "Branch-2" for s in client.get("/inventory").json()["sites"]
    )


def test_reference_wizards(client):
    import wizard_reference as reference

    login(client)
    a = enroll(client)
    b = enroll(client, "nxos", name="other", address="192.0.2.21")

    def send(k, fields, members, **kw):
        return client.post(
            "/change-plans",
            json=dict(site="sandbox", kind=k, fields=fields, members=members, **kw),
        )

    fabric = {
        "stage": "New fabric",
        "vlan": "100",
        "vni": "10100",
        "name": "users",
        "asn": "65000",
        "loopbacks": "10.255.0.0/24",
        "peers": "10.255.255.1, 10.255.255.2",
        "vrf": "TENANT",
        "l3vni": "50000",
        "l3vlan": "3000",
        "gateway": "10.1.100.1/24",
    }
    plan = send("vxlan", fabric, {a: [], b: []}).json()
    lab, other = plan["devices"]
    # Reference plans never carry ChangeGuard lines.
    assert lab["lines"] == [] and other["lines"] == []
    assert "VTEP 10.255.0.1" in lab["after"] and "VTEP 10.255.0.2" in other["after"]
    assert " member vni 10100 ingress-replication" in lab["reference"]
    assert "fabric forwarding anycast-gateway-mac 0200.0000.0101" in other["reference"]
    assert " member vni 50000 associate-vrf" in other["reference"]
    assert any("Underlay first" in n for n in lab["notes"])
    assert (
        send("vxlan", fabric, {a: [], b: []}, approve=plan["digest"]).json()["state"]
        == "rehearsed"
    )
    for bad in (
        dict(fabric, vrf="", l3vni="", l3vlan=""),  # gateway without a VRF
        dict(fabric, stage="Add segment"),  # peers only on a new fabric
        dict(fabric, peers="10.255.0.2"),  # a VTEP cannot be its own overlay peer
        dict(fabric, l3vni="10100"),
        dict(fabric, asn="4200000000", vni="70000"),
        dict(fabric, loopbacks="10.255.0.0/32"),
    ):
        assert send("vxlan", bad, {a: [], b: []}).status_code == 422
    segment = dict(fabric, stage="Add segment", peers="")
    seg = send("vxlan", segment, {a: []}).json()["devices"][0]
    assert "interface Loopback1" not in seg["reference"]

    assert send("edge", {"guard": "Edge port only"}, {a: ["Gi2"]}).status_code == 422
    edge = send("edge", {"guard": "BPDU guard and edge port"}, {a: ["Gi1"]}).json()
    assert edge["devices"][0]["reference"] == [
        "interface Gi1",
        " spanning-tree portfast",
        " spanning-tree bpduguard enable",
    ]

    route = {
        "prefix": "10.40.0.0/16",
        "nexthop": "192.0.2.254",
        "vrf": "",
        "label": "branch",
    }
    plan = send("static", route, {a: [], b: []}).json()
    assert plan["devices"][0]["reference"] == [
        "ip route 10.40.0.0 255.255.0.0 192.0.2.254 name branch"
    ]
    assert plan["devices"][1]["reference"] == [
        "ip route 10.40.0.0/16 192.0.2.254 name branch"
    ]
    assert send("static", dict(route, nexthop="10.40.1.1"), {a: []}).status_code == 422

    mgmt = {
        "ntp": "192.0.2.123,192.0.2.124",
        "syslog": "192.0.2.50",
        "vrf": "management",
    }
    plan = send("management", mgmt, {b: []}).json()
    assert plan["devices"][0]["reference"] == [
        "ntp server 192.0.2.123 use-vrf management",
        "ntp server 192.0.2.124 use-vrf management",
        "logging server 192.0.2.50 6 use-vrf management",
        "logging origin-id hostname",
    ]
    assert send("management", dict(mgmt, ntp=""), {b: []}).status_code == 422

    # Every platform answers: configuration where it runs EVPN, a reason where it does not.
    p = reference.vxlan_intent(fabric, 1)
    for platform in ("nxos", "eos", "iosxe", "junos", "os10", "aoscx", "sonic"):
        lines, _notes = reference.vxlan(platform, p, 0)
        assert lines and all(line.isprintable() for line in lines), platform
        assert "10100" in "\n".join(lines), platform
    for platform in ("ios", "aoss", "unifi-device"):
        assert reference.vxlan(platform, p, 0)[0] == []
    # The VRF belongs to the prefix on SONiC; "nexthop vrf" would leak the route.
    assert reference.static("sonic", reference.route_intent(dict(route, vrf="Vrf-a")))[
        0
    ][0] == ("sudo config route add prefix vrf Vrf-a 10.40.0.0/16 nexthop 192.0.2.254")
    # OS10 sends only notice and above unless a severity is given.
    assert reference.management("os10", reference.management_intent(mgmt))[0][-1] == (
        "logging server 192.0.2.50 vrf management severity log-info"
    )
    for platform in ("iosxe", "ios", "nxos", "eos", "os10", "aoscx", "aoss", "junos"):
        assert reference.edge(platform, ["1/1/1"], "BPDU guard and edge port")[0]
        assert reference.static(platform, reference.route_intent(dict(route, vrf="")))[
            0
        ]
        assert reference.management(platform, reference.management_intent(mgmt))[0]


def test_switch_setup(client, monkeypatch):
    from types import SimpleNamespace

    import connector_address
    import wizard_reference as reference

    login(client)
    a = enroll(client)
    b = enroll(client, "nxos", name="other", address="192.0.2.21")
    fields = {
        "protocols": "LLDP and CDP",
        "snmp": "SNMPv3 read-only",
        "ntp": "",
        "vrf": "",
    }
    request = {
        "site": "sandbox",
        "kind": "setup",
        "fields": fields,
        "members": {a: [], b: []},
    }
    # Without a connector at the site there is nowhere local to send syslog and SNMP.
    assert client.post("/change-plans", json=request).status_code == 422
    # The form cannot name a target. The address comes from the connector.
    typed = dict(request, fields=dict(fields, collector="203.0.113.9"))
    assert client.post("/change-plans", json=typed).status_code == 422
    with db.engine.begin() as c:
        db.run(c, "INSERT INTO remote_sites(tenant,site) VALUES('default','sandbox')")
        db.run(
            c,
            """INSERT INTO site_connectors(id,tenant,site,name,expires,session_id,priority)
            VALUES('k1','default','sandbox','east',0,'live',100)""",
        )
    # Paired but not yet reporting an address: still refused.
    assert client.post("/change-plans", json=request).status_code == 422
    with db.engine.begin() as c:
        site = {"id": "k1", "networks": "192.0.2.0/24"}
        connector_address.record(c, site, {"lan": "198.51.100.4"})
        assert connector_address.collectors(c, "default", "sandbox") == []
        connector_address.record(c, site, {"lan": "192.0.2.10"})
        assert connector_address.collectors(c, "default", "sandbox") == ["192.0.2.10"]

    issued = []
    intake = SimpleNamespace(
        ensure_snmp=lambda c, t, s: (
            issued.append((t, s))
            or {
                "username": "stratum",
                "auth": "sha",
                "priv": "aes",
                "auth_password": "A" * 24,
                "priv_password": "P" * 24,
            }
        )
    )
    monkeypatch.setattr(connector_address, "syslog_intake", None)
    assert client.get("/sites/sandbox/snmp").status_code == 404
    monkeypatch.setattr(connector_address, "syslog_intake", intake)
    plan = client.post("/change-plans", json=request).json()
    assert issued == [("default", "sandbox")]
    lab, other = plan["devices"]
    assert lab["lines"] == [] and other["lines"] == []
    assert lab["reference"][:5] == [
        "ip http secure-server",
        "ip http authentication local",
        "restconf",
        "lldp run",
        "cdp run",
    ]
    assert "logging host 192.0.2.10" in lab["reference"]
    assert " permit host 192.0.2.10" in lab["reference"]
    assert "snmp-server host 192.0.2.10 version 3 priv stratum" in lab["reference"]
    assert other["reference"][:3] == ["feature nxapi", "feature lldp", "cdp enable"]
    assert not any("ntp" in line for line in other["reference"])
    # Plans and history keep placeholders. Only an administrator's read returns secrets.
    assert "<AUTH-SECRET>" in "\n".join(other["reference"])
    assert "A" * 24 not in str(plan)
    cred = client.get("/sites/sandbox/snmp").json()
    assert cred["auth_password"] == "A" * 24 and cred["connectors"] == ["192.0.2.10"]
    approved = client.post("/change-plans", json=dict(request, approve=plan["digest"]))
    assert approved.json()["state"] == "rehearsed"
    with db.engine.begin() as c:
        assert db.run(
            c, "SELECT 1 FROM audit WHERE action='SNMP credential viewed'"
        ).first()
    custom = SimpleNamespace(
        ensure_snmp=lambda c, t, s: dict(intake.ensure_snmp(c, t, s), auth="sha256")
    )
    monkeypatch.setattr(connector_address, "syslog_intake", custom)
    assert client.post("/change-plans", json=request).status_code == 422
    login(client, "viewer")
    assert client.get("/sites/sandbox/snmp").status_code == 403

    s = reference.setup_intent(
        dict(fields, ntp="192.0.2.123", vrf="mgmt"), ["192.0.2.10", "192.0.2.11"]
    )
    assert s["standby"] == ["192.0.2.11"]
    for platform in (
        "iosxe",
        "ios",
        "nxos",
        "eos",
        "junos",
        "os10",
        "aoscx",
        "aoss",
        "sonic",
    ):
        lines, notes = reference.setup(platform, s)
        text = "\n".join(lines)
        assert "192.0.2.10" in text and "192.0.2.123" in text, platform
        assert "lldp" in text.lower(), platform
        assert "<PRIV-SECRET>" in text, platform
        assert any("192.0.2.11" in n for n in notes), platform
    assert reference.setup("unifi-device", s)[0] == []
    # Every platform that can name a trap host sends traps to the connector.
    for platform in ("iosxe", "ios", "nxos", "eos", "junos", "os10", "aoscx"):
        lines = reference.setup(platform, s)[0]
        assert any(
            "snmp" in line
            and "host 192.0.2.10" in line
            or "target-address STRATUM address 192.0.2.10" in line
            for line in lines
        ), platform
    assert (
        "snmp-server host 192.0.2.10 trap version v3 user stratum vrf mgmt"
        in reference.setup("aoscx", s)[0]
    )
    # With no VRF, every AOS-CX service leaves through the same (mgmt) VRF.
    bare = reference.setup_intent(dict(fields, vrf=""), ["192.0.2.10"])
    lines = reference.setup("aoscx", bare)[0]
    assert "logging 192.0.2.10 vrf mgmt" in lines and "https-server vrf mgmt" in lines


def test_site_vlan_by_hand_on_unqualified_switch(client):
    """A Catalyst 9200 on 26.2 is not a ChangeGuard target: the plan carries lines to paste."""
    login(client)
    uid = client.post(
        "/devices",
        json=dict(device, platform="iosxe", name="core", address="192.0.2.30"),
    ).json()["id"]
    d = poll.claim()
    poll.record(
        d,
        {
            "status": "online",
            "release": "26.2",
            "model": "C9200-48P",
            "serial": "SIM-9200",
            "ports": [
                {"port": "GigabitEthernet1/0/1", "vlan": "10"},
                {"port": "TenGigabitEthernet1/1/1", "vlan": "trunk"},
                {"port": "TwoGigabitEthernet1/0/2", "vlan": "trunk"},
                {"port": "AppGigabitEthernet1/0/1", "vlan": "trunk"},
            ],
        },
    )
    fields = {"vlan": "73", "name": "stratum", "svi": "192.0.2.65/26", "gateway": uid}
    plan = client.post(
        "/change-plans",
        json={"site": "sandbox", "kind": "vlan", "fields": fields, "members": {}},
    ).json()
    d = plan["devices"][0]
    assert d["lines"] == [] and plan["apply_blocked"]
    assert d["reference"] == [
        "vlan 73",
        " name stratum",
        "interface TenGigabitEthernet1/1/1",
        " switchport trunk allowed vlan add 73",
        "interface TwoGigabitEthernet1/0/2",
        " switchport trunk allowed vlan add 73",
        "interface Vlan73",
        " ip address 192.0.2.65 255.255.255.192",
        " no shutdown",
    ]
    assert "AppGigabitEthernet" not in d["after"] and "Apply to switch" in d["notes"][0]
    # Without any reported trunk the plan still creates the VLAN and says what is missing.
    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET due=0")
    poll.record(
        poll.claim(),
        {
            "status": "online",
            "release": "26.2",
            "model": "C9200-48P",
            "serial": "SIM-9200",
            "ports": [{"port": "GigabitEthernet1/0/1", "vlan": "10"}],
        },
    )
    plan = client.post(
        "/change-plans",
        json={
            "site": "sandbox",
            "kind": "vlan",
            "fields": {"vlan": "73"},
            "members": {},
        },
    ).json()
    d = plan["devices"][0]
    assert d["reference"] == ["vlan 73"] and "No trunk ports" in d["notes"][1]


def test_site_vlan_leaves_chosen_switches_out(client):
    """The site-wide VLAN plans every switch except those the operator cleared."""
    login(client)
    ids = []
    for name, address in (("core", "192.0.2.30"), ("edge", "192.0.2.31")):
        ids.append(
            client.post(
                "/devices",
                json=dict(device, platform="iosxe", name=name, address=address),
            ).json()["id"]
        )
    # A switch polled over SNMP is a switch like any other here.
    ids.append(
        client.post(
            "/devices",
            json=dict(
                device,
                platform="snmp",
                name="closet",
                address="192.0.2.32",
                username="stratum",
                password="authentication-pw\nprivacy-password",
            ),
        ).json()["id"]
    )
    for _ in ids:
        poll.record(
            poll.claim(),
            {
                "status": "online",
                "release": "26.2",
                "model": "C9200-48P",
                "serial": "SIM",
                "ports": [{"port": "TenGigabitEthernet1/1/1", "vlan": "trunk"}],
            },
        )
    core, edge, closet = ids

    def plan(**change):
        body = {"site": "sandbox", "kind": "vlan", "fields": {"vlan": "73"}}
        return client.post("/change-plans", json=dict(body, **change))

    every = plan().json()
    assert {d["id"] for d in every["devices"]} == set(ids)
    left = plan(exclude=[edge, closet]).json()
    assert [d["id"] for d in left["devices"]] == [core]
    assert left["intent"]["exclude"] == [edge, closet]
    assert plan(exclude=ids).status_code == 422  # at least one switch
    assert plan(exclude=["not-a-switch"]).status_code == 422
    assert plan(exclude=[edge, edge]).status_code == 422
    # The gateway must be one of the included switches.
    svi = {"vlan": "73", "svi": "192.0.2.65/26", "gateway": edge}
    assert plan(fields=svi, exclude=[edge]).status_code == 422
    assert plan(fields=dict(svi, gateway=core), exclude=[edge]).status_code == 200
    # Only the site-wide VLAN takes an exclusion list.
    other = client.post(
        "/change-plans",
        json={
            "site": "sandbox",
            "kind": "restart",
            "fields": {"reason": "test"},
            "members": {core: []},
            "exclude": [edge],
        },
    )
    assert other.status_code == 422
