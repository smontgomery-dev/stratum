"""Site documentation: what is in the PDF, and above all what is not. Documentation
addresses only, and nothing is ever sent to a device."""

import json
import re

import pytest

import db
import documentation_layout
import site_documentation
from db import run
from site_documentation import LEFT_OUT, Cleaner
from test_app import login
from test_impact import Net
from test_reports import words
from test_tenant_isolation import provision

PASSWORD = "Winter-Harbor!24"
COMMUNITY = "blueheron"
AUTH, PRIV = "auth-Secret-0001", "priv-Secret-0002"
PLANTED = "tr0ub4dor"


def execute(sql, **params):
    with db.engine.begin() as c:
        return run(c, sql, **params)


def seal(value):
    return db.vault().encrypt(json.dumps(value).encode()).decode()


def sheet(client, site="HQ", **params):
    r = client.get("/documentation", params={"site": site, **params})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"] == "application/pdf"
    assert r.content.startswith(b"%PDF-1.4")
    return words(r.content)


@pytest.fixture
def net(client, monkeypatch):
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    login(client)
    n = Net(client)
    n.site("HQ")
    n.add("fw-1", platform="fortigate")
    n.add("core-1", model="C9500-48Y4C", serial="FCW0001A001", release="17.12.4")
    n.add("access-1", platform="nxos", model="N9K-C93180YC-FX", release="10.4(3)")
    return n


def backup(net, name, text):
    uid = net.ids[name]
    execute(
        """INSERT INTO config_versions(id,device,stamp,release,digest,encrypted)
        VALUES('v1',:i,:t,'10.4(3)','x',:e)""",
        i=uid,
        t=net.t,
        e=db.vault().encrypt(text.encode()).decode(),
    )
    execute(
        "INSERT INTO version_sites(version,tenant,site,sequence_no) VALUES('v1','default','HQ',1)"
    )


def test_the_document_has_all_five_parts(net):
    net.cable("core-1", "Te1/0/1", "access-1", "Ethernet1/49")
    net.ports["core-1"]["Te1/0/1"].update(speed="10G", description="To access")
    net.ports["access-1"].update(
        {
            f"Ethernet1/{n}": {"port": f"Ethernet1/{n}", "state": "down", "vlan": "20"}
            for n in range(1, 13)
        }
    )
    net.ports["access-1"]["Ethernet1/5"].update(state="connected", speed="1G")
    net.write("core-1", model="C9500-48Y4C", serial="FCW0001A001", release="17.12.4")
    net.write("access-1", model="N9K-C93180YC-FX")
    backup(
        net,
        "access-1",
        "vlan 20\n  name Offices\ninterface Ethernet1/49\n  switchport\n"
        "  switchport mode trunk\n  switchport trunk native vlan 99\n"
        "  switchport trunk allowed vlan 20,30-31\n",
    )
    execute(
        """INSERT INTO ipam_subnets(id,tenant,site,prefix,name,vlan,gateway,note,source,created)
        VALUES('s','default','HQ','198.51.100.0/24','Desks',20,'198.51.100.1',
        'the door code is 4711','manual',1)"""
    )
    with db.engine.connect() as c:
        user = {"tenant": "default", "scope": "", "role": "admin", "name": "admin"}
        data = site_documentation.gather(c, user, "HQ", "America/New_York")
    assert [(x["names"], x["ports"], x["speed"]) for x in data["cables"]] == [
        (("access-1", "core-1"), ("Eth1/49", "Te1/0/1"), "10G")
    ]
    (vlan,) = [v for v in data["vlans"] if v["id"] == 20]
    assert vlan["name"] == "Offices" and vlan["ports"] == 12
    assert vlan["subnets"] == ["198.51.100.0/24"]
    assert {v["id"] for v in data["vlans"]} == {20, 30, 31, 99}
    ports = {d["name"]: d["rows"] for d in data["ports"]}
    assert ports["core-1"][0]["to"] == "access-1 · Eth1/49"
    trunk = next(r for r in ports["access-1"] if r["port"] == "Eth1/49")
    assert trunk["vlan"] == "Trunk, VLANs 20,30-31, native 99"
    # Idle ports next to each other are one line, the port in use stands alone.
    assert [(r["port"], r["last"], r["count"]) for r in ports["access-1"][1:]] == [
        ("Eth1/1", "Eth1/4", 4),
        ("Eth1/5", "Eth1/5", 1),
        ("Eth1/6", "Eth1/12", 7),
    ]
    text = sheet(net.client, timezone="America/New_York")
    for part in (
        "Network diagram",
        "Devices",
        "FCW0001A001",
        "IOS XE 17.12.4",
        "Cables",
        "VLANs",
        "Offices",
        "IP ranges",
        "198.51.100.0/24",
        "Desks",
        "Ports",
        "Eth1/6 to",
        "America/New_York",
    ):
        assert part in text, part
    assert "4711" not in text and "door code" not in text


def test_no_secret_reaches_the_document(net):
    """Secrets in every place that Stratum keeps them, and typed where they do not belong."""
    core, access = net.ids["core-1"], net.ids["access-1"]
    execute(
        "UPDATE devices SET secret=:s WHERE id=:i", s=seal(["ops", PASSWORD]), i=core
    )
    execute(
        "UPDATE devices SET secret=:s WHERE id=:i",
        s=seal(["v2c", COMMUNITY + "\n\nApiToken999888"]),
        i=access,
    )
    execute(
        """INSERT INTO snmp_credentials(tenant,site,username,auth,priv,secret,updated,pending)
        VALUES('default','HQ','trapuser','sha256','aes',:s,1,:p)""",
        s=seal([AUTH, PRIV]),
        p=seal(["next-Secret-0003", "next-Secret-0004"]),
    )
    execute(
        "INSERT INTO radius_sites(tenant,site,enabled,port,secret,changed,actor) "
        "VALUES('default','HQ',1,1813,:s,1,'admin')",
        s=db.vault().encrypt(b"radius-shared-77").decode(),
    )
    note = {"kind": "site", "site": "HQ", "text": f"The safe is {PLANTED}note"}
    assert net.client.post("/notes", json=note).is_success
    typed = [
        f"uplink {PASSWORD}",
        f"mgmt {COMMUNITY} old",
        f"{AUTH}",
        f"x{PRIV}x",
        "to next-Secret-0003",
        "ApiToken999888",
        "radius-shared-77",
        f"admin / {PLANTED} password",
        f"PSK {PLANTED}",
        f"pw: {PLANTED}",
        f"wpa2 key {PLANTED}",
        f"snmp community {PLANTED}",
        f"https://admin:{PLANTED}@192.0.2.9/",
        f"key={PLANTED}",
    ]
    for n, text in enumerate(typed, 1):
        net.ports["core-1"][f"Te1/0/{n}"] = {
            "port": f"Te1/0/{n}",
            "state": "connected",
            "vlan": "10",
            "description": text,
        }
    net.hears("core-1", "Te1/0/40", f"printer password {PLANTED}", PASSWORD)
    # Fields a driver might add some day must not appear by themselves.
    net.write(
        "core-1",
        model=f"C9500 {PASSWORD}",
        password=PLANTED,
        community=PLANTED,
        unifi={"psk": PLANTED},
        vlans=[{"id": 30, "name": f"key={PLANTED}", "psk": PLANTED}],
        access_points=[{"name": f"pass {PLANTED}", "psk": PLANTED}],
    )
    backup(
        net,
        "access-1",
        f"username admin password 5 {PLANTED}\nsnmp-server community {PLANTED} ro\n"
        f"vlan 40\n  name {COMMUNITY}\ninterface Ethernet1/1\n"
        f"  description key={PLANTED}\n  switchport access vlan 40\n",
    )
    execute(
        """INSERT INTO ipam_subnets(id,tenant,site,prefix,name,note,source,created)
        VALUES('s','default','HQ','198.51.100.0/24',:n,:n,'manual',1)""",
        n=f"Lab {PASSWORD}",
    )
    execute("UPDATE sites SET location=:l WHERE name='HQ'", l=f"Door PIN {PLANTED}")
    r = net.client.get("/documentation", params={"site": "HQ"})
    text = words(r.content)
    whole = re.sub(r"\s", "", text)  # also when a table broke it over two lines
    for secret in (
        PASSWORD,
        COMMUNITY,
        "ApiToken999888",
        AUTH,
        PRIV,
        "next-Secret",
        "radius-shared-77",
        PLANTED,
        "trapuser",
    ):
        assert secret not in whole, secret
        assert secret.encode() not in r.content
    assert text.count(LEFT_OUT) > len(typed)
    assert "looked like a password or key" in text


def test_ordinary_text_stays():
    clean = Cleaner({"cisco", "Harbor2026Lab"})
    for text in (
        "Keynote room",
        "Bypass switch 2",
        "Community Center AP",
        "Uplink to core-1, Gi1/0/1",
        "Monkey bar compass 7",
        "Pinnacle 3rd floor",
        "SNMP-managed UPS",
        "ciscolab",
    ):
        assert clean(text) == text
    assert clean.left_out == 0
    assert clean("old cisco") == clean("xHarbor2026Labx") == LEFT_OUT
    assert clean("Two\nlines\x00 ") == "Two lines"
    assert clean({"a": 1}) == clean(None) == ""


def test_only_administrators_of_the_site(client):
    provision(client)
    login(client, "alpha-admin")
    assert "alphaswitch" in sheet(client, "alphasite")
    assert client.get("/documentation", params={"site": "nowhere"}).status_code == 404
    done = [a["action"] for a in client.get("/audit").json()]
    assert done.count("export site documentation") == 1
    login(client, "bravo-admin")
    assert client.get("/documentation", params={"site": "alphasite"}).status_code == 404
    login(client, "viewer")
    assert client.get("/documentation", params={"site": "alphasite"}).status_code == 403


def test_another_site_is_not_in_it(net):
    net.site("Branch")
    net.add("branch-1", site="Branch")
    net.cable("core-1", "Te1/0/2", "branch-1", "Te1/0/1")
    assert "branch-1 " not in sheet(net.client).replace("·", " ·").split("Ports\n")[0]
    text = sheet(net.client, "Branch")
    assert "branch-1" in text and "FCW0001A001" not in text


def test_an_empty_site_and_a_device_that_never_answered(net):
    net.site("Empty")
    assert "No device of this site is in Stratum yet." in sheet(net.client, "Empty")
    execute("UPDATE devices SET latest=NULL,due=0 WHERE id=:i", i=net.ids["fw-1"])
    text = sheet(net.client)
    assert "Devices that did not answer" in text and "Never" in text


def test_a_silent_device_keeps_its_last_answer(net):
    execute(
        "INSERT INTO samples(device,stamp,payload,status) VALUES(:i,:t,:p,'online')",
        i=net.ids["core-1"],
        t=net.t - 9000,
        p=json.dumps(
            {
                "stamp": net.t - 9000,
                "model": "C9500-48Y4C",
                "ports": [{"port": "Te1/0/7", "state": "connected", "vlan": "10"}],
            }
        ),
    )
    execute(
        "UPDATE devices SET latest=:l WHERE id=:i",
        l=json.dumps({"status": "error", "stamp": net.t}),
        i=net.ids["core-1"],
    )
    text = sheet(net.client)
    assert "Te1/0/7" in text and "Devices that did not answer" in text


def test_missing_ranges_are_named(net, monkeypatch):
    def broken(*_):
        raise RuntimeError(PASSWORD)

    monkeypatch.setattr(site_documentation.ipam, "overview", broken)
    assert "The IP ranges could not be read for this document." in sheet(net.client)


def made(devices, cables, places=None):
    return {
        "devices": [
            {"id": i, "group": g, "name": i, "model": "", "address": "", "points": 0}
            for i, g in devices
        ],
        "cables": [{"a": a, "b": b, "speed": "10G", "down": False} for a, b in cables],
        "places": places,
    }


def test_the_diagram_never_overlaps_and_fits():
    kinds = [("fw", "firewall"), ("core-1", "switch"), ("core-2", "switch")]
    access = [(f"access-{n}", "switch") for n in range(60)]
    cables = [("fw", "core-1"), ("fw", "core-2"), ("core-1", "core-2")]
    cables += [(c, a) for a, _ in access for c in ("core-1", "core-2")]
    data = made([*kinds, *access, ("alone", "ups")], cables)
    boxes, scale, whole = documentation_layout.arrange(data, 700, 420)
    assert scale >= documentation_layout.SMALLEST
    assert whole * scale <= 700.01
    assert max(b.y + b.high for b in boxes) * scale <= 420.01
    assert sorted(i for b in boxes for i in b.members) == sorted(
        d["id"] for d in data["devices"]
    )
    # The sixty switches on both cores are one frame, not a hundred and twenty lines.
    assert sorted(len(b.members) for b in boxes) == [1, 1, 1, 1, 60]
    for a in boxes:
        for b in boxes:
            assert (
                a is b
                or a.x + a.wide <= b.x
                or b.x + b.wide <= a.x
                or a.y + a.high <= b.y
                or b.y + b.high <= a.y
            )


def test_an_arranged_diagram_is_kept():
    places = {"a": (500, 0), "b": (0, 400)}
    data = made([("a", "switch"), ("b", "switch")], [("a", "b")], places)
    boxes, _, _ = documentation_layout.arrange(data, 700, 420)
    at = {b.members[0]: b for b in boxes}
    assert at["a"].x > at["b"].x and at["a"].y < at["b"].y
