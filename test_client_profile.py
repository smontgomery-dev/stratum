"""Client profiles (client_profile.py) and MAC vendor names (mac_vendors.py): one
device from its MAC or IP address with its addresses, users, places and findings.
Addresses are documentation ranges; MAC blocks are real registry entries."""

import json

import pytest

import db
import mac_vendors
from test_app import device, login

SITE = "HQ"
LAPTOP = "3c:22:fb:00:00:0a"  # an Apple block
PRIVATE = "da:a1:19:00:00:01"  # locally administered: a randomized address
OTHER = "da:a1:19:00:00:02"
DESKTOP = "ec:b1:d7:00:00:0c"  # an HP block


def test_vendor_names():
    apple = mac_vendors.lookup("3C-22-FB-00-00-0A")
    assert apple["short"] == "Apple" and apple["name"] == "Apple, Inc."
    assert apple["block"] == "3c:22:fb"
    assert mac_vendors.name("ecb1d700000c") == "HP"
    pi = mac_vendors.lookup("b8:27:eb:00:00:01")
    assert pi["short"] == "Raspberry Pi" and pi["category"] == "iot"
    # A small (MA-S) block wins over the registry's own entry for the large one.
    small = mac_vendors.lookup("70:b3:d5:00:10:01")
    assert small["block"] == "70:b3:d5:00:10" and "IEEE" not in small["name"]
    assert len(mac_vendors.table()) > 40000


def test_private_and_unknown_addresses_get_no_vendor():
    # A randomized address must never be given the maker that owns those bytes.
    assert mac_vendors.lookup(PRIVATE) == {"private": True}
    assert mac_vendors.name(PRIVATE) is None
    assert mac_vendors.private(PRIVATE) and not mac_vendors.private(LAPTOP)
    assert mac_vendors.lookup("00:00:5e:00:53:01").keys() <= {
        "unknown",
        "name",
        "short",
        "block",
    }
    # Shortened (viewer) addresses, group addresses and junk cannot be looked up.
    for bad in ("••:••:••:00:00:0a", "01:00:5e:00:00:01", "", None, "3c:22:fb"):
        assert mac_vendors.lookup(bad) is None
    assert mac_vendors.names([LAPTOP, PRIVATE, "junk"]) == {LAPTOP: "Apple"}


def test_short_names():
    assert mac_vendors.short("Cisco Systems, Inc") == "Cisco"
    assert mac_vendors.short("Intel Corporate") == "Intel"
    assert mac_vendors.short("XEROX CORPORATION") == "Xerox"
    assert mac_vendors.short("Dell Inc.") == "Dell"
    assert mac_vendors.short("IBM Corp") == "IBM"


def insert(table, **row):
    with db.engine.begin() as c:
        db.run(
            c,
            f"INSERT INTO {table}({','.join(row)}) VALUES({','.join(':' + k for k in row)})",
            **row,
        )


def session(uid, mac, user, ip, t, ended=0, port="Gi1/0/1", site=SITE):
    insert(
        "radius_sessions",
        id=uid, tenant="default", site=site, nas="192.0.2.11", session=uid,
        who=user.split("\\")[-1].lower(), user_name=user, mac=mac, ip=ip, port=port,
        method="802.1X", vlan="20", started=t, updated=ended or t + 60, ended=ended,
    )  # fmt: skip


@pytest.fixture
def site(client):
    login(client)
    assert client.post("/sites", json={"name": SITE}).is_success
    assert client.post("/sites", json={"name": "Lab"}).is_success
    body = dict(device, name="access", site=SITE, address="192.0.2.11")
    uid = client.post("/devices", json=body).json()["id"]
    t = db.now()
    insert(
        "client_identities",
        tenant="default", site=SITE, mac=LAPTOP, ip="198.51.100.20", hostname="DANA-MBP",
        os="macOS", category="computer", confidence=80, evidence="[]", state="Active",
        source="none", first_seen=t - 9 * 86400, last_seen=t - 60,
    )  # fmt: skip
    for since, port, ip in (
        (t - 5 * 86400, "Gi1/0/7", "198.51.100.9"),
        (t - 3600, "Gi1/0/1", "198.51.100.20"),
    ):
        insert(
            "client_places",
            tenant="default", site=SITE, mac=LAPTOP, since=since,
            last_seen=since + 3000 if port == "Gi1/0/7" else t - 30, device=uid,
            kind="wired", port=port, how="learned", vlan=20, ip=ip, name="dana-mbp",
        )  # fmt: skip
    session("s1", LAPTOP, "CORP\\dana.reyes", "198.51.100.20", t - 3000)
    session(
        "s0",
        LAPTOP,
        "CORP\\dana.reyes",
        "198.51.100.9",
        t - 5 * 86400,
        ended=t - 4 * 86400,
    )
    session(
        "s2", DESKTOP, "CORP\\dana.reyes", "198.51.100.31", t - 7200, port="Gi1/0/3"
    )
    # A device that signs in with its MAC address has no user.
    session("s3", LAPTOP, "3c22fb00000a", "198.51.100.20", t - 86400, ended=t - 80000)
    insert(
        "radius_events",
        tenant="default", site=SITE, bucket=t - t % 600, outcome="failed", who="dana.reyes",
        mac=LAPTOP, nas="192.0.2.11", port="Gi1/0/1", reason="bad_password", server="",
        user_name="CORP\\dana.reyes", hits=3, seen_first=t - 500, seen_last=t - 400,
    )  # fmt: skip
    return client, t, uid


def ask(client, **body):
    r = client.post("/clients/profile", json={"site": SITE, **body})
    assert r.is_success, r.text
    return r.json()


def test_profile_ties_addresses_users_and_places_to_one_device(site):
    client, _t, _ = site
    p = ask(client, mac=LAPTOP)
    assert p["mac"] == LAPTOP and p["vendor"]["short"] == "Apple"
    assert p["randomized"] is False
    # Both addresses it had, the current one first, each with who reported it.
    assert [a["ip"] for a in p["addresses"]] == ["198.51.100.20", "198.51.100.9"]
    now = p["addresses"][0]
    assert now["current"] and {"DHCP server", "Switch", "RADIUS accounting"} <= set(
        now["sources"]
    )
    # One user, counted once; the MAC sign-in is not a user.
    (user,) = p["users"]
    assert (
        user["user"] == "CORP\\dana.reyes" and user["sessions"] == 2 and user["active"]
    )
    assert user["failed"] == 3 and "Gi1/0/1" in user["where"]
    assert p["summary"]["user"] == "CORP\\dana.reyes" and p["summary"]["online"]
    assert [x["port"] for x in p["places"]] == ["Gi1/0/1", "Gi1/0/7"]
    assert p["places"][0]["current"] and p["places"][0]["device_name"] == "access"
    assert p["auth"]["failed"] == 3 and p["auth"]["active"] == 1
    assert p["auth"]["failures"][0]["hits"] == 3
    assert {"DANA-MBP", "dana-mbp"} <= {n["name"] for n in p["names"]}
    # The user's other device is related, with its own vendor.
    (other,) = p["related"]
    assert other["mac"] == DESKTOP and other["vendor"] == "HP"
    assert "dana.reyes" in other["why"]
    kinds = {e["kind"] for e in p["events"]}
    assert {"place", "signin", "failed"} <= kinds
    assert p["events"] == sorted(p["events"], key=lambda e: -e["at"])
    states = {s["key"]: s["state"] for s in p["sources"]}
    assert (
        states["switches"] == "on"
        and states["radius"] == "on"
        and states["flows"] == "off"
    )


def test_profile_from_an_ip_address_finds_the_same_device(site):
    client, _t, _ = site
    p = ask(client, ip="198.51.100.20")
    assert p["mac"] == LAPTOP and p["users"][0]["who"] == "dana.reyes"
    # An address only RADIUS knows still leads to its device.
    p = ask(client, ip="198.51.100.31")
    assert p["mac"] == DESKTOP and p["vendor"]["short"] == "HP"


def test_private_address_has_no_vendor_and_links_its_other_address(site):
    client, t, _ = site
    for mac, ip in ((PRIVATE, "198.51.100.40"), (OTHER, "198.51.100.41")):
        insert(
            "client_identities",
            tenant="default", site=SITE, mac=mac, ip=ip, hostname="Danas-iPhone",
            evidence="[]", source="none", first_seen=t - 900, last_seen=t - 60,
        )  # fmt: skip
    p = ask(client, mac=PRIVATE)
    assert p["vendor"] == {"private": True} and p["randomized"] is True
    (other,) = p["related"]
    assert other["mac"] == OTHER and other["vendor"] is None and other["private"]
    assert "private address" in other["why"]


def test_vendor_hints_at_the_kind_of_device_only_without_dhcp(site):
    client, _t, _ = site
    p = ask(client, mac="b8:27:eb:00:00:01")
    assert p["identity"]["os"] == "Raspberry Pi" and p["identity"]["confidence"] == 35
    # DHCP knows the laptop, so its maker adds no guess.
    assert ask(client, mac=LAPTOP)["identity"]["os"] == "macOS"


def test_findings_that_name_the_device(site):
    client, t, _ = site
    insert(
        "ip_conflicts",
        tenant="default", site=SITE, ip="198.51.100.20", kind="duplicate",
        macs=json.dumps([LAPTOP, DESKTOP]), detail="{}", first_seen=t - 100, last_seen=t - 10,
    )  # fmt: skip
    p = ask(client, mac=LAPTOP)
    assert [f["page"] for f in p["findings"]] == ["ipam"]
    assert "198.51.100.20" in p["findings"][0]["title"]
    assert "finding" in {e["kind"] for e in p["events"]}


def test_viewers_get_shortened_addresses_and_still_a_vendor(site):
    client, _t, _ = site
    client.post("/logout")
    login(client, "viewer")
    # A viewer cannot address a client by MAC.
    assert (
        client.post("/clients/profile", json={"site": SITE, "mac": LAPTOP}).status_code
        == 422
    )
    p = ask(client, ip="198.51.100.20")
    assert p["mac"] == "••:••:••:00:00:0a" and p["vendor"]["short"] == "Apple"
    assert LAPTOP not in json.dumps(p) and DESKTOP not in json.dumps(p)
    assert p["related"][0]["mac"] == "••:••:••:00:00:0c"
    facts = client.post(
        "/clients/facts", json={"site": SITE, "macs": ["••:••:••:00:00:0a"]}
    ).json()
    assert facts["vendors"] == {}
    assert all(u["mac"].startswith("••") for u in facts["users"])


def test_facts_for_the_clients_list(site):
    client, _t, _ = site
    r = client.post(
        "/clients/facts",
        json={"site": SITE, "macs": [LAPTOP, DESKTOP, PRIVATE, "junk"]},
    )
    assert r.is_success, r.text
    facts = r.json()
    # The laptop's DHCP behavior (macOS) agrees with its address. A private address
    # with nothing else known has no maker, and the list says so.
    assert facts["vendors"][LAPTOP] == {
        "name": "Apple", "level": "sure", "source": "system", "private": False, "adapter": "Apple",
    }  # fmt: skip
    assert facts["vendors"][DESKTOP]["name"] == "HP"
    assert facts["vendors"][PRIVATE] == {
        "name": None, "level": "unknown", "source": None, "private": True, "adapter": None,
    }  # fmt: skip
    assert "junk" not in facts["vendors"]
    users = {u["mac"]: u for u in facts["users"]}
    assert users[LAPTOP]["user"] == "CORP\\dana.reyes" and users[LAPTOP]["active"]
    assert users[DESKTOP]["ip"] == "198.51.100.31"
    # Another site has none of these.
    assert (
        client.post("/clients/facts", json={"site": "Lab", "macs": []}).json()["users"]
        == []
    )
    assert client.post("/clients/facts", json={"macs": ["x"] * 5001}).status_code == 422


def test_profile_needs_a_client_and_a_site(site):
    client, _t, _ = site
    assert client.post("/clients/profile", json={"site": SITE}).status_code == 422
    assert ask(client, mac="00:11:22:00:00:99")["places"] == []
    client.post("/logout")
    assert (
        client.post("/clients/profile", json={"site": SITE, "mac": LAPTOP}).status_code
        == 401
    )


def test_flows_of_the_current_address(site):
    client, t, _ = site
    insert(
        "flow_exporters",
        id="x1", tenant="default", site=SITE, address="192.0.2.11", kind="netflow9",
        via="none", first_seen=t - 86400, last_seen=t - 60,
    )  # fmt: skip
    bucket = (t - 1800) // 300 * 300
    for server, port, up, size in (
        ("203.0.113.10", 443, 1, 1000),
        ("203.0.113.10", 443, 0, 9000),
        ("203.0.113.53", 53, 1, 50),
    ):
        insert(
            "flow_usage",
            exporter="x1", step=300, bucket=bucket, client="198.51.100.20", server=server,
            proto=6, port=port, app="", up=up, in_if=1, out_if=2, echo=0, bytes=size,
            packets=1, flows=1,
        )  # fmt: skip
    flows = ask(client, mac=LAPTOP)["flows"]
    assert (flows["sent"], flows["received"], flows["collecting"]) == (1050, 9000, True)
    assert [a["name"] for a in flows["applications"]] == ["HTTPS", "DNS"]
    assert flows["peers"][0] == {
        "address": "203.0.113.10",
        "name": None,
        "sent": 1000,
        "received": 9000,
    }
    states = {s["key"]: s["state"] for s in ask(client, mac=LAPTOP)["sources"]}
    assert states["flows"] == "on" and states["firewall"] == "off"


def test_maker_from_several_clues():
    find = mac_vendors.discover
    # An iPhone hides its address, but not what it is.
    phone = find(PRIVATE, system="iOS or iPadOS", hostname="Danas-iPhone")
    assert (phone["name"], phone["level"], phone["source"]) == (
        "Apple",
        "sure",
        "system",
    )
    assert phone["private"] and phone["adapter"] is None and len(phone["evidence"]) == 3
    # Nothing but a private address: no maker, and it says why.
    alone = find(PRIVATE)
    assert alone["name"] is None and alone["level"] == "unknown" and alone["private"]
    assert "private" in alone["evidence"][0]
    # An Intel adapter is not an Intel computer...
    intel = find(
        "00:1b:21:00:00:01", system="Windows 10 or 11", hostname="DESKTOP-AB12CD3"
    )
    assert intel["name"] is None and intel["component"]
    assert intel["adapter"]["short"] == "Intel"
    # ...unless something names the computer.
    dell = find("00:1b:21:00:00:01", hostname="Dell-7420", vendor_class="MSFT 5.0")
    assert (dell["name"], dell["source"], dell["level"]) == (
        "Dell",
        "hostname",
        "possible",
    )
    # Agreement raises confidence: address, DHCP and CDP all say Polycom.
    phone = find(
        "00:04:f2:00:00:01", advertised="Polycom VVX 411", vendor_class="Polycom-VVX411"
    )
    assert phone["name"] == "Polycom" and phone["confidence"] == 97
    assert phone["confidence"] > find("00:04:f2:00:00:01")["confidence"]
    # Disagreement lowers it, and what the device says beats the address.
    odd = find(DESKTOP, vendor_class="Cisco Systems, Inc. IP Phone CP-8845")
    assert (
        odd["name"] == "Cisco" and odd["confidence"] == 70 and odd["level"] == "likely"
    )
    assert any("Hewlett Packard" in e for e in odd["evidence"])
    # The DHCP client of an operating system is not a maker.
    assert find(DESKTOP, vendor_class="MSFT 5.0")["source"] == "mac"
    # Virtual machines and containers use made-up blocks that are not private phones.
    for mac, maker in (
        ("52:54:00:12:34:56", "QEMU/KVM"),
        ("02:42:ac:11:00:02", "Docker"),
    ):
        vm = find(mac)
        assert vm["name"] == maker and not vm["private"] and vm["software"]
    assert find("00:50:56:00:00:01", host="VMware ESXi")["source"] == "host"
    unknown = find("ac:de:48:00:11:22")
    assert unknown["name"] is None and "does not list" in unknown["evidence"][0]
    assert find(None)["level"] == "unknown" and find("junk")["evidence"] == []


def test_profile_explains_its_vendor(site):
    client, t, uid = site
    maker = ask(client, mac=LAPTOP)["maker"]
    assert maker["name"] == "Apple" and maker["level"] == "sure"
    assert any("macOS" in e for e in maker["evidence"])
    # What the client advertises over CDP on its own port counts, when it is alone there.
    phone = "00:04:f2:00:00:01"
    insert(
        "client_places",
        tenant="default", site=SITE, mac=phone, since=t - 600, last_seen=t - 30, device=uid,
        kind="wired", port="Gi1/0/9", how="advertised", vlan=30,
    )  # fmt: skip
    with db.engine.begin() as c:
        db.run(
            c,
            "UPDATE devices SET latest=:l WHERE id=:i",
            l=json.dumps({"status": "online", "neighbors": [
                {"port": "Gi1/0/9", "remote_name": "SEP0004F2000001", "platform": "Polycom VVX 411"},
                {"port": "Gi1/0/1", "remote_name": "core", "platform": "cisco C9500"},
            ]}),
            i=uid,
        )  # fmt: skip
    maker = ask(client, mac=phone)["maker"]
    assert maker["source"] == "advertised" and maker["confidence"] == 97
    assert "Polycom VVX 411" in maker["evidence"][0]
    # A virtual machine's address is not reported as a private phone.
    vm = ask(client, mac="52:54:00:12:34:56")
    assert vm["randomized"] is False and vm["vendor"]["short"] == "QEMU/KVM"
    assert vm["identity"]["category"] == "virtual" and vm["maker"]["name"] == "QEMU/KVM"
