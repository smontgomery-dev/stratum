"""Meraki networks matched to Stratum sites, against a simulated dashboard."""

import asyncio
import json

import httpx
import pytest

import meraki
import meraki_lab
import meraki_networks
from meraki_lab import HARBOR, KEY, LAKESIDE, SMALL_KEY, SUMMIT, WRITE_KEY

HOST = "api.meraki.com"


@pytest.fixture(autouse=True)
def fresh(monkeypatch):
    meraki_networks.forget()
    monkeypatch.setattr(meraki, "PACE", meraki.Pace())
    monkeypatch.setattr(meraki.Pace, "RATE", 1000.0)
    yield
    meraki_networks.forget()


def address(organization, network):
    return f"{HOST}/{organization}/{network}"


def collect(lab, *places, key=KEY, together=True):
    async def go():
        reads = [
            meraki_networks.Networks(lab.transport()).collect(address(*p), p[0], key)
            for p in places
        ]
        if together:
            return await asyncio.gather(*reads)
        return [await r for r in reads]

    return asyncio.run(go())


def paths(lab):
    return [r.url.path.removeprefix("/api/v1") for r in lab.requests]


# --------------------------------------------------------------------- listing


def test_addresses():
    assert meraki_networks.split(address(HARBOR, "L_1001")) == (HOST, HARBOR, "L_1001")
    # A whole organization, and hosts that are not Meraki's, are something else.
    for other in ("api.meraki.com/Acme", "example.com/1/L_1", "192.0.2.1", None, ""):
        assert meraki_networks.split(other) is None


@pytest.mark.parametrize("page", [None, 1])
def test_one_key_lists_every_customer(page):
    lab = meraki_lab.Dashboard(page=page)
    found = asyncio.run(meraki_networks.discover(HOST, KEY, lab.transport()))
    assert found["status"] == "online"
    by_name = {n["name"]: n for n in found["networks"]}
    # Networks without network hardware (Systems Manager) are left out.
    assert set(by_name) == {n[1] for n in meraki_lab.NETWORKS.values()} - {
        "Old Mill Bakery"
    }
    harbor = by_name["Harbor Dental"]
    assert harbor["address"] == address(HARBOR, "L_1001")
    assert harbor["organization"] == "Harbor Dental"
    assert (harbor["switches"], harbor["access_points"], harbor["appliances"]) == (
        2,
        3,
        1,
    )
    assert harbor["offline"] == 1 and harbor["clients"] > 10
    assert found["account"]["organizations"] == 3
    # An organization with its API turned off says where to turn it on.
    assert len(found["notes"]) == 1 and "Old Mill Bakery" in found["notes"][0]


def test_listing_failures_say_what_to_do():
    lab = meraki_lab.Dashboard()

    def reason(host=HOST, key=KEY, transport=None):
        out = asyncio.run(
            meraki_networks.discover(host, key, transport or lab.transport())
        )
        assert out["status"] == "error" and key not in json.dumps(out)
        return out["reason"]

    assert "rejected this API key" in reason(key="wrong")
    assert "region" in reason(host="api.meraki.ca")
    before = len(lab.requests)
    assert "Choose" in reason(host="example.com")
    assert "Paste" in reason(key="two words")
    assert len(lab.requests) == before

    def down(request):
        raise httpx.ConnectError("no route", request=request)

    assert "could not be reached" in reason(transport=httpx.MockTransport(down))


def test_a_key_without_organization_access_is_explained():
    lab = meraki_lab.Dashboard(refuse=[r"/organizations/\d+/devices"])
    found = asyncio.run(meraki_networks.discover(HOST, KEY, lab.transport()))
    assert found["status"] == "online"
    assert found["networks"][0]["switches"] is None
    assert any(
        "read-only access to the whole organization" in n for n in found["notes"]
    )


# --------------------------------------------------------------------- polling


def test_a_network_reports_hardware_clients_and_vlans():
    lab = meraki_lab.Dashboard()
    (result,) = collect(lab, (HARBOR, "L_1001"))
    assert result["status"] == "online", result.get("reason")
    assert result["hostname"] == "Harbor Dental" and result["model"] == "Meraki network"
    info = result["meraki"]
    assert info["scope"] == "network" and info["organization"] == "Harbor Dental"
    assert (info["switches"], info["appliances"], len(info["aps"])) == (2, 1, 3)
    assert (info["online"], info["offline"]) == (5, 1)
    # Offline clients of the last half hour are not counted.
    assert info["wired_clients"] == 6 and info["wireless_clients"] == 12
    assert result["clients"] == 12 and result["joined_aps"] == 3
    vlans = {v["vlan"]: v for v in info["vlans"]}
    assert vlans[20] == {
        "vlan": 20,
        "name": "Phones",
        "subnet": "10.10.20.0/24",
        "gateway": "10.10.20.1",
        "dhcp": "MX",
        "source": "mx",
    }
    # A VLAN only switch ports use is listed too, without a made-up name.
    assert vlans[40]["name"] is None and vlans[40]["source"] == "ports"
    switch = next(d for d in info["devices"] if d["serial"] == "Q2SW-1001-0001")
    port = switch["ports"][0]
    assert port["description"] == "Front desk" and port["state"] == "connected"
    peers = {n["port"]: n for n in switch["neighbors"]}
    assert peers["Port 25"]["remote_name"] == "harbor-gateway"
    assert peers["Port 1"]["remote_name"] == "harbor-ap-1"
    assert peers["Port 1"]["capabilities"] == ["access-point"]
    # Radios, and the radio of clients on an SSID that is on one band only.
    report = result["_ap_reports"][result["access_points"][0]["id"]]
    assert [r["band"] for r in report["radios"]] == ["2.4 GHz", "5 GHz"]
    assert [r["utilization"] for r in report["radios"]] == [41, 13]
    assert report["ssids"] == ["Guest", "Office"]
    guest = next(c for c in report["clients"] if c["ssid"] == "Guest")
    office = next(c for c in report["clients"] if c["ssid"] == "Office")
    assert guest["slot"] == 1 and guest["channel"] == 36 and office["slot"] is None
    assert [w["ssid"] for w in result["_wlans"]] == ["Office", "Guest"]
    # An alert about an access point names it.
    assert [a["title"] for a in info["alerts"]] == [
        "Access point became a repeater: harbor-ap-3"
    ]


def test_networks_of_one_organization_share_its_read(monkeypatch):
    lab = meraki_lab.Dashboard()
    networks = ("N_3001", "N_3002", "N_3003")
    monkeypatch.setattr(meraki_networks, "siblings", lambda *a: set(networks))
    places = [(SUMMIT, n) for n in networks]
    collect(lab, places[0])
    lab.requests.clear()
    results = collect(lab, *places)  # The rest comes from the first one's read.
    assert [r["status"] for r in results] == ["online"] * 3
    assert not [p for p in paths(lab) if p.startswith("/organizations")]
    assert sorted(p for p in paths(lab) if p.endswith("/clients")) == [
        f"/networks/{n}/clients" for _, n in places
    ]
    firewall, switches, wifi = results
    # Without VLANs, the MX has one LAN.
    assert [v["name"] for v in firewall["meraki"]["vlans"]] == ["Single LAN"]
    assert switches["meraki"]["switches"] == 3 and switches["meraki"]["aps"] == []
    assert wifi["joined_aps"] == 6 and wifi["meraki"]["vlans"] is None
    # Nothing that could hold a Wi-Fi passphrase is ever asked for.
    assert not [p for p in paths(lab) if p.endswith("/wireless/ssids")]


def test_only_the_matched_networks_are_asked_for(monkeypatch):
    monkeypatch.setattr(
        meraki_networks, "siblings", lambda *a: {"L_2001", "L_2002", "L_gone"}
    )
    lab = meraki_lab.Dashboard()
    results = collect(lab, (LAKESIDE, "L_2001"), (LAKESIDE, "L_2002"))
    assert [r["hostname"] for r in results] == ["North Clinic", "South Clinic"]
    reads = [r for r in lab.requests if r.url.path.endswith("/devices")]
    assert len(reads) == 1  # Two polls at once, one read of the organization.
    # A network that no longer exists is not asked for: Meraki would refuse the read.
    assert reads[0].url.params.get_list("networkIds[]") == ["L_2001", "L_2002"]


def test_a_rejected_key_is_asked_once_for_all_networks():
    lab = meraki_lab.Dashboard()
    with pytest.raises(meraki.MerakiProblem) as raised:
        collect(lab, (SUMMIT, "N_3001"), key="revoked")
    assert "rejected the API key" in raised.value.reason
    tried = len(lab.requests)
    with pytest.raises(meraki.MerakiProblem):
        collect(lab, (SUMMIT, "N_3001"), key="revoked")
    assert len(lab.requests) == tried


def test_a_network_that_is_gone_says_so():
    lab = meraki_lab.Dashboard()
    with pytest.raises(meraki.MerakiProblem) as raised:
        collect(lab, (HARBOR, "L_9999"))
    assert "no longer sees" in raised.value.reason


def test_missing_parts_make_a_partial_poll():
    lab = meraki_lab.Dashboard(refuse=["/clients$", "/appliance/vlans", "/ssids/"])
    (result,) = collect(lab, (HARBOR, "L_1001"))
    assert result["status"] == "partial"
    for part in ("client list", "VLANs", "Wi-Fi networks"):
        assert part in result["reason"]
    assert result["clients"] is None and result["_wlans"] is None
    assert result["meraki"]["switches"] == 2


# ------------------------------------------------------------- request limits


def test_requests_are_spread_below_merakis_limit():
    pace = meraki.Pace()
    pace.RATE, pace.BURST = 5.0, 8
    waits = [pace.wait("a") for _ in range(20)]
    assert waits[:8] == [0.0] * 8
    # Twenty requests take over two seconds: never more than ten in any one.
    assert 2.2 < waits[-1] < 2.5
    assert pace.wait("b") == 0.0  # Another organization has its own budget.
    pace.hold("b", 3)
    assert 2.9 < pace.wait("b") <= 3.0


def test_a_busy_organization_is_still_read(monkeypatch):
    monkeypatch.setattr(meraki.Pace, "RATE", 5.0)
    lab = meraki_lab.Dashboard(limit=6)  # Other tools use part of the budget.
    (result,) = collect(lab, (HARBOR, "L_1001"))
    assert result["status"] == "online", result.get("reason")


# ------------------------------------------------------------- the whole setup


def pick(found, *names):
    rows = {n["name"]: n for n in found["networks"]}
    return [rows[n] for n in names]


def test_setup_from_key_to_first_poll(client, monkeypatch):
    import db
    import poll
    from test_app import login

    login(client)
    lab = meraki_lab.Dashboard()
    monkeypatch.setattr(meraki_networks, "TRANSPORT", lab.transport())
    monkeypatch.setitem(
        poll.DRIVERS, "meraki", lambda: meraki.Dashboard(lab.transport())
    )
    body = {"password": KEY}
    found = client.post("/meraki/networks/discover", json=body).json()
    assert found["status"] == "online"
    assert all(n["mapped"] is None for n in found["networks"])
    chosen = {
        "Harbor Dental": "Harbor Dental",
        "North Clinic": "Lakeside North",
        "South Clinic": "Lakeside South",
        # Three networks of one office go to one site.
        "Summit Law - appliance": "Summit Law",
        "Summit Law - switch": "Summit Law",
        "Summit Law - wireless": "Summit Law",
    }
    saved = client.post(
        "/meraki/networks",
        json=body
        | {
            "networks": [
                {"address": n["address"], "site": chosen[n["name"]], "label": n["name"]}
                for n in pick(found, *chosen)
            ]
        },
    )
    assert saved.status_code == 201, saved.text
    added = {a["name"]: a for a in saved.json()["added"]}
    assert "meraki-Harbor-Dental" in added
    assert set(chosen.values()) <= {
        s["name"] for s in client.get("/inventory").json()["sites"]
    }
    with db.engine.connect() as c:
        stored = db.run(c, "SELECT secret FROM devices WHERE platform='meraki'").all()
    assert len(stored) == 6 and not any(KEY in r[0] for r in stored)

    for _ in range(6):
        assert asyncio.run(poll.once())
    # Each organization was read once for all of its networks.
    assert len([p for p in paths(lab) if p == f"/organizations/{SUMMIT}/devices"]) == 2
    devices = client.get("/inventory").json()["devices"]
    by_name = {d["name"]: d for d in devices}
    network = by_name["meraki-Harbor-Dental"]
    assert network["latest"]["status"] == "online", network["latest"].get("reason")
    members = [d for d in devices if d["parent"] == network["id"]]
    assert {m["site"] for m in members} == {"Harbor Dental"} and len(members) == 3
    # Two clinics use the same addresses. Both are complete.
    for name in ("meraki-North-Clinic", "meraki-South-Clinic"):
        parent = by_name[name]
        mine = [d for d in devices if d["parent"] == parent["id"]]
        assert len(mine) == 2 and not parent["latest"].get("reason")
        assert {d["address"].split("/")[0] for d in mine} == {
            "192.168.1.1",
            "192.168.1.10",
        }
    office = {d["platform"] for d in devices if d["site"] == "Summit Law"}
    assert office == {"meraki", "meraki-ms", "meraki-mx"}
    # Clients, wired and wireless, are at their site.
    switch = next(m for m in members if m["name"] == "harbor-switch-1")
    wired = client.get("/wired?site=Harbor%20Dental").json()
    assert wired[switch["id"]]["entries"][0]["port"] == "Port 1"
    assert switch["latest"]["learned_count"] == 5
    wireless = client.get("/wireless/clients?site=Harbor%20Dental").json()
    assert wireless["total"] == 12
    ssids = client.get(f"/wireless/ssids?device={network['id']}").json()
    assert len(ssids[network["id"]]["networks"]) == 2
    health = client.get("/wireless/health?site=Harbor%20Dental")
    assert health.status_code == 200, health.text
    ap = network["latest"]["access_points"][0]["id"]
    assert client.get(f"/devices/{network['id']}/access-points/{ap}").json()["radios"]

    # The list shows what is already read, and nothing is added twice.
    again = client.post("/meraki/networks/discover", json=body).json()
    harbor = pick(again, "Harbor Dental")[0]
    assert harbor["mapped"] == {"name": "meraki-Harbor-Dental", "site": "Harbor Dental"}
    twice = {"networks": [{"address": harbor["address"], "site": "Elsewhere"}]}
    assert client.post("/meraki/networks", json=body | twice).status_code == 409
    # A failed request leaves nothing behind.
    assert "Elsewhere" not in {
        s["name"] for s in client.get("/inventory").json()["sites"]
    }
    # Moving a network moves its switches with it on the next poll.
    assert client.post(
        f"/devices/{network['id']}/site", json={"name": "Lakeside North"}
    ).status_code in (200, 204)


def test_a_new_key_reaches_every_network_of_the_old_one(client, monkeypatch):
    import db
    from test_app import login

    login(client)
    lab = meraki_lab.Dashboard()
    monkeypatch.setattr(meraki_networks, "TRANSPORT", lab.transport())
    networks = [
        {"address": address(HARBOR, "L_1001"), "site": "Harbor"},
        {"address": address(LAKESIDE, "L_2001"), "site": "North"},
    ]
    added = client.post(
        "/meraki/networks", json={"password": KEY, "networks": networks}
    ).json()["added"]
    harbor, north = (a["id"] for a in added)

    def keys():
        with db.engine.connect() as c:
            return {
                r.id: json.loads(db.vault().decrypt(r.secret.encode()))[1]
                for r in db.run(
                    c, "SELECT id,secret FROM devices WHERE platform='meraki'"
                )
            }

    bad = client.post(f"/meraki/networks/{harbor}/key", json={"password": "nope"})
    assert bad.json()["status"] == "error"
    blind = client.post(f"/meraki/networks/{north}/key", json={"password": SMALL_KEY})
    assert "does not see this Meraki network" in blind.json()["reason"]
    assert set(keys().values()) == {KEY}
    # A key that reaches one of the two changes that one and says one is left.
    done = client.post(f"/meraki/networks/{harbor}/key", json={"password": SMALL_KEY})
    assert done.json() == {"status": "online", "updated": 1, "left": 1}
    assert keys() == {harbor: SMALL_KEY, north: KEY}
    assert (
        client.post("/meraki/networks/unknown/key", json={"password": KEY}).status_code
        == 404
    )


def test_a_whole_organization_is_not_read_twice(client, monkeypatch):
    import db
    from test_app import login

    login(client)
    lab = meraki_lab.Dashboard()
    monkeypatch.setattr(meraki_networks, "TRANSPORT", lab.transport())
    whole = {
        "name": "harbor-meraki",
        "address": HOST,
        "site": "HQ",
        "platform": "meraki",
        "username": HARBOR,
        "password": KEY,
    }
    assert client.post("/devices", json=whole).status_code == 201
    with db.engine.begin() as c:
        db.run(
            c,
            "UPDATE devices SET latest=:l WHERE name='harbor-meraki'",
            l=json.dumps({"meraki": {"organization_id": HARBOR}}),
        )
    found = client.post("/meraki/networks/discover", json={"password": KEY}).json()
    assert pick(found, "Harbor Dental")[0]["mapped"]["whole"] is True
    refused = client.post(
        "/meraki/networks",
        json={
            "password": KEY,
            "networks": [{"address": address(HARBOR, "L_1001"), "site": "HQ"}],
        },
    )
    assert refused.status_code == 409


def test_only_known_hosts_and_networks_are_accepted(client):
    from test_app import login

    login(client)
    assert (
        client.post(
            "/meraki/networks/discover", json={"host": "example.com", "password": KEY}
        ).status_code
        == 422
    )
    for bad in ("example.com/1/L_1", "api.meraki.ca/1/L_1", "192.0.2.1"):
        response = client.post(
            "/meraki/networks",
            json={"password": KEY, "networks": [{"address": bad, "site": "HQ"}]},
        )
        assert response.status_code == 422, bad


# ------------------------------------------------------- only a firewall at a site

OFFICE = "N_3001"  # One MX, one LAN without VLANs, no switch and no access point.


def sql(text, **values):
    import db

    with db.engine.begin() as c:
        found = db.run(c, text, **values)
        return found.mappings().all() if found.returns_rows else None


def move_to_another_organization():
    # Every organization has its own collector.
    sql("INSERT INTO organizations(id,name,collector) VALUES('other','Other','x')")
    sql("INSERT INTO sites(tenant,name) SELECT 'other',name FROM sites")
    sql("UPDATE devices SET tenant='other',collector='x'")


def poll_now(client, times=1):
    import poll

    sql("UPDATE devices SET due=0,lease=NULL WHERE platform='meraki'")
    for _ in range(times):
        assert asyncio.run(poll.once())


@pytest.fixture
def lab(client, monkeypatch):
    import poll
    from test_app import login

    login(client)
    lab = meraki_lab.Dashboard()
    lab.no_lan_ip = True
    monkeypatch.setattr(meraki_networks, "TRANSPORT", lab.transport())
    monkeypatch.setitem(
        poll.DRIVERS, "meraki", lambda: meraki.Dashboard(lab.transport())
    )
    return lab


def add(client, network=OFFICE, organization=SUMMIT, site="Summit Law", **more):
    body = {"password": KEY} | more
    body["networks"] = [{"address": address(organization, network), "site": site}]
    response = client.post("/meraki/networks", json=body)
    assert response.status_code == 201, response.text
    return response.json()["added"][0]["id"]


def wall(client):
    (one,) = client.get("/firewalls").json()["firewalls"]
    return one


def test_a_site_with_only_a_firewall(client, lab):
    network = add(client)
    poll_now(client)
    devices = client.get("/inventory").json()["devices"]
    (mx,) = [d for d in devices if d["platform"] == "meraki-mx"]
    parent = next(d for d in devices if d["id"] == network)
    assert (mx["parent"], mx["site"]) == (network, "Summit Law")
    assert parent["latest"]["status"] == "online", parent["latest"].get("reason")
    # Nothing raw of the security events is kept with a device.
    assert "_security" not in json.dumps(devices)
    assert "token=private" not in json.dumps(devices)
    # The clients of the firewall are listed without a switch.
    clients = client.get("/wired?site=Summit%20Law").json()[mx["id"]]["entries"]
    assert clients and all(c["mac"] for c in clients)
    # VPN tunnels, as of any firewall.
    tunnels = {t["name"]: t for t in client.get("/vpn/tunnels").json()["tunnels"]}
    assert tunnels["Billing provider"]["status"] == "down"
    assert tunnels["Billing provider"]["peer"] == "198.51.100.200"
    assert tunnels["Billing provider"]["device"] == mx["id"]
    assert mx["latest"]["health"]["tunnels_down"] == 1
    # Firewall logs have the MX, with the events of the dashboard, and no Relay.
    one = wall(client)
    assert (one["device"], one["vendor"], one["cloud"]) == (mx["id"], "meraki", 1)
    assert one["cloud_read"] and one["last_seen"] is None and one["events"] == 3
    rows = client.get("/firewalls/events/security?hours=24").json()["rows"]
    named = {r["name"]: r for r in rows}
    assert len(named) == 2, rows  # A clean file is not an event.
    attack = named["SERVER-WEBAPP JBoss JMX console access attempt"]
    assert (attack["src"], attack["dst"], attack["action"]) == (
        "198.51.100.77",
        "172.16.5.50",
        "block",
    )
    assert "token=private" not in json.dumps(rows)
    assert (
        client.post(f"/firewalls/{one['id']}/remove", json={}).status_code == 409
    )  # It would only come back.


def test_security_events_are_counted_once(client, lab):
    import time

    at = time.time() - 7200
    lab.now = lambda: at
    add(client)
    poll_now(client)
    held = sql("SELECT id,hits,stamp FROM firewall_events ORDER BY id")
    assert sum(r["hits"] for r in held) == 3
    asked = len([p for p in paths(lab) if p.endswith("/security/events")])
    # Between two reads of the events nothing is asked.
    poll_now(client)
    assert len([p for p in paths(lab) if p.endswith("/security/events")]) == asked
    # A restart reads the same events again, and they are the same events.
    meraki_networks.forget()
    poll_now(client)
    assert len([p for p in paths(lab) if p.endswith("/security/events")]) > asked
    assert sql("SELECT id,hits,stamp FROM firewall_events ORDER BY id") == held
    assert wall(client)["events"] == 3


def test_an_mx_without_the_license_is_no_failure(client, lab):
    lab.unlicensed.add(OFFICE)
    network = add(client)
    poll_now(client)
    devices = client.get("/inventory").json()["devices"]
    (mx,) = [d for d in devices if d["platform"] == "meraki-mx"]
    assert next(d for d in devices if d["id"] == network)["latest"]["status"] == (
        "online"
    )
    assert mx["latest"]["meraki_member"]["security_read"] == "unavailable"
    assert wall(client)["events"] == 0


def test_the_next_site_needs_no_key(client, lab):
    assert client.get("/meraki/keys").json() == {"keys": []}
    network = add(client)
    poll_now(client)
    (held,) = client.get("/meraki/keys").json()["keys"]
    assert held["customers"] == ["Summit Law"] and held["networks"] == 1
    assert KEY not in json.dumps(held)
    found = client.post(
        "/meraki/networks/discover", json={"host": held["host"], "saved": held["id"]}
    ).json()
    assert found["status"] == "online"
    assert pick(found, "Summit Law - appliance")[0]["mapped"]
    second = add(client, "L_1001", HARBOR, "Harbor", password="", saved=network)
    assert client.get("/meraki/keys").json()["keys"][0]["networks"] == 2
    assert second != network
    # Not without a key, and not with somebody else's.
    for bad, code in (({}, 422), ({"saved": "unknown"}, 404)):
        body = {"networks": [{"address": address(SUMMIT, "N_3002"), "site": "HQ"}]}
        assert client.post("/meraki/networks", json=bad | body).status_code == code
    move_to_another_organization()
    assert (
        client.post("/meraki/networks/discover", json={"saved": network}).status_code
        == 404
    )


def test_networks_without_devices_are_only_counted():
    lab = meraki_lab.Dashboard()
    lab.networks["N_9"] = (SUMMIT, "Not built yet", "10.9.9", 0, 0, False)
    found = asyncio.run(meraki_networks.discover(HOST, KEY, lab.transport()))
    assert found["empty"] == 1
    assert "Not built yet" not in {n["name"] for n in found["networks"]}


def test_a_removed_network_takes_its_firewall_along(client, lab):
    import db
    import firewall_logs

    add(client)
    poll_now(client)
    device = wall(client)["device"]
    with db.engine.begin() as c:
        firewall_logs.forget_device(c, device)
    assert client.get("/firewalls").json()["firewalls"] == []
    assert not sql("SELECT id FROM firewall_events")


# ---------------------------------------------------------------- syslog and SNMP


@pytest.fixture
def relay(client, lab, monkeypatch):
    """A Stratum Relay at the site that is ready to receive."""
    import port_config
    import receiver_ports

    network = add(client)
    there = {
        "name": "Summit relay",
        "address": "172.16.5.20",
        "syslog": {"port": 514, "ready": True, "text": "Ready"},
    }
    monkeypatch.setattr(receiver_ports, "receivers", lambda *a, **k: [there])
    monkeypatch.setattr(port_config, "enabled", lambda c: True)
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24,172.16.5.0/24")
    sql("UPDATE organizations SET networks='172.16.5.0/24' WHERE id='default'")
    sql("UPDATE sites SET networks='172.16.5.0/24' WHERE name='Summit Law'")
    poll_now(client)
    return f"/meraki/networks/{network}/reporting", there


def snmp_device():
    import db

    (row,) = sql("SELECT * FROM devices WHERE platform='firewall'")
    return row, json.loads(db.vault().decrypt(row["secret"].encode()))


def nowhere(secret):
    """Not in the audit log, and not in any device as plain text."""
    rows = [*sql("SELECT * FROM audit"), *sql("SELECT * FROM devices")]
    return secret not in json.dumps([dict(r) for r in rows])


def test_syslog_and_snmp_are_reviewed_set_and_read_back(client, lab, relay):
    at, _ = relay
    other = {"host": "10.0.0.9", "port": 1514, "roles": ["applianceUrlLog"]}
    lab.syslog[OFFICE] = [other]
    before = client.get(at).json()
    assert before["ready"] is True and before["mx_address"] == "172.16.5.1"
    review = client.post(at, json={}).json()
    assert review["status"] == "review", review
    plan = review["plan"]
    syslog = plan["syslog"]
    assert syslog["server"] == "172.16.5.20:514"
    assert syslog["keeps"] == ["10.0.0.9:1514"]
    assert "applianceIpfilter" in syslog["roles"]
    assert "switchEventLog" not in syslog["roles"]  # It has no switch.
    assert not any("wireless" in r or "Marshal" in r for r in syslog["roles"])
    assert plan["snmp"]["way"] == "add" and plan["writes"] is True
    # Nothing was sent, and a read-only key cannot send it.
    approve = {"approve": plan["digest"]}
    refused = client.post(at, json=approve).json()
    assert refused["needs_key"] is True
    assert lab.syslog[OFFICE] == [other] and not lab.snmp
    done = client.post(at, json=approve | {"password": WRITE_KEY})
    assert done.json()["status"] == "done", done.text
    assert lab.syslog[OFFICE][0] == other
    assert lab.syslog[OFFICE][1]["host"] == "172.16.5.20"
    sent = lab.snmp[OFFICE]
    assert sent["access"] == "users"
    assert sent["privacy"] == {"protocol": "AES-128"}
    # The Relay polls the MX with the user that was made for it.
    row, login = snmp_device()
    assert (row["address"], row["site"]) == ("172.16.5.1", "Summit Law")
    assert row["id"] == done.json()["device"]
    passphrase = sent["users"][0]["passphrase"]
    assert login == ["stratum;auth=sha", passphrase]
    # Neither secret is anywhere a person or a log could see it.
    assert nowhere(WRITE_KEY) and nowhere(passphrase)
    assert passphrase not in done.text
    again = client.post(at, json={}).json()
    assert again["status"] == "done" and again["plan"]["snmp"]["way"] == "done"
    # The MX and the entry for its SNMP live side by side after the next poll.
    poll_now(client)
    names = {d["platform"]: d["name"] for d in client.get("/inventory").json()["devices"]}  # fmt: skip
    assert names["firewall"].endswith("-snmp") and "meraki-mx" in names


@pytest.mark.parametrize("auth", [None, "SHA-256"])
def test_snmp_that_is_on_is_used_and_not_changed(client, lab, relay, auth):
    at, _ = relay
    held = {
        "access": "users",
        "users": [{"username": "noc", "passphrase": "already-there-1"}],
        "privacy": {"protocol": "AES-128"},
    }
    if auth:
        held["authentication"] = {"protocol": auth}
    lab.snmp[OFFICE] = held
    lab.syslog[OFFICE] = []
    plan = client.post(at, json={}).json()["plan"]
    assert (plan["snmp"]["way"], plan["snmp"]["user"]) == ("use", "noc")
    assert "already-there-1" not in json.dumps(plan)
    body = {"approve": plan["digest"], "password": WRITE_KEY}
    assert client.post(at, json=body).json()["status"] == "done"
    assert lab.snmp[OFFICE] is held
    kind = "sha256" if auth else "sha"
    assert snmp_device()[1] == [f"noc;auth={kind}", "already-there-1"]


def test_a_password_meraki_does_not_show_is_asked_for(client, lab, relay):
    at, _ = relay
    lab.snmp[OFFICE] = {"access": "community"}
    lab.syslog[OFFICE] = [
        {
            "host": "172.16.5.20",
            "port": 514,
            "roles": client.post(at, json={}).json()["plan"]["syslog"]["roles"],
        }
    ]
    plan = client.post(at, json={}).json()["plan"]
    assert plan["snmp"]["way"] == "ask" and plan["writes"] is False
    body = {"approve": plan["digest"]}
    assert "Enter the SNMP password" in client.post(at, json=body).json()["reason"]
    # With it no key of a full administrator is needed: nothing is written.
    body["passphrase"] = "read-me"
    assert client.post(at, json=body).json()["status"] == "done"
    assert snmp_device()[1] == ["v2c", "read-me"]


def test_weak_snmp_is_refused_with_what_to_change(client, lab, relay):
    at, _ = relay
    lab.snmp[OFFICE] = {
        "access": "users",
        "users": [{"username": "noc", "passphrase": "x" * 8}],
        "privacy": {"protocol": "DES"},
    }
    snmp = client.post(at, json={}).json()["plan"]["snmp"]
    assert snmp["way"] == "no" and "AES-128" in snmp["why"]


def test_snmp_is_not_turned_on_where_it_cannot_be_read(client, lab, relay, monkeypatch):
    at, _ = relay
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    plan = client.post(at, json={}).json()["plan"]
    assert plan["snmp"]["way"] == "no" and "MANAGEMENT_CIDRS" in plan["snmp"]["why"]
    send = {"approve": plan["digest"], "password": WRITE_KEY}
    assert client.post(at, json=send).json()["status"] == "done"
    assert lab.syslog[OFFICE] and not lab.snmp


def test_nothing_is_sent_when_something_changed(client, lab, relay):
    at, _ = relay
    plan = client.post(at, json={}).json()["plan"]
    lab.syslog[OFFICE] = [{"host": "10.0.0.9", "port": 514, "roles": []}]
    late = {"approve": plan["digest"], "password": WRITE_KEY}
    assert "changed since" in client.post(at, json=late).json()["reason"]
    assert len(lab.syslog[OFFICE]) == 1 and not lab.snmp


def test_the_old_settings_come_back_when_meraki_saves_something_else(
    client, lab, relay
):
    at, _ = relay
    old = [{"host": "10.0.0.9", "port": 514, "roles": ["applianceUrlLog"]}]
    lab.syslog[OFFICE] = list(old)
    plan = client.post(at, json={}).json()["plan"]
    lab.spoil = True
    send = {"approve": plan["digest"], "password": WRITE_KEY}
    out = client.post(at, json=send).json()
    assert out["status"] == "error" and "put back" in out["reason"]
    assert lab.syslog[OFFICE] == old and not lab.snmp
    # Now only SNMP goes wrong: it is off again, and no entry polls it.
    lab.syslog[OFFICE] = []
    plan = client.post(at, json={}).json()["plan"]
    lab.syslog[OFFICE] = [
        {"host": "172.16.5.20", "port": 514, "roles": plan["syslog"]["roles"]}
    ]
    send["approve"] = client.post(at, json={}).json()["plan"]["digest"]
    lab.spoil = True
    assert "put back" in client.post(at, json=send).json()["reason"]
    assert lab.snmp[OFFICE] == {"access": "none"}
    assert not sql("SELECT id FROM devices WHERE platform='firewall'")


def test_without_device_changes_the_steps_are_given_and_checked(
    client, lab, relay, monkeypatch
):
    import approvals
    import port_config

    at, _ = relay
    monkeypatch.setattr(approvals, "required", lambda c, t: True)
    assert "second administrator" in client.get(at).json()["by_hand"]
    monkeypatch.setattr(port_config, "enabled", lambda c: False)
    out = client.post(at, json={}).json()
    assert out["status"] == "by_hand" and "turned off" in out["reason"]
    roles = out["plan"]["syslog"]["roles"]
    # Approving does not get around it.
    send = {"approve": out["plan"]["digest"], "password": WRITE_KEY}
    assert client.post(at, json=send).json()["status"] == "by_hand"
    assert not lab.syslog and not lab.snmp
    # The administrator did it in the dashboard. Reading the MX is no device change.
    lab.syslog[OFFICE] = [{"host": "172.16.5.20", "port": 514, "roles": roles}]
    lab.snmp[OFFICE] = {
        "access": "users",
        "users": [{"username": "stratum", "passphrase": "chosen-by-hand"}],
    }
    out = client.post(at, json={}).json()
    assert out["status"] == "review" and out["plan"]["writes"] is False
    done = client.post(at, json={"approve": out["plan"]["digest"]}).json()
    assert done["status"] == "done" and done["device"]


def test_it_says_what_is_missing_first(client, lab, relay, monkeypatch):
    import receiver_ports
    from test_app import login

    at, there = relay
    before = len(lab.requests)

    def why():
        assert client.post(at, json={}).status_code == 409
        return client.get(at).json()

    there["syslog"] = {"port": 514, "ready": False, "text": "Not listening yet."}
    assert why()["why"] == "Not listening yet."
    monkeypatch.setattr(receiver_ports, "receivers", lambda *a, **k: [])
    assert why()["needs"] == "relay"
    assert len(lab.requests) == before
    move_to_another_organization()
    assert client.get(at).status_code == 404
    client.post("/logout")
    login(client, "viewer")
    assert client.get(at).status_code == 403
    assert client.get("/meraki/keys").status_code == 403


def test_a_network_with_only_switches_gets_syslog(client, lab, relay):
    network = add(client, "N_3002")
    poll_now(client, 2)
    at = f"/meraki/networks/{network}/reporting"
    plan = client.post(at, json={}).json()["plan"]
    assert plan["snmp"] is None and plan["syslog"]["done"] is False


def test_an_mx_that_answers_only_what_it_knows(monkeypatch):
    """It stays silent about anything outside the system group and IF-MIB."""
    import drivers
    from test_firewall_vendors import Session, interfaces, system

    data = interfaces(
        system("1.3.6.1.4.1.29671.2.113", "Meraki MX67 Cloud Managed Router"),
        [("wan1", True), ("port3", False)],
    )

    class Quiet(Session):
        def known(self, oid):
            if not oid.startswith(("1.3.6.1.2.1.1.", "1.3.6.1.2.1.2.", "1.3.6.1.2.1.31.")):  # fmt: skip
                raise drivers.QueryError("The device stopped answering SNMP")

        async def get(self, oids):
            oids = list(oids)
            for oid in oids:
                self.known(oid)
            return await super().get(oids)

        async def walk(self, root, *a, **k):
            self.known(root + ".")
            return await super().walk(root, *a, **k)

    real = asyncio.sleep
    monkeypatch.setattr(drivers.asyncio, "sleep", lambda s: real(0))
    found = asyncio.run(drivers.SnmpFirewall().read(Quiet(data)))
    assert found["status"] == "online", found.get("reason")
    assert {p["port"]: p["state"] for p in found["ports"]} == {
        "wan1": "connected",
        "port3": "notconnect",
    }


def test_a_relay_only_gets_firewalls_that_send_to_it(client, lab, relay):
    import db
    import firewall_logs

    one = wall(client)
    assert (one["cloud"], one["address"]) == (0, "172.16.5.1")
    with db.engine.connect() as c:
        tenant = sql("SELECT tenant FROM firewalls")[0]["tenant"]
        assert firewall_logs.addresses(c, tenant, "Summit Law") == ["172.16.5.1/32"]
    sql("UPDATE sites SET networks='10.99.0.0/24' WHERE name='Summit Law'")
    poll_now(client)
    with db.engine.connect() as c:
        assert firewall_logs.addresses(c, tenant, "Summit Law") == []


# ------------------------------------------------------- the rules' logging, the logins


RULE = {
    "comment": "Guests only web",
    "policy": "allow",
    "protocol": "tcp",
    "srcPort": "Any",
    "srcCidr": "10.0.9.0/24",
    "destPort": "80,443",
    "destCidr": "Any",
    "syslogEnabled": False,
}


def full(client, network):
    """The key of a full administrator takes the place of the first one."""
    body = {"password": WRITE_KEY}
    assert client.post(f"/meraki/networks/{network}/key", json=body).json()["updated"]


def saved(network):
    import db

    (row,) = sql("SELECT secret FROM devices WHERE id=:i", i=network)
    return json.loads(db.vault().decrypt(row["secret"].encode()))[1]


def test_one_full_key_sets_up_everything(client, lab, relay):
    at, _ = relay
    full(client, at.split("/")[3])
    lab.rules[OFFICE] = [dict(RULE), RULE | {"comment": "IT", "syslogEnabled": True}]
    lab.logs_default = False
    plan = client.post(at, json={}).json()["plan"]
    assert plan["rules"] == {"way": "add", "count": 2, "total": 3}
    done = client.post(at, json={"approve": plan["digest"]}).json()
    assert done["status"] == "done" and done["plan"]["rules"]["way"] == "done"
    # Only the logging changed, in the same order.
    assert lab.rules[OFFICE] == [
        RULE | {"syslogEnabled": True},
        RULE | {"comment": "IT", "syslogEnabled": True},
    ]
    assert lab.logs[OFFICE] is True
    assert lab.syslog[OFFICE] and lab.snmp[OFFICE]["access"] == "users"


def test_the_rules_can_be_left_as_they_are(client, lab, relay):
    at, _ = relay
    full(client, at.split("/")[3])
    lab.rules[OFFICE] = [dict(RULE)]
    plan = client.post(at, json={}).json()["plan"]
    send = {"approve": plan["digest"], "rules": False}
    assert client.post(at, json=send).json()["status"] == "done"
    assert lab.rules[OFFICE] == [RULE] and lab.syslog[OFFICE]
    # A rule that changed after the review stops everything.
    plan = client.post(at, json={}).json()["plan"]
    lab.rules[OFFICE] = [RULE | {"policy": "deny"}]
    out = client.post(at, json={"approve": plan["digest"]}).json()
    assert "changed since" in out["reason"]


def test_a_problem_with_the_rules_does_not_stop_the_rest(client, lab, relay):
    at, _ = relay
    full(client, at.split("/")[3])
    lab.templates.add(OFFICE)
    plan = client.post(at, json={}).json()["plan"]
    assert plan["rules"]["way"] == "no" and "template" in plan["rules"]["why"]
    done = client.post(at, json={"approve": plan["digest"]}).json()
    assert done["status"] == "done" and done["device"]
    # Saved differently: the old rules come back, and it says so.
    lab.templates.clear()
    lab.rules[OFFICE] = [dict(RULE)]
    plan = client.post(at, json={}).json()["plan"]
    lab.spoil = True
    done = client.post(at, json={"approve": plan["digest"]}).json()
    assert done["plan"]["rules"]["way"] == "failed"
    assert "put back" in done["plan"]["rules"]["why"]
    assert lab.rules[OFFICE] == [RULE]


def test_stratum_makes_its_own_key(client, lab, relay):
    import db

    network = relay[0].split("/")[3]
    second = add(client, "N_3002")
    at = f"/meraki/networks/{network}/access"
    full(client, network)
    # Stratum Flare has a copy for its rules.
    mx_ = sql("SELECT id FROM devices WHERE platform='meraki-mx'")[0]["id"]
    copy = db.vault().encrypt(WRITE_KEY.encode()).decode()
    sql(
        """INSERT INTO flare_meraki(device,tenant,created,actor,secret,sum,items,written,
        tried) SELECT id,tenant,1,'a',:k,'',0,0,0 FROM devices WHERE id=:i""",
        k=copy,
        i=mx_,
    )
    key = client.get(at).json()["key"]
    assert (key["stratum"], key["ends"], key["networks"]) == (False, "ator", 2)
    out = client.post(at, json={"what": "key"})
    assert out.json() == {"status": "done"}, out.text
    made = saved(network)
    assert made.startswith("lab-made-") and saved(second) == made
    flare_copy = sql("SELECT secret FROM flare_meraki")[0]["secret"]
    assert db.vault().decrypt(flare_copy.encode()).decode() == made
    # The pasted key may be in use elsewhere: it stays, and the page says so.
    assert lab.keys[WRITE_KEY] == [WRITE_KEY, made]
    text = client.get(at).text
    assert "still works at Meraki" in text and made not in text
    key = client.get(f"/meraki/networks/{second}/access").json()["key"]
    assert key["stratum"] is True and key["by"] and key["moving"] is None
    # Meraki allows two keys, so the next one needs room.
    out = client.post(at, json={"what": "key"}).json()
    assert out["status"] == "error" and "already has two" in out["reason"]
    assert saved(network) == made
    lab.keys[WRITE_KEY].remove(WRITE_KEY)
    assert client.post(at, json={"what": "key"}).json()["status"] == "done"
    # Its own old key is revoked without being asked.
    assert lab.keys[WRITE_KEY] == [saved(network)] != [made]
    assert client.get(at).json()["key"]["note"] is None
    assert nowhere(made) and nowhere(saved(network))
    # The polls go on with it.
    poll_now(client, 2)
    assert sql("SELECT latest FROM devices WHERE id=:i", i=second)[0]["latest"].count('"online"')  # fmt: skip


def test_the_old_key_stays_until_the_new_one_works_everywhere(client, lab, relay):
    import meraki_access

    network = relay[0].split("/")[3]
    at = f"/meraki/networks/{network}/access"
    full(client, network)
    lab.waiting = {SUMMIT}
    out = client.post(at, json={"what": "key", "revoke": True}).json()
    assert out == {"status": "moving"}
    assert saved(network) == WRITE_KEY and len(lab.keys[WRITE_KEY]) == 2
    assert client.get(at).json()["key"]["moving"]
    # Asking again makes no third key.
    assert client.post(at, json={"what": "key"}).json() == {"status": "moving"}
    late = meraki_access.now() + 120
    assert meraki_access.run_due(late) == 0 and saved(network) == WRITE_KEY
    lab.waiting = set()
    assert meraki_access.run_due(late + 120) == 1
    assert lab.keys[WRITE_KEY] == [saved(network)]
    assert meraki_access.run_due(late + 240) == 0


def test_a_key_that_somebody_entered_meanwhile_counts(client, lab, relay):
    import meraki_access

    network = relay[0].split("/")[3]
    full(client, network)
    lab.waiting = {SUMMIT}
    client.post(f"/meraki/networks/{network}/access", json={"what": "key"})
    body = {"password": KEY}
    client.post(f"/meraki/networks/{network}/key", json=body)
    lab.waiting = set()
    assert meraki_access.run_due(meraki_access.now() + 120) == 0
    assert saved(network) == KEY


def test_a_new_key_that_never_works_is_given_up(client, lab, relay):
    import meraki_access

    network = relay[0].split("/")[3]
    at = f"/meraki/networks/{network}/access"
    full(client, network)
    lab.waiting = {SUMMIT}
    client.post(at, json={"what": "key"})
    sql("UPDATE managed_logins SET changed=changed-90000")
    assert meraki_access.run_due(meraki_access.now() + 120) == 0
    key = client.get(at).json()["key"]
    assert key["moving"] is None and "within a day" in key["note"]
    assert key["stratum"] is False and saved(network) == WRITE_KEY


def test_a_key_used_elsewhere_in_stratum_is_not_revoked(client, lab, relay):
    network = relay[0].split("/")[3]
    second = add(client, "N_3002")
    full(client, network)
    # Another Stratum organization reads its network with the same key.
    move_to_another_organization_device(second)
    out = client.post(
        f"/meraki/networks/{network}/access", json={"what": "key", "revoke": True}
    )
    assert out.json()["status"] == "done"
    assert WRITE_KEY in lab.keys[WRITE_KEY] and saved(second) == WRITE_KEY
    assert "used elsewhere" in client.get(f"/meraki/networks/{network}/access").text


def move_to_another_organization_device(uid):
    sql(
        "INSERT INTO organizations(id,name,collector) VALUES('elsewhere','Elsewhere','y')"
    )
    sql("INSERT INTO sites(tenant,name) VALUES('elsewhere','Summit Law')")
    sql("UPDATE devices SET tenant='elsewhere',collector='y' WHERE id=:i", i=uid)


def test_a_new_snmp_password(client, lab, relay):
    report, _ = relay
    network = report.split("/")[3]
    at = f"/meraki/networks/{network}/access"
    full(client, network)
    assert client.get(at).json()["snmp"] is None
    assert client.post(at, json={"what": "snmp"}).status_code == 409
    plan = client.post(report, json={}).json()["plan"]
    client.post(report, json={"approve": plan["digest"]})
    first = snmp_device()[1]
    assert client.get(at).json()["snmp"]["by"]
    lab.snmp[OFFICE]["users"].append({"username": "noc", "passphrase": "theirs-12"})
    assert client.post(at, json={"what": "snmp"}).json() == {"status": "done"}
    users = {u["username"]: u["passphrase"] for u in lab.snmp[OFFICE]["users"]}
    login = snmp_device()[1]
    assert login == ["stratum;auth=sha", users["stratum"]] != first
    assert users["noc"] == "theirs-12"
    assert lab.snmp[OFFICE]["privacy"] == {"protocol": "AES-128"}
    assert nowhere(users["stratum"])
    # Another user whose password is not shown would lose it.
    lab.snmp[OFFICE]["users"][1].pop("passphrase")
    out = client.post(at, json={"what": "snmp"}).json()
    assert "other SNMP users" in out["reason"] and snmp_device()[1] == login


def test_an_snmp_password_that_was_not_saved_is_put_back(client, lab, relay):
    report, _ = relay
    network = report.split("/")[3]
    full(client, network)
    plan = client.post(report, json={}).json()["plan"]
    client.post(report, json={"approve": plan["digest"]})
    before, held = snmp_device()[1], dict(lab.snmp[OFFICE])
    lab.spoil = True
    out = client.post(f"/meraki/networks/{network}/access", json={"what": "snmp"})
    assert "put back" in out.json()["reason"]
    assert lab.snmp[OFFICE] == held and snmp_device()[1] == before
    # A key that may only read cannot do it.
    client.post(f"/meraki/networks/{network}/key", json={"password": KEY})
    out = client.post(f"/meraki/networks/{network}/access", json={"what": "snmp"})
    assert "may only read" in out.json()["reason"] and snmp_device()[1] == before


def test_who_may_change_the_logins(client, lab, relay, monkeypatch):
    import approvals
    import port_config
    from test_app import login

    at = f"/meraki/networks/{relay[0].split('/')[3]}/access"
    full(client, relay[0].split("/")[3])
    monkeypatch.setattr(approvals, "required", lambda c, t: True)
    assert "second administrator" in client.get(at).json()["why"]
    assert client.post(at, json={"what": "key"}).status_code == 409
    monkeypatch.setattr(port_config, "enabled", lambda c: False)
    assert client.post(at, json={"what": "key"}).status_code == 409
    assert lab.keys[WRITE_KEY] == [WRITE_KEY]
    client.post("/logout")
    login(client, "viewer")
    assert client.get(at).status_code == 403
    assert client.post(at, json={"what": "key"}).status_code == 403
