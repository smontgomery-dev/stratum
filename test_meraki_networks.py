"""Meraki networks matched to Stratum sites, against a simulated dashboard."""

import asyncio
import json

import httpx
import pytest

import meraki
import meraki_lab
import meraki_networks
from meraki_lab import HARBOR, KEY, LAKESIDE, SMALL_KEY, SUMMIT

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
