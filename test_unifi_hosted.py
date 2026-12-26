"""Hosted UniFi controllers: sign-in, site list, site mapping and the first polls.

Everything runs against unifi_lab's simulated cloud and controllers through
httpx.MockTransport. No DNS and no controller is contacted.
"""

import asyncio
import json
import re

import httpx
import pytest

import drivers
import unifi_hosted
import unifi_lab

CLOUD_KEY = "lab-cloud-key"
HARBOR = "900A6F00301100000000074A6BA90000000007A3387E0000000063EC9853:123456789"
LAKE = "70A741BBBB0000000000000000000000000000000000000000000000AAAA:987654"


def cloud(**options):
    return unifi_lab.Cloud(
        {
            HARBOR: ("Harbor UDM", unifi_lab.Console()),
            LAKE: ("Lake UCG", unifi_lab.Console("10.1.84")),
        },
        **options,
    )


def run(coroutine):
    return asyncio.run(coroutine)


@pytest.fixture(autouse=True)
def no_kept_sessions():
    unifi_hosted.SESSIONS.clear()
    yield
    unifi_hosted.SESSIONS.clear()


# ------------------------------------------------------------------ addresses


def test_address_forms():
    direct = drivers.UniFiHosted("unifi.example.com:8443/k3x9m2pq")
    assert (direct.host, direct.port, direct.site, direct.cloud) == (
        "unifi.example.com",
        8443,
        "k3x9m2pq",
        False,
    )
    assert direct.network == "https://unifi.example.com:8443/proxy/network"
    via = drivers.UniFiHosted(f"api.ui.com/{HARBOR}/default")
    assert via.cloud and via.console == HARBOR
    assert via.network == f"https://api.ui.com/v1/connector/consoles/{HARBOR}/network"
    # The console id never appears in what people are shown.
    assert HARBOR not in via.label
    assert str(via) == f"api.ui.com/{HARBOR}/default"
    for bad in ("192.0.2.1", "api.ui.com/default", "host/a/b/c", "UPPER.example/x", ""):
        assert not drivers.UniFiHosted.applies(bad) or pytest.raises(
            drivers.UniFiProblem, drivers.UniFiHosted, bad
        )
    with pytest.raises(drivers.UniFiProblem):
        drivers.UniFiHosted("api.ui.com/default")
    assert drivers.UniFiHosted.account("@key") == ("@key", None)
    assert drivers.UniFiHosted.account("admin;pin=" + "ab" * 32) == ("admin", "ab" * 32)


@pytest.mark.parametrize(
    "typed,expected",
    [
        ("unifi.example.com", ("unifi.example.com", None)),
        ("UniFi.Example.com:8443", ("unifi.example.com", 8443)),
        (
            "https://unifi.example.com:8443/manage/site/abc/dashboard",
            ("unifi.example.com", 8443),
        ),
    ],
)
def test_pasted_addresses_are_understood(typed, expected):
    assert unifi_hosted.where(typed) == expected


@pytest.mark.parametrize(
    "typed",
    ["", "http://unifi.example.com", "localhost", "unifi.ui.com", "a b.example.com"],
)
def test_unusable_addresses_say_why(typed):
    with pytest.raises(drivers.UniFiProblem):
        unifi_hosted.where(typed)


def test_names_that_lead_inside_are_refused(monkeypatch):
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    monkeypatch.delenv("HTTPS_PROXY", raising=False)
    monkeypatch.delenv("https_proxy", raising=False)

    async def resolve(address):
        loop = asyncio.get_running_loop()

        async def fake(host, port, **_):
            return [(2, 1, 6, "", (address, port))]

        monkeypatch.setattr(loop, "getaddrinfo", fake)
        await drivers.hosted_reachable(drivers.UniFiHosted("unifi.example.com/default"))

    run(resolve("8.8.8.8"))  # public
    run(resolve("192.0.2.9"))  # listed in MANAGEMENT_CIDRS
    for inside in ("127.0.0.1", "10.0.0.5", "169.254.169.254", "192.168.1.1"):
        with pytest.raises(drivers.UniFiProblem, match="private address"):
            run(resolve(inside))


# ------------------------------------------------------------------ sign-in and sites


def test_cloud_key_lists_every_console_and_site():
    sim = cloud()
    found = run(
        unifi_hosted.discover("cloud", secret=CLOUD_KEY, transport=sim.transport())
    )
    assert found["status"] == "online" and found["controller"]["consoles"] == 2
    assert [
        (s["console"], s["name"], s["devices"], s["offline"], s["clients"])
        for s in found["sites"]
    ] == [
        ("Harbor UDM", "Default", 4, 1, 3),
        ("Lake UCG", "Default", 4, 1, 3),
    ]
    assert found["sites"][0]["address"] == f"api.ui.com/{HARBOR}/default"
    # The key goes to api.ui.com only.
    assert {r.url.host for r in sim.requests} == {"api.ui.com"}


def test_cloud_reports_a_console_it_cannot_reach():
    sim = cloud(unreachable=[LAKE])
    found = run(
        unifi_hosted.discover("cloud", secret=CLOUD_KEY, transport=sim.transport())
    )
    assert [s["console"] for s in found["sites"]] == ["Harbor UDM"]
    assert "Lake UCG" in found["controller"]["notes"][0]


def test_cloud_rejected_key():
    found = run(
        unifi_hosted.discover("cloud", secret="wrong", transport=cloud().transport())
    )
    assert found["status"] == "error" and "unifi.ui.com" in found["reason"]


def test_api_key_at_an_address():
    console = unifi_lab.Console(
        sites=[
            {"id": unifi_lab.SITE, "internalReference": "default", "name": "Default"},
            {
                "id": unifi_lab.LAKE,
                "internalReference": "lake9x2k",
                "name": "Lake house",
            },
        ]
    )
    found = run(
        unifi_hosted.discover(
            "key",
            "https://unifi.example.net/",
            secret=unifi_lab.KEY,
            transport=console.transport(),
        )
    )
    assert found["status"] == "online" and found["controller"]["version"] == "11.1.61"
    assert [(s["ref"], s["name"], s["devices"]) for s in found["sites"]] == [
        ("default", "Default", 4),
        ("lake9x2k", "Lake house", 0),
    ]
    assert found["sites"][1]["address"] == "unifi.example.net/lake9x2k"
    bad = run(
        unifi_hosted.discover(
            "key", "unifi.example.net", secret="no", transport=console.transport()
        )
    )
    assert bad["status"] == "error" and "API key" in bad["reason"]


@pytest.mark.parametrize("unifi_os", [False, True])
def test_user_name_lists_sites_with_counts(unifi_os):
    controller = unifi_lab.Controller(unifi_os=unifi_os)
    found = run(
        unifi_hosted.discover(
            "login",
            "unifi.example.com:8443",
            "stratum",
            "lab-password",
            transport=controller.transport(),
        )
    )
    assert found["status"] == "online"
    assert found["controller"]["kind"] == (
        "UniFi OS" if unifi_os else "UniFi Network Application"
    )
    assert found["controller"]["version"] == "9.0.114"
    assert [
        (s["name"], s["devices"], s["offline"], s["clients"]) for s in found["sites"]
    ] == [
        ("Harbor Dental", 6, 1, 22),
        ("Lakeside Veterinary", 4, 0, 12),
        ("Oak Street Law", 8, 1, 31),
        ("Pine Ridge Storage", 0, 0, 0),
    ]
    # One sign-in, and only that one POST.
    assert [r.url.path for r in controller.requests if r.method == "POST"] == [
        "/api/auth/login" if unifi_os else "/api/login"
    ]


@pytest.mark.parametrize("unifi_os", [False, True])
def test_sign_in_failures_say_what_to_do(unifi_os):
    def attempt(controller, password="lab-password"):
        return run(
            unifi_hosted.discover(
                "login",
                "unifi.example.com:8443",
                "stratum",
                password,
                transport=controller.transport(),
            )
        )

    wrong = attempt(unifi_lab.Controller(unifi_os=unifi_os), "guess")
    assert (
        wrong["status"] == "error"
        and "rejected that user name or password" in wrong["reason"]
    )
    second = attempt(unifi_lab.Controller(unifi_os=unifi_os, mfa=True))
    assert "multi-factor" in second["reason"]
    assert "guess" not in json.dumps(wrong)


def test_a_view_only_account_still_lists_sites():
    controller = unifi_lab.Controller(read_only_role=True)
    found = run(
        unifi_hosted.discover(
            "login",
            "unifi.example.com:8443",
            "stratum",
            "lab-password",
            transport=controller.transport(),
        )
    )
    assert found["status"] == "online" and found["sites"][0]["devices"] is None


def test_the_port_is_found_when_it_is_left_out():
    controller = unifi_lab.Controller()

    def only_8443(request):
        if request.url.port != 8443:
            raise httpx.ConnectError("refused")
        return controller(request)

    found = run(
        unifi_hosted.discover(
            "login",
            "unifi.example.com",
            "stratum",
            "lab-password",
            transport=httpx.MockTransport(only_8443),
        )
    )
    assert found["status"] == "online" and found["controller"]["port"] == 8443
    assert found["sites"][0]["address"] == "unifi.example.com:8443/default"


# ------------------------------------------------------------------ polls


def test_user_name_poll_reads_hardware_clients_and_vlans():
    controller = unifi_lab.Controller()
    reader = drivers.UniFi(controller.transport())
    sample = run(
        reader.collect("unifi.example.com:8443/default", "stratum", "lab-password")
    )
    assert sample["status"] == "online" and sample["hostname"] == "Harbor Dental"
    unifi = sample["unifi"]
    roles = [d["role"] for d in unifi["devices"]]
    assert roles == ["gateway", "switch", "switch", "ap", "ap", "ap"]
    core = unifi["devices"][1]
    assert core["firmware"] == "7.1.26.15869" and core["cpu_pct"] == 11.0
    assert core["uplink"] == unifi["devices"][0]["id"]
    first, fifth = core["ports"][0], core["ports"][4]
    assert first == {
        "port": "Port 1",
        "state": "up",
        "connector": "RJ45",
        "speed_mbps": 1000,
        "max_mbps": 1000,
        "name": "Uplink",
        "vlan": 1,
        "rx_bps": 200000,
        "tx_bps": 720000,
        # PoE is set to auto on the port and nothing draws power.
        "poe": {"enabled": True, "state": "down", "standard": None},
        "uplink": True,
    }
    assert fifth["name"] == "Phones" and fifth["vlan"] == 20
    assert (
        core["ports"][24]["connector"] == "SFPPLUS"
        and core["ports"][24]["speed_mbps"] == 10000
    )
    assert unifi["networks"] == [
        {
            "name": "Default",
            "vlan": 1,
            "subnet": "10.10.1.0/24",
            "purpose": "corporate",
        },
        {
            "name": "Voice",
            "vlan": 20,
            "subnet": "10.10.20.0/24",
            "purpose": "corporate",
        },
        {
            "name": "Guest Wi-Fi",
            "vlan": 30,
            "subnet": "10.10.30.0/24",
            "purpose": "guest",
        },
    ]
    assert unifi["wired_clients"] == 8 and unifi["wireless_clients"] == 14
    assert (
        unifi["wan"][0]["isp"] == "Great Lakes Fiber"
        and unifi["wan"][0]["down_mbps"] == 480.2
    )
    assert unifi["hosted"] == "unifi.example.com:8443"
    assert [w["ssid"] for w in sample["_wlans"]] == ["Harbor Staff", "Harbor Guest"]
    assert sample["joined_aps"] == 2 and len(sample["access_points"]) == 3
    report = next(r for r in sample["_ap_reports"].values() if r["clients"])
    assert (
        report["radios"][0]["channel"] in (1, 6, 11)
        and report["radios"][0]["utilization"]
    )
    station = report["clients"][0]
    assert (
        station["ssid"].startswith("Harbor")
        and station["rssi"] < 0
        and station["hostname"]
    )
    wired = next(iter(sample["_wired"].values()))
    assert wired[0]["port"].startswith("Port ") and wired[0]["vlan"] in (1, 20)
    # Passphrases and passwords the controller holds are never kept.
    text = json.dumps(sample)
    assert (
        "lab-wifi-secret" not in text
        and "never-read" not in text
        and "lab-password" not in text
    )


def test_one_sign_in_serves_many_polls_and_a_lost_session_signs_in_again():
    unifi_hosted.SESSIONS.clear()
    controller = unifi_lab.Controller()

    def poll(site):
        return run(
            drivers.UniFi(controller.transport()).collect(
                f"unifi.example.com:8443/{site}", "stratum", "lab-password"
            )
        )

    assert poll("default")["status"] == "online"
    assert poll("k3x9m2pq")["hostname"] == "Lakeside Veterinary"
    assert poll("default")["status"] == "online"
    assert controller.logins == 1
    controller.sign_out_everyone()
    assert poll("w7c4n8ad")["status"] == "online" and controller.logins == 2
    controller.password = "rotated"
    controller.sign_out_everyone()
    with pytest.raises(drivers.UniFiProblem, match="rejected that user name"):
        poll("default")
    with pytest.raises(drivers.UniFiProblem, match="no longer lists"):
        controller.password = "lab-password"
        poll("gone1234")


def test_cloud_poll_goes_through_the_connector():
    sim = cloud()
    sample = run(
        drivers.UniFi(sim.transport()).collect(
            f"api.ui.com/{HARBOR}/default", "@key", CLOUD_KEY
        )
    )
    assert sample["status"] in ("online", "partial")
    assert sample["unifi"]["hosted"] == "UniFi cloud (unifi.ui.com)"
    assert [n["vlan"] for n in sample["unifi"]["networks"]] == [1, 30]
    assert sample["unifi"]["legacy"] is True
    paths = {r.url.path for r in sim.requests}
    assert all(p.startswith(f"/v1/connector/consoles/{HARBOR}/network/") for p in paths)
    assert f"/v1/connector/consoles/{HARBOR}/network/api/s/default/stat/sta" in paths


def test_a_local_console_is_unchanged(monkeypatch):
    """No hosted fields, and the user name is still the UniFi site."""
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    console = unifi_lab.Console()
    sample = run(
        drivers.UniFi(console.transport()).collect(
            "192.0.2.1", "default", unifi_lab.KEY
        )
    )
    assert "hosted" not in sample["unifi"] and "networks" not in sample["unifi"]
    assert "name" not in sample["unifi"]["devices"][1]["ports"][0]


# ------------------------------------------------------------------ the whole setup


def test_setup_from_sign_in_to_first_poll(client, monkeypatch):
    import db
    import poll
    from test_app import login

    login(client)
    controller = unifi_lab.Controller()
    monkeypatch.setattr(unifi_hosted, "TRANSPORT", controller.transport())
    unifi_hosted.SESSIONS.clear()
    sign_in = {
        "mode": "login",
        "address": "unifi.example.com:8443",
        "username": "stratum",
        "password": "lab-password",
    }
    found = client.post("/unifi/hosted/discover", json=sign_in).json()
    assert found["status"] == "online" and len(found["sites"]) == 4
    assert all(site["mapped"] is None for site in found["sites"])
    harbor, lakeside = found["sites"][0], found["sites"][1]
    saved = client.post(
        "/unifi/hosted/sites",
        json=sign_in
        | {
            "sites": [
                {
                    "address": harbor["address"],
                    "site": "Harbor Dental",
                    "label": harbor["name"],
                },
                {
                    "address": lakeside["address"],
                    "site": "Lakeside Vet",
                    "label": lakeside["name"],
                },
            ]
        },
    )
    assert saved.status_code == 201, saved.text
    added = saved.json()["added"]
    assert [a["name"] for a in added] == [
        "unifi-Harbor-Dental",
        "unifi-Lakeside-Veterinary",
    ]
    # New Stratum sites were created on the way.
    assert {"Harbor Dental", "Lakeside Vet"} <= {
        s["name"] for s in client.get("/inventory").json()["sites"]
    }
    # The password is encrypted at rest.
    with db.engine.connect() as c:
        stored = db.run(
            c, "SELECT secret FROM devices WHERE id=:i", i=added[0]["id"]
        ).scalar_one()
    assert "lab-password" not in stored
    assert json.loads(db.vault().decrypt(stored.encode())) == [
        "stratum",
        "lab-password",
    ]

    implementation = poll.DRIVERS["unifi"]
    monkeypatch.setitem(
        poll.DRIVERS, "unifi", lambda: implementation(controller.transport())
    )
    assert asyncio.run(poll.once())
    assert asyncio.run(poll.once())
    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET due=0 WHERE platform='unifi'")
    assert asyncio.run(poll.once())
    assert asyncio.run(poll.once())
    devices = client.get("/inventory").json()["devices"]
    by_name = {d["name"]: d for d in devices}
    console = by_name["unifi-Harbor-Dental"]
    assert (
        console["latest"]["status"] == "online" and console["site"] == "Harbor Dental"
    )
    assert console["latest"]["unifi"]["networks"][1]["name"] == "Voice"
    members = [d for d in devices if d["parent"] == console["id"]]
    # The gateway and both switches, with addresses on the customer's network
    # that are outside MANAGEMENT_CIDRS (192.0.2.0/24 here) and never contacted.
    assert sorted(m["address"] for m in members) == [
        "10.10.1.1",
        "10.10.1.2",
        "10.10.1.3",
    ]
    assert {m["site"] for m in members} == {"Harbor Dental"}
    switch = next(m for m in members if m["address"] == "10.10.1.2")
    port = switch["latest"]["ports"][4]
    assert (
        port["description"] == "Phones"
        and port["vlan"] == 20
        and port["state"] == "connected"
    )
    # Like a Cisco switch: LLDP neighbors with both ports (another vendor's switch
    # too), the serial number, and how many addresses each port has learned.
    neighbors = {n["port"]: n for n in switch["latest"]["neighbors"]}
    assert neighbors["Port 1"] == {
        "port": "Port 1",
        "remote_name": "harbor-gateway",
        "remote_address": "10.10.1.1",
        "remote_port": "Port 2",
        "protocol": "LLDP",
        "platform": "UniFi",
        "capabilities": ["router"],
    }
    assert neighbors["Port 17"]["capabilities"] == ["access-point"]
    assert neighbors["Port 23"]["remote_name"] == "legacy-c2960"
    assert neighbors["Port 23"]["remote_port"] == "Gi0/24"
    assert switch["latest"]["serial"] == "020A02000001"
    assert switch["latest"]["learned_count"] >= 9
    assert switch["latest"]["ports"][1]["mac_count"] == 1
    assert switch["latest"]["ports"][1]["rx_bps"] == 400000
    other = [
        d for d in devices if d["parent"] == by_name["unifi-Lakeside-Veterinary"]["id"]
    ]
    assert {m["site"] for m in other} == {"Lakeside Vet"} and len(other) == 2
    wired = client.get("/wired").json()
    entries = wired[switch["id"]]["entries"]
    assert all(e["port"] and e["vlan"] and e["ip"] and e["mac"] for e in entries)
    assert any(
        e["name"] == "front-desk-pc-1" and e["port"] == "Port 2" for e in entries
    )
    # An address the switch learned that the controller does not list as a client.
    assert {
        "port": "Port 22",
        "mac": "02:0a:08:00:00:01",
        "vlan": 20,
        "ip": "10.10.20.250",
        "name": None,
    } in entries
    # Nothing from the uplink's table, and no wireless client, is put on a port.
    macs = [e["mac"] for e in entries]
    assert len(macs) == len(set(macs)) and not any(
        e["port"] == "Port 1" for e in entries
    )
    # Traffic of the clients on edge ports is kept, as for any switch.
    talkers = client.get("/talkers?site=Harbor%20Dental").json()
    assert any(t.get("mac") == "02:0a:09:00:00:01" for t in talkers["clients"]), talkers
    wireless = client.get("/wireless/clients?site=Harbor%20Dental").json()
    assert wireless["total"] == 14
    # Both sites were read with a single sign-in.
    assert controller.logins == 1
    # The list now shows what is already read, and the same site cannot be added twice.
    again = client.post("/unifi/hosted/discover", json=sign_in).json()
    assert again["sites"][0]["mapped"] == {
        "name": "unifi-Harbor-Dental",
        "site": "Harbor Dental",
    }
    assert again["sites"][2]["mapped"] is None
    twice = client.post(
        "/unifi/hosted/sites",
        json=sign_in
        | {"sites": [{"address": harbor["address"], "site": "Harbor Dental"}]},
    )
    assert twice.status_code == 409
    # Organization networks can still be edited: hosted members are not management targets.
    assert client.post(
        "/devices/" + console["id"] + "/site", json={"name": "Harbor Dental"}
    ).status_code in (200, 204)
    assert (
        client.post(
            f"/devices/{switch['id']}/site", json={"name": "Elsewhere"}
        ).status_code
        == 404
    )


def test_a_new_password_reaches_every_site_of_the_controller(client, monkeypatch):
    import db
    import poll
    from test_app import login

    login(client)
    controller = unifi_lab.Controller()
    monkeypatch.setattr(unifi_hosted, "TRANSPORT", controller.transport())
    unifi_hosted.SESSIONS.clear()
    sign_in = {
        "mode": "login",
        "address": "unifi.example.com:8443",
        "username": "stratum",
        "password": "lab-password",
    }
    sites = client.post("/unifi/hosted/discover", json=sign_in).json()["sites"]
    added = client.post(
        "/unifi/hosted/sites",
        json=sign_in
        | {
            "sites": [
                {"address": s["address"], "site": s["name"], "label": s["name"]}
                for s in sites[:3]
            ]
        },
    ).json()["added"]
    controller.password = "rotated-password"
    controller.sign_out_everyone()
    implementation = poll.DRIVERS["unifi"]
    monkeypatch.setitem(
        poll.DRIVERS, "unifi", lambda: implementation(controller.transport())
    )
    assert asyncio.run(poll.once())
    first = next(d for d in client.get("/inventory").json()["devices"] if d["latest"])
    assert first["latest"]["status"] == "error"
    assert "rejected that user name or password" in first["latest"]["reason"]
    stale = client.post(f"/unifi/hosted/{added[0]['id']}/sign-in", json=sign_in).json()
    assert stale["status"] == "error"
    fixed = client.post(
        f"/unifi/hosted/{added[0]['id']}/sign-in",
        json=sign_in | {"password": "rotated-password"},
    ).json()
    assert fixed == {"status": "online", "updated": 3}
    with db.engine.connect() as c:
        secrets_ = [
            r[0] for r in db.run(c, "SELECT secret FROM devices WHERE parent IS NULL")
        ]
    assert {json.loads(db.vault().decrypt(s.encode()))[1] for s in secrets_} == {
        "rotated-password"
    }


def test_cloud_setup_and_poll(client, monkeypatch):
    import poll
    from test_app import login

    login(client)
    sim = cloud()
    monkeypatch.setattr(unifi_hosted, "TRANSPORT", sim.transport())
    sign_in = {"mode": "cloud", "password": CLOUD_KEY}
    sites = client.post("/unifi/hosted/discover", json=sign_in).json()["sites"]
    saved = client.post(
        "/unifi/hosted/sites",
        json=sign_in
        | {
            "sites": [
                {
                    "address": sites[0]["address"],
                    "site": "Harbor",
                    "label": "Harbor UDM",
                }
            ]
        },
    )
    assert saved.status_code == 201, saved.text
    implementation = poll.DRIVERS["unifi"]
    monkeypatch.setitem(poll.DRIVERS, "unifi", lambda: implementation(sim.transport()))
    assert asyncio.run(poll.once())
    devices = client.get("/inventory").json()["devices"]
    console = next(d for d in devices if d["parent"] is None)
    assert console["name"] == "unifi-Harbor-UDM" and console["latest"]["status"] in (
        "online",
        "partial",
    )
    assert {d["latest"]["hostname"] for d in devices if d["parent"]} == {
        "home-gateway",
        "garage-switch",
    }


def test_only_organization_administrators_add_hosted_controllers(client):
    assert client.post(
        "/unifi/hosted/discover", json={"mode": "cloud", "password": "x"}
    ).status_code in (401, 403)


def test_a_hosted_controller_is_never_given_to_a_site_connector():
    import inspect

    import connector_hub
    import poll

    assert "address LIKE '%/%'" in inspect.getsource(connector_hub.claim_poll)
    assert "devices.address LIKE '%/%'" in inspect.getsource(poll)


def test_a_self_signed_controller_is_confirmed_before_anything_is_sent(monkeypatch):
    """Real TLS on loopback: fingerprint first, then a pinned sign-in and poll."""

    async def anywhere(hosted):
        return None

    monkeypatch.setattr(unifi_hosted, "hosted_reachable", anywhere)
    monkeypatch.setattr(drivers, "hosted_reachable", anywhere)
    for name in ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"):
        monkeypatch.delenv(name, raising=False)

    async def scenario():
        console = unifi_lab.Console()
        async with unifi_lab.Server(console) as server:
            where = f"127.0.0.1:{server.port}"
            first = await unifi_hosted.discover("key", where, secret=unifi_lab.KEY)
            assert first["status"] == "error" and first["fingerprint"] == server.pin
            assert first["port"] == server.port
            # Nothing reached the controller: no key, no request at all.
            assert console.requests == []
            found = await unifi_hosted.discover(
                "key", where, secret=unifi_lab.KEY, pin=server.pin
            )
            assert found["status"] == "online" and found["sites"][0]["ref"] == "default"
            account = unifi_hosted.stored_user("key", "", server.pin)
            sample = await drivers.UniFi().collect(
                found["sites"][0]["address"], account, unifi_lab.KEY
            )
            assert (
                sample["status"] in ("online", "partial")
                and len(sample["unifi"]["devices"]) == 4
            )
            # Another certificate is refused before the key is sent.
            before = len(console.requests)
            wrong = await unifi_hosted.discover(
                "key", where, secret=unifi_lab.KEY, pin="0" * 64
            )
            assert wrong["status"] == "error" and len(console.requests) == before

    run(scenario())


def test_two_customers_with_the_same_private_addresses(client, monkeypatch):
    """Every customer has a 10.x or 192.168.x network. Both sets of switches are kept."""
    import db
    import poll
    from test_app import login

    login(client)
    controller = unifi_lab.Controller()
    monkeypatch.setattr(unifi_hosted, "TRANSPORT", controller.transport())
    unifi_hosted.SESSIONS.clear()
    consoles = []
    for host, site in (("unifi.one.example", "First"), ("unifi.two.example", "Second")):
        sign_in = {
            "mode": "login",
            "address": host + ":8443",
            "username": "stratum",
            "password": "lab-password",
        }
        found = client.post("/unifi/hosted/discover", json=sign_in).json()
        saved = client.post(
            "/unifi/hosted/sites",
            json=sign_in
            | {"sites": [{"address": found["sites"][0]["address"], "site": site}]},
        )
        assert saved.status_code == 201, saved.text
        consoles.append(saved.json()["added"][0]["id"])
    implementation = poll.DRIVERS["unifi"]
    monkeypatch.setitem(
        poll.DRIVERS, "unifi", lambda: implementation(controller.transport())
    )
    for _ in range(2):
        while asyncio.run(poll.once()):
            pass
        with db.engine.begin() as c:
            db.run(c, "UPDATE devices SET due=0 WHERE platform='unifi'")
    devices = client.get("/inventory").json()["devices"]
    # Whichever console is polled first keeps the plain addresses.
    first, second = sorted(
        (
            sorted(d["address"] for d in devices if d["parent"] == uid)
            for uid in consoles
        ),
        key=lambda kept: "/" in kept[0],
    )
    assert first == ["10.10.1.1", "10.10.1.2", "10.10.1.3"]
    assert [a.split("/")[0] for a in second] == first
    assert all("/dev10" in a for a in second)
    # Nothing was skipped, and the stored addresses stay put from poll to poll.
    for uid in consoles:
        latest = next(d for d in devices if d["id"] == uid)["latest"]
        assert "already registered" not in (latest.get("reason") or "")
    assert len(devices) == len({d["address"] for d in devices})


def test_the_cloud_reads_every_detail_with_nothing_open_at_the_controller():
    """Ubiquiti's cloud forwards to the controller's own API, so a Site Manager key
    reads what a user name reads: no port has to be open at the controller."""
    controller = unifi_lab.Controller(unifi_os=True)
    controller.sessions.add("cloud-session")
    asked = []

    def ubiquiti(request):
        asked.append(request)
        prefix = f"/v1/connector/consoles/{HARBOR}/"
        if request.url.host != "api.ui.com" or not request.url.path.startswith(prefix):
            return httpx.Response(404)
        if request.headers.get("x-api-key") != CLOUD_KEY:
            return httpx.Response(401, json={"code": "unauthorized"})
        # The Network API of the same console: its site and its devices by id.
        inside = request.url.path.removeprefix(prefix)
        if inside == "network/integration/v1/sites":
            rows = [
                {"id": "site-uuid", "internalReference": "default", "name": "Harbor"}
            ]
            return httpx.Response(200, json={"data": rows, "totalCount": 1})
        if inside == "network/integration/v1/sites/site-uuid/devices":
            rows = [
                {"id": "uuid-" + d["mac"].replace(":", ""), "macAddress": d["mac"]}
                for d in controller.sites["default"]["device"]
            ]
            return httpx.Response(200, json={"data": rows, "totalCount": len(rows)})
        # What the connector does: the same request at the console's /proxy/.
        inner = httpx.Request(
            request.method,
            "https://127.0.0.1/proxy/" + request.url.path.removeprefix(prefix),
            headers={"cookie": "TOKEN=cloud-session"},
        )
        return controller(inner)

    reader = drivers.UniFi(httpx.MockTransport(ubiquiti))
    sample = run(reader.collect(f"api.ui.com/{HARBOR}/default", "@key", CLOUD_KEY))
    assert sample["status"] == "online", sample.get("reason")
    assert sample["unifi"]["hosted"] == "UniFi cloud (unifi.ui.com)"
    assert (
        sample["unifi"]["sign_in"] == "cloud" and sample["unifi"]["classic"] == "full"
    )
    switch = next(d for d in sample["unifi"]["devices"] if d["name"] == "idf-switch-1")
    assert switch["serial"] and switch["ports"][4]["name"] == "Phones"
    assert switch["ports"][4]["vlan"] == 20 and switch["ports"][1]["rx_bps"] == 400000
    assert {n["port"]: n["remote_port"] for n in switch["neighbors"]}[
        "Port 1"
    ] == "Port 2"
    wired = sample["_wired"][switch["id"]]
    assert all(w["port"] and w["vlan"] for w in wired)
    assert [n["vlan"] for n in sample["unifi"]["networks"]] == [1, 20, 30]
    # A device has the id the Network API gives it, whichever way a poll reads it.
    assert switch["id"] == "uuid-020a02000001"
    assert set(sample["_wired"]) <= {d["id"] for d in sample["unifi"]["devices"]}
    # Ten requests for the site, all through Ubiquiti, and the key went nowhere else.
    assert len(asked) == 10 and controller.logins == 0
    assert all(r.url.host == "api.ui.com" for r in asked)


def test_a_console_that_refuses_the_classic_reads_is_still_read():
    sim = cloud()
    for _, console in sim.consoles.values():
        console.legacy = False
    sample = run(
        drivers.UniFi(sim.transport()).collect(
            f"api.ui.com/{HARBOR}/default", "@key", CLOUD_KEY
        )
    )
    assert sample["status"] in ("online", "partial")
    assert sample["unifi"]["devices"] and sample["unifi"]["legacy"] is False
    # The page can say why a switch shows link and speed only, and a UniFi serial
    # number is the MAC address, so it is there all the same.
    assert sample["unifi"]["classic"] == "refused"
    assert sample["unifi"]["listed"] is True
    assert all(
        d["serial"] and re.fullmatch(r"[0-9A-F]{12}", d["serial"])
        for d in sample["unifi"]["devices"]
    )


def nearby(sample):
    return {r["mac"]: r for r in sample["_rf"]["rogues"]}


def test_nearby_networks_of_a_hosted_controller():
    """stat/rogueap in the shape of a Catalyst 9800's RF report, own radios left out."""
    controller = unifi_lab.Controller()
    sample = run(
        drivers.UniFi(controller.transport()).collect(
            "unifi.example.com:8443/default", "stratum", "lab-password"
        )
    )
    assert sample["status"] == "online"
    rf, found = sample["_rf"], nearby(sample)
    assert rf["rogue_counts"] == {"total": 5, "flagged": 1} and len(found) == 5
    cafe = found["06:99:00:00:00:01"]
    names = {a["id"]: a["name"] for a in rf["aps"]}
    live = [a for a in sample["access_points"] if a["joined"]]
    # Heard by two access points: listed once, where it is loudest.
    assert cafe["rssi"] == -49 and cafe["heard_by"] == live[-1]["name"]
    assert cafe["security"] == "Open" and cafe["band"] == "2.4 GHz"
    assert cafe["snr"] == 47 and cafe["last"] == 1766600000
    # What UniFi does not say is not made up.
    assert cafe["wired"] is cafe["clients"] is cafe["first"] is None
    assert found["06:99:00:00:00:03"]["ssid"] is None
    assert found["06:99:00:00:00:03"]["security"] == "WPA3"
    flagged = found["06:99:00:00:00:04"]
    assert flagged["kind"] == "rogue" and flagged["security"] == "WPA2 Enterprise"
    text = found["06:99:00:00:00:05"]
    assert (text["band"], text["rssi"]) == ("6 GHz", -79)
    assert [r["rssi"] for r in rf["rogues"]] == [-49, -58, -66, -79, -84]
    # Only access points that are on, with the radios of the access point report.
    assert set(names.values()) == {a["name"] for a in live}
    for radio in rf["radios"]:
        same = sample["_ap_reports"][radio["ap"]]["radios"][radio["slot"]]
        assert (same["band"], same["channel"]) == (radio["band"], radio["channel"])
    first = next(r for r in rf["radios"] if r["ap"] == live[0]["id"])
    assert first["up"] is True and first["power_dbm"] == 17
    heard = {s["channel"]: s for s in first["scan"]}
    assert heard[6]["networks"] == 1 and heard[6]["strongest"] == -71
    assert heard[first["channel"]]["busy"] == first["utilization"]
    # The simulated controller last heard from its devices at 1766500060.
    assert rf["aps"][0]["booted"] == 1766500060 - 432000
    assert rf["aps"][0]["uplink_mbps"] == 1000 and rf["aps"][0]["uplink_errors"] == 2
    assert rf["counters"]["clients_24"] == 3 * len(live)
    # The contract of a connector's result takes it as it is.
    import remote_results

    remote_results.Insight.model_validate(rf)


def test_nearby_networks_through_the_cloud_and_when_refused():
    def read(sim):
        return run(
            drivers.UniFi(sim.transport()).collect(
                f"api.ui.com/{HARBOR}/default", "@key", CLOUD_KEY
            )
        )

    sim = cloud()
    sample = read(sim)
    assert nearby(sample)["06:99:00:00:00:01"]["rssi"] == -71
    # A console without the list still gives its radios, and the poll is not worse for it.
    sim = cloud()
    for _, console in sim.consoles.values():
        console.NEARBY = None
    without = read(sim)
    assert without["_rf"]["rogues"] is None and without["_rf"]["radios"]
    assert without["status"] == sample["status"]
    # A key that is refused for the classic reads gives no report at all.
    sim = cloud()
    for _, console in sim.consoles.values():
        console.legacy = False
    refused = read(sim)
    assert refused["_rf"] is None and refused["unifi"]["classic"] == "refused"
    assert not any(r.url.path.endswith("rogueap") for r in sim.requests[-20:])


def test_the_wireless_pages_show_a_unifi_site(client, monkeypatch):
    import poll
    from test_app import login

    login(client)
    controller = unifi_lab.Controller()
    monkeypatch.setattr(unifi_hosted, "TRANSPORT", controller.transport())
    unifi_hosted.SESSIONS.clear()
    sign_in = {
        "mode": "login",
        "address": "unifi.example.com:8443",
        "username": "stratum",
        "password": "lab-password",
    }
    site = client.post("/unifi/hosted/discover", json=sign_in).json()["sites"][0]
    choice = {"address": site["address"], "site": "Harbor Dental"}
    assert client.post(
        "/unifi/hosted/sites", json=sign_in | {"sites": [choice]}
    ).is_success
    implementation = poll.DRIVERS["unifi"]
    monkeypatch.setitem(
        poll.DRIVERS, "unifi", lambda: implementation(controller.transport())
    )
    assert asyncio.run(poll.once())
    [item] = client.get("/wireless/insight?site=Harbor%20Dental").json()["controllers"]
    assert item["platform"] == "unifi" and item["current"] is True
    assert item["classic"] == "full" and item["events"] == []
    assert len(item["report"]["rogues"]) == 5
    assert item["history"][0]["rogues"] == 5
