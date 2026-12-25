"""UniFi Network API across published versions, TLS pinning and failure modes.

Uses the simulated console in unifi_lab.py, whose shapes follow Ubiquiti's
OpenAPI documents for each version. No traffic leaves the test process.
"""

import asyncio
import json

import httpx
import pytest

import drivers
import remote_results
import unifi_lab
from unifi_lab import AP, GW, KEY, SITE, SW, Console

CONSOLE = "192.0.2.1"


@pytest.fixture(autouse=True)
def management(monkeypatch):
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")


def collect(console, username="default", key=KEY):
    return asyncio.run(
        drivers.UniFi(console.transport()).collect(CONSOLE, username, key)
    )


@pytest.mark.parametrize(
    "version",
    [
        "9.0.120",
        "9.1.119",
        "9.5.21",
        "10.0.162",
        "10.1.84",
        "10.3.58",
        "11.0.104",
        "11.1.61",
    ],
)
def test_every_published_version_reads_the_same(version):
    console = Console(version)
    result = collect(console)
    assert result["release"] == version and result["unifi"]["version"] == version
    devices = {d["name"]: d for d in result["unifi"]["devices"]}
    # Gateway, switch and APs by role on every version.
    assert {n: d["role"] for n, d in devices.items()} == {
        "home-gateway": "gateway",
        "garage-switch": "switch",
        "living-room-ap": "ap",
        "patio-ap": "ap",
    }
    # Firmware is in the device list from 10.1, and in device details before that.
    assert devices["garage-switch"]["firmware"] == "7.0.50"
    assert devices["garage-switch"]["updatable"] is True
    # frequencyGHz is "2.4" before 10.1 and 2.4 after. Both read as a band.
    radios = devices["living-room-ap"]["radios"]
    assert [r["band_ghz"] for r in radios] == [2.4, 5, 6]
    assert [r["retries_pct"] for r in radios] == [9.1, 4.2, None]
    ports = devices["garage-switch"]["ports"]
    assert ports[0]["port"] == "Port 1" and ports[0]["state"] == "up"
    # PoE is documented from 9.1.
    assert (ports[0]["poe"] is not None) == (version != "9.0.120")
    # Networks, Wi-Fi broadcasts and WANs exist from 10.0. Older consoles are not asked.
    paths = {r.url.path for r in console.requests}
    modern = unifi_lab.version_tuple(version) >= (10, 0)
    assert any(p.endswith("/wifi/broadcasts") for p in paths) == modern
    assert (result["_wlans"] is not None) == modern
    wans = [w["name"] for w in result["unifi"]["wan"]]
    assert wans == (["WAN", "Internet 1", "Internet 2"] if modern else ["WAN"])
    # Every list is read with limit at most 200, the documented maximum.
    assert all(
        int(r.url.params.get("limit", 0)) <= 200
        for r in console.requests
        if r.url.params
    )
    assert remote_results.normalize(result, "unifi") == result
    assert result["status"] == "partial"  # The offline AP has no statistics.
    assert result["reason"] == "Unavailable: some device statistics"


def test_legacy_extras_add_wan_health_ports_ssids_and_signal():
    result = collect(Console())
    wan = result["unifi"]["wan"][0]
    assert wan == {
        "name": "WAN",
        "status": "up",
        "ip": "198.51.100.7",
        "isp": "Lake Fiber",
        "availability_pct": 99.98,
        "latency_ms": 11,
        "rx_bps": 52000000,
        "tx_bps": 9000000,
        "internet": "up",
        "down_mbps": 940.5,
        "up_mbps": 880.1,
    }
    assert result["unifi"]["legacy"] is True
    assert result["_wired"][SW] == [
        {
            "mac": "02:aa:00:00:00:01",
            "name": "nas",
            "ip": "192.0.2.60",
            "port": "Port 5",
            "vlan": 30,
        }
    ]
    living = next(r for k, r in result["_ap_reports"].items() if r["clients"])
    assert [
        (c["ssid"], c["slot"], c["channel"], c["rssi"]) for c in living["clients"]
    ] == [
        ("Lake", 1, 36, -58),
        ("Lake", 0, 6, -71),
    ]
    assert living["ssids"] == ["Lake"]
    assert remote_results.normalize(result, "unifi") == result


def test_without_legacy_support_extras_stay_unavailable():
    result = collect(Console(legacy=False))
    assert result["unifi"]["legacy"] is False
    assert result["_wired"][SW][0]["port"] is None
    assert all(
        c["ssid"] is None for r in result["_ap_reports"].values() for c in r["clients"]
    )
    # WAN names still come from the Network API.
    assert [w["name"] for w in result["unifi"]["wan"]] == ["Internet 1", "Internet 2"]
    # A console without legacy support is not otherwise degraded.
    assert result["reason"] == "Unavailable: some device statistics"


def test_lists_page_past_200_rows():
    console = Console(extra_switches=230, extra_clients=450)
    result = collect(console, username="default")
    assert len(result["unifi"]["devices"]) == 234
    assert result["unifi"]["wired_clients"] == 451
    offsets = [
        r.url.params["offset"]
        for r in console.requests
        if r.url.path.endswith("/devices")
    ]
    assert offsets == ["0", "200"]
    # Details stay within the per-poll budget and the rest is reported.
    assert "details for 204 devices" in result["reason"]


def test_request_limit_keeps_what_was_read():
    console = Console(limit_after=8)
    result = collect(console)
    assert result["status"] == "partial"
    assert "console request limit reached" in result["reason"]
    assert len(result["unifi"]["devices"]) == 4


@pytest.mark.parametrize(
    ("console", "key", "reason"),
    [
        (Console(), "wrong", "UniFi rejected the API key"),
        (
            Console(standalone=True),
            KEY,
            "This is a standalone UniFi Network Application",
        ),
    ],
)
def test_failures_explain_themselves(console, key, reason):
    result = asyncio.run(
        drivers.observe(
            "unifi",
            CONSOLE,
            ("default", key),
            False,
            drivers.UniFi(console.transport()),
        )
    )
    assert result["status"] == "error" and result["reason"].startswith(reason)
    assert key not in json.dumps(result)


def test_site_settings_in_the_site_field():
    target = drivers.UniFiTarget("Lake house;port=11443;pin=" + "AB:" * 31 + "AB")
    assert target.site == "Lake house" and target.port == 11443
    assert target.pin == "ab" * 32
    assert str(target) == "Lake house;pin=" + "ab" * 32 + ";port=11443"
    with pytest.raises(drivers.UniFiProblem):
        drivers.UniFiTarget("default;bogus=1")
    console = Console()
    asyncio.run(
        drivers.UniFi(console.transport()).collect(CONSOLE, "default;port=11443", KEY)
    )
    assert {r.url.port for r in console.requests} == {11443}


def test_multi_site_console():
    sites = [
        {"id": SITE, "internalReference": "default", "name": "Main"},
        {"id": unifi_lab.LAKE, "internalReference": "lake", "name": "Lake house"},
    ]
    result = collect(Console(sites=sites), username="all")
    assert result["hostname"] == "All sites"
    assert result["unifi"]["sites"] == ["Main", "Lake house"]
    assert {w.get("site") for w in result["unifi"]["wan"]} == {"Main", "Lake house"}
    lake = collect(Console(sites=sites), username="lake")
    assert lake["hostname"] == "Lake house" and lake["unifi"]["devices"] == []


def test_restart_and_poe_power_cycle_send_only_documented_actions():
    console = Console()
    driver = drivers.UniFi(console.transport())
    assert asyncio.run(driver.action(CONSOLE, "default", KEY, SW, "restart"))
    assert asyncio.run(driver.action(CONSOLE, "default", KEY, SW, "poe", port=1))
    assert console.actions == [
        ("garage-switch", {"action": "RESTART"}),
        ("garage-switch port 1", {"action": "POWER_CYCLE"}),
    ]
    posts = [r for r in console.requests if r.method == "POST"]
    assert [r.url.path.split("/integration")[1] for r in posts] == [
        f"/v1/sites/{SITE}/devices/{SW}/actions",
        f"/v1/sites/{SITE}/devices/{SW}/interfaces/ports/1/actions",
    ]
    # Port 6 delivers no PoE, and the console says so.
    with pytest.raises(drivers.UniFiProblem):
        asyncio.run(driver.action(CONSOLE, "default", KEY, SW, "poe", port=6))
    with pytest.raises(drivers.UniFiProblem):
        asyncio.run(driver.action(CONSOLE, "default", KEY, SW, "unadopt"))
    with pytest.raises(drivers.UniFiProblem):
        asyncio.run(driver.action(CONSOLE, "default", KEY, "../x", "restart"))


def test_connection_test_without_transport_uses_identify(monkeypatch):
    check = drivers.ConnectionMonitor("unifi", Console().transport())
    result = asyncio.run(check.collect(CONSOLE, "default", KEY))
    assert result["status"] == "online" and result["release"] == "11.1.61"
    assert result["hostname"] == "Default"
    assert remote_results.Check.model_validate(result)


# ------------------------------------------------------------ real TLS
def run_tls(coro):
    return asyncio.run(asyncio.wait_for(coro, 20))


def loopback(monkeypatch):
    # The lab console listens on 127.0.0.1, which production never permits.
    monkeypatch.setattr(drivers, "permitted", lambda address, networks=None: True)


def test_pinned_certificate_is_checked_before_the_key_is_sent(monkeypatch):
    loopback(monkeypatch)

    async def scenario():
        console = Console()
        async with unifi_lab.Server(console) as server:
            # First contact: the console's self-signed certificate names unifi.local,
            # so no CA bundle verifies it. The key is not sent; the fingerprint is returned.
            check = drivers.ConnectionMonitor("unifi")
            first = await check.collect("127.0.0.1", f"default;port={server.port}", KEY)
            assert first["status"] == "error" and first["fingerprint"] == server.pin
            assert console.requests == []
            # With the confirmed pin, the console is read normally.
            pinned = f"default;port={server.port};pin={server.pin}"
            ok = await check.collect("127.0.0.1", pinned, KEY)
            assert ok["status"] == "online" and ok["fingerprint"] == server.pin
            sample = await drivers.UniFi().collect("127.0.0.1", pinned, KEY)
            assert sample["unifi"]["version"] == "11.1.61"
            assert len(sample["unifi"]["devices"]) == 4
            # A different certificate (a replaced console, or someone in the path)
            # is refused before any request, so the key never reaches it.
            before = len(console.requests)
            wrong = f"default;port={server.port};pin={'0' * 64}"
            result = await drivers.observe("unifi", "127.0.0.1", (wrong, KEY), False)
            assert result["status"] == "error"
            assert result["reason"].startswith("The console certificate changed")
            assert len(console.requests) == before

    run_tls(scenario())


def test_fingerprint_matches_what_browsers_show():
    assert drivers.pin_display("ab" * 32).startswith("AB:AB:")
    assert drivers.pin_normalize("AB:" * 31 + "AB") == "ab" * 32
    assert drivers.pin_normalize("sha256=" + "c" * 64) == "c" * 64
    assert drivers.pin_normalize("xyz") is None


def test_check_contract_carries_only_a_fingerprint():
    remote_results.Check.model_validate(
        {"status": "error", "reason": "Confirm", "fingerprint": "a" * 64}
    )
    with pytest.raises(ValueError):
        remote_results.Check.model_validate(
            {"status": "error", "reason": "x", "fingerprint": "not-hex"}
        )


@pytest.mark.parametrize(
    "release,expected",
    [
        ("9.5.21", set()),
        ("10.0.162", {"networks", "wifi/broadcasts", "acl-rules"}),
        ("10.1.84", {"networks", "wifi/broadcasts", "acl-rules", "firewall/policies"}),
        ("11.1.61", {"networks", "wifi/broadcasts", "acl-rules", "firewall/policies"}),
    ],
)
def test_snapshot_resources_follow_poll(release, expected, monkeypatch):
    import config_reader

    console = Console(release)
    result = {"status": "online", "release": release}
    original = drivers.UniFi.client

    def client(self, target, key, settings):
        assert settings.pin == "ab" * 32
        return original(self, target, key, settings)

    monkeypatch.setattr(drivers.UniFi, "client", client)
    account = ["default;port=11443;pin=" + "ab" * 32, KEY]
    asyncio.run(
        config_reader.capture("unifi", CONSOLE, account, result, console.transport())
    )
    assert result["_config"] and KEY not in result["_config"]
    assert {r.url.port for r in console.requests} == {11443}
    paths = {r.url.path.split("/v1/")[1] for r in console.requests}
    assert paths == {
        "sites",
        *(f"sites/{SITE}/{name}" for name in expected | {"devices"}),
    }


def test_settings_snapshot_reads_documented_lists_only(monkeypatch):
    import config_reader

    console = Console()
    result = {"status": "online"}
    asyncio.run(
        config_reader.capture(
            "unifi", CONSOLE, ["default", KEY], result, console.transport()
        )
    )
    text = result["_config"]
    assert "/Default/networks[1]/vlanId = 30" in text
    assert '/Default/wifi/broadcasts[0]/name = "Lake"' in text
    assert "lab-wifi-secret" not in text and KEY not in text
    assert {r.method for r in console.requests} == {"GET"}


def test_identify_rejects_wrong_key_clearly():
    check = drivers.ConnectionMonitor("unifi", Console().transport())
    result = asyncio.run(check.collect(CONSOLE, "default", "nope"))
    assert result["status"] == "error"
    assert result["reason"].startswith("UniFi rejected the API key")


def test_gateway_without_feature_flag_is_found_by_model():
    console = Console("10.0.162")
    console.devices[0]["features"] = ["switching"]
    result = collect(console)
    assert result["unifi"]["devices"][0]["role"] == "gateway"
    del console.devices[0]["features"]
    httpx.Response  # noqa: B018 - keep the import used when features vanish entirely
    result = collect(console)
    assert result["unifi"]["devices"][0]["role"] == "gateway"
    assert GW == result["unifi"]["devices"][0]["id"]
    assert AP in {d["id"] for d in result["unifi"]["devices"]}


# ------------------------------------------------------ approved actions
def enroll_and_poll(client, monkeypatch, console):
    import poll
    from test_app import login

    login(client)
    uid = client.post(
        "/devices",
        json={
            "name": "lake-house",
            "address": CONSOLE,
            "site": "Lake house",
            "platform": "unifi",
            "username": "default",
            "password": KEY,
        },
    ).json()["id"]
    implementation = poll.DRIVERS["unifi"]
    monkeypatch.setitem(
        poll.DRIVERS, "unifi", lambda: implementation(console.transport())
    )
    assert asyncio.run(poll.once())
    switch = next(
        d for d in client.get("/inventory").json()["devices"] if d["parent"] == uid
    )
    return uid, switch


def approve(client, kind, members, **fields):
    body = {"kind": kind, "site": "Lake house", "members": members, "fields": fields}
    digest = client.post("/change-plans", json=body).json()["digest"]
    return client.post("/change-plans", json={**body, "approve": digest}).json()["id"]


def test_approved_restart_and_poe_cycle_run_through_the_api(client, monkeypatch):
    import unifi_actions

    console = Console()
    _, switch = enroll_and_poll(client, monkeypatch, console)
    restart = approve(client, "restart", {switch["id"]: []}, reason="Firmware hang")
    poe = approve(
        client, "poe", {switch["id"]: ["Port 1", "Port 2"]}, reason="Camera frozen"
    )
    # Off unless device writes are turned on for the installation.
    assert client.post(f"/change-plans/{restart}/unifi").status_code == 409
    monkeypatch.setenv("STRATUM_CHANGEGUARD", "1")
    response = client.post(f"/change-plans/{restart}/unifi")
    assert response.status_code == 200, response.text
    started = response.json()
    assert started["state"] == "applying"
    assert started["actions"] == [
        {
            "name": "garage-switch",
            "kind": "restart",
            "port": None,
            "state": "queued",
            "reason": None,
        }
    ]
    # A plan runs once.
    assert client.post(f"/change-plans/{restart}/unifi").status_code == 409
    client.post(f"/change-plans/{poe}/unifi")
    while asyncio.run(unifi_actions.once(console.transport())):
        pass
    assert sorted(console.actions, key=lambda a: a[0]) == [
        ("garage-switch", {"action": "RESTART"}),
        ("garage-switch port 1", {"action": "POWER_CYCLE"}),
        ("garage-switch port 2", {"action": "POWER_CYCLE"}),
    ]
    done = client.get(f"/change-plans/{restart}/unifi").json()
    assert done["state"] == "confirmed" and done["actions"][0]["state"] == "done"
    cycled = client.get(f"/change-plans/{poe}/unifi").json()
    assert cycled["state"] == "confirmed"
    assert [a["port"] for a in cycled["actions"]] == ["Port 1", "Port 2"]
    # Only the two documented actions were ever posted.
    bodies = {r.content for r in console.requests if r.method == "POST"}
    assert bodies == {b'{"action":"RESTART"}', b'{"action":"POWER_CYCLE"}'}


def test_review_only_plans_and_viewers_cannot_run(client, monkeypatch):
    from test_app import login

    console = Console()
    _, switch = enroll_and_poll(client, monkeypatch, console)
    monkeypatch.setenv("STRATUM_CHANGEGUARD", "1")
    vlan = approve(client, "vlan", {}, vlan="30", name="Cameras")
    assert client.post(f"/change-plans/{vlan}/unifi").status_code == 409
    restart = approve(client, "restart", {switch["id"]: []}, reason="x")
    login(client, role="viewer")
    assert client.post(f"/change-plans/{restart}/unifi").status_code in (403, 404)


def test_failed_action_is_reported_and_never_resent(client, monkeypatch):
    import unifi_actions

    console = Console()
    _, switch = enroll_and_poll(client, monkeypatch, console)
    monkeypatch.setenv("STRATUM_CHANGEGUARD", "1")
    poe = approve(client, "poe", {switch["id"]: ["Port 1"]}, reason="x")
    client.post(f"/change-plans/{poe}/unifi")
    broken = Console(key="other")
    assert asyncio.run(unifi_actions.once(broken.transport()))
    status = client.get(f"/change-plans/{poe}/unifi").json()
    assert status["state"] == "failed"
    assert status["actions"][0]["reason"].startswith("UniFi rejected the API key")
    assert not asyncio.run(unifi_actions.once(console.transport()))
    assert console.actions == []


def test_connector_claims_actions_at_its_site_only(client, monkeypatch):
    import db
    import unifi_actions

    console = Console()
    _, switch = enroll_and_poll(client, monkeypatch, console)
    monkeypatch.setenv("STRATUM_CHANGEGUARD", "1")
    restart = approve(client, "restart", {switch["id"]: []}, reason="x")
    client.post(f"/change-plans/{restart}/unifi")
    with db.engine.begin() as c:
        db.run(
            c, "INSERT INTO remote_sites(tenant,site) VALUES('default','Lake house')"
        )
        collector = db.run(
            c, "SELECT collector FROM devices WHERE id=:i", i=switch["id"]
        ).scalar()
        # The central worker leaves a connector site's actions alone.
        assert unifi_actions.claim_local(c) is None
        elsewhere = {
            "id": "r2",
            "tenant": "default",
            "site": "Main",
            "collector": collector,
        }
        assert unifi_actions.claim_remote(c, elsewhere) is None
        remote = {
            "id": "r1",
            "tenant": "default",
            "site": "Lake house",
            "collector": collector,
        }
        job = unifi_actions.claim_remote(c, remote)
    assert job["kind"] == "restart" and job["password"] == KEY
    result = asyncio.run(unifi_actions.perform(job, console.transport()))
    with db.engine.begin() as c:
        # Another connector cannot answer for this lease.
        unifi_actions.accept_remote(c, elsewhere, {"id": job["id"], "result": result})
        assert (
            client.get(f"/change-plans/{restart}/unifi").json()["state"] == "applying"
        )
        unifi_actions.accept_remote(c, remote, {"id": job["id"], "result": result})
    assert client.get(f"/change-plans/{restart}/unifi").json()["state"] == "confirmed"
    assert console.actions == [("garage-switch", {"action": "RESTART"})]


# ------------------------------------------------------ no command line, issues
def test_a_unifi_switch_has_no_remote_console(client, monkeypatch):
    """Not from the page, not with an SSH login stored before, not over the API."""
    import db
    import gateway

    _, switch = enroll_and_poll(client, monkeypatch, Console())
    path = f"/devices/{switch['id']}"
    client.post("/settings/device-writes", json={"name": "console", "enabled": True})
    with db.engine.begin() as c:
        secret = db.vault().encrypt(json.dumps(["ubnt", "x"]).encode()).decode()
        db.run(
            c,
            """INSERT INTO console_access(device,host_key,secret,access,actor,stamp,expires)
            VALUES(:d,'k',:s,'configure','admin',:t,:e)""",
            d=switch["id"],
            s=secret,
            t=db.now(),
            e=db.now() + 86400,
        )
    access = client.get(f"{path}/access").json()
    assert access["access"] is None and access["setup"] == gateway.NO_CLI
    assert client.post(f"{path}/console", json={"purpose": "configure"}).status_code == 403  # fmt: skip
    for call in ("console-setup/auto", "console-setup/key"):
        refused = client.post(f"{path}/{call}", json={})
        assert refused.status_code == 409, refused.text
        assert refused.json()["detail"] == gateway.NO_CLI
    # Its page still reads, and a login that was stored can still be removed.
    assert client.get(f"{path}/routing").status_code == 200
    assert client.post(f"{path}/console-setup/remove").status_code == 200


def test_an_offline_unifi_switch_is_an_issue(client, monkeypatch):
    import db

    def active():
        found = client.get("/issues").json()["issues"]
        return [
            (i["device_name"], i["detail"])
            for i in found
            if i["kind"] == "device_down" and i["closed"] is None
        ]

    def again():
        import poll

        with db.engine.begin() as c:
            db.run(c, "UPDATE devices SET due=0 WHERE platform='unifi'")
        assert asyncio.run(poll.once())

    console = Console()
    row = next(d for d in console.devices if d["id"] == SW)
    row["state"] = "OFFLINE"
    enroll_and_poll(client, monkeypatch, console)
    # From the poll that added it, not one poll later.
    assert active() == [("garage-switch", "Offline in UniFi")]
    row["state"] = "ONLINE"
    again()
    assert active() == []


def test_a_switch_has_its_serial_and_uplink_rate(client, monkeypatch):
    """The console names the serial number and the uplink rate of every switch."""
    _, switch = enroll_and_poll(client, monkeypatch, Console())
    member = switch["latest"]["unifi_member"]
    assert member["rx_bps"] is not None and member["tx_bps"] is not None
    assert switch["latest"]["serial"] and ":" not in switch["latest"]["serial"]


def test_a_console_that_refuses_the_classic_reads_still_gives_serial_and_uplink(
    client, monkeypatch
):
    console_id, switch = enroll_and_poll(client, monkeypatch, Console(legacy=False))
    devices = client.get("/inventory").json()["devices"]
    console = next(d for d in devices if d["id"] == console_id)
    assert console["latest"]["unifi"]["classic"] == "refused"
    assert not any(p["rx_bps"] for p in switch["latest"]["ports"])
    assert switch["latest"]["unifi_member"]["rx_bps"] is not None
    assert switch["latest"]["serial"]


class Removal:
    """A console enrolled in Stratum, polled at chosen times by the test's own clock."""

    def __init__(self, client, monkeypatch, console):
        import poll
        import unifi_members

        self.client, self.console = client, console
        self.row = next(d for d in console.devices if d["id"] == SW)
        self.uid, self.switch = enroll_and_poll(client, monkeypatch, console)
        self.ahead = 0
        inner = unifi_members.sync

        def sync(c, console_id, result, stamp, *rest):
            self.result = result
            return inner(c, console_id, result, stamp + self.ahead, *rest)

        monkeypatch.setattr(poll.unifi_members, "sync", sync)

    def poll(self, times=1, minutes=5):
        import db
        import poll

        for _ in range(times):
            self.ahead += minutes * 60
            with db.engine.begin() as c:
                db.run(c, "UPDATE devices SET due=0 WHERE platform='unifi'")
            assert asyncio.run(poll.once())

    def found(self):
        return next(
            (
                d
                for d in self.client.get("/inventory").json()["devices"]
                if d["parent"] == self.uid
            ),
            None,
        )

    def down(self):
        return [
            i["detail"]
            for i in self.client.get("/issues").json()["issues"]
            if i["kind"] == "device_down" and i["closed"] is None
        ]


def test_a_switch_removed_in_unifi_is_released(client, monkeypatch):
    import db

    way = Removal(client, monkeypatch, Console())
    way.console.devices.remove(way.row)
    way.poll()
    # One list without it is not enough, and it is no outage either.
    waiting = way.found()
    assert waiting["id"] == way.switch["id"]
    assert waiting["latest"]["reason"].startswith("Removed from UniFi")
    assert waiting["latest"]["serial"] == way.switch["latest"]["serial"]
    assert way.down() == []
    way.poll(2)
    assert way.found() is None and way.down() == []
    with db.engine.connect() as c:
        for table in ("samples", "issues", "wired_reports"):
            left = db.run(
                c, f"SELECT COUNT(*) FROM {table} WHERE device=:i", i=way.switch["id"]
            ).scalar()
            assert left == 0, table
        actor = db.run(
            c, "SELECT actor FROM audit WHERE action LIKE 'release device%'"
        ).scalars()
        assert list(actor) == ["UniFi console lake-house"]
    # Its history is kept, as for a device that a person offboards.
    archive = client.get("/archives").json()
    assert [a["name"] for a in archive] == ["garage-switch"]
    assert archive[0]["summary"]["serial"] == way.switch["latest"]["serial"]
    # Adopted again: it is added again.
    way.console.devices.append(way.row)
    way.poll()
    assert way.found()["name"] == "garage-switch"


def test_a_switch_that_comes_back_in_time_stays(client, monkeypatch):
    way = Removal(client, monkeypatch, Console())
    way.console.devices.remove(way.row)
    way.poll(2)
    way.console.devices.append(way.row)
    way.poll()
    assert way.found()["latest"]["status"] == "online"
    way.console.devices.remove(way.row)
    way.poll(2)  # the count starts again
    assert way.found()["id"] == way.switch["id"]


def test_only_a_whole_device_list_releases_a_switch(client, monkeypatch):
    """Offline, unreachable, refused, cut off or unknown: the switch stays."""
    way = Removal(client, monkeypatch, Console())
    keep = way.switch["id"]
    way.row["state"] = "OFFLINE"
    way.poll(6, minutes=600)
    assert way.found()["id"] == keep and way.down() == ["Offline in UniFi"]
    way.row["state"] = "ONLINE"
    way.poll()

    way.console.devices.remove(way.row)
    way.console.key = "another-key"  # the API key was revoked
    way.poll(6, minutes=600)
    assert way.result["status"] == "error" and way.found()["id"] == keep
    way.console.key = KEY
    way.console.limit_after = 0  # every read is refused
    way.poll(6, minutes=600)
    assert way.found()["id"] == keep
    way.console.limit_after = None

    # The console counts more devices than it sends.
    page = way.console.page

    def short(request, rows):
        answer = page(request, rows)
        if not request.url.path.endswith("/devices"):
            return answer
        body = answer.json()
        if body["offset"]:
            body["data"] = []
        return httpx.Response(200, json=body | {"totalCount": len(rows) + 1})

    way.console.page = short
    way.poll(6, minutes=600)
    assert way.result["unifi"]["listed"] is False
    assert way.found()["id"] == keep
    assert way.down() == ["No longer reported by the UniFi console"]
    way.console.page = page
    way.poll(2)
    assert way.found()["id"] == keep  # only whole lists were counted
    way.poll()
    assert way.found() is None


def test_an_empty_console_waits_a_day_before_a_switch_is_released(client, monkeypatch):
    way = Removal(client, monkeypatch, Console())
    way.console.devices.clear()
    way.poll(5, minutes=60)
    assert way.result["unifi"]["listed"] is True
    assert way.found()["id"] == way.switch["id"]
    way.poll(3, minutes=600)
    assert way.found() is None


def test_a_switch_in_use_is_released_when_that_ends(client, monkeypatch):
    import db

    way = Removal(client, monkeypatch, Console())
    with db.engine.begin() as c:
        db.run(
            c,
            """INSERT INTO port_jobs(id,device,port,kind,state,actor,requested)
            VALUES('j',:d,'Port 1','apply','queued','admin',:t)""",
            d=way.switch["id"],
            t=db.now(),
        )
    way.console.devices.remove(way.row)
    way.poll(4)
    assert way.found()["id"] == way.switch["id"]
    with db.engine.begin() as c:
        db.run(c, "UPDATE port_jobs SET state='failed'")
    way.poll()
    assert way.found() is None


@pytest.mark.parametrize("serial", [True, False])
def test_a_switch_keeps_its_device_when_unifi_changes_its_id(
    client, monkeypatch, serial
):
    """The classic reads and the Network API number the same switch differently."""
    import db

    way = Removal(client, monkeypatch, Console())
    if not serial:  # stored by a release that kept no serial number
        latest = {k: v for k, v in way.switch["latest"].items() if k != "serial"}
        with db.engine.begin() as c:
            db.run(
                c,
                "UPDATE devices SET latest=:l WHERE id=:i",
                l=json.dumps(latest),
                i=way.switch["id"],
            )
    way.row["id"] = "classic00000000000000001"
    way.poll(4)
    kept = way.found()
    assert kept["id"] == way.switch["id"] and kept["latest"]["status"] == "online"
    with db.engine.connect() as c:
        members = db.run(
            c, "SELECT member FROM devices WHERE parent=:p", p=way.uid
        ).scalars()
        assert list(members) == ["classic00000000000000001"]
