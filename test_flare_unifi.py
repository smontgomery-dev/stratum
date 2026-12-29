"""Stratum Flare's list and policies on a UniFi gateway (flare_unifi.py), against the
simulated console of unifi_lab.py, which answers as Ubiquiti's OpenAPI document says.
Nothing here was captured from a real one."""

import asyncio
import json
import threading

import httpx
import pytest

import connection_checks
import db
import drivers
import flare_unifi as fu
import poll
import port_config
import site_jobs
import unifi_lab
from conftest import site_exchange
from test_app import login
from test_connectors import EMPTY, SITE
from test_flare import SCANNER, bravo
from test_flare import add as plug_in
from test_flare_hits import off, page
from test_flare_meraki import report
from test_receiver_ports import paired

ONE, TWO = "45.9.20.5", "91.240.118.7"
OTHER = "99999999-9999-4999-8999-999999999999"
INSIDE = ["Internal", "Gateway", "Vpn", "Hotspot", "Dmz", "Cameras"]
CLOUD = "900A6F00301100000000074A6BA90000000007A3387E0000000063EC9853:123456789"


@pytest.fixture
def unifi(client, monkeypatch):
    login(client)
    return made(client, monkeypatch)


def made(client, monkeypatch):
    """A console on the management network, with two policies of the administrator's own."""
    client.post("/sites", json={"name": SITE})
    console = unifi_lab.Console()
    gate = console.firewalls[unifi_lab.SITE]
    gate.console = console
    gate.allow("Web server", "External", "Internal")
    gate.allow("Guests out", "Hotspot", "External")
    monkeypatch.setattr(fu, "TRANSPORT", console.transport())
    monkeypatch.setattr(port_config, "enabled", lambda c: True)
    body = {"name": "gw", "address": "192.0.2.9", "site": SITE, "platform": "unifi", "username": "default", "password": unifi_lab.KEY}  # fmt: skip
    answer = client.post("/devices", json=body)
    assert answer.is_success, answer.text
    gate.uid = answer.json()["id"]
    allow(client, gate)
    plug_in(client)
    report(ONE, "2606:4700:1::5", TWO)
    return gate


def allow(client, gate, on=True):
    sent = client.post(f"/devices/{gate.uid}/unifi-config/access", json={"config": on})
    assert sent.is_success, sent.text


def ask(client, gate, take=lambda: asyncio.run(connection_checks.once()), **more):
    """The page's request, with a worker beside it as in production."""
    stop = threading.Event()

    def worker():
        while not stop.is_set():
            take()
            stop.wait(0.02)

    side = threading.Thread(target=worker)
    side.start()
    try:
        return client.post("/flare/firewall", json={"device": gate.uid, **more}).json()
    finally:
        stop.set()
        side.join()


def turn_on(client, gate, **more):
    seen = ask(client, gate, **more)
    done = ask(client, gate, approve=seen["approve"], **more)
    assert {x["state"] for x in done["lines"]} <= {"done", "ready"}, done
    return seen, done


def held(gate):
    """The addresses in Stratum's list."""
    (found,) = gate.lists.values()
    assert (found["name"], found["type"]) == (fu.LIST, "IPV4_ADDRESSES")
    return [i["value"] for i in found["items"]]


def mine(gate):
    return [p for p in gate.policies.values() if p["name"].startswith(fu.NAME)]


def kept():
    with db.engine.connect() as c:
        return db.run(c, "SELECT * FROM flare_unifi").mappings().first()


def poll_now(gate, ago=fu.SPACE + 60):
    """The next poll of the console, half an hour after the last write."""
    with db.engine.begin() as c:
        db.run(
            c,
            "UPDATE flare_unifi SET written=written-:s,tried=tried-:s WHERE written>0",
            s=ago,
        )
        db.run(c, "UPDATE devices SET due=0,until_at=0 WHERE parent IS NULL")
    assert asyncio.run(poll.once(drivers.UniFi(gate.console.transport())))


# ------------------------------------------------------------------ from the page


def test_review_confirm_and_remove(client, unifi):
    site = next(s for s in page(client)["sites"] if s["site"] == SITE)
    assert site["firewalls"] == [{"id": unifi.uid, "name": "gw", "platform": "unifi"}]
    before = json.dumps([unifi.policies, list(unifi.order.values())])
    seen, _ = turn_on(client, unifi)
    assert [(x["part"], x["state"]) for x in seen["lines"]] == [("list", "change"), ("inbound", "change"), ("outbound", "change")]  # fmt: skip
    assert "from these addresses to the zones Internal, Gateway, Vpn, Hotspot, Dmz, Cameras." in seen["lines"][1]["detail"]  # fmt: skip
    assert "Gateway" not in seen["lines"][2]["detail"]
    assert held(unifi) == [ONE, TWO]  # IPv4 only
    for zone in INSIDE:
        assert unifi.between("External", zone)[0] == f"Stratum Flare: External to {zone}"  # fmt: skip
        if zone != "Gateway":
            assert unifi.between(zone, "External")[0] == f"Stratum Flare: {zone} to External"  # fmt: skip
    assert unifi.between("External", "Internal")[1:] == ["Web server"]
    assert unifi.between("Hotspot", "External")[1:] == ["Guests out"]
    assert len(mine(unifi)) == 11
    assert all(p["action"] == {"type": "BLOCK"} and p["loggingEnabled"] for p in mine(unifi))  # fmt: skip
    state = next(s for s in page(client)["sites"] if s["site"] == SITE)["unifi"]
    assert (state[0]["items"], state[0]["error"]) == (2, None)
    assert {x["state"] for x in ask(client, unifi)["lines"]} == {"ready"}
    with db.engine.connect() as c:
        text = str(db.run(c, "SELECT * FROM audit").all())
    assert "set up on a UniFi gateway" in text and unifi_lab.KEY not in text
    gone = ask(client, unifi, remove=True)
    assert "Delete the 11 policies" in gone["lines"][0]["detail"]
    ask(client, unifi, remove=True, approve=gone["approve"])
    assert not mine(unifi) and not unifi.lists and kept() is None
    left = [o for o in unifi.order.values() if o["beforeSystemDefined"]]
    assert json.dumps([unifi.policies, left]) == before
    assert ask(client, unifi, remove=True)["lines"][0]["state"] == "ready"


def test_a_review_writes_nothing(client, unifi):
    ask(client, unifi)
    ask(client, unifi, remove=True)
    assert not unifi.writes and kept() is None


@pytest.mark.parametrize("lost", [False, True])
def test_everything_is_taken_back(client, unifi, lost):
    """Also what the console took although its answer never came."""
    seen = ask(client, unifi)
    before = json.dumps(unifi.policies)

    def refuse(method, path, body):
        if (
            method == "POST"
            and body.get("name") == "Stratum Flare: External to Hotspot"
        ):
            if not lost:
                return httpx.Response(400, json={"code": "api.firewall.no", "message": "<b>secret"})  # fmt: skip
            unifi.add(body)
            raise httpx.ReadTimeout("")
        return None

    unifi.refuse = refuse
    failed = ask(client, unifi, approve=seen["approve"])["error"]
    assert "taken back" in failed and "secret" not in failed
    if not lost:
        assert "from External to Hotspot (HTTP 400, api.firewall.no)" in failed
    assert json.dumps(unifi.policies) == before and not unifi.lists and kept() is None


def test_what_unifi_saves_differently_is_no_success(client, unifi):
    seen = ask(client, unifi)

    def refuse(method, path, body):
        if method == "POST" and path == "/firewall/policies":
            return httpx.Response(201, json=unifi.add(body | {"enabled": False}))
        return None

    unifi.refuse = refuse
    assert "did not save the policies" in ask(client, unifi, approve=seen["approve"])["error"]  # fmt: skip
    assert not mine(unifi) and not unifi.lists


def test_a_key_that_may_only_read(client, unifi):
    seen = ask(client, unifi)
    unifi.refuse = lambda m, p, b: httpx.Response(403) if m != "GET" else None
    assert "did not let this API key" in ask(client, unifi, approve=seen["approve"])["error"]  # fmt: skip
    assert kept() is None


def test_changed_since_the_review(client, unifi):
    seen = ask(client, unifi)
    unifi.zones.append({"id": OTHER, "name": "Lab", "networkIds": [], "metadata": {"origin": "USER_DEFINED"}})  # fmt: skip
    assert "changed since you checked" in ask(client, unifi, approve=seen["approve"])["error"]  # fmt: skip
    turn_on(client, unifi)
    assert unifi.between("Lab", "External") == ["Stratum Flare: Lab to External"]


def test_a_new_zone_and_a_changed_policy_are_made_good(client, unifi):
    turn_on(client, unifi)
    mine(unifi)[0]["enabled"] = False
    unifi.zones.append({"id": OTHER, "name": "Lab", "networkIds": [], "metadata": {"origin": "USER_DEFINED"}})  # fmt: skip
    seen, _ = turn_on(client, unifi)
    assert "to the zones Internal, Lab." in seen["lines"][1]["detail"]
    assert "are replaced" in seen["lines"][1]["detail"]
    assert len(mine(unifi)) == 13 and all(p["enabled"] for p in mine(unifi))
    assert len(unifi.lists) == 1


def test_where_it_does_not_start(client, unifi, monkeypatch):
    allow(client, unifi, False)
    assert "may only read this controller" in ask(client, unifi)["detail"]
    allow(client, unifi)
    unifi.refuse = lambda m, p, b: httpx.Response(404, json={})
    assert "no zone-based firewall" in ask(client, unifi)["error"]
    unifi.refuse = lambda m, p, b: None
    unifi.zones[:] = []
    assert "no zone-based firewall" in ask(client, unifi)["error"]
    monkeypatch.setattr(port_config, "enabled", lambda c: False)
    assert "Device changes are turned off" in ask(client, unifi)["detail"]
    assert not unifi.writes


def test_nobody_else_can(client, unifi):
    bravo(client)
    login(client, "bravo-admin")
    answer = client.post("/flare/firewall", json={"device": unifi.uid})
    assert answer.status_code == 404


def account(client, unifi, address, *login):
    with db.engine.begin() as c:
        db.run(
            c,
            "UPDATE devices SET address=:a,secret=:s WHERE id=:i",
            a=address,
            s=db.vault().encrypt(json.dumps(login).encode()).decode(),
            i=unifi.uid,
        )


def test_a_console_behind_the_cloud(client, unifi, monkeypatch):
    cloud = unifi_lab.Cloud({CLOUD: ("HQ", unifi.console)})
    monkeypatch.setattr(fu, "TRANSPORT", cloud.transport())
    account(client, unifi, f"api.ui.com/{CLOUD}/default", "@key", cloud.key)
    turn_on(client, unifi)
    assert held(unifi) == [ONE, TWO] and len(mine(unifi)) == 11


def test_a_controller_with_a_user_name(client, unifi):
    account(client, unifi, "unifi.example.com:8443/default", "stratum", "lab-password")
    assert page(client)["sites"][0]["firewalls"] == []
    assert "read with a user name" in ask(client, unifi)["error"]


def test_several_unifi_sites(client, unifi):
    console = unifi.console
    console.sites.append({"id": OTHER, "internalReference": "b2", "name": "Branch"})
    console.sites.append({"id": OTHER[:-1] + "8", "internalReference": "c3", "name": "Switches only"})  # fmt: skip
    console.firewalls[OTHER] = branch = unifi_lab.Firewall(own=())
    account(client, unifi, "192.0.2.9", "all", unifi_lab.KEY)
    seen, _ = turn_on(client, unifi)
    assert len(seen["lines"]) == 6 and "UniFi site Branch" in seen["lines"][3]["detail"]
    assert held(branch) == held(unifi) == [ONE, TWO] and kept()["places"] == 2
    # Taken away at one of them: the other one is kept, and the page says so.
    branch.policies.clear()
    report(SCANNER)
    poll_now(unifi)
    assert held(unifi) == [SCANNER] and "at 1 of 2 UniFi sites" in kept()["error"]


# ------------------------------------------------------------------ keeping it


def test_kept_up_to_date(client, unifi):
    turn_on(client, unifi)
    unifi.writes.clear()
    poll_now(unifi)
    assert not unifi.writes  # the same list
    report(ONE, SCANNER)
    poll_now(unifi, 0)
    assert unifi.writes, dict(kept())  # half an hour had passed before
    unifi.writes.clear()
    report(TWO)
    poll_now(unifi, 0)
    assert not unifi.writes  # not yet half an hour
    poll_now(unifi)
    assert held(unifi) == [TWO] and [w[0] for w in unifi.writes] == ["PUT"]
    assert kept()["asked"] is None and kept()["items"] == 1
    allow(client, unifi, False)
    report(ONE)
    poll_now(unifi)
    assert held(unifi) == [TWO]
    assert "no longer allowed" in page(client)["sites"][0]["unifi"][0]["error"]


def test_a_false_positive_leaves_with_the_next_poll(client, unifi):
    turn_on(client, unifi)
    assert off(client, ONE).is_success
    with db.engine.connect() as c:
        assert db.run(c, "SELECT due FROM devices").scalar() == 0
    poll_now(unifi, 0)
    assert held(unifi) == [TWO]


def test_without_the_plugin_nothing_is_blocked(client, unifi):
    turn_on(client, unifi)
    client.post("/plugins", json={"plugin": "flare", "sites": {SITE: False}})
    poll_now(unifi)
    assert held(unifi) == [fu.EMPTY] and kept()["items"] == 0
    plug_in(client)
    poll_now(unifi)
    assert held(unifi) == [ONE, TWO]


def test_deleted_in_unifi_stays_deleted(client, unifi):
    turn_on(client, unifi)
    for p in mine(unifi):
        del unifi.policies[p["id"]]
        for ids in unifi.pair(p).values():
            ids[:] = [i for i in ids if i != p["id"]]
    unifi.writes.clear()
    report(SCANNER)
    poll_now(unifi)
    poll_now(unifi, 9 * fu.SPACE)
    assert not unifi.writes and kept()["stopped"] == 1
    turn_on(client, unifi)  # confirmed again
    assert held(unifi) == [SCANNER] and kept()["stopped"] == 0


def test_a_failure_is_shown_and_tried_again(client, unifi):
    turn_on(client, unifi)
    report(SCANNER)
    unifi.refuse = lambda m, p, b: httpx.Response(500) if m == "PUT" else None
    poll_now(unifi)
    assert "HTTP 500" in kept()["error"] and not kept()["stopped"]
    unifi.refuse = lambda m, p, b: None
    poll_now(unifi, 60)
    assert held(unifi) == [ONE, TWO]  # an hour between two tries
    poll_now(unifi, fu.AGAIN)
    assert held(unifi) == [SCANNER] and kept()["error"] is None


def test_other_addresses_than_asked_for_are_put_back(client, unifi):
    turn_on(client, unifi)
    report(SCANNER)
    first = []

    def refuse(method, path, body):
        if method == "PUT" and not first:
            first.append(1)
            next(iter(unifi.lists.values()))["items"] = [{"type": "IP_ADDRESS", "value": "8.8.8.8"}]  # fmt: skip
            return httpx.Response(200, json={})
        return None

    unifi.refuse = refuse
    poll_now(unifi)
    assert held(unifi) == [ONE, TWO] and "old ones were put back" in kept()["error"]


def test_a_console_that_is_away_is_tried_again(client, unifi):
    turn_on(client, unifi)
    report(SCANNER)
    online, unifi.console.key = unifi.console.key, "another"
    poll_now(unifi)
    assert kept()["asked"] is None and held(unifi) == [ONE, TWO]
    unifi.console.key = online
    poll_now(unifi, 0)
    assert held(unifi) == [SCANNER]


def test_lost_after_a_restore(client, unifi):
    """The list is there and Stratum no longer knows that it keeps it."""
    turn_on(client, unifi)
    with db.engine.begin() as c:
        db.run(c, "DELETE FROM flare_unifi")
    report(SCANNER)
    seen, _ = turn_on(client, unifi)
    assert [x["state"] for x in seen["lines"]] == ["change", "ready", "ready"]
    assert held(unifi) == [SCANNER] and len(mine(unifi)) == 11


def test_over_the_relay_of_a_site(client, monkeypatch):
    """The review, the setup and a renewal at a console only a Stratum Relay reaches."""
    _, identity = paired(client)
    gate = made(client, monkeypatch)

    def relay():
        with db.engine.begin() as c:
            db.run(c, "UPDATE devices SET due=due+9999")
        assert not asyncio.run(connection_checks.once())  # not this server's own
        job = site_exchange(identity, EMPTY).get("check")
        if job:
            assert "tenant" not in job
            done = asyncio.run(site_jobs.perform("check", job))
            site_exchange(identity, EMPTY | {"check": done})

    turn_on(client, gate, take=relay)
    assert held(gate) == [ONE, TWO] and len(mine(gate)) == 11
    report(SCANNER)
    with db.engine.begin() as c:
        db.run(c, "UPDATE flare_unifi SET written=1")
        db.run(c, "UPDATE devices SET until_at=0")
        db.run(c, "UPDATE devices SET due=0 WHERE id=:i", i=gate.uid)
    observe = site_jobs.observe

    async def simulated(*args, **more):
        driver = drivers.UniFi(gate.console.transport())
        return await observe(*args, driver, **more)

    monkeypatch.setattr(site_jobs, "observe", simulated)
    job = site_exchange(identity, EMPTY)["poll"]
    assert job["flare"] == {"items": [SCANNER]}
    assert site_jobs.limit("poll", job) == site_jobs.LONG_POLL
    done = asyncio.run(site_jobs.perform("poll", job))
    assert done["result"]["_flare"]["code"] == "ok", done["result"]
    site_exchange(identity, EMPTY | {"poll": done})
    assert held(gate) == [SCANNER] and kept()["written"] > 1
    assert kept()["asked"] is None


def test_the_key_goes_nowhere_else(unifi):
    seen = []

    def elsewhere(request):
        seen.append(request.url.host)
        return httpx.Response(302, headers={"location": "https://example.net/x"})

    task = {"op": "unifi-read", "remove": False, "approve": "", "items": [ONE]}
    found = asyncio.run(fu.run("192.0.2.9", ["default", unifi_lab.KEY], task, httpx.MockTransport(elsewhere)))  # fmt: skip
    assert found["status"] == "error" and set(seen) == {"192.0.2.9"}
