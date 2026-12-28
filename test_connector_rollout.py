"""Updates go to a test group first, and to the other sites when that went well.

Everything runs on loopback with temporary keys and simulated devices.
"""

import pytest

import db
from conftest import site_exchange
from test_app import login
from test_connector_updates import OLD, report, said
from test_connectors import SITE, prepare

FAR = "far"


def tick(monkeypatch, state, seconds):
    state["t"] += seconds
    for name in state["modules"]:
        monkeypatch.setattr(name, "now", lambda: state["t"])


@pytest.fixture
def fleet(client, monkeypatch):
    """A test site and an automatic one, with a sensor each, and a clock to turn."""
    import client_identity
    import connector_health
    import connector_rollout
    import connector_updates
    import connectors
    import outer_release

    # The code only. The installs around it have their own test below.
    monkeypatch.setattr(outer_release, "target", lambda kind: None)
    first = prepare(client)
    assert client.post("/sites", json={"name": FAR, "location": "", "networks": "10.9.0.0/24"}).is_success  # fmt: skip
    second = client.post("/connectors", json={"site": FAR, "name": "far-1"}).json()
    a = connectors.authenticate("cert-a", first["code"])
    b = connectors.authenticate("cert-b", second["code"])
    modules = (client_identity, connector_health, connector_rollout, connector_updates, connectors, outer_release)  # fmt: skip
    state = {"t": db.now(), "modules": modules}
    tick(monkeypatch, state, 0)
    for who in (a, b):
        site_exchange(who, said(report(updates=False)))
    mode(client, SITE, "test")
    return a, b, lambda seconds: tick(monkeypatch, state, seconds)


def mode(client, site, value):
    assert client.post("/connectors/updates", json={"site": site, "mode": value}).is_success  # fmt: skip


def target():
    import connector_release

    return connector_release.version()


def page(client):
    return client.get("/connectors/overview").json()


def far(client):
    return next(c for c in page(client)["connectors"] if c["site"] == FAR)


def decide(client, action, release=None):
    release = release or page(client)["rollout"]["release"]
    return client.post(
        "/connectors/rollout", json={"action": action, "release": release}
    )


def test_the_other_sites_follow_when_the_test_group_ran_it_long_enough(client, fleet):
    a, b, later = fleet
    old, new = said(report()), said(report(target(), mode="current"))
    assert "update" not in site_exchange(b, old)
    shown = far(client)
    assert shown["update"] == "queued" and "test group" in shown["update_note"]
    assert page(client)["rollout"]["state"] == "waiting"
    # The test site takes it at once. A trial there is not a result yet.
    assert site_exchange(a, old)["update"]
    site_exchange(a, said(report(target(), mode="trial")))
    assert "update" not in site_exchange(b, old)
    site_exchange(a, new)
    rollout = page(client)["rollout"]
    assert rollout["state"] == "testing" and rollout["hours"] == 24
    later(23 * 3600)
    site_exchange(a, new)
    assert "update" not in site_exchange(b, old)
    later(3601)
    site_exchange(a, new)
    assert site_exchange(b, old)["update"]
    assert page(client)["rollout"]["state"] == "open"
    # Passed stays passed, also when the test site goes away afterwards.
    later(3600)
    assert site_exchange(b, old)["update"]


@pytest.mark.parametrize("trouble", ["gone", "back", "ill", "flapping"])
def test_trouble_in_the_test_group_stops_the_release(client, fleet, trouble):
    a, b, later = fleet
    old, new = said(report()), said(report(target(), mode="current"))
    site_exchange(b, old)
    assert site_exchange(a, old)["update"]
    if trouble == "back":
        site_exchange(a, said(report(rejected=[target()], problem="It was rolled back.")))  # fmt: skip
    elif trouble != "gone":
        site_exchange(a, new)
    later(25 * 3600)
    if trouble in ("ill", "flapping"):
        site_exchange(a, new)
    with db.engine.begin() as c:
        if trouble == "ill":
            db.run(
                c,
                """INSERT INTO connector_health(connector,report,problems,updated)
                VALUES(:i,'{}','[["disk-full","high","The disk is 97% full"]]',1)""",
                i=a["uid"],
            )
        if trouble == "flapping":  # connected again two minutes ago
            db.run(
                c,
                "UPDATE site_connectors SET connected_at=last_seen-120 WHERE id=:i",
                i=a["uid"],
            )
    assert "update" not in site_exchange(b, old)
    state = page(client)["rollout"]["state"]
    assert state == ("testing" if trouble == "flapping" else "problem")
    # An administrator can still update one sensor, or let it go everywhere.
    if trouble == "gone":
        assert client.post(f"/connectors/{far(client)['id']}/update").is_success
    else:
        assert decide(client, "release").is_success
    assert site_exchange(b, old)["update"]


def test_hold_back_continue_and_what_the_page_showed(client, fleet):
    a, b, later = fleet
    old, new = said(report()), said(report(target(), mode="current"))
    site_exchange(a, new)
    site_exchange(b, old)
    later(25 * 3600)
    site_exchange(a, new)
    assert decide(client, "hold").is_success
    assert "update" not in site_exchange(b, old)
    rollout = page(client)["rollout"]
    assert (rollout["state"], rollout["by"]) == ("held", "admin")
    assert "Held back by admin" in far(client)["update_note"]
    # A button pressed for a release that is not the newest any more does nothing.
    assert decide(client, "release", "2020.1.1.1").status_code == 409
    assert decide(client, "resume").is_success
    assert site_exchange(b, old)["update"]


def test_without_a_test_group_and_at_manual_sites_nothing_changes(client, fleet):
    _, b, _ = fleet
    old = said(report())
    mode(client, FAR, "manual")
    assert decide(client, "release").is_success
    assert "update" not in site_exchange(b, old)
    assert far(client)["update"] == "available"
    mode(client, FAR, "auto")
    mode(client, SITE, "auto")
    with db.engine.begin() as c:
        db.run(c, "DELETE FROM connector_rollouts")
    assert page(client)["rollout"]["state"] == "off"
    assert site_exchange(b, old)["update"]


def test_a_test_group_that_cannot_take_it_lets_nothing_through(client, fleet):
    a, b, later = fleet
    site_exchange(a, said(report(updates=False)))
    later(100 * 3600)
    site_exchange(a, said(report(updates=False)))
    assert "update" not in site_exchange(b, said(report()))
    rollout = page(client)["rollout"]
    assert rollout["state"] == "waiting" and "right now" in rollout["text"]


def test_other_organizations_follow_the_servers_own_group(client, fleet):
    import connector_rollout

    a, _, later = fleet
    with db.engine.begin() as c:
        db.run(c, "INSERT INTO organizations(id,name,collector) VALUES('other','Other','local')")  # fmt: skip

    def verdict():
        with db.engine.begin() as c:
            part = connector_rollout.parts()["code"]
            t = connector_rollout.now()
            return connector_rollout.decide(c, "other", "code", part, t)

    assert site_exchange(a, said(report()))["update"]
    told = verdict()
    assert told["state"] == "waiting" and "branch" not in told["text"]
    new = said(report(target(), mode="current"))
    site_exchange(a, new)
    later(25 * 3600)
    site_exchange(a, new)
    assert verdict()["state"] == "passed"


def test_the_install_around_the_code_waits_too(client, fleet, monkeypatch):
    import connector_release
    import outer_release

    a, b, later = fleet
    monkeypatch.setattr(outer_release, "target", lambda kind: "2026.12.30.1" if kind in ("docker", "native") else None)  # fmt: skip
    monkeypatch.setattr(outer_release, "offer", lambda kind: {"kind": kind})

    def says(version, kind="docker"):
        code = report(connector_release.version(2), mode="current", api=2, kind=kind)
        return dict(said(code), outer={"kind": kind, "version": version, "updater": True})  # fmt: skip

    # The code is the same everywhere and has run long enough in the test group.
    site_exchange(a, says("2026.12.1.1"))
    later(25 * 3600)
    assert "outer" not in site_exchange(b, says("2026.12.1.1"))
    assert "test group" in far(client)["update_note"]
    assert site_exchange(a, says("2026.12.1.1"))["outer"]
    site_exchange(a, says("2026.12.30.1"))
    assert "outer" not in site_exchange(b, says("2026.12.1.1"))
    later(25 * 3600)
    site_exchange(a, says("2026.12.30.1"))
    assert site_exchange(b, says("2026.12.1.1"))["outer"]
    # The test group has no Linux service to try that one on: one computer goes first,
    # as before.
    later(3600)  # the offer above is over
    assert site_exchange(b, says("2026.12.1.1", "native"))["outer"]


def test_dhcp_agents_do_not_get_ahead_of_the_test_group(client, fleet):
    import client_identity

    a, b, _ = fleet
    site_exchange(b, said(report()))
    with db.engine.begin() as c:
        there = {"id": b["uid"], "tenant": "default", "site": FAR}
        here = {"id": a["uid"], "tenant": "default", "site": SITE}
        assert not client_identity._follows(c, there)
        assert client_identity._follows(c, here)


def test_only_administrators_of_the_whole_organization_decide(client, fleet):
    assert client.post("/connectors/rollout/wait", json={"hours": 4}).is_success
    assert page(client)["rollout"]["hours"] == 4
    assert client.post("/connectors/rollout/wait", json={"hours": 0}).status_code == 422
    with db.engine.connect() as c:
        kept = db.run(c, "SELECT detail FROM audit WHERE action LIKE '%rollout wait%'").scalar()  # fmt: skip
    assert "24" in kept
    login(client, "viewer")
    assert client.post("/connectors/rollout/wait", json={"hours": 1}).status_code == 403
    body = {"action": "release", "release": OLD}
    assert client.post("/connectors/rollout", json=body).status_code == 403
