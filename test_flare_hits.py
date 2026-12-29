"""Stratum Flare's hits, and taking an address off the list as a mistake."""

import pytest

import db
import firewall_feeds as ff
import flare
import flare_hits
import threat_feeds as tf
from test_app import login
from test_connectors import SITE
from test_flare import (
    ATTACKER,
    DAY,
    GUESSER,
    SCANNER,
    attack,
    bravo,
    firewall,
    flow,
    guesses,
    listed,
    packed,
    plug,
    scan,
    told,
)

__all__ = ["firewall"]
SHOP = "93.184.217.70"


def on_since(seconds):
    with db.engine.begin() as c:
        db.run(c, "UPDATE flare_reports SET listed=listed-:s", s=seconds)


def off(client, address, **more):
    return client.post("/flare/false", json={"address": address, **more})


def page(client, **query):
    return client.get("/flare", params=query).json()


# ------------------------------------------------------------------ fewer mistakes


def test_a_mail_program_that_looks_for_its_server_is_no_scan(firewall):
    ports = (25, 80, 110, 143, 443, 465, 587, 993, 995)
    told(firewall, [*scan(SHOP, ports), *scan(SCANNER, (*ports, 22, 23, 3389, 5900))])
    assert set(listed()) == {SCANNER}


def test_large_services_are_never_listed(firewall):
    """Anybody can write these senders on a scan."""
    for ip in ("52.97.1.1", "40.107.3.4", "142.250.1.1", "20.190.130.1"):
        told(firewall, [*scan(ip), *guesses(ip)])
    told(firewall, scan("34.64.1.1"))  # a customer's server at Google
    assert set(listed()) == {"34.64.1.1"}


def test_a_service_used_before_the_weekend_is_still_in_use(firewall):
    told(firewall, scan(SHOP))
    assert set(listed()) == {SHOP}
    flow(SITE, "192.0.2.50", SHOP, 443, at=db.now() - 3 * DAY)
    assert listed() == {}


# ------------------------------------------------------------------ taking one off


def test_taken_off_for_everybody_and_not_back_by_itself(client, firewall):
    told(firewall, [*guesses(GUESSER), *scan(SCANNER)])
    flare.make()
    ff.run_due()
    before = flare.make()
    assert off(client, GUESSER, note="Partner office").json() == {"address": GUESSER, "listed": False}  # fmt: skip
    # At once from the page and the warnings, and with the next file from the firewalls.
    with db.engine.connect() as c:
        assert set(flare.hits(c)) == {SCANNER}
    assert [x["address"] for x in page(client)["listed"]] == [SCANNER]
    assert ff.run_due() == ["flare"] and packed() == ([SCANNER], 1)
    told(firewall, guesses(GUESSER, 9))
    assert (before, flare.make()) == (2, 1)
    row = page(client)["removed"][0]
    assert (row["address"], row["note"], row["everybody"], row["undo"]) == (GUESSER, "Partner office", True, True)  # fmt: skip
    # Unlike the allowlist, the public lists still count.
    with db.engine.connect() as c:
        assert tf.allowlist(c)["ips"] == []
    assert off(client, GUESSER, undo=True).is_success
    assert flare.make() == 2 and page(client)["removed"] == []
    assert off(client, GUESSER, undo=True).status_code == 404
    actions = str(client.get("/audit").json())
    assert "taken off as a false positive" in actions and "may list an address" in actions  # fmt: skip


def test_taken_off_while_a_round_runs(client, firewall, monkeypatch):
    told(firewall, guesses(GUESSER))
    collect = flare.collect

    def slow(c, now=None):
        found = collect(c, now)
        c.commit()
        assert off(client, GUESSER).is_success
        return found

    monkeypatch.setattr(flare, "collect", slow)
    flare.make()
    with db.engine.connect() as c:
        assert flare.hits(c) == {}


@pytest.mark.parametrize("text", ["nonsense", "10.1.2.3", "93.184.216.0/24", "0.0.0.0"])
def test_only_one_public_address(client, firewall, text):
    assert off(client, text).status_code == 422
    assert client.get("/flare/address", params={"address": text}).status_code == 422


def test_an_organization_takes_back_only_what_it_said(client, firewall):
    other = bravo(client)
    plug(other, "Bravo HQ")
    told(firewall, guesses(GUESSER))
    with db.engine.begin() as c:
        db.run(c, "INSERT INTO firewalls(id,tenant,site,name,address,created,actor) SELECT 'b',:t,'Bravo HQ','FG','192.0.2.9',created,'x' FROM firewalls LIMIT 1", t=other)  # fmt: skip
    told("b", [*guesses(GUESSER), *guesses(ATTACKER)], other, "Bravo HQ")
    flare.make()
    login(client, "bravo-admin")
    assert off(client, GUESSER).json()["listed"]  # the first organization saw it too
    assert not off(client, ATTACKER).json()["listed"]
    flare.make()
    got = page(client)
    assert [x["address"] for x in got["listed"]] == [GUESSER]
    assert got["mine"]["total"] == 0
    assert all(x["undo"] and not x["everybody"] for x in got["removed"])
    login(client)
    assert page(client)["removed"] == []
    assert off(client, GUESSER, note="Only for us").is_success
    login(client, "bravo-admin")
    seen = [x for x in page(client)["removed"] if x["everybody"]]
    # They learn that it is off, not who did it or why, and cannot put it back.
    assert [(x["note"], x["by"], x["undo"]) for x in seen] == [("", "", False)]
    assert not client.get("/flare/address", params={"address": SHOP}).json()["spared"]


# ------------------------------------------------------------------ hits


def test_hits_count_from_when_it_is_listed(client, firewall):
    told(firewall, [*guesses(GUESSER), *scan(SCANNER)])
    flare.make()
    assert page(client)["hits"]["rows"] == []  # what put it there is no hit
    on_since(DAY // 2)
    now = db.now()
    for n in range(3):
        flow(SITE, GUESSER, f"192.0.2.{n + 1}", 443, "block", at=now - 60 - n)
        flow(SITE, f"192.0.2.{n + 1}", GUESSER, 443, "block", at=now - 60 - n)
    flow(SITE, GUESSER, "192.0.2.9", 25, at=now - 90)
    flow(SITE, "93.184.216.99", "192.0.2.9", 25, "block", at=now - 90)
    flare.make()
    for _ in range(2):  # a second round counts nothing twice
        flare.make()
        got = page(client)["hits"]
        row = got["rows"][0]
        assert (row["address"], row["in"], row["out"], row["passed"]) == (GUESSER, 3, 3, 1)  # fmt: skip
        assert row["sites"] == [f"Default › {SITE}"] or row["sites"][0].endswith(f"› {SITE}")  # fmt: skip
        assert row["doubt"] and row["last"] == now - 60
    assert sum(x["in"] for x in got["daily"]) == got["blocked_in"]
    assert len(page(client, days=30)["hits"]["daily"]) == 30
    assert client.get("/flare?days=99").status_code == 422
    one = client.get("/flare/address", params={"address": GUESSER}).json()
    assert one["listed"] and one["kind"] == "attack" and one["why"] == [flare.GUESSED]
    assert sum(h["blocked"] for h in one["hits"]) == 6
    assert {(p["way"], p["blocked"]) for p in one["peers"]} == {("in", True), ("in", False), ("out", True)}  # fmt: skip


def test_hits_stay_when_the_logs_and_the_address_are_gone(client, firewall):
    told(firewall, [attack(ATTACKER)] * 3)
    flare.make()
    on_since(3600)
    flow(SITE, ATTACKER, "192.0.2.1", 22, "block", at=db.now() - 30)
    flare.make()
    with db.engine.begin() as c:
        db.run(c, "DELETE FROM firewall_flows")
        db.run(c, "DELETE FROM firewall_events")
        db.run(c, "UPDATE flare_reports SET last_seen=last_seen-:s", s=31 * DAY)
    flare.make()
    got = page(client)
    assert got["total"] == 0 and got["hits"]["of_list"] == 0
    assert [(r["in"], r["kind"]) for r in got["hits"]["rows"]] == [(1, None)]
    flare.make(db.now() + flare_hits.KEEP + 2 * DAY)
    with db.engine.connect() as c:
        assert db.run(c, "SELECT * FROM flare_hits").all() == []


def test_hits_of_others_stay_with_them(client, firewall):
    other = bravo(client)
    plug(other, "Bravo HQ")
    told(firewall, guesses(GUESSER))
    flare.make()
    on_since(3600)
    flow(SITE, GUESSER, "192.0.2.1", 22, "block", at=db.now() - 30)
    flow("Bravo HQ", GUESSER, "192.0.2.77", 22, "block", other, db.now() - 30)
    flare.make()
    assert page(client)["hits"]["blocked_in"] == 2  # the platform sees all
    assert page(client, site=SITE)["hits"]["blocked_in"] == 1
    login(client, "bravo-admin")
    got = page(client)["hits"]
    assert got["blocked_in"] == 1 and got["rows"][0]["sites"] == ["Bravo HQ"]
    text = client.get("/flare/address", params={"address": GUESSER}).text
    assert SITE not in text and "192.0.2.77" in text
