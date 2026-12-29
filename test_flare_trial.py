"""A site that begins with a trial of Stratum Flare blocks nothing yet, and shows what it
would have blocked (flare_known.py)."""

import db
import firewall_feeds as ff
import flare
import flare_hits
import flare_known as fk
import flare_meraki as fm
from test_app import login
from test_connectors import SITE
from test_flare import (
    DAY,
    GUESSER,
    SCANNER,
    bravo,
    firewall,
    flow,
    guesses,
    plug,
    scan,
    told,
)
from test_flare_hits import on_since

__all__ = ["firewall"]
HQ, NORTH = "Bravo HQ", "Bravo North"


def names(tenant, *sites):
    with db.engine.connect() as c:
        return [flare.file_of(c, tenant, s) for s in sites]


def parts(client):
    return {s["site"]: s for s in client.get("/flare").json()["sites"]}


def test_a_new_site_begins_with_a_trial(client, firewall):
    other = bravo(client, (HQ, NORTH))
    plug(other, NORTH)
    told(firewall, [*scan(SCANNER), *guesses(GUESSER)])
    flare.make()
    login(client, "bravo-admin")
    body = {"plugin": "flare", "sites": {HQ: True, NORTH: True}, "trial": 7}
    assert client.post("/plugins", json=body).is_success
    # Only the site that was added. The one that blocks goes on, and so do other clients.
    assert names(other, HQ, NORTH) == [flare.OFF, flare.FILE]
    assert names("default", SITE) == [flare.FILE]
    with db.engine.connect() as c:
        assert fm.addresses(c, other, HQ) == []
        assert len(fm.addresses(c, other, NORTH)) == 2
        assert {n for n, _ in ff._wanted(c)} >= {flare.OFF, flare.FILE}
    on_since(3600)
    # What its firewall lets through is counted, and what it blocks by itself is not.
    flow(HQ, "10.1.1.5", GUESSER, 443, tenant=other)
    flow(HQ, SCANNER, "192.0.2.9", 443, tenant=other)
    flow(HQ, SCANNER, "192.0.2.9", 22, "block", other)
    flare.make()
    here = parts(client)
    assert here[NORTH]["trial"] is None and here[NORTH]["blocks"] == 2
    t = here[HQ]["trial"]
    assert t["on"] and 6 * DAY < t["until"] - db.now() <= 7 * DAY
    assert here[HQ]["blocks"] == 0 and here[HQ]["level"] == "low"
    assert (t["in"], t["out"], t["addresses"]) == (1, 1, 2)
    assert [r["address"] for r in t["rows"]] == [GUESSER, SCANNER]
    # It still reports for the others.
    for port in (22, 23, 445, 3389, 5900):
        flow(HQ, "45.9.22.7", "93.184.216.34", port, "block", other)
    flare.make()
    with db.engine.connect() as c:
        assert "45.9.22.7" in flare.hits(c)


def test_the_trial_ends_by_itself_or_by_hand(client, firewall):
    told(firewall, scan(SCANNER))
    flare.make()
    say = lambda **more: client.post("/flare/site", json={"site": SITE, **more})
    assert say(trial=3).json()["trial"] > db.now()
    assert names("default", SITE) == [flare.OFF]
    # Another setting keeps it.
    assert say(level="medium").json()["trial"] > db.now()
    assert names("default", SITE) == [flare.OFF]
    assert say(trial=0, level="low").json()["trial"] == 0
    assert names("default", SITE) == [flare.FILE]
    say(trial=3)
    with db.engine.begin() as c:
        db.run(c, "UPDATE flare_sites SET trial=:n", n=db.now() - 60)
    assert names("default", SITE) == [flare.FILE]
    t = parts(client)[SITE]["trial"]
    assert not t["on"] and parts(client)[SITE]["blocks"] == 1
    assert say(trial=31).status_code == 422
    assert "trial" in str(client.get("/audit").json())


def test_it_counts_what_the_site_is_set_to_block(client, firewall):
    told(firewall, [*scan(SCANNER), *guesses(GUESSER)])
    flare.make()
    on_since(3600)
    client.post("/flare/site", json={"site": SITE, "level": "medium", "trial": 7})
    flow(SITE, SCANNER, "192.0.2.9", 443)
    flow(SITE, GUESSER, "192.0.2.9", 443)
    flare.make()
    with db.engine.connect() as c:
        found = fk.would(c, "default", SITE, db.now() - DAY)
        assert [r["address"] for r in found["rows"]] == [GUESSER]
        assert flare_hits.KEEP >= fk.TRIAL * DAY
    one = client.get("/flare/address", params={"address": GUESSER}).json()
    assert one["listed"] and one["blocked"] == []
