"""Stratum Flare belongs to each site: nothing at one site changes another."""

import db
import firewall_feeds as ff
import flare
import flare_known as fk
import flare_meraki as fm
import plugins
from test_app import login
from test_connectors import SITE
from test_flare import (
    ATTACKER,
    DAY,
    SCANNER,
    bravo,
    firewall,
    flow,
    packed,
    plug,
    scan,
    told,
)
from test_flare_link import public, stranger

__all__ = ["firewall", "public", "stranger"]
ONCE = "185.220.101.40"
HQ, NORTH = "Bravo HQ", "Bravo North"


def configs(tenant, *sites):
    with db.engine.connect() as c:
        return {s: ff.config(c, tenant, s) for s in sites}


def plugin(client, **body):
    return client.post("/plugins", json={"plugin": "flare", **body})


def state(client):
    found = client.get("/plugins").json()["plugins"]
    return next(p for p in found if p["key"] == "flare")


def test_one_site_turns_on_alone(client, firewall):
    other = bravo(client, (HQ, NORTH, "Bravo South"))
    told(firewall, scan(SCANNER))
    login(client, "bravo-admin")
    # There is no "every site" to choose, and the server takes none.
    assert state(client)["single"]
    assert plugin(client, everywhere=True).status_code == 422
    assert plugin(client, sites={HQ: True}).is_success
    assert [s["site"] for s in state(client)["sites"] if s["on"]] == [HQ]
    with db.engine.connect() as c:
        assert flare.places(c)[other] == {HQ}
        assert flare.places(c)["default"] == {SITE}  # as it was
    # A site that comes later does not have it.
    with db.engine.begin() as c:
        db.run(c, "INSERT INTO sites(tenant,name) VALUES(:t,'Bravo New')", t=other)
        assert plugins.sites(c, other, "flare") == {HQ}


def test_a_site_that_is_off_neither_reports_nor_blocks(client, firewall):
    other = bravo(client, (HQ, NORTH))
    plug(other, HQ)
    for port in (22, 23, 445, 3389, 5900):
        flow(NORTH, ATTACKER, "93.184.216.34", port, "block", other)
        flow(HQ, SCANNER, "93.184.216.34", port, "block", other)
    flare.make()
    ff.run_due()
    with db.engine.connect() as c:
        assert set(flare.latest(c)) == {SCANNER}  # nothing from the site that is off
        assert fm.addresses(c, other, HQ) == [SCANNER]
        assert fm.addresses(c, other, NORTH) == []
    got = configs(other, HQ, NORTH)
    assert set(got[HQ]["lists"]) == {"flare"} and got[NORTH] is None


def test_the_settings_of_a_site_are_its_own(client, firewall):
    other = bravo(client, (HQ, NORTH))
    plug(other, HQ, NORTH)
    told(firewall, [*scan(SCANNER), *scan(ONCE)])
    for port in (22, 23, 445, 3389, 5900):
        flow(HQ, SCANNER, "93.184.216.34", port, "block", other)
    flare.make()
    ff.run_due()
    before = configs(other, NORTH) | configs("default", SITE)
    login(client, "bravo-admin")
    done = client.post("/flare/site", json={"site": HQ, "level": "medium", "days": 7})
    assert done.json() == {"site": HQ, "level": "medium", "days": 7, "trial": 0}
    assert "flare:medium:7" in ff.run_due()
    assert packed("flare:medium:7") == ([SCANNER], 1)
    assert configs(other, NORTH) | configs("default", SITE) == before
    with db.engine.connect() as c:
        assert fm.addresses(c, other, HQ) == [SCANNER]
        assert fm.addresses(c, other, NORTH) == sorted([ONCE, SCANNER], key=lambda x: tuple(map(int, x.split("."))))  # fmt: skip
        assert fk.choice(c, other, NORTH) == fk.DEFAULT == ("low", 30)
        assert fk.choice(c, "default", SITE) == fk.DEFAULT
    page = client.get("/flare").json()
    assert {s["site"]: (s["level"], s["days"], s["blocks"]) for s in page["sites"]} == {
        HQ: ("medium", 7, 1),
        NORTH: ("low", 30, 2),
    }
    rows = client.get("/flare/known").json()["rows"]
    assert {x["address"]: (x["state"], x["blocks"]) for x in rows} == {
        SCANNER: ("blocked", 2),
        ONCE: ("some", 1),
    }
    one = client.get("/flare/address", params={"address": ONCE}).json()
    assert one["blocked"] == [NORTH] and one["of"] == 2


def test_the_days_of_one_site_do_not_shorten_or_lengthen_another(client, firewall):
    other = bravo(client, (HQ, NORTH))
    plug(other, HQ, NORTH)
    told(firewall, scan(SCANNER))
    flare.make()
    login(client, "bravo-admin")
    client.post("/flare/site", json={"site": HQ, "days": 90})
    client.post("/flare/site", json={"site": NORTH, "days": 2})
    with db.engine.begin() as c:
        db.run(c, "DELETE FROM firewall_flows")
        db.run(c, "UPDATE flare_reports SET last_seen=last_seen-:s", s=3 * DAY)
    flow(NORTH, SCANNER, "192.0.2.9", 443, tenant=other)
    flow(HQ, SCANNER, "192.0.2.9", 443, tenant=other)
    flare.make()
    ff.run_due()
    assert packed("flare:low:90")[1] == 1 and packed("flare:low:2")[1] == 0
    assert packed()[1] == 1
    # Nor is the site told of what it no longer lists.
    seen = client.get("/threat-intel/seen").json()["matches"]
    assert [m["site"] for m in seen if m["indicator"] == SCANNER] == [HQ]
    with db.engine.begin() as c:
        db.run(c, "UPDATE flare_reports SET last_seen=last_seen-:s", s=40 * DAY)
    flare.make()
    ff.run_due()
    assert packed()[1] == 0 and packed("flare:low:90")[1] == 1
    with db.engine.connect() as c:
        assert fm.addresses(c, "default", SITE) == []


def test_turned_off_the_firewall_gets_an_empty_list(client, firewall, stranger, public):
    """Without an answer it would block with its last copy for good."""
    other = bravo(client, (HQ, NORTH))
    plug(other, HQ, NORTH)
    told(firewall, scan(SCANNER))
    flare.make()
    ff.run_due()
    login(client, "bravo-admin")
    plugin(client, sites={HQ: False})
    ff.run_due()
    assert packed("flare:off") == (["192.0.2.1"], 0)
    got = configs(other, HQ, NORTH)
    assert got[HQ]["lists"]["flare"]["items"] == 0
    assert got[NORTH]["lists"]["flare"]["items"] == 1
    # On again: with the settings it had.
    plugin(client, sites={HQ: True})
    assert configs(other, HQ)[HQ]["lists"]["flare"]["items"] == 1


def test_a_secret_address_follows_its_own_site(client, firewall, stranger, public):
    told(firewall, scan(SCANNER))
    flare.make()
    ff.run_due()
    base = client.post("/flare/link", json={"site": SITE, "enabled": True}).json()["base"]  # fmt: skip
    path = base.partition("example.net")[2] or base[base.index("/stratum/") :]
    assert SCANNER in stranger.get(path + "flare.txt").text
    client.post("/flare/site", json={"site": SITE, "level": "high"})
    ff.run_due()
    assert SCANNER not in stranger.get(path + "flare.txt").text


def test_who_may_change_a_site(client, firewall):
    other = bravo(client, (HQ, NORTH))
    plug(other, HQ)
    login(client, "bravo-admin")
    for site in (NORTH, SITE, "Nowhere"):
        answer = client.post("/flare/site", json={"site": site, "days": 5})
        assert answer.status_code == 404
    with db.engine.connect() as c:
        assert db.run(c, "SELECT * FROM flare_sites WHERE days=5").all() == []


def test_sites_that_got_it_with_every_site(client):
    """Migration 182: it stays on where it was, is marked, and goes no further."""
    login(client)
    other = bravo(client, (HQ, NORTH, "Bravo South"))
    path = next(p for p in db.Path(db.__file__).parent.glob("182.sql"))
    steps = [s for s in path.read_text().split(";") if "INSERT INTO" in s or "UPDATE plugins" in s]  # fmt: skip
    assert len(steps) == 4
    with db.engine.begin() as c:
        db.run(c, "DELETE FROM flare_sites")
        db.run(c, "INSERT INTO plugins VALUES(:t,'flare',1,1,'sam')", t=other)
        db.run(c, "INSERT INTO plugin_sites VALUES(:t,'flare',:s,1,1,'sam')", t=other, s=HQ)  # fmt: skip
        db.run(c, "INSERT INTO plugin_sites VALUES(:t,'flare','Bravo South',0,1,'sam')", t=other)  # fmt: skip
        assert plugins.sites(c, other, "flare") == {HQ, NORTH}
        for step in steps:
            db.run(c, step)
        assert plugins.sites(c, other, "flare") == {HQ, NORTH}
    login(client, "bravo-admin")
    assert not state(client)["everywhere"]

    def marked():
        return {s["site"]: s["unchosen"] for s in client.get("/flare").json()["sites"]}

    assert marked() == {HQ: False, NORTH: True}
    # Changing its settings does not say that it was meant to be on.
    client.post("/flare/site", json={"site": NORTH, "days": 9})
    assert marked()[NORTH]
    assert client.post("/flare/site", json={"site": NORTH, "keep": True}).json() == {"site": NORTH, "level": "low", "days": 9, "trial": 0}  # fmt: skip
    assert marked() == {HQ: False, NORTH: False}
    plugin(client, sites={NORTH: False})
    with db.engine.connect() as c:
        assert plugins.sites(c, other, "flare") == {HQ}
