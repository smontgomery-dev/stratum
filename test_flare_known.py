"""Stratum Flare's address database and its threat levels (flare_known.py)."""

import db
import firewall_feeds as ff
import flare
import flare_known as fk
import flare_meraki
from test_app import login
from test_connectors import SITE
from test_firewall_feeds import FEEDS, listed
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
    packed,
    plug,
    scan,
    told,
)
from test_flare_hits import off, page

__all__ = ["firewall"]
ONCE = "185.220.101.40"
SITES = ("Bravo HQ", "Bravo North", "Bravo South")


def known(client, **query):
    answer = client.get("/flare/known", params=query)
    assert answer.is_success, answer.text
    return answer.json()


def levels(client, **query):
    return {x["address"]: x["level"] for x in known(client, **query)["rows"]}


def scanned(site, ip, tenant, ports=(22, 23, 445, 3389, 5900), at=None):
    for port in ports:
        flow(site, ip, "93.184.216.34", port, "block", tenant, at)


def test_the_level_is_the_number_of_sites(client, firewall):
    other = bravo(client, SITES)
    plug(other, *SITES)
    told(firewall, [*scan(SCANNER), *scan(ATTACKER), *guesses(GUESSER)])
    flare.make()
    assert levels(client) == {SCANNER: "low", ATTACKER: "low", GUESSER: "medium"}
    scanned("Bravo HQ", SCANNER, other)
    scanned("Bravo HQ", ATTACKER, other)
    scanned("Bravo North", ATTACKER, other)
    flare.make()
    assert levels(client) == {ATTACKER: "high", SCANNER: "medium", GUESSER: "medium"}
    assert known(client)["rows"][0]["address"] == ATTACKER
    assert page(client)["levels"] == {"low": 0, "medium": 2, "high": 1}
    assert set(levels(client, level="medium")) == {SCANNER, GUESSER}
    assert levels(client, q="45.9") == {ATTACKER: "high"}
    assert known(client, q="'; DROP")["total"] == 0
    assert client.get("/flare/known?level=worst").status_code == 422


def test_what_counts_as_seen_elsewhere(client, firewall):
    other = bravo(client, SITES)
    plug(other, *SITES)
    told(firewall, scan(SCANNER))
    told(firewall, scan("185.220.101.40"))
    # One try at remote desktop is enough for an address that is already reported. Web and
    # mail are not: there Flare's own rule may be what blocked it.
    scanned("Bravo HQ", SCANNER, other, (3389,))
    scanned("Bravo HQ", "185.220.101.40", other, (443, 25, 993))
    scanned("Bravo North", "185.220.101.41", other, (3389,))  # reported nowhere
    flare.make()
    assert levels(client, show="all") == {SCANNER: "medium", "185.220.101.40": "low"}


def test_it_remembers_after_an_address_left_the_list(client, firewall):
    told(firewall, scan(SCANNER))
    flare.make()
    later = db.now() + 5 * DAY
    with db.engine.begin() as c:
        db.run(c, "UPDATE flare_reports SET last_seen=last_seen-:s", s=40 * DAY)
    flare.make(later)
    assert known(client)["total"] == 0
    row = known(client, show="all")["rows"][0]
    assert (row["address"], row["state"]) == (SCANNER, "quiet")
    # The level counts 30 days, the database keeps 90.
    with db.engine.begin() as c:
        db.run(c, "UPDATE flare_known SET last_seen=last_seen-:s", s=40 * DAY)
    assert levels(client, show="all") == {SCANNER: "low"}
    flare.make(later + fk.KEEP)
    assert known(client, show="all")["total"] == 0


def test_an_attack_and_other_threat_lists_count_more(client, firewall):
    told(firewall, [*scan(SCANNER), *scan(ONCE), *guesses(GUESSER), *[attack(ATTACKER)] * 3])  # fmt: skip
    flare.make()
    assert levels(client) == {SCANNER: "low", ONCE: "low", GUESSER: "medium", ATTACKER: "medium"}  # fmt: skip
    listed(FEEDS)  # SCANNER on one list, GUESSER and ATTACKER on two
    flare.make()
    assert levels(client) == {SCANNER: "medium", ONCE: "low", GUESSER: "high", ATTACKER: "high"}  # fmt: skip
    assert page(client)["levels"] == {"low": 1, "medium": 1, "high": 2}
    names = {x["address"]: x["lists"] for x in known(client)["rows"]}
    assert len(names[GUESSER]) == 2 and names[ONCE] == []
    one = client.get("/flare/address", params={"address": GUESSER}).json()
    assert (one["level"], one["lists"]) == ("high", names[GUESSER])
    # A list that only adds context says nothing about a threat.
    with db.engine.connect() as c:
        assert fk.lists(c, ["151.101.1.1"]) == {}
    # It goes down again when the list drops it.
    listed({**FEEDS, "blocklist_de": []})
    flare.make()
    assert levels(client)[SCANNER] == "low"


def test_the_firewalls_block_from_a_level(client, firewall):
    other = bravo(client, SITES)
    plug(other, *SITES)
    told(firewall, [*scan(SCANNER), *scan(ONCE)])
    scanned("Bravo HQ", SCANNER, other)
    flare.make()
    ff.run_due()
    assert packed() == (sorted([SCANNER, ONCE]), 2)  # every level, as before
    assert page(client)["sites"][0]["level"] == "low"
    assert client.post("/flare/site", json={"site": SITE, "level": "medium"}).is_success
    assert "flare:medium:30" in ff.run_due()
    assert packed("flare:medium:30") == ([SCANNER], 1)
    assert packed() == (sorted([SCANNER, ONCE]), 2)  # Bravo's sites, as before
    with db.engine.connect() as c:
        assert flare_meraki.addresses(c, "default", SITE) == [SCANNER]
        assert set(flare.hits(c)) == {SCANNER, ONCE}  # still a warning
    got = page(client)
    assert (got["total"], got["attackers"], got["scanners"]) == (1, 0, 2)
    states = {x["address"]: x["state"] for x in known(client)["rows"]}
    assert states == {SCANNER: "blocked", ONCE: "below"}
    # Seen at a second site it is blocked by itself.
    with db.engine.begin() as c:
        flare.stamp(c)
    scanned("Bravo HQ", ONCE, other, (3389,))
    flare.make()
    assert "flare:medium:30" in ff.run_due() and packed("flare:medium:30")[1] == 2
    client.post("/flare/site", json={"site": SITE, "level": "high"})
    ff.run_due()
    assert packed("flare:high:30") == (["192.0.2.1"], 0)
    assert (
        client.post("/flare/site", json={"site": SITE, "level": "none"}).status_code
        == 422
    )
    assert "blocks differently at a site" in str(client.get("/audit").json())


def test_clients_share_it_and_learn_nothing_about_each_other(client, firewall):
    other = bravo(client, SITES)
    plug(other, *SITES)
    told(firewall, [*scan(SCANNER), *guesses(GUESSER)])
    scanned("Bravo HQ", SCANNER, other)
    flare.make()
    [row] = known(client, q=SCANNER)["rows"]
    assert row["seen"] == 2 and len(row["by"]) == 2 and "Bravo › Bravo HQ" in row["by"]
    login(client, "bravo-admin")
    answer = known(client)
    assert {x["address"]: x["mine"] for x in answer["rows"]} == {SCANNER: ["Bravo HQ"], GUESSER: []}  # fmt: skip
    assert not any({"by", "seen"} & set(x) for x in answer["rows"])
    assert f'"{SITE}"' not in str(answer).replace("'", '"')
    assert set(levels(client, show="mine")) == {SCANNER}
    assert (
        client.post("/flare/site", json={"site": SITE, "level": "high"}).status_code
        == 404
    )


def test_what_leaves_it(client, firewall):
    other = bravo(client, SITES)
    plug(other, "Bravo HQ")
    told(firewall, [*scan(SCANNER), *[attack(ATTACKER)] * 3])
    scanned("Bravo HQ", SCANNER, other)
    flare.make()
    assert off(client, ATTACKER).is_success  # a false positive, at once and for good
    flare.make()
    assert levels(client, show="all") == {SCANNER: "medium"}
    with db.engine.begin() as c:
        db.run(c, "DELETE FROM plugin_sites WHERE tenant=:t", t=other)
    flare.make()
    assert levels(client, show="all") == {SCANNER: "low"}
    # On the allowlist: clients no longer see it, a platform administrator sees why.
    body = {"allow_ips": [SCANNER]}
    assert client.post("/threat-intel/settings", json=body).is_success
    assert [x["state"] for x in known(client, show="all")["rows"]] == ["spared"]


def test_pages(client, firewall):
    told(firewall, [x for n in range(fk.PAGE + 5) for x in scan(f"45.9.21.{n + 1}")])
    flare.make()
    first, second = known(client), known(client, page=1)
    assert (first["total"], len(first["rows"]), len(second["rows"])) == (55, 50, 5)
    assert not {x["address"] for x in first["rows"]} & {x["address"] for x in second["rows"]}  # fmt: skip
