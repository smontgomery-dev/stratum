"""What a listed address tried (flare_tries.py)."""

import db
import flare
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

__all__ = ["firewall"]


def look(client, address):
    return client.get("/flare/address", params={"address": address}).json()["tried"]


def test_a_scan_shows_its_ports(client, firewall):
    told(firewall, scan(SCANNER, (22, 23, 445, 3389, 5900)))
    flare.make()
    x = look(client, SCANNER)
    assert {(p["port"], p["service"]) for p in x["ports"]} == {
        (22, "SSH"),
        (23, "Telnet"),
        (445, "Windows file sharing (SMB)"),
        (3389, "Remote Desktop"),
        (5900, "VNC"),
    }
    assert all(p["service"] and p["blocked"] and not p["passed"] for p in x["ports"])
    assert (x["count"], x["passed"], x["blocked"]) == (5, 0, 5)
    assert x["targets"] == 1 and x["sites"][0].endswith(SITE)
    # What got through stands first.
    flow(SITE, SCANNER, "192.0.2.50", 8443)
    x = look(client, SCANNER)
    assert (x["ports"][0]["port"], x["ports"][0]["passed"]) == (8443, 1)
    assert x["ports"][0]["targets"][0]["address"] == "192.0.2.50"
    assert x["passed"] == 1 and x["targets"] == 2


def test_guesses_show_their_accounts(client, firewall):
    told(firewall, guesses(GUESSER))
    flare.make()
    x = look(client, GUESSER)
    assert len(x["events"]) == 4 and not x["more_events"]
    assert all(e["account"] and e["tries"] >= 3 for e in x["events"])


def test_only_the_own_logs(client, firewall):
    other = bravo(client)
    plug(other, "Bravo HQ")
    told(firewall, [*scan(SCANNER), *guesses(GUESSER)])
    flow("Bravo HQ", SCANNER, "192.0.2.77", 3389, "block", other)
    flare.make()
    assert look(client, SCANNER)["count"] == 5 and look(client, SCANNER)["targets"] == 2
    login(client, "bravo-admin")
    x = look(client, SCANNER)
    assert [(p["port"], p["targets"]) for p in x["ports"]] == [
        (3389, [{"site": "Bravo HQ", "address": "192.0.2.77"}])
    ]
    # Another client's entry says nothing about their logs.
    x = look(client, GUESSER)
    assert x["ports"] == x["events"] == [] and x["first"] is None


def test_it_goes_back_as_far_as_the_logs(client, firewall):
    flow(SITE, SCANNER, "192.0.2.9", 22, "block", at=db.now() - 5 * DAY)
    flow(SITE, SCANNER, "192.0.2.9", 23, "block", at=db.now() - 500 * DAY)
    assert [p["port"] for p in look(client, SCANNER)["ports"]] == [22]
