"""Stratum Flare looks inside: a device that tries to reach a listed address."""

import db
import flare
import flare_watch
import incidents
import threat_feeds as tf
from test_app import login
from test_connectors import SITE
from test_flare import (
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
LAPTOP, CAMERA = "192.168.50.21", "192.168.50.77"


def events(tenant="default", since=3600):
    with db.engine.connect() as c:
        return flare_watch.incident_events(c, tenant, db.now() - since, db.now())


def test_a_device_that_tries_is_named(client, firewall):
    told(firewall, [*guesses(GUESSER), *scan(SCANNER)])
    flare.make()
    assert events() == []
    with db.engine.begin() as c:
        db.run(
            c,
            """INSERT INTO client_dns_names(tenant,site,ip,name,server,last_seen)
            VALUES('default',:s,:i,'anas-laptop','dns',:n)""",
            s=SITE,
            i=LAPTOP,
            n=db.now(),
        )
    flow(SITE, LAPTOP, SCANNER, 443, "block")
    flow(SITE, CAMERA, GUESSER, 443)
    found = {e["ip"]: e for e in events()}
    assert found[LAPTOP]["title"] == (
        "A device inside tried to reach an address on Stratum Flare's list (blocked): "
        "anas-laptop"
    )
    assert found[LAPTOP]["severity"] == "medium"
    assert f"{SCANNER} on tcp/443 (scanner)" in found[LAPTOP]["text"]
    assert "all blocked" in found[LAPTOP]["text"]
    assert found[CAMERA]["severity"] == "high"
    assert found[CAMERA]["title"].endswith(f"connected to an address on Stratum Flare's list: {CAMERA}")  # fmt: skip
    # One finding, not a second one from the threat lists.
    with db.engine.connect() as c:
        assert tf.incident_events(c, "default", db.now() - 3600, db.now()) == []
    page = client.get("/flare").json()["inside"]
    assert [(x["ip"], x["name"], x["blocked"], x["passed"]) for x in page] == [
        (CAMERA, "", 0, 1),
        (LAPTOP, "anas-laptop", 1, 0),
    ]
    assert page[1]["to"] == [{"address": SCANNER, "kind": "scan"}]


def test_it_becomes_an_incident(client, firewall):
    told(firewall, scan(SCANNER))
    flare.make()
    flow(SITE, LAPTOP, SCANNER, 443, "block")
    incidents.turn("default", db.now() - 7200)
    rows = client.get("/incidents").json()["incidents"]
    assert [r["title"] for r in rows if "Stratum Flare" in r["title"]] == [
        f"A device inside tried to reach an address on Stratum Flare's list (blocked): {LAPTOP}"
    ]


def test_what_is_no_try_of_the_device(client, firewall):
    told(firewall, scan(SCANNER))
    flare.make()
    # An answer of a server inside to the scanner's own high port.
    flow(SITE, LAPTOP, SCANNER, 51234, "block")
    assert events() == []
    # The same port counts at an address that never knocked here.
    other = bravo(client)
    plug(other, "Bravo HQ")
    flow("Bravo HQ", LAPTOP, SCANNER, 51234, "block", tenant=other)
    assert [e["ip"] for e in events(other)] == [LAPTOP]
    # The firewall's own address, and an address taken off as a false positive.
    flow(SITE, "9.9.9.9", SCANNER, 443, "block")
    assert events() == []
    login(client, "bravo-admin")
    assert client.post("/flare/false", json={"address": SCANNER}).status_code == 200
    assert events(other) == []


def test_clients_see_only_their_own_devices(client, firewall):
    told(firewall, scan(SCANNER))
    flare.make()
    flow(SITE, LAPTOP, SCANNER, 443, "block")
    other = bravo(client)
    # Without the plugin there is nothing.
    flow("Bravo HQ", CAMERA, SCANNER, 443, "block", tenant=other)
    assert events(other) == []
    plug(other, "Bravo HQ")
    login(client, "bravo-admin")
    assert [x["ip"] for x in client.get("/flare").json()["inside"]] == [CAMERA]
