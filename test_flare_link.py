"""Stratum Flare's list straight from the server, at a secret address (flare_link.py)."""

import pytest

import db
import firewall_feeds as ff
import flare
import flare_link
from test_connectors import SITE
from test_flare import GUESSER, SCANNER, add, bravo, firewall, guesses, scan, told  # noqa: F401

HOME = "https://stratum.example.net"


@pytest.fixture
def public(monkeypatch):
    monkeypatch.setattr(flare_link, "_asked", {})
    monkeypatch.setattr(flare_link, "_file", {"sha": None, "text": b""})
    monkeypatch.setattr(flare_link, "origin", lambda: HOME)


def make(client, site=SITE, enabled=True):
    return client.post("/flare/link", json={"site": site, "enabled": enabled})


def path(answer):
    base = answer.json()["base"]
    assert base.startswith(HOME + "/stratum/flare/")
    return base.removeprefix(HOME) + "flare.txt"


@pytest.fixture
def stranger(client):
    """Somebody without a session or any header of the console."""
    from fastapi.testclient import TestClient

    import api

    return TestClient(api.app)


def test_a_firewall_reads_the_list_without_signing_in(client, firewall, stranger, public):  # noqa: F811  # fmt: skip
    link = path(make(client))
    assert stranger.get(link).status_code == 503  # not made yet, and never empty
    told(firewall, [*guesses(GUESSER), *scan(SCANNER)])
    flare.make()
    ff.run_due()
    got = stranger.get(link)
    assert got.status_code == 200 and got.headers["content-type"].startswith("text/plain")  # fmt: skip
    # Addresses and nothing else: no client, site or reason.
    assert got.text.split() == sorted([SCANNER, GUESSER])
    assert "no-store" in got.headers["cache-control"]
    again = stranger.get(link, headers={"If-None-Match": got.headers["etag"]})
    assert again.status_code == 304 and not again.content
    assert stranger.head(link).status_code == 200
    s = client.get("/flare").json()["sites"][0]
    assert s["link"]["read"] and s["link"]["reader"]
    # The console never shows the secret again, and the database does not have it.
    secret = link.split("/")[3]
    assert secret not in client.get("/flare").text
    with db.engine.connect() as c:
        assert secret not in str(db.run(c, "SELECT * FROM flare_links").all())
        assert secret not in str(db.run(c, "SELECT * FROM audit").all())


def test_a_new_address_ends_the_old_one(client, firewall, stranger, public):  # noqa: F811
    flare.make()
    ff.run_due()
    first = path(make(client))
    second = path(make(client))
    assert first != second
    gone, never = stranger.get(first), stranger.get(first.replace(first.split("/")[3], "a" * 43))  # fmt: skip
    assert gone.status_code == never.status_code == 404 and gone.text == never.text
    assert stranger.get(second).text == "192.0.2.1\n"
    assert make(client, enabled=False).json() == {}
    assert stranger.get(second).status_code == 404
    assert client.get("/flare").json()["sites"][0]["link"] is None


def test_without_the_plugin_the_firewall_blocks_nobody(client, firewall, stranger, public):  # noqa: F811  # fmt: skip
    link = path(make(client))
    told(firewall, scan(SCANNER))
    flare.make()
    ff.run_due()
    assert SCANNER in stranger.get(link).text
    with db.engine.begin() as c:
        db.run(c, "DELETE FROM plugin_sites")
    assert stranger.get(link).text == "192.0.2.1\n"
    assert make(client).status_code >= 400
    assert make(client, enabled=False).is_success


def test_who_may_make_one(client, firewall, stranger, public, monkeypatch):  # noqa: F811
    assert stranger.post("/flare/link", json={"site": SITE, "enabled": True}).status_code in (401, 403)  # fmt: skip
    assert make(client, "Nowhere").status_code == 404
    bravo(client)
    assert make(client, "Bravo HQ").status_code == 404  # another client's site
    monkeypatch.setattr(flare_link, "origin", lambda: "")
    assert make(client).status_code == 409
    assert client.get("/flare").json()["direct"] is False


def test_guessing_is_slowed_and_does_not_stop_the_firewall(client, firewall, stranger, public):  # noqa: F811  # fmt: skip
    flare.make()
    ff.run_due()
    link = path(make(client))
    codes = [stranger.get(f"/stratum/flare/{'b' * 42}{i % 10}/flare.txt").status_code for i in range(25)]  # fmt: skip
    assert codes.count(404) == flare_link.WRONG and codes[-1] == 429
    assert stranger.get(link).status_code == 200
    codes = [stranger.get(link).status_code for _ in range(flare_link.MANY)]
    assert codes[-1] == 429


def test_the_address_of_this_server(monkeypatch):
    monkeypatch.setenv("CONNECTOR_TUNNEL", "0")
    monkeypatch.setenv("CONNECTOR_HOST", "hub.example.net")
    monkeypatch.setenv("STRATUM_PUBLIC_URL", "")
    assert flare_link.origin() == ""
    monkeypatch.setenv("STRATUM_PUBLIC_URL", "http://stratum.example.net")
    assert flare_link.origin() == ""  # a secret never goes over plain HTTP
    monkeypatch.setenv("STRATUM_PUBLIC_URL", HOME)
    assert flare_link.origin() == HOME
    monkeypatch.setenv("CONNECTOR_TUNNEL", "1")  # the relays' own name, past Access
    assert flare_link.origin() == "https://hub.example.net"
