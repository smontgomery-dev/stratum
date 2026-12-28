"""Plugins (plugins.py): where one is on, who may change it, and what an upgrade keeps."""

import time

import pytest

import db
import plugins
from conftest import site_exchange
from test_app import login
from test_connectors import EMPTY, SITE
from test_receiver_ports import paired


def choose(client, **more):
    return client.post("/plugins", json={"plugin": "deception"} | more)


def state(client):
    return next(p for p in client.get("/plugins").json()["plugins"] if p["key"] == "deception")  # fmt: skip


def places(client):
    return client.get("/inventory").json()["plugins"].get("deception", [])


def sent(identity):
    return site_exchange(identity, EMPTY | {"config": None})["config"]


def test_a_site_wins_over_the_organization(client):
    login(client)
    paired(client, kind="docker")
    client.post("/sites", json={"name": "b"})
    assert places(client) == [] and not state(client)["everywhere"]
    assert choose(client, sites={"b": True}).is_success
    assert places(client) == ["b"]
    assert choose(client, everywhere=True, sites={"b": False}).is_success
    # "local" is the site that every new organization starts with.
    assert places(client) == sorted(["local", SITE]) and state(client)["everywhere"]
    client.post("/sites", json={"name": "later"})
    assert places(client) == sorted(["local", SITE, "later"])
    assert choose(client, everywhere=False).is_success
    assert places(client) == []
    assert choose(client).status_code == 422
    assert choose(client, plugin="x", sites={"b": True}).status_code == 404
    assert choose(client, sites={"nowhere": True}).status_code == 404
    assert client.get("/inventory").json()["plugin_pages"]["decoys"] == "deception"


def test_adding_it_starts_decoys_and_removing_it_stops_them(client):
    _, identity = paired(client, kind="docker")
    assert "decoys" not in sent(identity)
    choose(client, everywhere=True)
    assert sent(identity)["decoys"]["services"] == ["share", "web", "telnet"]
    box = next(s for s in state(client)["sites"] if s["site"] == SITE)["boxes"][0]
    assert box["state"] == "waiting" and box["site"] == SITE
    # Settings survive a removal.
    client.post("/decoys/settings", json={"site": SITE, "enabled": True, "name": "NAS7"})  # fmt: skip
    choose(client, sites={SITE: False})
    assert "decoys" not in sent(identity)
    settings = {"site": SITE, "enabled": True}
    assert client.post("/decoys/settings", json=settings).status_code == 404
    choose(client, sites={SITE: True})
    assert sent(identity)["decoys"]["name"] == "NAS7"


def test_only_administrators(client):
    login(client, "viewer")
    assert client.get("/plugins").status_code == 403
    assert choose(client, everywhere=True).status_code == 403


def test_an_administrator_of_one_site_changes_only_that_site(client):
    paired(client, kind="docker")
    client.post("/sites", json={"name": "b"})
    user = {
        "name": "x",
        "role": "admin",
        "tenant": "default",
        "scope": SITE,
        "sites": [SITE],
        "platform_admin": False,
    }
    for bad in ({"everywhere": True}, {"sites": {"b": True}}, {"sites": {SITE: True, "b": True}}):  # fmt: skip
        with pytest.raises(plugins.HTTPException):
            plugins.save(user, plugins.Choice(plugin="deception", **bad))
    plugins.save(user, plugins.Choice(plugin="deception", sites={SITE: True}))
    found = plugins.listing(user)
    assert [s["site"] for s in found["plugins"][0]["sites"]] == [SITE]
    assert not found["organization"]


def test_an_upgrade_keeps_the_decoys_of_a_site(client):
    """The last statement of 169.sql, on a site that had decoys before."""
    _, identity = paired(client, kind="docker")
    with db.engine.begin() as c:
        db.run(
            c,
            """INSERT INTO decoy_sites(tenant,site,enabled,services,name,changed,actor)
            VALUES('default',:s,1,'["telnet"]','OLD1',:n,'sam')""",
            s=SITE,
            n=int(time.time()),
        )
        assert not plugins.on(c, "default", "deception", SITE)
        text = (db.Path(db.__file__).parent / "169.sql").read_text()
        db.run(c, text.split(";")[-1])
    assert sent(identity)["decoys"] == {
        "services": ["telnet"],
        "networks": "192.0.2.0/25",
        "name": "OLD1",
    }
    assert places(client) == [SITE]
