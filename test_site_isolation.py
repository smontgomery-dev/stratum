"""Two sites of one organization, and an administrator of only one of them.

test_tenant_isolation.py keeps organizations apart. Here both sites have the same
addresses and the same laptop, as sites often do, and the other site's data is newer:
whatever is looked up by an address alone would show it.
"""

import json
import re

import pytest
from fastapi.routing import APIRoute

import alert_channels
import alerts
import db
import drivers
import impact_scope
import mobile
import radius_auth
import unifi_hosted
from test_app import device, login
from test_tenant_isolation import TEST_PASS, _fill, _routes

MINE, OTHER = "sitemine", "siteother"
LAPTOP = "aa:bb:cc:00:11:22"
IP = "192.0.2.60"
# Every text that belongs to the other site holds one of these.
FOREIGN = re.compile(r"siteother|zqother", re.IGNORECASE)


def sql(query, **params):
    with db.engine.begin() as c:
        return db.run(c, query, **params)


def person_there(site, name, stamp, mac=LAPTOP):
    """A laptop with a nickname, a host name, an address and an open RADIUS session."""
    where = {"s": site, "m": mac}
    sql(
        """INSERT INTO client_aliases(tenant,site,mac,name,updated,actor)
        VALUES('default',:s,:m,:n,:t,:n)""",
        n=f"{name}-nickname",
        t=stamp,
        **where,
    )
    sql(
        """INSERT INTO client_identities(tenant,site,mac,ip,hostname,source,first_seen,last_seen)
        VALUES('default',:s,:m,:ip,:n,'test',:t,:t)""",
        ip=IP,
        n=f"{name}-host",
        t=stamp,
        **where,
    )
    sql(
        """INSERT INTO client_dns_names(tenant,site,ip,name,server,last_seen)
        VALUES('default',:s,:ip,:n,'test',:t)""",
        s=site,
        ip=IP,
        n=f"{name}.example.com",
        t=stamp,
    )


def signed_in(site, user, mac=LAPTOP):
    t = radius_auth.now()
    record = {
        "kind": "start", "session": f"{site}-{user}", "user": user, "mac": mac, "ip": "",
        "nas": "192.0.2.150", "nas_name": f"{site}-switch", "port": "Gi1/0/1", "medium": 15, "source": "192.0.2.150",
        "at": t - 60,
    }  # fmt: skip
    with db.engine.begin() as c:
        radius_auth._sessions(c, "default", site, [record], t)
        radius_auth._events(
            c,
            "default",
            site,
            [
                {
                    "outcome": "failed", "reason": "credentials", "user": user, "mac": mac,
                    "nas": "192.0.2.150", "nas_name": f"{site}-switch", "port": "Gi1/0/1",
                    "server": "192.0.2.151", "at": t - 90,
                }
            ],
            t,
        )  # fmt: skip


@pytest.fixture
def one_site(client):
    """Signed in as an administrator of MINE. The other site's marks are newer."""
    login(client)
    uids = {}
    for i, name in enumerate((MINE, OTHER)):
        mark = "zqmine" if name == MINE else "zqother"
        assert client.post("/sites", json={"name": name}).is_success
        made = client.post(
            "/devices",
            json=dict(
                device, name=f"{mark}-switch", site=name, address=f"192.0.2.{77 + i}"
            ),
        )
        assert made.is_success, made.text
        uids[name] = made.json()["id"]
        sql(
            """INSERT INTO radius_sites(tenant,site,secret,enabled,changed,actor)
            VALUES('default',:s,:x,1,1,'x')""",
            s=name,
            x=db.vault().encrypt(b"zq-shared-secret").decode(),
        )
    t = db.now()
    person_there(OTHER, "zqother", t)
    signed_in(MINE, "dana")
    signed_in(OTHER, "zqother-user")
    body = {"username": "one", "password": TEST_PASS, "access": "none"}
    body["sites"] = [{"site": MINE, "privilege": "full"}]
    assert client.post("/members", json=body).is_success
    login(client, "one")
    return client, uids


def _v1():
    import api

    for route in api.v1.routes:
        if isinstance(route, APIRoute):
            yield route


def test_reads_never_show_another_site(one_site):
    client, uids = one_site
    leaks, answered = set(), 0
    for route in [*_routes("GET"), *_v1()]:
        for uid in uids.values():
            path, query = _fill(route, uid)
            for site in (None, MINE, OTHER):
                asked = {k: "x" if v == "alphasite" else v for k, v in query.items()}
                asked.pop("site", None)
                asked |= {"site": site} if site else {}
                path = path.replace("alphasite", OTHER)
                r = client.get(path, params=asked)
                assert r.status_code < 500, (path, r.text[:200])
                # The site in the question may be repeated in the answer.
                text = r.text.replace(f'"site":"{OTHER}"', "") if site else r.text
                answered += r.is_success
                if r.is_success and FOREIGN.search(text):
                    leaks.add(route.path)
    assert not leaks
    assert answered > 200


SIGNINS = (
    "/authentication/signins",
    "/authentication/sessions",
    "/authentication/identities",
    "/authentication/log",
)


def test_a_laptop_has_the_name_its_own_site_gave_it(one_site):
    client, _ = one_site
    for path in SIGNINS:
        r = client.get(path)
        assert r.is_success and LAPTOP in r.text, path
        assert not FOREIGN.search(r.text), path
    # A name of the other site finds nothing either.
    for name in ("zqother-nickname", "zqother-host"):
        found = client.get("/authentication/log", params={"q": name})
        assert found.is_success and LAPTOP not in found.text
    # Someone with access to both sites sees it, and finds it.
    login(client)
    for path in SIGNINS:
        assert "zqother-nickname" in client.get(path).text, path
    assert LAPTOP in client.get("/authentication/log?q=zqother-host").text
    login(client, "one")
    person_there(MINE, "zqmine", 5)
    for path in SIGNINS:
        assert "zqmine-nickname" in client.get(path).text, path
    assert LAPTOP in client.get("/authentication/log?q=zqmine-host").text


def test_an_alert_about_two_sites_does_not_name_the_other(one_site):
    client, _ = one_site
    signed_in(OTHER, "dana", mac="aa:bb:cc:00:11:33")
    with db.engine.connect() as c:
        told = [w for *_, w in radius_auth.alerts(c, "default", MINE, {})]
    assert told and not FOREIGN.search(str(told))
    r = client.get("/authentication/overview")
    [seen] = [f for f in r.json()["attention"] if f["kind"] == "two_sites"]
    assert seen["text"] == f"signed in at {MINE} and at another site at the same time"
    assert not FOREIGN.search(r.text)
    login(client)
    [seen] = [f for f in client.get("/authentication/overview").json()["attention"] if f["kind"] == "two_sites"]  # fmt: skip
    assert MINE in seen["text"] and OTHER in seen["text"] and "other" not in seen


def test_a_detection_rule_of_another_site_is_unknown(one_site):
    client, _ = one_site
    sql(
        """INSERT INTO intrusion_matches(tenant,site,sid,client,host,port,name,severity,
        first_seen,last_seen,hits) VALUES('default',:s,2000001,:ip,'bad.example.com',443,
        'zqother-rule','high',1,1,1)""",
        s=OTHER,
        ip=IP,
    )
    body = {"sids": [2000001], "site": MINE, "client": ""}
    r = client.post("/intrusion/ignored", json=body)
    assert r.status_code == 404
    login(client)
    assert client.post("/intrusion/ignored", json=body | {"site": OTHER}).is_success


@pytest.mark.usefixtures("one_site")
def test_an_outage_names_only_checks_of_visible_sites():
    t = db.now()
    for uid, name, site in (("a", "zqmine-check", MINE), ("b", "zqother-check", OTHER)):
        sql(
            """INSERT INTO synthetic_checks(id,tenant,name,kind,spec,every,enabled,everywhere,created,creator)
            VALUES(:i,'default',:n,'dns',:spec,60,1,0,:t,'x')""",
            i=uid, n=name, t=t, spec='{"name":"example.com","server":"192.0.2.9"}',
        )  # fmt: skip
        sql("INSERT INTO synthetic_sites(check_id,tenant,site) VALUES(:i,'default',:s)", i=uid, s=site)  # fmt: skip

    class Net:
        tenant = "default"

    def names(**user):
        with db.engine.connect() as c:
            return {s.name for s in impact_scope._configured(c, user, Net, [])}

    assert names(scope=MINE, sites=[MINE]) == {"zqmine-check"}
    assert names(scope="", sites=None) == {"zqmine-check", "zqother-check"}


def test_sites_with_the_same_addresses_do_not_share_what_is_remembered():
    """Reading one client's firewall rules must not put off the other client's, and a
    sign-in to one client's controller is never offered to the other's."""
    hosted = drivers.UniFiHosted("192.0.2.5:8443/default")
    keys = set()
    for site in ("one", "two"):
        token = drivers.PLACE.set(drivers.Place(("192.0.2.0/24",), site=site))
        try:
            assert drivers.rules_due("192.0.2.1"), site
            assert not drivers.rules_due("192.0.2.1")
            assert drivers.links_due("iosxe", "192.0.2.1"), site
            assert not drivers.links_due("iosxe", "192.0.2.1")
            keys.add(unifi_hosted.Classic.cache_key(hosted, "admin", "same"))
        finally:
            drivers.PLACE.reset(token)
    assert len(keys) == 2


def test_an_alert_about_the_same_address_at_two_sites_is_two_alerts(one_site):
    """Handling it at one site must not hide it, or end it, at the other."""
    client, _ = one_site
    ref, t = f"address/{IP}/duplicate", db.now() - 60
    for site in (MINE, OTHER):
        sql(
            """INSERT INTO alert_rules(tenant,site,kind,channels,snapshot,due)
            VALUES('default',:s,'address','["push"]',:v,:t)
            ON CONFLICT(tenant,site,kind) DO UPDATE SET channels=excluded.channels,snapshot=excluded.snapshot""",
            s=site, v=json.dumps({f"{IP}/duplicate": True}), t=t + 9999,
        )  # fmt: skip
        with db.engine.begin() as c:
            alerts.emit(c, "default", site, "address", ["push"], f"{site} conflict", ref=ref, state="down")  # fmt: skip

    def problems():
        found = client.get("/mobile/home").json()["problems"]
        return {p["site"]: p["acknowledged"] for p in found if p["ref"] == ref}

    body = {"ref": ref, "site": OTHER}
    assert problems() == {MINE: None}
    assert client.post("/mobile/acknowledge", json=body).status_code == 409
    login(client)
    assert problems() == {MINE: None, OTHER: None}
    assert client.post("/mobile/acknowledge", json=body).is_success
    seen = problems()
    assert seen[MINE] is None and seen[OTHER]["by"] == "admin"
    with db.engine.begin() as c:
        alerts.emit(c, "default", OTHER, "address", ["push"], "over", ref=ref, state="up")  # fmt: skip
        sql_rows = db.run(c, "SELECT * FROM alert_events WHERE ref=:r", r=ref).all()
    assert problems() == {MINE: None}
    # A phone's notification and an on-call incident are one per site too.
    tags = {(r.site, mobile.message_for(r, "Org")["tag"]) for r in sql_rows}
    assert len(tags) == 2 and len({tag for _, tag in tags}) == 2
    assert alert_channels.spot(MINE, ref) != alert_channels.spot(OTHER, ref)
    assert alert_channels.spot(MINE, "device/x") == "device/x"
