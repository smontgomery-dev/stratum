"""Subnets entered on a site by its own administrators, without a platform administrator.

They work through the site's Stratum Relay and nowhere else: this server never connects
to them, and they never overlap what another organization uses."""

import pytest

import connector_hub
import db
import drivers
import firewall_logs
import tenancy
from test_app import device, login
from test_tenant_isolation import TEST_PASS

NET = "10.15.0.0/24"
INSIDE = "10.15.0.10"


def sql(query, **params):
    with db.engine.begin() as c:
        return db.run(c, query, **params)


def nets(site="West"):
    return sql("SELECT networks FROM sites WHERE name=:s", s=site).scalar()


def org_nets(tenant="default"):
    return sql("SELECT networks FROM organizations WHERE id=:t", t=tenant).scalar()


def relay(site="West"):
    sql("INSERT INTO remote_sites(tenant,site) VALUES('default',:s)", s=site)


def save(client, networks, site="West", **more):
    return client.post(
        "/sites?original=" + site, json={"name": site, "networks": networks, **more}
    )


def add(client, address=INSIDE, site="West", **more):
    return client.post(
        "/devices", json=dict(device, name="sw", site=site, address=address, **more)
    )


@pytest.fixture
def people(client):
    """An organization with two sites and 192.0.2.0/24, its administrator (boss), the
    administrator of West only (west), and another organization with 10.77.0.0/16."""
    login(client)
    body = {"name": "Main", "networks": "192.0.2.0/24"}
    assert client.post("/organizations/current", json=body).is_success
    for name in ("West", "East"):
        assert client.post("/sites", json={"name": name, "tags": "retail"}).is_success
    for person in (
        {"username": "boss", "access": "full"},
        {
            "username": "west",
            "access": "none",
            "sites": [{"site": "West", "privilege": "full"}],
        },
        {
            "username": "reader",
            "access": "none",
            "sites": [{"site": "West", "privilege": "read"}],
        },
    ):
        done = client.post("/members", json=person | {"password": TEST_PASS})
        assert done.is_success, done.text
    other = client.post("/organizations", json={"name": "Other", "networks": ""})
    assert other.is_success, other.text
    sql(
        "UPDATE organizations SET networks='10.77.0.0/16' WHERE id=:t",
        t=other.json()["id"],
    )
    return client, other.json()["id"]


@pytest.mark.parametrize("who", ["boss", "west"])
def test_a_subnet_is_entered_on_the_site_alone(people, who):
    client, _ = people
    login(client, who)
    saved = save(client, NET)
    assert saved.is_success, saved.text
    assert nets() == NET
    # Neither the organization nor the server was widened.
    assert org_nets() == "192.0.2.0/24"
    assert not drivers.permitted(INSIDE)
    detail = sql(
        "SELECT detail FROM audit WHERE action='edit site' AND actor=:n", n=who
    ).scalar()
    assert NET in detail


def test_a_new_site_is_added_with_its_subnet(people):
    client, _ = people
    login(client, "boss")
    made = client.post("/sites", json={"name": "wg-test", "networks": NET})
    assert made.is_success, made.text
    assert nets("wg-test") == NET
    assert client.post("/connectors", json={"name": "r1", "site": "wg-test"}).is_success


def test_a_site_administrator_changes_the_subnets_and_nothing_else(people):
    client, _ = people
    login(client, "west")
    for change in (
        {"tags": "finance"},
        {"location": "Elsewhere"},
        {"latitude": 1, "longitude": 2},
    ):
        assert save(client, NET, **change).status_code == 403, change
    assert save(client, NET, site="East").status_code == 403
    renamed = {"name": "East 2", "networks": NET}
    assert client.post("/sites?original=West", json=renamed).status_code == 403
    assert (
        client.post("/sites", json={"name": "New", "networks": NET}).status_code == 403
    )
    assert not nets() and not nets("East")
    assert save(client, NET, tags="retail").is_success
    assert sql("SELECT tags FROM sites WHERE name='West'").scalar() == "retail"
    login(client, "reader")
    assert save(client, "10.16.0.0/24").status_code == 403


def test_other_customers_and_sites_stay_apart(people):
    client, other = people
    login(client, "boss")
    assert save(client, NET, site="East").is_success
    for who in ("boss", "west"):
        login(client, who)
        # Given to the other organization.
        for taken in ("10.77.5.0/24", "10.77.0.0/16"):
            refused = save(client, taken)
            assert refused.status_code == 409 and "Other" not in refused.text
        assert save(client, "10.15.0.128/25").status_code == 409  # the other site
        for wrong in ("8.8.8.0/24", "10.0.0.0/8", "127.0.0.0/24", "169.254.0.0/16"):
            assert save(client, wrong).status_code == 422, wrong
    # And the other way round: what was entered on a site is not given to anybody else,
    # neither to the organization nor to one of its sites.
    login(client)
    there = {"X-Stratum-Organization": other}
    body = {"name": "Other", "networks": "10.77.0.0/16, 10.15.0.0/16"}
    refused = client.post("/organizations/current", json=body, headers=there)
    assert refused.status_code == 409 and "Main" in refused.text
    body = {"name": "Theirs", "networks": "10.15.0.0/25"}
    assert client.post("/sites", json=body, headers=there).status_code == 409


def test_the_server_itself_never_reaches_it(people, monkeypatch):
    client, _ = people
    # Even where the server could: its own list holds every private address.
    monkeypatch.setenv("MANAGEMENT_CIDRS", "10.0.0.0/8, 192.0.2.0/24")
    login(client, "boss")
    assert save(client, NET).is_success
    refused = add(client)
    assert refused.status_code == 422 and "Stratum Relay" in refused.text
    logs = {"site": "West", "name": "fw", "address": INSIDE}
    with db.engine.begin() as c:
        place = tenancy.site_place(c, "default", "West")
        assert not tenancy.within(INSIDE, place)
        assert not tenancy.reachable(INSIDE, place)
    user = {
        "name": "boss", "role": "admin", "scope": "", "tenant": "default",
        "platform_admin": False,
    }  # fmt: skip
    with pytest.raises(Exception, match="management") as told:
        firewall_logs.add(user, firewall_logs.Firewall(**logs))
    assert told.value.status_code == 422

    relay()
    assert add(client).is_success
    # Going back to polling from this server would open what was just refused.
    refused = client.post("/connectors/local", json={"name": "West"})
    assert refused.status_code == 409 and "platform administrator" in refused.text
    assert sql("SELECT COUNT(*) FROM remote_sites").scalar() == 1
    # A platform administrator gives it to the organization. Then it may.
    login(client)
    body = {"name": "Main", "networks": "192.0.2.0/24, " + NET}
    assert client.post("/organizations/current", json=body).is_success
    assert client.post("/connectors/local", json={"name": "West"}).is_success


def test_the_relay_reaches_it(people):
    client, _ = people
    login(client, "west")
    assert save(client, "192.0.2.0/25, " + NET).is_success
    relay()
    remote = {"networks": nets(), "parent": org_nets()}
    assert connector_hub.allowed(remote, INSIDE)
    assert connector_hub.allowed(remote, "192.0.2.9")
    assert not connector_hub.allowed(remote, "192.0.2.200")  # not this site's
    assert not connector_hub.allowed(remote, "10.15.1.1")
    assert add(client).is_success
    assert client.get("/inventory").json()["enrollment_enabled"]


def test_reach():
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("MANAGEMENT_CIDRS", "10.42.0.0/16")
        # The server's list still narrows what the organization was given.
        assert (
            tenancy.reach("10.42.5.0/24,10.43.0.0/24", "10.42.0.0/15") == "10.42.5.0/24"
        )
        # What the organization was not given was entered on the site.
        assert tenancy.reach("10.42.5.0/24,10.9.0.0/24", "10.42.0.0/16") == (
            "10.9.0.0/24,10.42.5.0/24"
        )
        assert tenancy.reach("10.9.0.0/24", "") == "10.9.0.0/24"
        assert tenancy.reach("", "10.42.0.0/16") == ""


def test_a_platform_administrator_editing_the_site_does_not_hand_it_to_the_server(
    people,
):
    client, _ = people
    login(client, "west")
    assert save(client, NET).is_success
    relay()
    assert add(client).is_success
    login(client)
    assert save(client, NET, location="Somewhere").is_success
    assert org_nets() == "192.0.2.0/24" and not drivers.permitted(INSIDE)
    # The organization is renamed as before, although a site has more than it.
    body = {"name": "Renamed", "networks": "192.0.2.0/24"}
    assert client.post("/organizations/current", json=body).is_success
    # A network a platform administrator enters is added everywhere, as before.
    assert save(client, NET + ", 10.99.0.0/24").is_success
    assert "10.99.0.0/24" in org_nets() and drivers.permitted("10.99.0.1")
