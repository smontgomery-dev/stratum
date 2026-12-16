"""Delegated access: organization and site administrators manage their own people."""

from test_app import login

TENANT = "X-Stratum-Organization"
TEST_PASS = "only-for-testing"


def grant(client, username, role="viewer", site=None, password=TEST_PASS):
    body = {"username": username, "role": role, "site": site}
    if password:
        body["password"] = password
    return client.post("/members", json=body)


def test_organization_admin_delegates(client):
    login(client)
    assert client.post("/sites", json={"name": "West"}).is_success
    assert client.post("/sites", json={"name": "East"}).is_success
    assert grant(client, "org-admin", "admin").is_success
    login(client, "org-admin")
    # Every role and site in the organization, but never their own access.
    assert grant(client, "west-admin", "admin", "West").is_success
    assert grant(client, "noc-wall", "viewer").is_success
    assert grant(client, "org-admin", "viewer", password=None).status_code == 403
    assert client.post("/members/revoke?username=org-admin").status_code == 403
    assert grant(client, "ghost", "viewer", "Nowhere").status_code == 404
    names = [m["username"] for m in client.get("/members").json()]
    assert names == ["noc-wall", "org-admin", "viewer", "west-admin"]
    # Platform settings stay with platform administrators.
    assert client.post("/organizations", json={"name": "Other"}).status_code == 403
    assert client.post("/members/revoke?username=noc-wall").is_success
    assert (
        client.post(
            "/login", json={"username": "noc-wall", "password": TEST_PASS}
        ).status_code
        == 401
    )


def test_site_admin_grants_dashboard_access_only(client):
    login(client)
    for name in ("West", "East"):
        assert client.post("/sites", json={"name": name}).is_success
    assert grant(client, "west-admin", "admin", "West").is_success
    assert grant(client, "east-viewer", "viewer", "East").is_success
    assert grant(client, "org-viewer", "viewer").is_success
    login(client, "west-admin")
    assert grant(client, "west-wall", "viewer", "West").is_success
    for role, site in (("admin", "West"), ("viewer", "East"), ("viewer", None)):
        assert grant(client, "nope", role, site).status_code == 403
    # Accounts at other sites or with wider access are not listed or changeable.
    assert [m["username"] for m in client.get("/members").json()] == [
        "west-admin",
        "west-wall",
    ]
    assert grant(client, "east-viewer", "viewer", "West", None).status_code == 403
    assert grant(client, "org-viewer", "viewer", "West", None).status_code == 403
    assert client.post("/members/revoke?username=east-viewer").status_code == 403
    assert client.post("/members/revoke?username=west-admin").status_code == 403
    login(client, "west-wall")
    assert client.get("/members").status_code == 403
    assert grant(client, "west-two", "viewer", "West").status_code == 403
    login(client, "west-admin")
    assert client.post("/members/revoke?username=west-wall").is_success


def test_delegated_admin_cannot_claim_foreign_accounts(client):
    login(client)
    other = client.post(
        "/organizations", json={"name": "Other", "collector": "other"}
    ).json()["id"]
    client.headers[TENANT] = other
    assert grant(client, "shared-name", "viewer").is_success
    assert grant(client, "other-admin", "admin").is_success
    del client.headers[TENANT]
    assert grant(client, "home-admin", "admin").is_success
    login(client, "home-admin")
    # An existing account from another organization is not linked or re-passworded.
    assert grant(client, "shared-name", "viewer", password=None).status_code == 409
    assert grant(client, "shared-name", "viewer").status_code == 409
    assert grant(client, "admin", "viewer", password=None).status_code == 409
    # Removing access here leaves the other organization's sessions alone.
    login(client, "other-admin")
    client.headers[TENANT] = other
    assert client.get("/members").is_success
    del client.headers[TENANT]
    login(client)
    client.headers[TENANT] = other
    assert grant(client, "home-admin", "viewer", password=None).is_success
    del client.headers[TENANT]
    assert client.post("/members/revoke?username=home-admin").is_success
    login(client, "home-admin")
    assert client.get("/inventory").json()["user"]["tenant"] == other
