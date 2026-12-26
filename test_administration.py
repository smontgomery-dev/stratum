"""Administrative hierarchy: Global administrators, account status, organization
status and before/after audit of permission changes (docs/multi-tenant.md)."""

import json

import api
from db import run
from test_app import login
from test_sso import (  # noqa: F401
    add_site,
    configure_duo,
    duo_keys,
    duo_sign_in,
    finish_url,
)
from test_sso import sign_in as sso_password_sign_in
from test_tenant_isolation import TEST_PASS, provision

TENANT = "X-Stratum-Organization"


def member(client, name, access="full", **extra):
    body = {"username": name, "password": TEST_PASS, "access": access} | extra
    response = client.post("/members", json=body)
    assert response.is_success, response.text


def audit_rows(client, action):
    import api

    with api.engine.connect() as c:
        return [
            dict(r)
            for r in run(
                c, "SELECT * FROM audit WHERE action=:a ORDER BY stamp", a=action
            ).mappings()
        ]


def test_only_global_administrators_grant_global(client):
    login(client)
    member(client, "ops")
    member(client, "noc", "read")
    # A Global administrator promotes ops; it applies at ops' next request.
    assert client.post(
        "/administrators/global", json={"username": "ops", "enabled": True}
    ).is_success
    # Nobody changes their own Global role, even the last one.
    refused = client.post(
        "/administrators/global", json={"username": "admin", "enabled": False}
    )
    assert refused.status_code == 403
    client.post("/logout")
    login(client, "ops")
    me = client.get("/inventory").json()["user"]
    assert me["platform_admin"] and me["level"] == "global"
    client.post("/logout")
    # An organization administrator cannot promote anyone, themselves included.
    member_login = {"username": "noc", "password": TEST_PASS}
    assert client.post("/login", json=member_login).is_success
    assert client.get("/inventory").json()["user"]["level"] == "organization-read"
    for target in ("noc", "ops"):
        assert (
            client.post(
                "/administrators/global", json={"username": target, "enabled": True}
            ).status_code
            == 403
        )
    rows = audit_rows(client, "grant global administrator")
    assert rows[0]["actor"] == "admin" and rows[0]["subject"] == "ops"
    assert json.loads(rows[0]["detail"]) == {"after": "admin", "before": "viewer"}


def test_disabled_accounts_lose_every_session(client):
    login(client)
    member(client, "ops")
    second = client.__class__(client.app, base_url=str(client.base_url))
    second.headers.update(client.headers)
    assert second.post(
        "/login", json={"username": "ops", "password": TEST_PASS}
    ).is_success
    assert second.get("/inventory").is_success
    # Only Global administrators disable accounts, never their own.
    assert (
        client.post(
            "/administrators/disable", json={"username": "admin", "disabled": True}
        ).status_code
        == 403
    )
    assert client.post(
        "/administrators/disable", json={"username": "ops", "disabled": True}
    ).is_success
    assert second.get("/inventory").status_code == 401
    assert (
        second.post(
            "/login", json={"username": "ops", "password": TEST_PASS}
        ).status_code
        == 401
    )
    assert client.post(
        "/administrators/disable", json={"username": "ops", "disabled": False}
    ).is_success
    assert second.post(
        "/login", json={"username": "ops", "password": TEST_PASS}
    ).is_success


def test_organization_admin_ends_sessions_only_inside_their_organization(client):
    _, bravo = provision(client)
    # alpha-admin also gets Bravo access: a shared account.
    assert client.post(
        "/organizations/administrators",
        json={"organization": bravo, "username": "alpha-noc"},
    ).is_success
    client.post("/logout")
    login(client, "alpha-admin")
    # Shared account and Global administrator: outside an organization admin's reach.
    for name in ("alpha-noc", "admin"):
        assert (
            client.post(
                "/administrators/sessions/end", json={"username": name}
            ).status_code
            == 403
        )
    member(client, "alpha-only", "read")
    assert client.post(
        "/administrators/sessions/end", json={"username": "alpha-only"}
    ).is_success
    # And disabling a whole account is for Global administrators.
    assert (
        client.post(
            "/administrators/disable", json={"username": "alpha-only", "disabled": True}
        ).status_code
        == 403
    )


def test_suspended_organizations_close_to_their_people(client):
    _, bravo = provision(client)
    # Suspending asks for the organization's name.
    body = {"id": bravo, "status": "suspended"}
    assert client.post("/organizations/status", json=body).status_code == 422
    assert client.post(
        "/organizations/status", json=body | {"confirm": "Bravo"}
    ).is_success
    # The first organization cannot be suspended.
    assert (
        client.post(
            "/organizations/status",
            json={"id": "default", "status": "suspended", "confirm": "x"},
        ).status_code
        == 409
    )
    # Global administrators still open it to manage it.
    assert client.get("/inventory", headers={TENANT: bravo}).is_success
    client.post("/logout")
    assert client.post(
        "/login", json={"username": "bravo-admin", "password": TEST_PASS}
    ).is_success
    assert client.get("/inventory", headers={TENANT: bravo}).status_code == 403
    client.post("/logout")
    login(client)
    assert client.post(
        "/organizations/status", json={"id": bravo, "status": "active"}
    ).is_success
    client.post("/logout")
    assert client.post(
        "/login", json={"username": "bravo-admin", "password": TEST_PASS}
    ).is_success
    assert client.get("/inventory", headers={TENANT: bravo}).is_success
    rows = audit_rows(client, "organization suspended")
    assert rows and rows[0]["tenant"] == bravo


def closed(client, name):
    """What the sign-in page shows: the password works, nothing opens."""
    client.post("/logout")
    assert client.post(
        "/login", json={"username": name, "password": TEST_PASS}
    ).is_success
    refused = client.get("/inventory")
    assert refused.status_code == 403
    # A named organization never gets a reason: it may not be theirs.
    for tenant in ("default", "nosuchorganization"):
        named = client.get("/inventory", headers={TENANT: tenant})
        assert named.status_code == 403
        assert named.json()["detail"] == "Organization access unavailable"
    client.post("/logout")
    return refused.json()["detail"]


def test_sign_in_says_why_no_organization_opens(client, monkeypatch):
    monkeypatch.setattr(api.security, "throttle", lambda ip: False)
    login(client)
    draft = client.post("/onboarding", json={"name": "Acme", "collector": "acme"})
    tenant = draft.json()["id"]
    path = f"/onboarding/{tenant}"
    person = {"username": "acme-admin", "sign_in": "password", "password": TEST_PASS}
    for step, data in ((2, {}), (3, person), (4, {}), (5, {})):
        body = {"step": step, "data": data, "skip": not data}
        assert client.post(path + "/step", json=body).is_success
    said = closed(client, "acme-admin")
    assert "Acme is still being set up" in said and "Onboarding drafts" in said
    login(client)
    assert client.post(path + "/finish", json={}).is_success
    body = {"id": tenant, "status": "suspended", "confirm": "Acme"}
    assert client.post("/organizations/status", json=body).is_success
    assert "Acme is suspended" in closed(client, "acme-admin")

    # Access by a tag that no site carries any more, in an open organization.
    login(client)
    tags = [{"tag": "retail", "privilege": "read"}]
    member(client, "by-tag", "none", tags=tags)
    said = closed(client, "by-tag")
    assert "cannot open any site in Default" in said
    assert "Acme" not in said

    # A session whose last membership is gone.
    login(client)
    member(client, "loose")
    client.post("/logout")
    assert client.post(
        "/login", json={"username": "loose", "password": TEST_PASS}
    ).is_success
    with api.engine.begin() as c:
        run(c, "DELETE FROM memberships WHERE username='loose'")
    said = client.get("/inventory").json()["detail"]
    assert "no access to an organization" in said


def test_organization_profile_and_unique_customer_id(client):
    login(client)
    body = {
        "name": "Acme",
        "collector": "acme",
        "display_name": "ACME Corporation",
        "customer_id": "acme",
        "timezone": "America/Chicago",
        "contact": "it@acme.example",
    }
    created = client.post("/organizations", json=body)
    assert created.status_code == 201, created.text
    again = client.post(
        "/organizations", json=body | {"name": "Acme 2", "collector": "acme2"}
    )
    assert again.status_code == 409
    bad = client.post(
        "/organizations",
        json=body
        | {"name": "Z", "collector": "z", "customer_id": None, "timezone": "Mars/Base"},
    )
    assert bad.status_code == 422
    import api

    with api.engine.connect() as c:
        row = run(
            c,
            "SELECT display_name,timezone,status FROM organizations WHERE customer_id='acme'",
        ).one()
    assert tuple(row) == ("ACME Corporation", "America/Chicago", "active")


def test_permission_changes_are_audited_with_before_and_after(client):
    login(client)
    add_site(client, "Harbor")
    member(client, "noc", "read")
    member(
        client,
        "noc",
        "none",
        password=None,
        sites=[{"site": "Harbor", "privilege": "full"}],
    )
    rows = audit_rows(client, "assign site access")
    detail = json.loads(rows[-1]["detail"])
    assert detail["before"]["access"] == "read"
    assert detail["after"] == {
        "access": "none",
        "sites": {"Harbor": "full"},
        "tags": {},
    }
    assert client.post("/members/revoke?username=noc").is_success
    detail = json.loads(audit_rows(client, "revoke access")[-1]["detail"])
    assert detail["after"] is None and detail["before"]["sites"] == {"Harbor": "full"}


def test_sso_group_sync_keeps_directly_assigned_access(client, duo_keys):  # noqa: F811
    sso_password_sign_in(client)
    add_site(client, "Harbor")
    configure_duo(
        client,
        duo_keys[1],
        [
            {
                "group": "noc",
                "level": "site",
                "tenant": "default",
                "target": "Harbor",
                "privilege": "read",
            }
        ],
    )
    client.post("/logout")
    client.cookies.clear()
    page, _, _ = duo_sign_in(client, duo_keys, groups=("noc",))
    client.get(finish_url(page), follow_redirects=False)
    assert client.get("/inventory").json()["user"]["privilege"] == "read"
    client.post("/logout")
    client.cookies.clear()
    # An administrator gives the SSO account organization Full access by hand.
    sso_password_sign_in(client)
    member(client, "alex@example.net", "full", password=None)
    client.post("/logout")
    client.cookies.clear()
    # The next sign-in maps only read to Harbor; the direct grant stays.
    page, _, _ = duo_sign_in(client, duo_keys, groups=("noc",))
    client.get(finish_url(page), follow_redirects=False)
    me = client.get("/inventory").json()["user"]
    assert me["access"] == "full" and me["level"] == "organization"
    # Even with no mapped group, direct access still signs in.
    client.post("/logout")
    client.cookies.clear()
    page, _, _ = duo_sign_in(client, duo_keys, groups=("contractors",))
    done = client.get(finish_url(page), follow_redirects=False)
    assert done.status_code == 303
    assert client.get("/inventory").json()["user"]["access"] == "full"


def test_administrators_directory_and_add_wizard(client):
    import cf_access

    _, bravo = provision(client)
    login(client)
    host = client.post(
        "/settings/authentication/access/apps",
        json={
            "hostname": "bravo.example.com",
            "team_domain": "team",
            "audience": "b" * 40,
            "entra_tenant": "22222222-2222-2222-2222-222222222222",
            "tenant": bravo,
        },
    ).json()["id"]
    # Organization administrators see their organization only, with sign-in facts.
    assert sso_password_sign_in(client, "bravo-admin", TEST_PASS).is_success
    people = client.get("/administrators").json()
    assert [p["username"] for p in people] == ["bravo-admin"]
    assert {"email", "last_login", "sessions", "addresses", "sign_in", "source"} <= set(
        people[0]
    )
    assert client.get("/administrators?everyone=true").status_code == 403
    assert [a["hostname"] for a in client.get("/administrators/addresses").json()] == [
        "bravo.example.com"
    ]
    # Add administrator: an account with no Stratum password, invited to Bravo's address.
    made = client.post(
        "/administrators",
        json={
            "username": "bravo-noc",
            "email": "NOC@bravo.example",
            "display_name": "NOC",
            "access": "read",
            "sign_in": "access",
            "app": host,
        },
    )
    assert made.is_success, made.text
    assert made.json()["invited"]["email"] == "noc@bravo.example"
    noc = {p["username"]: p for p in client.get("/administrators").json()}["bravo-noc"]
    assert noc["sign_in"] == "access" and noc["addresses"] == [
        {"hostname": "bravo.example.com", "state": "invited", "internal": False}
    ]
    with api.engine.connect() as c:
        assert (
            run(c, "SELECT digest FROM users WHERE name='bravo-noc'").scalar() == "sso!"
        )
    # Only Global administrators create Global administrators.
    refused = client.post(
        "/administrators",
        json={
            "username": "boss",
            "global_admin": True,
            "sign_in": "password",
            "password": TEST_PASS,
        },
    )
    assert refused.status_code == 403
    # Copy access, and profile edits stay inside the organization.
    assert (
        client.post(
            "/administrators",
            json={
                "username": "bravo-two",
                "sign_in": "password",
                "password": TEST_PASS,
                "access": "none",
                "sites": [],
            },
        ).status_code
        == 422
    )
    assert client.post(
        "/administrators",
        json={
            "username": "bravo-two",
            "sign_in": "password",
            "password": TEST_PASS,
            "access": "read",
        },
    ).is_success
    assert client.post(
        "/administrators/copy", json={"source": "bravo-noc", "target": "bravo-two"}
    ).is_success
    assert client.post(
        "/administrators/profile",
        json={"username": "bravo-two", "email": "two@bravo.example"},
    ).is_success
    assert (
        client.post(
            "/administrators/profile",
            json={"username": "alpha-admin", "email": "x@y.z"},
        ).status_code
        == 403
    )
    # Once Cloudflare Access handles sign-in, no new password accounts.
    with api.engine.begin() as c:
        cf_access._write_settings(c, {"mode": "access"}, "test")
    cf_access.invalidate()
    late = client.post(
        "/administrators",
        json={
            "username": "bravo-three",
            "sign_in": "password",
            "password": TEST_PASS,
            "access": "read",
        },
    )
    assert late.status_code == 409
    login(client)
    every = {
        p["username"]: p for p in client.get("/administrators?everyone=true").json()
    }
    assert (
        every["admin"]["global"]
        and every["bravo-noc"]["organizations"][0]["id"] == bravo
    )
