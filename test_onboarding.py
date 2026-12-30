"""New customer onboarding wizard with drafts (onboarding.py)."""

from test_app import login
from test_tenant_isolation import TEST_PASS

TID = "33333333-3333-3333-3333-333333333333"


def test_onboarding_draft_to_active(client):
    login(client)
    made = client.post(
        "/onboarding",
        json={
            "name": "Acme",
            "collector": "acme",
            "display_name": "ACME Corp",
            "customer_id": "acme",
            "timezone": "America/Chicago",
            "contact": "it@acme.example",
        },
    )
    assert made.is_success, made.text
    draft = made.json()
    tenant = draft["id"]
    assert draft["step"] == 2 and draft["guide"]["reply_url"].endswith(
        "/cdn-cgi/access/callback"
    )
    assert [d["name"] for d in client.get("/onboarding").json()] == ["Acme"]
    # Sign-in address: no Cloudflare credentials, the AUD can come later.
    step = client.post(
        f"/onboarding/{tenant}/step",
        json={
            "step": 2,
            "data": {
                "hostname": "acme.example.com",
                "team_domain": "stratumnetops",
                "entra_tenant": TID,
            },
        },
    )
    assert step.is_success, step.text
    assert step.json()["address"]["status"] == "draft"
    # What is wrong with a step's own fields is said, not answered as a fault.
    for number, wrong in (
        (1, {"name": ""}),
        (2, {"hostname": 5}),
        (3, {"username": []}),
        (4, {"sites": ["x" * 300]}),
    ):
        refused = client.post(
            f"/onboarding/{tenant}/step", json={"step": number, "data": wrong}
        )
        assert refused.status_code == 422 and refused.json()["detail"], refused.text
    # First administrator, invited to that address, with no Stratum password.
    step = client.post(
        f"/onboarding/{tenant}/step",
        json={
            "step": 3,
            "data": {
                "username": "acme-admin",
                "email": "admin@acme.example",
                "display_name": "Acme IT",
            },
        },
    )
    assert step.is_success, step.text
    assert step.json()["people"] == ["acme-admin"]
    # A draft is closed to its own people.
    assert (
        client.post(
            "/login", json={"username": "acme-admin", "password": TEST_PASS}
        ).status_code
        == 401
    )
    login(client)
    step = client.post(
        f"/onboarding/{tenant}/step",
        json={"step": 4, "data": {"sites": ["HQ", "Plant 2", ""]}},
    )
    assert step.json()["sites"] == ["HQ", "Plant 2"]
    # Finishing before the connector step is refused; a saved draft resumes where it was.
    assert client.post(f"/onboarding/{tenant}/finish").status_code == 409
    assert client.get(f"/onboarding/{tenant}").json()["step"] == 5
    assert client.post(
        f"/onboarding/{tenant}/step", json={"step": 5, "skip": True}
    ).is_success
    done = client.post(f"/onboarding/{tenant}/finish")
    assert done.is_success and done.json()["status"] == "active"
    assert client.get("/onboarding").json() == []
    assert client.get(f"/onboarding/{tenant}").status_code == 404


def test_onboarding_is_global_only_and_discard(client):
    login(client)
    tenant = client.post(
        "/onboarding", json={"name": "Contoso", "collector": "contoso"}
    ).json()["id"]
    client.post(
        f"/onboarding/{tenant}/step",
        json={
            "step": 2,
            "data": {
                "hostname": "contoso.example.com",
                "team_domain": "stratumnetops",
                "entra_tenant": TID,
            },
        },
    )
    body = {"username": "orgadmin", "password": TEST_PASS, "access": "full"}
    assert client.post("/members", json=body).is_success
    client.post("/login", json={"username": "orgadmin", "password": TEST_PASS})
    assert client.get("/onboarding").status_code == 403
    assert (
        client.post("/onboarding", json={"name": "X", "collector": "x"}).status_code
        == 403
    )
    login(client)
    assert (
        client.post(
            f"/onboarding/{tenant}/discard", json={"confirm": "wrong"}
        ).status_code
        == 422
    )
    gone = client.post(f"/onboarding/{tenant}/discard", json={"confirm": "Contoso"})
    assert gone.is_success, gone.text
    assert client.get("/onboarding").json() == []
    assert all(
        a["hostname"] != "contoso.example.com"
        for a in client.get("/settings/authentication/access").json()["apps"]
    )


def test_a_draft_opens_without_the_steps_that_are_left(client):
    login(client)
    tenant = client.post("/onboarding", json={"name": "Quick"}).json()["id"]
    assert client.post(f"/onboarding/{tenant}/finish").status_code == 409
    done = client.post(f"/onboarding/{tenant}/finish?skip=true")
    assert done.is_success and done.json()["status"] == "active"
    assert client.get("/onboarding").json() == []
