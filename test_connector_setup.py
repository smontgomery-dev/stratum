"""Getting a site ready for its first connector without leaving the console."""

from test_app import login

SITE = "Home"


def test_server_networks_error_names_the_fix(client, monkeypatch):
    login(client)
    monkeypatch.setenv("MANAGEMENT_CIDRS", "")
    refused = client.post(
        "/organizations",
        json={"name": "Montgomery", "collector": "local", "networks": "10.42.50.0/24"},
    )
    assert refused.status_code == 422
    detail = refused.json()["detail"]
    assert detail.startswith("This server does not allow any management networks yet")
    assert "cd /opt/stratum && sudo ./stratumctl set-networks 10.42.50.0/24" in detail

    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    detail = client.post(
        "/organizations",
        json={"name": "Montgomery", "collector": "local", "networks": "10.42.50.0/24"},
    ).json()["detail"]
    assert detail.startswith("10.42.50.0/24 is outside the networks this server allows")
    assert "(192.0.2.0/24)" in detail
    assert "set-networks 192.0.2.0/24,10.42.50.0/24" in detail


def test_platform_admin_site_network_extends_the_organization(client):
    """The default organization starts without networks; a site network fills it in."""
    login(client)
    assert client.post("/sites", json={"name": SITE}).is_success
    setup = client.get("/connectors?site=" + SITE).json()["setup"]
    assert setup == {
        "server_networks": "192.0.2.0/24",
        "organization_networks": "",
        "hub": "off",
    }

    saved = client.post(
        "/sites?original=" + SITE, json={"name": SITE, "networks": "192.0.2.0/25"}
    )
    assert saved.is_success, saved.text
    setup = client.get("/connectors?site=" + SITE).json()["setup"]
    assert setup["organization_networks"] == "192.0.2.0/25"
    actions = [e["action"] for e in client.get("/audit").json()]
    assert "extend organization networks" in actions

    # Still inside the server's networks only.
    refused = client.post(
        "/sites?original=" + SITE, json={"name": SITE, "networks": "10.42.50.0/24"}
    )
    assert refused.status_code == 422
    assert "set-networks" in refused.json()["detail"]

    # The pairing code is available once the site has its network.
    assert client.post("/connectors", json={"name": "home-1", "site": SITE}).is_success


def test_hub_state(client, monkeypatch):
    import site_install

    login(client)
    assert client.post("/sites", json={"name": SITE}).is_success
    url = "/connectors?site=" + SITE
    monkeypatch.setenv("CONNECTOR_HOST", "10.42.50.5")
    assert client.get(url).json()["setup"]["hub"] == "starting"
    monkeypatch.setattr(site_install, "enabled", lambda: True)
    assert client.get(url).json()["setup"]["hub"] == "ready"
