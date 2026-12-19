"""Getting a site ready for its first connector without leaving the console."""

from test_app import login

SITE = "Home"


def test_outside_message_names_the_fix():
    from tenancy import outside_message, ranges

    detail = outside_message(["10.42.50.0/24"], [])
    assert detail.startswith("This server does not allow any management networks yet")
    assert "cd /opt/stratum && sudo ./stratumctl set-networks 10.42.50.0/24" in detail
    detail = outside_message(["10.42.50.0/24"], ranges("192.0.2.0/24"))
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

    # The pairing code is available once the site has its network.
    assert client.post("/connectors", json={"name": "home-1", "site": SITE}).is_success


def test_hub_state(client, monkeypatch):
    import db
    import site_install

    login(client)
    assert client.post("/sites", json={"name": SITE}).is_success
    url = "/connectors?site=" + SITE
    assert client.get(url).json()["setup"]["hub"] == "off"
    monkeypatch.setenv("CONNECTOR_HOST", "10.42.50.5")
    # Configured but the hub never checked in: connectors cannot pair.
    assert client.get(url).json()["setup"]["hub"] == "down"
    with db.engine.begin() as c:
        db.run(
            c,
            "INSERT INTO hub_status(name,certificate_expires,updated) VALUES('hub',0,:t)",
            t=db.now(),
        )
    # Running with operator certificates.
    assert client.get(url).json()["setup"]["hub"] == "manual"
    monkeypatch.setattr(site_install, "enabled", lambda: True)
    assert client.get(url).json()["setup"]["hub"] == "ready"
    # A hub that stopped beating is down again.
    with db.engine.begin() as c:
        db.run(c, "UPDATE hub_status SET updated=:t", t=db.now() - 600)
    assert client.get(url).json()["setup"]["hub"] == "down"


def test_platform_admin_allows_a_new_management_network(client, monkeypatch):
    """No .env edit: a platform administrator's network is allowed as it is saved."""
    import drivers

    login(client)
    monkeypatch.setenv("MANAGEMENT_CIDRS", "")
    assert client.post("/sites", json={"name": SITE}).is_success
    assert not drivers.permitted("10.42.50.10")
    saved = client.post(
        "/sites?original=" + SITE, json={"name": SITE, "networks": "10.42.50.0/24"}
    )
    assert saved.is_success, saved.text
    assert drivers.server_networks() == "10.42.50.0/24"
    assert drivers.permitted("10.42.50.10") and not drivers.permitted("10.42.60.1")
    setup = client.get("/connectors?site=" + SITE).json()["setup"]
    assert setup["server_networks"] == "10.42.50.0/24"
    assert setup["organization_networks"] == "10.42.50.0/24"
    actions = [e["action"] for e in client.get("/audit").json()]
    assert "allow management networks" in actions
    # Enrollment works for the new network.
    assert client.get("/inventory").json()["enrollment_enabled"]

    # The environment still counts, and the two are combined.
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    assert drivers.server_networks() == "192.0.2.0/24,10.42.50.0/24"

    for bad in ("0.0.0.0/0", "10.0.0.0/7", "224.0.0.0/24", "127.0.0.0/8"):
        refused = client.post(
            "/organizations/current",
            json={
                "name": "Default organization",
                "collector": "local",
                "networks": bad,
            },
        )
        assert refused.status_code == 422, bad


def test_connection_problems_are_plain_sentences():
    """What the Windows setup and the install command show when the hub cannot be reached."""
    import socket
    import ssl

    import connector_enroll
    from connector_link import TunnelRefused

    host = "stratum.example.net"
    said = {
        kind: connector_enroll.problem(error, host)
        for kind, error in {
            "dns": socket.gaierror(11001, "getaddrinfo failed"),
            "clock": ssl.SSLCertVerificationError("certificate has expired"),
            "other-hub": TunnelRefused(),
            "refused": ConnectionRefusedError(),
            "silent": TimeoutError(),
            "removed": PermissionError(),
            "offline": OSError("secret 10.9.8.7"),
            "odd": KeyError("secret"),
        }.items()
    }
    assert "could not find" in said["dns"] and "DNS" in said["dns"]
    assert "date and time" in said["clock"]
    assert "not the Stratum server" in said["other-hub"]
    assert "refused the connection" in said["refused"]
    assert "did not answer" in said["silent"] and "outbound" in said["silent"]
    assert "new setup code" in said["removed"]
    assert "network" in said["offline"]
    assert "KeyError" in said["odd"]
    # Only the kind of failure is shown, never the exception's own words.
    assert all(
        "secret" not in text and "10.9.8.7" not in text for text in said.values()
    )
    assert all(host in text for kind, text in said.items() if kind != "removed")
    assert connector_enroll.problem(connector_enroll.Failed("As written."), host) == (
        "As written."
    )
