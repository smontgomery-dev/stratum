"""Site map positions: address lookup, hand-placed pins and who may place them."""

import pytest

import places
from test_app import login


@pytest.mark.parametrize(
    ("text", "label"),
    [
        ("Chicago, IL", "Chicago, Illinois, United States"),
        ("Austin Texas", "Austin, Texas, United States"),
        ("200 Main St, Springfield, IL 62701", "Springfield, Illinois, United States"),
        ("200 Main St Springfield IL", "Springfield, Illinois, United States"),
        ("St. Louis, MO", "St. Louis, Missouri, United States"),
        ("Atlanta, Georgia", "Atlanta, Georgia, United States"),
        ("Tbilisi, Georgia", "Tbilisi, Georgia"),
        ("London, Ontario", "London, Ontario, Canada"),
        ("London", "London, England, United Kingdom"),
        ("zurich, switzerland", "Zürich, Zurich, Switzerland"),
        ("New York, NY", "New York City, New York, United States"),
        ("Dallas DR site 2", "Dallas, Texas, United States"),
        (
            "1 First St NE, Washington, DC 20543",
            "Washington, D.C., District of Columbia, United States",
        ),
        ("32.7767, -96.7970", "32.7767, -96.797"),
    ],
)
def test_address_resolves(text, label):
    assert places.resolve(text)["label"] == label


@pytest.mark.parametrize(
    "text",
    ["", "Springfield", "Main data center", "East campus", "Lab", "Texas", "91, 5"]
    + ["Building in OR", "Server room, Building 4", "Nowhereville, TX", "\n\t"],
)
def test_unsure_addresses_are_not_guessed(text):
    assert places.resolve(text) is None


def test_suggestions():
    labels = [p["label"] for p in places.suggest("springfield, i")]
    assert labels[0] == "Springfield, Illinois, United States"
    assert places.suggest("x") == [] and places.suggest("") == []


def positions(client):
    return {s["name"]: s["position"] for s in client.get("/inventory").json()["sites"]}


def test_site_position_follows_address_until_placed(client):
    login(client)
    assert client.post(
        "/sites", json={"name": "Branch", "location": "Dallas, TX"}
    ).is_success
    assert client.post("/sites", json={"name": "Lab"}).is_success
    exact = {"name": "DC", "location": "Row 4", "latitude": 39.04, "longitude": -77.48}
    assert client.post("/sites", json=exact).is_success
    found = positions(client)
    assert found["Branch"]["source"] == "location" and found["Lab"] is None
    assert (found["DC"]["latitude"], found["DC"]["source"]) == (39.04, "pin")
    # A pin wins over the address and survives edits that do not mention it.
    pin = {"latitude": 32.9, "longitude": -96.7}
    assert client.post("/sites/Branch/position", json=pin).is_success
    edit = {"name": "Branch 1", "location": "Dallas, TX", "tags": "retail"}
    assert client.post("/sites?original=Branch", json=edit).is_success
    assert positions(client)["Branch 1"]["latitude"] == 32.9
    # Sent as null, the site follows its address again.
    edit |= {"name": "Branch 1", "latitude": None, "longitude": None}
    assert client.post("/sites?original=Branch 1", json=edit).is_success
    assert positions(client)["Branch 1"]["source"] == "location"
    for bad in (
        {"latitude": 91, "longitude": 0},
        {"latitude": 1},
        {"latitude": 1, "longitude": 181},
    ):
        assert client.post("/sites/Lab/position", json=bad).status_code == 422
        assert client.post("/sites", json={"name": "Bad", **bad}).status_code == 422
    assert client.post("/sites/Missing/position", json=pin).status_code == 404
    exact = client.get("/places", params={"q": "Dallas, TX", "exact": True}).json()
    assert [p["label"] for p in exact] == ["Dallas, Texas, United States"]
    unsure = client.get("/places", params={"q": "Springfield", "exact": True})
    assert unsure.json() == []
    actions = [a["action"] for a in client.get("/audit").json()]
    assert "place site on map" in actions


def test_only_organization_administrators_place_sites(client):
    login(client)
    assert client.post("/sites", json={"name": "Lab"}).is_success
    client.post("/logout")
    pin = {"latitude": 1, "longitude": 1}
    assert client.get("/places?q=dallas").status_code == 401
    login(client, "viewer")
    assert client.post("/sites/Lab/position", json=pin).status_code == 403


def test_map_drawing_is_served_compressed(client):
    reply = client.get("/map_data.js", headers={"Accept-Encoding": "gzip"})
    assert reply.headers["content-encoding"] == "gzip"
    plain = client.get("/map_data.js", headers={"Accept-Encoding": "identity"})
    assert reply.text == plain.text and "window.mapData=" in plain.text
