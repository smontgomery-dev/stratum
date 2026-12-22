import base64
import struct
import zlib

from test_app import login
from test_tenant_isolation import TENANT, provision


def png(side=64, height=None, shade=b"\x80"):
    def chunk(kind, data):
        body = kind + data
        return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body))

    height = height or side
    header = struct.pack(">IIBBBBB", side, height, 8, 0, 0, 0, 0)
    rows = (b"\x00" + shade * side) * height
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", header)
        + chunk(b"IDAT", zlib.compress(rows))
        + chunk(b"IEND", b"")
    )


def jpeg(width, height):
    app0 = b"\xff\xe0" + struct.pack(">H", 16) + b"JFIF\0" + b"\0" * 9
    frame = b"\xff\xc0" + struct.pack(">HBHH", 11, 8, height, width) + b"\x01\x01\x11\0"
    return b"\xff\xd8" + app0 + frame + b"\xff\xd9"


def send(client, data):
    return client.post(
        "/account/picture", json={"image": base64.b64encode(data).decode()}
    )


def test_set_replace_and_remove(client):
    login(client)
    assert client.get("/account").json()["picture"] == ""
    assert client.get("/account/picture").status_code == 404
    first = send(client, png())
    assert first.is_success, first.text
    revision = first.json()["picture"]
    assert client.get("/inventory").json()["picture"] == revision
    assert client.get("/account").json()["picture"] == revision
    got = client.get("/account/picture").json()
    assert got["image"] == "data:image/png;base64," + base64.b64encode(png()).decode()
    second = send(client, jpeg(256, 256)).json()["picture"]
    assert second != revision
    shown = client.get("/account/picture").json()["image"]
    assert shown.startswith("data:image/jpeg;base64,")
    assert client.post("/account/picture/remove", json={}).json() == {"picture": ""}
    assert client.get("/inventory").json()["picture"] == ""
    actions = [a["action"] for a in client.get("/audit").json()]
    assert "set profile picture" in actions and "remove profile picture" in actions


def test_refuses_anything_but_a_small_square_picture(client):
    login(client)
    for data in (
        b"<svg xmlns='http://www.w3.org/2000/svg'><script/></svg>",
        b"GIF89a" + b"\0" * 60,
        b"\xff\xd8\xff",
        b"\xff\xd8\xff\xe0\x00\x00\xff\xc0",
        png()[:20],
        png(64, 32),
        png(513),
        jpeg(0, 0),
        png() + b"\0" * 200_000,
    ):
        assert send(client, data).status_code == 422, data[:20]
    bad = client.post("/account/picture", json={"image": "not base64!"})
    assert bad.status_code == 422
    assert client.get("/account").json()["picture"] == ""


def test_only_people_who_see_the_person_see_the_picture(client):
    _, bravo = provision(client)
    login(client, "alpha-admin")
    revision = send(client, png()).json()["picture"]
    login(client, "alpha-noc")
    listed = {p["username"]: p for p in client.get("/administrators").json()}
    assert listed["alpha-admin"]["picture"] == revision
    assert listed["alpha-noc"]["picture"] == ""
    url = "/account/picture?username="
    assert client.get(url + "alpha-admin").json()["picture"] == revision
    # Another organization's administrator learns nothing, not even that it exists.
    login(client, "bravo-admin")
    hidden, unknown = client.get(url + "alpha-admin"), client.get(url + "nobody")
    assert hidden.status_code == unknown.status_code == 404
    assert hidden.json() == unknown.json()
    # A viewer sees only their own.
    body = {"username": "bravo-noc", "password": "only-for-testing", "access": "read"}
    assert client.post("/members", json=body).is_success
    login(client, "bravo-noc")
    assert client.get(url + "bravo-admin").status_code == 403
    assert send(client, png()).is_success
    assert client.get(url + "bravo-noc").is_success
    # The platform administrator sees everyone, in any organization.
    login(client)
    client.headers[TENANT] = bravo
    assert client.get(url + "alpha-admin").is_success


def test_needs_a_session(client):
    assert client.get("/account/picture").status_code == 401
    assert send(client, png()).status_code == 401


def test_own_display_name(client):
    login(client)
    saved = client.post("/account/profile", json={"display_name": "  Sam M  "})
    assert saved.json() == {"display_name": "Sam M"}
    assert client.get("/inventory").json()["display_name"] == "Sam M"
    me = client.get("/account").json()
    assert (me["display_name"], me["email"], me["sessions"]) == ("Sam M", "", 1)
    # Only the name: invitations are addressed to the email, so administrators keep it.
    both = {"display_name": "Sam", "email": "x@example.test"}
    assert client.post("/account/profile", json=both).status_code == 422
    long = client.post("/account/profile", json={"display_name": "x" * 121})
    assert long.status_code == 422
    assert client.get("/account").json()["display_name"] == "Sam M"
    actions = [a["action"] for a in client.get("/audit").json()]
    assert actions.count("change own display name") == 1
