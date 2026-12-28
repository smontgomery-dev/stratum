"""Every Stratum Sensor has a serial number (connector_serial.py)."""

import connector_serial
import db
from db import run
from test_box import CODE, STATUS, enter, ready
from test_connectors import PAIR


def test_a_serial_number_is_checked_before_it_is_looked_up():
    serial = connector_serial.make("a" * 32)
    assert connector_serial.SERIAL.fullmatch(serial)
    assert connector_serial.make("a" * 32) == serial != connector_serial.make("b" * 32)
    # As someone types it: small letters, no dashes, spaces.
    assert connector_serial.read(serial.lower().replace("-", " ")) == serial
    assert connector_serial.read(serial[3:]) == serial
    # One wrong character, two that changed places, other text.
    body = serial.replace("-", "")[2:]
    other = next(ch for ch in connector_serial.ALPHABET if ch != body[0])
    assert connector_serial.read(other + body[1:]) is None
    swapped = next(
        body[:i] + body[i + 1] + body[i] + body[i + 2 :]
        for i in range(6)
        if body[i] != body[i + 1]
    )
    assert connector_serial.read(swapped) is None
    # Every single wrong character and every swap of two neighbours, not only those.
    for i in range(8):
        for ch in connector_serial.ALPHABET:
            if ch != body[i]:
                assert connector_serial.read(body[:i] + ch + body[i + 1 :]) is None
        if i < 7 and body[i] != body[i + 1]:
            swap = body[:i] + body[i + 1] + body[i] + body[i + 2 :]
            assert connector_serial.read(swap) is None
    for text in ("", "ST-0000-0000", "ST-ABCD", None, "ABCD-EFGH-2345-MNOP"):
        assert connector_serial.read(text) is None


def test_every_sensor_gets_one_and_keeps_it(client):
    ready(client)
    made = enter(client).json()
    assert connector_serial.read(made["serial"]) == made["serial"]
    row = client.get(STATUS).json()["connectors"][0]
    assert row["serial"] == made["serial"] and row["claim"] == CODE
    assert (
        client.get("/connectors/overview").json()["connectors"][0]["serial"]
        == made["serial"]
    )
    other = client.post("/connectors", json={**PAIR, "name": "second"}).json()
    assert other["serial"] != made["serial"]
    # Revoked: the number stays with the entry and is not given out again.
    assert client.post(f"/connectors/{other['id']}/revoke").is_success
    with db.engine.connect() as c:
        kept = run(
            c, "SELECT serial FROM site_connectors WHERE id=:i", i=other["id"]
        ).scalar()
    assert kept == other["serial"]


def test_sensors_from_before_get_theirs_at_the_next_start(client):
    ready(client)
    made = enter(client).json()
    with db.engine.begin() as c:
        rows = run(c, "SELECT COUNT(*) FROM site_connectors").scalar()
        run(c, "UPDATE site_connectors SET serial=NULL")
        assert connector_serial.fill(c, run) == rows
        assert connector_serial.fill(c, run) == 0
        again = run(
            c, "SELECT serial FROM site_connectors WHERE id=:i", i=made["id"]
        ).scalar()
    # From the entry's id, so the same number as before.
    assert again == made["serial"]


def test_a_taken_number_is_passed_over(client):
    ready(client)
    made = enter(client).json()
    with db.engine.begin() as c:
        # Another entry whose first choice is taken gets its second.
        run(
            c,
            "UPDATE site_connectors SET serial=:s WHERE id=:i",
            s=connector_serial.make("f" * 32),
            i=made["id"],
        )
        assert connector_serial.new(c, run, "f" * 32) == connector_serial.make(
            "f" * 32, 1
        )
    assert made["serial"]
