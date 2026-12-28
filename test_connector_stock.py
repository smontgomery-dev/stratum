"""Boxes in stock, assigned to a site by serial number, and swapped (connector_stock.py)."""

import asyncio
import json

import pytest

import connector_keys
import connector_serial
import db
from db import run
from test_box import enter, ready, request_for
from test_connectors import PAIR, SITE, STATUS, prepare


class Box:
    """A box that asks the hub for its site, with a key of its own."""

    def __init__(self):
        self.key = connector_keys.generate()
        self.code = connector_keys.claim_code(self.key.public_key())
        self.cert = None

    def ask(self, **more):
        """One question to the hub, as connector_enroll.claim asks it."""
        import connector_hub

        sent = []
        request = {"claim": True, "csr": request_for(self.key), **more}

        class Link:
            async def recv(self):
                return json.dumps(request)

            async def send(self, data):
                sent.append(json.loads(data))

        asyncio.run(connector_hub.grant(Link()))
        if "cert" in sent[0]:
            self.cert = fingerprint(sent[0]["cert"])
        return sent[0]

    def connect(self):
        import connectors

        return connectors.authenticate(self.cert, "")


def fingerprint(pem):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes

    cert = x509.load_pem_x509_certificate(pem.encode())
    return cert.fingerprint(hashes.SHA256()).hex()


def add(client, box, **more):
    return client.post("/connectors/stock", json={"claim": box.code, **more})


def assign(client, serial, name="box-1", site=SITE):
    return client.post("/connectors", json={"site": site, "name": name, "serial": serial})  # fmt: skip


def swap(client, uid, **body):
    return client.post(f"/connectors/{uid}/swap", json=body)


def stock(client):
    return client.get("/connectors/stock").json()


def rows(client):
    return {r["name"]: r for r in client.get(STATUS).json()["connectors"]}


@pytest.fixture
def site(client):
    ready(client)
    return client


def joined(client, name="box-1"):
    box = Box()
    serial = add(client, box).json()["serial"]
    made = assign(client, serial, name).json()
    box.ask()
    box.connect()
    return box, serial, made["id"]


# -------------------------------------------------------------- ready to plug in


def test_a_box_from_stock_joins_by_itself(site):
    box = Box()
    assert box.ask() == {"waiting": True}
    serial = add(site, box, note="Shelf 2").json()["serial"]
    assert connector_serial.read(serial) == serial
    held = stock(site)["stock"][0]
    assert (held["serial"], held["note"], held["claim"]) == (
        serial,
        "Shelf 2",
        box.code,
    )
    # In stock it learns its number, and still gets no certificate.
    assert box.ask() == {"waiting": True, "serial": serial}
    made = assign(site, serial.lower().replace("-", " ")).json()
    assert made["serial"] == serial and "code" not in made
    on_its_way = stock(site)
    assert not on_its_way["stock"] and on_its_way["assigned"][0]["site"] == SITE
    granted = box.ask()
    assert granted["serial"] == serial and granted["name"] == "box-1"
    assert box.connect()
    assert stock(site) == {"stock": [], "assigned": [], "blocked": []}
    row = rows(site)["box-1"]
    assert row["serial"] == serial and row["state"] == "connected"


def test_a_serial_number_proves_nothing(site):
    box, thief = Box(), Box()
    serial = add(site, box).json()["serial"]
    assert assign(site, serial).is_success
    # The thief read the label and says so in every way the protocol has.
    assert thief.ask(serial=serial, claim_code=box.code) == {"waiting": True}
    assert "cert" in box.ask(serial="ST-3333-3333")
    # Its serial number is no setup code either.
    import connectors

    for guess in (serial, box.code):
        with pytest.raises(PermissionError):
            connectors.authenticate("f" * 64, guess)
        with pytest.raises(PermissionError):
            connectors.enroll(guess, lambda name: ("", "", 0))


def test_a_mistyped_or_unknown_number_assigns_nothing(site):
    serial = add(site, Box()).json()["serial"]
    wrong = serial[:-1] + ("2" if serial[-1] != "2" else "3")
    assert assign(site, wrong).status_code == 422
    assert assign(site, connector_serial.make("other")).status_code == 404
    both = {"site": SITE, "name": "x", "serial": serial, "claim": "ABCD-EFGH-2345-MNOP"}
    assert site.post("/connectors", json=both).status_code == 422
    assert rows(site) == {}


def test_a_box_is_assigned_once_and_a_cancelled_one_returns(site):
    box = Box()
    serial = add(site, box).json()["serial"]
    made = assign(site, serial).json()
    assert assign(site, serial, "box-2").status_code == 409
    assert add(site, box).status_code == 409
    assert site.post(f"/connectors/{made['id']}/forget").is_success
    assert stock(site)["stock"][0]["serial"] == serial
    assert box.ask() == {"waiting": True, "serial": serial}
    again = assign(site, serial, "box-2").json()
    assert again["serial"] == serial and box.ask()["name"] == "box-2"
    box.connect()
    # Forgetting a box that was there does not put it back.
    assert site.post(f"/connectors/{again['id']}/forget").is_success
    assert stock(site)["stock"] == []
    assert box.ask() == {"waiting": True, "serial": serial}
    with pytest.raises(PermissionError):
        box.connect()


def test_removing_from_stock_and_the_claim_code_directly(site):
    box = Box()
    serial = add(site, box).json()["serial"]
    # Typed at the site instead: the same box, so the same number.
    assert enter(site, box.code).json()["serial"] == serial
    assert not stock(site)["stock"]
    other = Box()
    second = add(site, other).json()["serial"]
    assert site.post("/connectors/stock/remove", json={"serial": second}).is_success
    assert other.ask() == {"waiting": True}
    assert assign(site, second, "box-9").status_code == 404
    assert site.post("/connectors/stock/remove", json={"serial": serial}).status_code == 409  # fmt: skip


def test_an_expired_assignment_can_be_made_again(site):
    box = Box()
    serial = add(site, box).json()["serial"]
    old = assign(site, serial).json()
    with db.engine.begin() as c:
        run(c, "UPDATE site_connectors SET expires=1 WHERE id=:i", i=old["id"])
    assert box.ask() == {"waiting": True, "serial": serial}
    assert stock(site)["assigned"][0]["expired"]
    assert site.post(f"/connectors/{old['id']}/forget").is_success
    assert assign(site, serial).is_success and "cert" in box.ask()


def test_only_organization_administrators(site):
    from test_app import login

    box = Box()
    serial = add(site, box).json()["serial"]
    login(site, "viewer")
    assert site.get("/connectors/stock").status_code == 403
    assert add(site, Box()).status_code == 403
    assert assign(site, serial).status_code == 403
    assert swap(site, "x", serial=serial).status_code == 403
    assert site.post("/connectors/stock/remove", json={"serial": serial}).status_code == 403  # fmt: skip


def user(tenant, platform=False):
    return {
        "name": "ann",
        "role": "admin",
        "tenant": tenant,
        "scope": "",
        "platform_admin": platform,
        "username": "ann",
    }


def test_stock_of_another_organization_stays_unseen(site):
    from fastapi import HTTPException

    import connector_stock
    import connectors

    box = Box()
    serial = add(site, box).json()["serial"]
    with db.engine.begin() as c:
        run(
            c,
            "INSERT INTO organizations(id,name,networks,collector) SELECT 'client','Client','198.51.100.0/24',collector || '2' FROM organizations WHERE id='default'",
        )
        run(
            c,
            "INSERT INTO sites(tenant,name,networks) VALUES('client','Plant','198.51.100.0/24')",
        )
    pair = connectors.Pair(site="Plant", name="box-1", serial=serial)
    outsider = user("client")
    assert connector_stock.view(outsider)["stock"] == []
    for attempt, status in (
        (lambda: connectors.issue(outsider, pair), 404),
        (
            lambda: connector_stock.remove(
                outsider, connector_stock.Serial(serial=serial)
            ),
            404,
        ),
        (
            lambda: connectors.issue(
                outsider, connectors.Pair(site="Plant", name="b", claim=box.code)
            ),
            409,
        ),
    ):
        with pytest.raises(HTTPException) as refused:
            attempt()
        assert refused.value.status_code == status
    # A platform administrator has one stock for all clients.
    owner = user("client", platform=True)
    shown = connector_stock.view(owner)["stock"]
    assert shown[0]["serial"] == serial and shown[0]["organization"] == "Main"
    assert connectors.issue(owner, pair)["serial"] == serial
    assert stock(site)["assigned"] == []
    assert box.ask()["networks"] == "198.51.100.0/24"


# --------------------------------------- without a security chip, or in a virtual machine


def copy_of(box):
    """The same box twice: its disk was copied, or its virtual machine cloned."""
    twin = Box()
    twin.key, twin.code = connector_keys.FileKey(box.key.key), box.code
    return twin


@pytest.fixture
def no_chip(monkeypatch, site):
    monkeypatch.setattr(connector_keys, "tpm_present", lambda: False)
    monkeypatch.delenv("CONNECTOR_KEY_STORE", raising=False)
    return site


def test_ship_and_swap_without_a_security_chip(no_chip):
    old, old_serial, uid = joined(no_chip)
    assert old.key.store == "file"
    new = Box()
    serial = add(no_chip, new).json()["serial"]
    assert swap(no_chip, uid, serial=serial).is_success
    new.ask()
    assert new.connect() and rows(no_chip)["box-1"]["serial"] == serial
    # Whoever copied the old box's disk is refused with it.
    with pytest.raises(PermissionError):
        old.connect()
    assert "cert" not in copy_of(old).ask()
    assert stock(no_chip)["blocked"][0]["serial"] == old_serial


def test_a_copied_key_gets_in_once_and_is_reported(no_chip):
    box, _, uid = joined(no_chip)
    assert rows(no_chip)["box-1"]["copied"] is None
    twin = copy_of(box)
    assert "cert" not in twin.ask()
    assert rows(no_chip)["box-1"]["copied"]
    assert box.connect()  # which one is real is not known, so nobody is cut off
    twin.ask()
    assert no_chip.get("/audit").text.count("refuse copied connector key") == 1
    # Old news is not shown for ever.
    with db.engine.begin() as c:
        run(c, "UPDATE site_connectors SET copied=1 WHERE id=:i", i=uid)
    assert rows(no_chip)["box-1"]["copied"] is None


def test_the_real_box_reports_a_copy_that_was_faster(no_chip):
    box = Box()
    serial = add(no_chip, box).json()["serial"]
    made = assign(no_chip, serial).json()
    thief = copy_of(box)
    assert "cert" in thief.ask() and thief.connect()
    assert box.ask() == {"waiting": True, "serial": serial}
    assert rows(no_chip)["box-1"]["copied"]
    # What the warning says to do: block it now, and install the real box again.
    assert swap(no_chip, made["id"], old="now").is_success
    with pytest.raises(PermissionError):
        thief.connect()


def test_a_box_that_asks_again_before_it_connected_is_no_copy(no_chip):
    box = Box()
    assign(no_chip, add(no_chip, box).json()["serial"])
    box.ask()  # this answer got lost
    assert "cert" in box.ask() and box.connect()
    assert rows(no_chip)["box-1"]["copied"] is None


# ------------------------------------------------------------------------- swap


def test_swap_hands_over_when_the_new_box_connects(site):
    import connectors

    old, _, uid = joined(site)
    backup, _, _ = joined(site, "box-2")
    assert site.post(f"/connectors/{uid}/ports", json={"syslog": 5514}).is_success
    with db.engine.begin() as c:
        run(c, "UPDATE site_connectors SET priority=7,lan_address='192.0.2.9' WHERE id=:i", i=uid)  # fmt: skip
        run(
            c,
            """INSERT INTO decrypted_sites(tenant,site,enabled,connector,interface,changed,actor)
            VALUES('default',:s,1,:i,'eth1',1,'ann')""",
            s=SITE,
            i=uid,
        )
    new = Box()
    serial = add(site, new).json()["serial"]
    made = swap(site, uid, serial=serial).json()
    assert made["serial"] == serial and made["address"] == "192.0.2.9"
    # The old one works until the new one is there, and nothing is blocked yet.
    waiting = rows(site)
    assert waiting["box-1"]["state"] == "connected"
    assert waiting["box-1-new"]["replaces"] == uid
    assert old.connect() and stock(site)["blocked"] == []
    assert swap(site, uid, serial=serial).status_code == 409
    new.ask()
    assert old.connect()  # a certificate alone changes nothing
    session = old.connect()
    assert new.connect()
    after = rows(site)
    assert set(after) == {"box-1", "box-2"}
    row = after["box-1"]
    assert row["id"] == made["id"] and row["serial"] == serial and row["preferred"]
    assert row["replaces"] is None
    with db.engine.begin() as c:
        kept = run(
            c,
            "SELECT syslog_port,priority FROM site_connectors WHERE id=:i",
            i=made["id"],
        ).one()
        assert tuple(kept) == (5514, 7)
        assert run(c, "SELECT connector FROM decrypted_sites").scalar() == made["id"]
        said = run(
            c,
            "SELECT text FROM connector_log WHERE connector=:i AND kind='swap'",
            i=made["id"],
        ).scalar()
        assert said.startswith("Took over from ")
        # The session it had is over, and so is its device traffic.
        with pytest.raises(PermissionError):
            connectors.heartbeat(c, session)
        with pytest.raises(PermissionError):
            connectors.relay_heartbeat(c, uid)
    assert backup.connect()


def test_the_old_box_is_blocked_for_good(site):
    import connectors

    old, old_serial, uid = joined(site)
    new = Box()
    serial = add(site, new).json()["serial"]
    assert swap(site, uid, serial=serial, old="now").is_success
    # Before the new one has connected.
    with pytest.raises(PermissionError):
        old.connect()
    assert not connectors.known(old.cert)
    blocked = stock(site)["blocked"][0]
    assert (blocked["serial"], blocked["replaced_by"]) == (old_serial, serial)
    assert blocked["tried"] and blocked["name"] == "box-1"
    # Neither its number nor its first key gets it in again.
    assert assign(site, old_serial, "x").status_code == 409
    assert add(site, old).status_code == 409
    assert enter(site, old.code, "x").status_code == 409
    assert "cert" not in old.ask()
    # Nor does a restart of Stratum, and the new one still joins with the old name.
    db.init()
    assert new.ask()["name"] == "box-1" and new.connect()
    assert rows(site)["box-1"]["serial"] == serial


def test_every_certificate_of_the_old_box_is_refused(site):
    import connectors

    old, _, uid = joined(site)
    with db.engine.begin() as c:
        run(
            c,
            """UPDATE site_connectors SET next_certificate=:n,previous_certificate=:p,
            previous_until=:t WHERE id=:i""",
            n="b" * 64,
            p="c" * 64,
            t=db.now() + 9999,
            i=uid,
        )
    assert swap(site, uid, old="now").is_success
    for cert in (old.cert, "b" * 64, "c" * 64):
        assert not connectors.known(cert) and not connectors.promote(cert)
        with pytest.raises(PermissionError):
            connectors.authenticate(cert, "")


def test_a_cancelled_swap_leaves_the_old_box_alone(site):
    old, _, uid = joined(site)
    new = Box()
    serial = add(site, new).json()["serial"]
    made = swap(site, uid, serial=serial).json()
    assert site.post(f"/connectors/{made['id']}/forget").is_success
    assert old.connect() and stock(site)["blocked"] == []
    assert stock(site)["stock"][0]["serial"] == serial
    assert swap(site, uid, claim=new.code).is_success


def test_swap_of_any_computer_with_a_setup_code(client):
    import connectors

    pairing = prepare(client)
    assert swap(client, pairing["id"]).status_code == 409  # it never connected
    identity = connectors.authenticate("a" * 64, pairing["code"])
    made = swap(client, pairing["id"]).json()
    assert made["code"] and made["serial"] != pairing["serial"]
    with db.engine.begin() as c:
        connectors.heartbeat(c, identity)
    assert connectors.authenticate("d" * 64, made["code"])
    assert rows(client)[PAIR["name"]]["id"] == made["id"]
    with pytest.raises(PermissionError):
        connectors.authenticate("a" * 64, "")


def test_a_repaired_box_keeps_the_number_on_its_label(site):
    old, old_serial, uid = joined(site)
    assert add(site, Box(), serial=old_serial).status_code == 409  # still in use
    assert swap(site, uid, old="now").is_success
    # Installed again it has a new key, so someone reads its new claim code.
    again = Box()
    assert add(site, again, serial=connector_serial.make("z")).status_code == 404
    assert add(site, again, serial=old_serial).json()["serial"] == old_serial
    assert stock(site)["blocked"] == []
    assert assign(site, old_serial, "box-7").is_success
    assert again.ask()["serial"] == old_serial and again.connect()
    # The key it had before stays refused.
    with pytest.raises(PermissionError):
        old.connect()


def test_what_happened_is_in_the_audit_log(site):
    _, old_serial, uid = joined(site)
    new = Box()
    serial = add(site, new).json()["serial"]
    swap(site, uid, serial=serial)
    new.ask()
    new.connect()
    log = site.get("/audit").text
    for words in ("take connector box into stock", "swap connector", "replaced and blocked"):  # fmt: skip
        assert words in log
    assert old_serial in log and serial in log
