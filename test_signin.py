"""Staying signed in on a device, and passkeys (signin.py)."""

import hashlib
import json
import struct

import cbor2
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url

import api
import db
import signin
from test_mobile import Browser
from test_sso import configure_duo, duo_keys, duo_sign_in, finish_url  # noqa: F401

PASSWORD = "only-for-testing"
ORIGIN = {"Origin": "https://test"}
IPHONE = "Mozilla/5.0 (iPhone; CPU iPhone OS 19_0 like Mac OS X) AppleWebKit/605 Version/19.0 Mobile Safari/604"
HOUR, DAY = 3600, 86400
CHANGE = ("/account/profile", {"display_name": "Sam"})


class Key:
    """A phone that holds one passkey."""

    def __init__(self, rp="test", origin="https://test", verified=True):
        self.rp, self.origin, self.verified = rp, origin, verified
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.id, self.handle, self.count = b"passkey-" + rp.encode(), None, 0

    def data(self, extra=b"", flags=0):
        self.count += 1
        flags |= 0x01 | (0x04 if self.verified else 0)
        head = hashlib.sha256(self.rp.encode()).digest() + bytes([flags])
        return head + struct.pack(">I", self.count) + extra

    def client(self, kind, options):
        return json.dumps(
            {"type": kind, "challenge": options["challenge"], "origin": self.origin}
        ).encode()

    def pack(self, **response):
        b = bytes_to_base64url
        return {
            "id": b(self.id),
            "rawId": b(self.id),
            "type": "public-key",
            "clientExtensionResults": {},
            "response": {k: b(v) for k, v in response.items() if v is not None},
        }

    def make(self, options):
        self.handle = base64url_to_bytes(options["user"]["id"])
        n = self.key.public_key().public_numbers()
        cose = cbor2.dumps(
            {1: 2, 3: -7, -1: 1, -2: n.x.to_bytes(32), -3: n.y.to_bytes(32)}
        )
        extra = bytes(16) + struct.pack(">H", len(self.id)) + self.id + cose
        made = {"fmt": "none", "attStmt": {}, "authData": self.data(extra, 0x40)}
        return self.pack(
            clientDataJSON=self.client("webauthn.create", options),
            attestationObject=cbor2.dumps(made),
        )

    def answer(self, options):
        client, data = self.client("webauthn.get", options), self.data()
        signed = data + hashlib.sha256(client).digest()
        return self.pack(
            clientDataJSON=client,
            authenticatorData=data,
            signature=self.key.sign(signed, ec.ECDSA(hashes.SHA256())),
            userHandle=self.handle,
        )


@pytest.fixture(autouse=True)
def no_pacing():
    api.security.reset_throttle()


def sign_in(client, keep=True, name="admin", agent=IPHONE):
    client.cookies.clear()
    api.security.reset_throttle()
    r = client.post(
        "/login",
        json={"username": name, "password": PASSWORD, "keep": keep},
        headers={"User-Agent": agent},
    )
    assert r.is_success
    return r


def post(client, path, data=None):
    api.security.reset_throttle()
    return client.post(path, json=data or {}, headers=ORIGIN)


def add_passkey(client, key):
    options = post(client, "/account/passkeys/options")
    assert options.is_success, options.text
    return post(client, "/account/passkeys", {"credential": key.make(options.json())})


def use_passkey(client, key, keep=True):
    client.cookies.clear()
    options = post(client, "/auth/passkey/options").json()
    return post(client, "/auth/passkey", {"credential": key.answer(options), "keep": keep})  # fmt: skip


def ago(seconds, column="seen", where="1=1"):
    with db.engine.begin() as c:
        db.run(c, f"UPDATE sessions SET {column}={column}-:s WHERE {where}", s=seconds)


def change(client):
    return client.post(CHANGE[0], json=CHANGE[1])


def set_days(client, days):
    r = client.post("/settings/stay-signed-in", json={"days": days})
    assert r.is_success, r.text


def test_kept_session_survives_a_break_but_asks_before_a_change(client):
    r = sign_in(client)
    assert f"Max-Age={14 * DAY}" in r.headers["set-cookie"]
    assert change(client).is_success
    ago(2 * DAY)
    assert client.get("/inventory").is_success
    refused = change(client)
    assert refused.status_code == 403 and refused.json()["confirm"] is True
    # Looking around does not unlock it.
    assert client.get("/inventory").is_success
    assert change(client).status_code == 403
    # What only reads, and what protects the account, still works.
    assert client.post("/search", json={"q": "core"}).status_code != 403
    assert client.post("/account/sessions/revoke", json={}).is_success
    ways = client.get("/account/confirm").json()
    assert ways == {"passkey": False, "password": True, "sso": None}
    assert post(client, "/account/confirm", {"password": "wrong"}).status_code == 403
    assert post(client, "/account/confirm").status_code == 403
    assert change(client).status_code == 403
    assert post(client, "/account/confirm", {"password": PASSWORD}).is_success
    assert change(client).is_success


def test_eight_hours_after_the_last_proof_it_asks_again(client):
    sign_in(client)
    ago(8 * HOUR + 5, "verified")
    assert client.get("/inventory").is_success
    assert change(client).json()["confirm"] is True


def test_a_session_that_is_not_kept_ends_as_before(client):
    r = sign_in(client, keep=False)
    assert f"Max-Age={8 * HOUR}" in r.headers["set-cookie"]
    ago(2 * HOUR)
    assert client.get("/inventory").status_code == 401


def test_limits_of_a_kept_session(client):
    sign_in(client)
    ago(7 * DAY + 5)
    assert client.get("/inventory").status_code == 401
    # A shorter limit holds for sessions that are open already.
    sign_in(client)
    ago(2 * DAY, "created")
    set_days(client, 7)
    assert client.get("/inventory").is_success
    set_days(client, 1)
    assert client.get("/inventory").status_code == 401
    # Off: the choice is ignored.
    sign_in(client)
    set_days(client, 0)
    r = sign_in(client)
    assert f"Max-Age={8 * HOUR}" in r.headers["set-cookie"]
    assert client.get("/auth/providers").json()["keep_days"] == 0
    assert client.post("/settings/stay-signed-in", json={"days": 400}).status_code == 422  # fmt: skip
    sign_in(client, name="viewer")
    assert client.get("/settings/stay-signed-in").status_code == 403
    assert client.post("/settings/stay-signed-in", json={"days": 90}).status_code == 403


def test_locked_sessions_open_no_console(client):
    """A web page or terminal that was open does not outlive the proof."""
    sign_in(client)
    ago(9 * HOUR, "verified")
    import firewall_web

    class Session:
        stratum = api.token(client.cookies["__Host-session"])

    assert firewall_web._still(Session) is False


def test_sign_one_device_out(client):
    sign_in(client, agent=IPHONE)
    phone_cookie = client.cookies["__Host-session"]
    browser = Browser()
    assert client.post("/mobile/phones", json=browser.body(label="iPhone")).is_success
    sign_in(client, agent="Mozilla/5.0 (Windows NT 10.0) Chrome/150 Safari/537")
    mine, other = client.get("/account").json()["devices"]
    assert mine["current"] and mine["label"] == "Windows, Chrome"
    assert other["label"] == "iPhone, Safari" and other["kept"]
    assert client.post("/account/sessions/end", json={"id": mine["id"]}).status_code == 409  # fmt: skip
    done = client.post("/account/sessions/end", json={"id": other["id"]})
    assert done.json() == {"phones": 1}
    assert client.post("/account/sessions/end", json={"id": other["id"]}).status_code == 404  # fmt: skip
    assert client.get("/inventory").is_success
    client.cookies.clear()
    client.cookies.set("__Host-session", phone_cookie)
    assert client.get("/inventory").status_code == 401
    # Somebody else's device is not mine to end.
    sign_in(client)
    theirs = client.get("/account").json()["devices"][0]["id"]
    sign_in(client, name="viewer")
    assert client.post("/account/sessions/end", json={"id": theirs}).status_code == 404


def test_passkey_signs_in_and_unlocks(client):
    sign_in(client)
    key = Key()
    assert client.get("/auth/providers").json()["passkeys"] is False
    added = add_passkey(client, key)
    assert added.is_success, added.text
    assert [k["rp"] for k in added.json()["passkeys"]] == ["test"]
    assert client.get("/auth/providers").json()["passkeys"] is True
    client.post("/logout", json={})
    assert use_passkey(client, key).is_success
    assert client.get("/inventory").json()["user"]["name"] == "admin"
    ago(DAY)
    assert change(client).json()["confirm"] is True
    options = post(client, "/account/confirm/options").json()
    assert [c["id"] for c in options["allowCredentials"]] == [bytes_to_base64url(key.id)]  # fmt: skip
    proof = {"credential": key.answer(options)}
    assert post(client, "/account/confirm", proof).is_success
    assert change(client).is_success
    # An answer works once.
    assert post(client, "/account/confirm", proof).status_code == 409
    # Removed: it opens nothing any more.
    kid = client.get("/account").json()["passkeys"][0]["id"]
    assert client.post("/account/passkeys/remove", json={"id": kid}).json() == {"passkeys": []}  # fmt: skip
    assert use_passkey(client, key).status_code == 401


def test_passkey_refusals(client):
    sign_in(client)
    key = Key()
    assert add_passkey(client, key).is_success
    # The phone did not check who holds it.
    key.verified = False
    assert use_passkey(client, key).status_code == 401
    key.verified = True
    # A page at another address asked for it.
    key.origin = "https://evil.example"
    assert use_passkey(client, key).status_code == 401
    key.origin = "https://test"
    # Another key pretends to be this one.
    other = Key()
    other.handle = key.handle
    assert use_passkey(client, other).status_code == 401
    # A challenge for signing in does not confirm a person, and expires.
    sign_in(client)
    options = post(client, "/auth/passkey/options").json()
    wrong = post(client, "/account/confirm", {"credential": key.answer(options)})
    assert wrong.status_code == 409
    client.cookies.clear()
    options = post(client, "/auth/passkey/options").json()
    with db.engine.begin() as c:
        db.run(c, "UPDATE passkey_challenges SET expires=1")
    late = post(client, "/auth/passkey", {"credential": key.answer(options)})
    assert late.status_code == 409
    for bad in ({}, {"response": {}}, {"response": {"clientDataJSON": "e30"}}, {"response": 1}):  # fmt: skip
        assert post(client, "/auth/passkey", {"credential": bad}).status_code == 422
    # Without an https:// name there are no passkeys.
    for host in ("https://192.0.2.4", "http://console.example"):
        r = client.post(
            "/auth/passkey/options",
            json={},
            headers={"Origin": host, "Host": host.partition("//")[2]},
        )
        assert r.status_code == 409 and "https://" in r.json()["detail"]


def test_adding_a_passkey_needs_a_fresh_proof(client):
    sign_in(client, keep=False)
    ago(11 * 60, "verified")
    r = post(client, "/account/passkeys/options")
    assert r.status_code == 403 and r.json()["confirm"] is True
    assert post(client, "/account/confirm", {"password": PASSWORD}).is_success
    assert post(client, "/account/passkeys/options").is_success


def test_disabled_and_signed_out_accounts_lose_their_passkeys(client):
    sign_in(client, name="viewer")
    key = Key()
    assert add_passkey(client, key).is_success
    sign_in(client)
    body = {"username": "viewer", "disabled": True}
    r = client.post("/administrators/disable", json=body)
    assert r.is_success, r.text
    assert use_passkey(client, key).status_code == 401
    with db.engine.connect() as c:
        assert not db.run(c, "SELECT 1 FROM passkeys").first()


def test_single_sign_on_accounts_return_to_their_provider(client, duo_keys):  # noqa: F811
    sign_in(client)
    configure_duo(client, duo_keys[1], [{"group": "net-admins", "level": "platform"}])

    def through_duo(keep):
        client.cookies.clear()
        api.security.reset_throttle()
        page, _, _ = duo_sign_in(client, duo_keys, groups=("net-admins",))
        if keep:
            client.cookies.set("__Host-stratum_keep", "1")
        api.security.reset_throttle()
        return client.get(finish_url(page), follow_redirects=False)

    done = through_duo(True)
    assert done.status_code == 303 and f"Max-Age={14 * DAY}" in str(done.headers)
    ago(DAY)
    assert client.get("/inventory").is_success
    assert change(client).json()["confirm"] is True
    ways = client.get("/account/confirm").json()
    assert not ways["password"] and ways["sso"] == {"id": "duo", "label": "Duo"}
    assert post(client, "/account/confirm", {"password": "x"}).status_code == 403
    through_duo(False)
    key = Key()
    assert add_passkey(client, key).is_success
    # Ten days later the passkey still works, for the four days that are left.
    with db.engine.begin() as c:
        db.run(c, "UPDATE users SET sso_checked=sso_checked-:s WHERE sso_provider='duo'", s=10 * DAY)  # fmt: skip
    r = use_passkey(client, key)
    assert r.is_success
    ends = client.get("/account").json()["devices"][0]["ends"] - db.now()
    assert 3 * DAY < ends <= 4 * DAY
    with db.engine.begin() as c:
        db.run(c, "UPDATE users SET sso_checked=sso_checked-:s WHERE sso_provider='duo'", s=5 * DAY)  # fmt: skip
    assert client.get("/inventory").status_code == 401
    refused = use_passkey(client, key)
    assert refused.status_code == 401 and "organization" in refused.json()["detail"]


def test_every_open_request_exists():
    """The list of what a locked session may send names real routes."""
    posts = {r.path for r in api.app.routes if "POST" in getattr(r, "methods", ())}
    held = {p for p in posts if signin.OPEN.fullmatch(p)}
    assert len(held) == 31, sorted(held)
    assert not any(p.startswith(("/devices", "/settings", "/administrators")) for p in held)  # fmt: skip
