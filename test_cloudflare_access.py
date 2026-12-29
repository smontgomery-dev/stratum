"""Sign-in through Cloudflare Access, one Access application per hostname
(cf_access.py). Tokens are signed here with test keys; the certs endpoint is an
httpx MockTransport, so nothing leaves the machine."""

import time

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

import cf_access
from db import run
from test_app import login
from test_tenant_isolation import TEST_PASS, provision

TEAM = "stratumtest.cloudflareaccess.com"
ISSUER = "https://" + TEAM
INTERNAL = "app.example.com"
BRAVO = "bravo.example.com"
AUD_INTERNAL = "a" * 64
AUD_BRAVO = "b" * 64
TID_INTERNAL = "11111111-1111-1111-1111-111111111111"
TID_BRAVO = "22222222-2222-2222-2222-222222222222"


class Keys:
    def __init__(self):
        self.signing = {}
        self.published = []
        self.fetches = 0

    def add(self, kid, publish=True):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.signing[kid] = key
        if publish:
            jwk = jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key(), as_dict=True)
            self.published.append(jwk | {"kid": kid, "alg": "RS256", "use": "sig"})
        return key

    def handler(self, request):
        assert str(request.url) == ISSUER + "/cdn-cgi/access/certs"
        self.fetches += 1
        return httpx.Response(200, json={"keys": self.published, "public_cert": {}})


@pytest.fixture
def keys(monkeypatch):
    k = Keys()
    k.add("k1")
    monkeypatch.setattr(cf_access, "transport", httpx.MockTransport(k.handler))
    return k


def token(
    keys,
    email="admin@corp.example",
    aud=AUD_INTERNAL,
    tid=TID_INTERNAL,
    oid="aaaaaaaa-0000-0000-0000-000000000001",
    sub=None,
    kid="k1",
    alg="RS256",
    **changes,
):
    t = int(time.time())
    claims = {
        "aud": aud if isinstance(aud, list) else [aud],
        "email": email,
        "exp": t + 600,
        "iat": t,
        "nbf": t,
        "iss": ISSUER,
        "type": "app",
        "identity_nonce": "n",
        "sub": ("sub-" + (email or "x")) if sub is None else sub,
        "country": "US",
        "custom": {cf_access.ENTRA_TENANT: tid, cf_access.ENTRA_OBJECT: oid},
    }
    claims.update(changes)
    claims = {k: v for k, v in claims.items() if v is not None}
    return jwt.encode(claims, keys.signing[kid], algorithm=alg, headers={"kid": kid})


def at(host, tok=None):
    headers = {"host": host}
    if tok:
        headers[cf_access.HEADER] = tok
    return headers


def apps(client, bravo):
    """As the Global administrator on the server's own address (mode off)."""
    login(client)
    made = client.post(
        "/settings/authentication/access/apps",
        json={
            "hostname": INTERNAL,
            "team_domain": "stratumtest",
            "audience": AUD_INTERNAL,
            "entra_tenant": TID_INTERNAL,
        },
    )
    assert made.is_success, made.text
    customer = client.post(
        "/settings/authentication/access/apps",
        json={
            "hostname": BRAVO,
            "team_domain": TEAM,
            "audience": AUD_BRAVO,
            "entra_tenant": TID_BRAVO,
            "tenant": bravo,
        },
    )
    assert customer.is_success, customer.text
    return made.json()["id"], customer.json()["id"]


def bind(client, keys, app, host, username, email, aud, tid, oid):
    """Invite, sign in through the address, approve: the only way to link."""
    assert client.post(
        "/settings/authentication/access/invite",
        json={"app": app, "username": username, "email": email},
    ).is_success
    seen = client.get(
        "/auth/providers", headers=at(host, token(keys, email, aud, tid, oid))
    )
    assert seen.json()["access"]["state"] == "pending", seen.text
    done = client.post(
        "/settings/authentication/access/approve",
        json={"app": app, "username": username},
    )
    assert done.is_success, done.text


@pytest.fixture
def ready(client, keys):
    """Both addresses operational with one bound person each; mode access."""
    _, bravo = provision(client)
    internal, customer = apps(client, bravo)
    login(client)
    bind(
        client,
        keys,
        internal,
        INTERNAL,
        "admin",
        "admin@corp.example",
        AUD_INTERNAL,
        TID_INTERNAL,
        "aaaaaaaa-0000-0000-0000-000000000001",
    )
    bind(
        client,
        keys,
        customer,
        BRAVO,
        "bravo-admin",
        "boss@bravo.example",
        AUD_BRAVO,
        TID_BRAVO,
        "bbbbbbbb-0000-0000-0000-000000000001",
    )
    for app in (internal, customer):
        made = client.post(
            f"/settings/authentication/access/apps/{app}/status",
            json={"status": "operational"},
        )
        assert made.is_success, made.text
    assert client.post(
        "/settings/authentication/access/mode", json={"mode": "access"}
    ).is_success
    client.cookies.clear()
    return {"internal": internal, "customer": customer, "bravo": bravo}


def _person(keys, changes, **base):
    for name in ("email", "aud"):
        if name in changes:
            base[name] = changes.pop(name)
    return token(keys, **base, **changes)


def admin_token(keys, **changes):
    return _person(
        keys,
        changes,
        email="admin@corp.example",
        aud=AUD_INTERNAL,
        tid=TID_INTERNAL,
        oid="aaaaaaaa-0000-0000-0000-000000000001",
    )


def bravo_token(keys, **changes):
    return _person(
        keys,
        changes,
        email="boss@bravo.example",
        aud=AUD_BRAVO,
        tid=TID_BRAVO,
        oid="bbbbbbbb-0000-0000-0000-000000000001",
    )


def access_sign_in(client, host, tok):
    return client.post("/auth/access/session", headers=at(host, tok))


def test_off_by_default_changes_nothing(client, keys):
    assert client.get("/auth/providers").json()["access"] == {
        "mode": "off",
        "password": True,
        "state": "none",
    }
    login(client)
    assert client.get("/inventory").is_success
    # A token on an unknown address is ignored while off; no keys are fetched.
    assert client.get(
        "/inventory", headers=at("other.example", admin_token(keys))
    ).is_success
    assert keys.fetches == 0


def test_operational_needs_test_and_bound_admin(client, keys):
    _, bravo = provision(client)
    internal, _ = apps(client, bravo)
    login(client)
    refused = client.post(
        f"/settings/authentication/access/apps/{internal}/status",
        json={"status": "operational"},
    )
    assert refused.status_code == 409 and "Test it first" in refused.json()["detail"]
    # Enforced needs an operational internal address first.
    assert (
        client.post(
            "/settings/authentication/access/mode",
            json={"mode": "enforced", "confirm": "ENFORCE"},
        ).status_code
        == 409
    )


def test_sign_in_through_internal_address(client, keys, ready):
    # The password form is closed on an Access address, open on the server's own.
    assert (
        client.post(
            "/login",
            headers=at(INTERNAL, admin_token(keys)),
            json={"username": "admin", "password": "only-for-testing"},
        ).status_code
        == 403
    )
    state = client.get(
        "/auth/providers", headers=at(INTERNAL, admin_token(keys))
    ).json()["access"]
    assert state["state"] == "ready" and state["email"] == "admin@corp.example"
    assert not state["password"]
    assert access_sign_in(client, INTERNAL, admin_token(keys)).is_success
    me = client.get("/inventory", headers=at(INTERNAL, admin_token(keys))).json()[
        "user"
    ]
    assert me["platform_admin"] and me["level"] == "global"
    # The session needs the token on every request, and the same identity.
    assert client.get("/inventory", headers=at(INTERNAL)).json()["access"] == "missing"
    other = token(
        keys,
        "admin@corp.example",
        sub="someone-else",
        oid="aaaaaaaa-0000-0000-0000-000000000009",
    )
    assert client.get("/inventory", headers=at(INTERNAL, other)).status_code == 401
    # The conflicting identity ended the session.
    assert (
        client.get("/inventory", headers=at(INTERNAL, admin_token(keys))).status_code
        == 401
    )


@pytest.mark.parametrize(
    ("changes", "reason", "status"),
    [
        ({"exp": int(time.time()) - 120}, "expired", 401),
        ({"aud": [AUD_BRAVO]}, "audience", 403),
        ({"iss": "https://evil.cloudflareaccess.com"}, "issuer", 403),
        ({"type": "org"}, "type", 403),
        ({"nbf": int(time.time()) + 86400}, "not_yet_valid", 403),
        ({"iat": int(time.time()) + 86400}, "not_yet_valid", 403),
        (
            {"common_name": "robot.access", "sub": "", "email": None},
            "service_token",
            403,
        ),
        ({"email": None}, "no_identity", 403),
        ({"custom": {cf_access.ENTRA_TENANT: TID_BRAVO}}, "tenant", 403),
        ({"custom": {}}, "tenant", 403),
    ],
)
def test_refused_tokens(client, keys, ready, changes, reason, status):
    refused = client.get(
        "/inventory", headers=at(INTERNAL, admin_token(keys, **changes))
    )
    assert refused.status_code == status and refused.json()["access"] == reason
    assert "eyJ" not in refused.text


def test_forged_and_malformed_tokens(client, keys, ready):
    keys.add("rogue", publish=False)
    forged = admin_token(keys, kid="rogue")
    assert (
        client.get("/inventory", headers=at(INTERNAL, forged)).json()["access"]
        == "unknown_key"
    )
    # Same key id, another key: the signature fails.
    good = admin_token(keys)
    keys.signing["k1"] = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    bad = admin_token(keys)
    assert (
        client.get("/inventory", headers=at(INTERNAL, bad)).json()["access"]
        == "signature"
    )
    head, body, _ = good.split(".")
    stripped = head + "." + body + "."
    assert (
        client.get("/inventory", headers=at(INTERNAL, stripped)).json()["access"]
        == "signature"
    )
    for broken in ("a.b", "x" * 20000, "a.b.c"):
        assert (
            client.get("/inventory", headers=at(INTERNAL, broken)).json()["access"]
            == "malformed"
        )
    hs = jwt.encode(
        {"sub": "x"},
        "secret-secret-secret-secret-1234",
        algorithm="HS256",
        headers={"kid": "k1"},
    )
    assert (
        client.get("/inventory", headers=at(INTERNAL, hs)).json()["access"]
        == "algorithm"
    )
    unsigned = jwt.encode({"sub": "x"}, None, algorithm="none", headers={"kid": "k1"})
    assert (
        client.get("/inventory", headers=at(INTERNAL, unsigned)).json()["access"]
        == "algorithm"
    )


def test_key_rotation(client, keys, ready, monkeypatch):
    assert access_sign_in(client, INTERNAL, admin_token(keys)).is_success
    fetched = keys.fetches
    keys.add("k2")
    rotated = admin_token(keys, kid="k2")
    # An unknown key id refetches the certs (at most once a minute).
    monkeypatch.setattr(cf_access, "KEY_REFRESH", 0)
    assert client.get("/inventory", headers=at(INTERNAL, rotated)).is_success
    assert keys.fetches == fetched + 1


def test_customer_token_never_opens_another_address(client, keys, ready):
    # Bravo's token on the internal address: wrong audience.
    assert (
        client.get("/inventory", headers=at(INTERNAL, bravo_token(keys))).json()[
            "access"
        ]
        == "audience"
    )
    assert access_sign_in(client, BRAVO, bravo_token(keys)).is_success
    me = client.get("/inventory", headers=at(BRAVO, bravo_token(keys))).json()["user"]
    assert me["tenant"] == ready["bravo"] and not me["platform_admin"]
    assert [o["id"] for o in me["organizations"]] == [ready["bravo"]]
    # The Bravo session cookie does not work on the internal address.
    assert (
        client.get("/inventory", headers=at(INTERNAL, admin_token(keys))).status_code
        == 401
    )


def test_global_admin_never_through_a_customer_address(client, keys, ready):
    """A customer's identity provider asserting the Global administrator's email
    gets nothing: no binding exists for it on that address, and email never links."""
    spoof = token(
        keys,
        "admin@corp.example",
        AUD_BRAVO,
        TID_BRAVO,
        "bbbbbbbb-0000-0000-0000-00000000000f",
    )
    state = client.get("/auth/providers", headers=at(BRAVO, spoof)).json()["access"]
    assert state["state"] == "unlinked"
    refused = access_sign_in(client, BRAVO, spoof)
    assert refused.status_code == 403 and refused.json()["access"] == "unlinked"


def test_global_admin_bound_on_customer_address_gets_no_platform(client, keys, ready):
    with cf_access.db.engine.begin() as c:
        run(
            c,
            "INSERT INTO access_links(app,subject,username,email,created) VALUES(:a,'s-x','admin','x@bravo.example',1)",
            a=ready["customer"],
        )
    tok = token(keys, "x@bravo.example", AUD_BRAVO, TID_BRAVO, None, sub="s-x")
    refused = access_sign_in(client, BRAVO, tok)
    assert refused.json()["access"] == "no_access"


def test_same_email_in_two_tenants_never_auto_links(client, keys, ready):
    tok = token(
        keys,
        "boss@bravo.example",
        AUD_INTERNAL,
        TID_INTERNAL,
        "cccccccc-0000-0000-0000-000000000001",
        sub="sub-boss@bravo.example-int",
    )
    assert access_sign_in(client, INTERNAL, tok).json()["access"] == "unlinked"


def test_disabled_and_suspended(client, keys, ready):
    with cf_access.db.engine.begin() as c:
        run(c, "UPDATE users SET disabled=1 WHERE name='bravo-admin'")
    assert (
        access_sign_in(client, BRAVO, bravo_token(keys)).json()["access"] == "disabled"
    )
    with cf_access.db.engine.begin() as c:
        run(c, "UPDATE users SET disabled=NULL WHERE name='bravo-admin'")
    assert access_sign_in(client, INTERNAL, admin_token(keys)).is_success
    hostname = {"status": "suspended", "confirm": BRAVO}
    done = client.post(
        f"/settings/authentication/access/apps/{ready['customer']}/status",
        headers=at(INTERNAL, admin_token(keys)),
        json=hostname,
    )
    assert done.is_success, done.text
    cf_access.invalidate()
    assert (
        client.get("/auth/providers", headers=at(BRAVO, bravo_token(keys))).status_code
        == 403
    )


def test_logout_and_signed_out(client, keys, ready):
    assert access_sign_in(client, INTERNAL, admin_token(keys)).is_success
    out = client.post("/logout", headers=at(INTERNAL, admin_token(keys))).json()
    assert out == {"access_logout": f"https://{INTERNAL}/cdn-cgi/access/logout"}
    state = client.get(
        "/auth/providers", headers=at(INTERNAL, admin_token(keys))
    ).json()["access"]
    assert state["state"] == "signed_out"
    # Choosing to sign in again clears it.
    assert access_sign_in(client, INTERNAL, admin_token(keys)).is_success
    assert cf_access.SIGNED_OUT not in client.cookies


def test_machine_paths_never_ask_for_access(client, keys, ready):
    login(client)
    assert access_sign_in(client, INTERNAL, admin_token(keys)).is_success
    assert client.post(
        "/settings/authentication/access/mode",
        headers=at(INTERNAL, admin_token(keys)),
        json={"mode": "enforced", "confirm": "ENFORCE"},
    ).is_success
    cf_access.invalidate()
    assert client.get("/health", headers=at("10.0.0.5")).is_success
    assert client.get("/stratum/connector/v1", headers=at(INTERNAL)).status_code != 401
    # Enforced: the server's own address answers nothing else, and no password.
    assert (
        client.get("/inventory", headers=at("10.0.0.5")).json()["access"]
        == "unknown_host"
    )
    assert (
        client.get("/", headers=at("10.0.0.5") | {"accept": "text/html"}).status_code
        == 403
    )
    assert client.get("/inventory", headers=at(INTERNAL, admin_token(keys))).is_success


def test_enforced_requires_internal_session_and_lockout_guard(client, keys, ready):
    login(client)
    password_session = client.post(
        "/settings/authentication/access/mode",
        json={"mode": "enforced", "confirm": "ENFORCE"},
    )
    assert password_session.status_code == 409
    assert "internal management address" in password_session.json()["detail"]
    assert access_sign_in(client, INTERNAL, admin_token(keys)).is_success
    h = at(INTERNAL, admin_token(keys))
    assert (
        client.post(
            "/settings/authentication/access/mode", headers=h, json={"mode": "enforced"}
        ).status_code
        == 422
    )
    assert client.post(
        "/settings/authentication/access/mode",
        headers=h,
        json={"mode": "enforced", "confirm": "ENFORCE"},
    ).is_success
    # The last bound Global administrator cannot be unbound while enforced.
    last = client.post(
        "/settings/authentication/access/unlink",
        headers=h,
        json={"app": ready["internal"], "username": "admin"},
    )
    assert last.status_code == 409
    # Recovery from the server console.
    assert cf_access.cli(["--access-mode", "off"]) == 0
    cf_access.invalidate()
    assert client.post(
        "/login",
        headers=at("test"),
        json={"username": "admin", "password": "only-for-testing"},
    ).is_success


def test_org_admin_binds_only_inside_their_organization(client, keys, ready):
    assert client.post(
        "/login", json={"username": "bravo-admin", "password": TEST_PASS}
    ).is_success
    view = client.get("/settings/authentication/access").json()
    assert view["limited"] and [a["hostname"] for a in view["apps"]] == [BRAVO]
    # Not the internal address, not a Global administrator, not another organization's people.
    for app, user in (
        (ready["internal"], "bravo-admin"),
        (ready["customer"], "admin"),
        (ready["customer"], "alpha-admin"),
    ):
        refused = client.post(
            "/settings/authentication/access/invite",
            json={"app": app, "username": user, "email": "x@bravo.example"},
        )
        assert refused.status_code == 403, (app, user)
    assert (
        client.post(
            "/settings/authentication/access/mode", json={"mode": "off"}
        ).status_code
        == 403
    )


def test_audit_never_holds_tokens(client, keys, ready):
    tok = admin_token(keys)
    access_sign_in(client, INTERNAL, tok)
    client.get("/inventory", headers=at(INTERNAL, admin_token(keys, aud=[AUD_BRAVO])))
    with cf_access.db.engine.connect() as c:
        rows = " ".join(str(r) for r in run(c, "SELECT * FROM audit"))
        sessions = " ".join(str(r) for r in run(c, "SELECT * FROM sessions"))
    assert "eyJ" not in rows and tok not in sessions
    assert "login (cloudflare access)" in rows and "access sign-in failed" in rows


def test_connection_checks_keep_customer_address_limits(client, keys, ready):
    """A session from a customer's address never reaches another organization
    through the collector-scoped connection checks (connection_checks.check_scope)."""
    from fastapi import HTTPException

    import connection_checks

    with cf_access.db.engine.begin() as c:
        bravo = run(
            c, "SELECT tenant FROM access_apps WHERE id=:a", a=ready["customer"]
        ).scalar()
        run(
            c,
            """INSERT INTO sessions(token,owner,expires,access_ref,access_app)
            VALUES('check-scope','admin',:e,'ref',:a)""",
            e=int(time.time()) + 600,
            a=ready["customer"],
        )
        with pytest.raises(HTTPException):
            connection_checks.check_scope(c, "admin", "check-scope", "default")
        run(c, "UPDATE sessions SET access_app=NULL WHERE token='check-scope'")
        assert (
            connection_checks.check_scope(c, "admin", "check-scope", bravo)["tenant"]
            == bravo
        )
