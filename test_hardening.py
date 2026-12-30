"""Internet exposure: sign-in limits, two-step sign-in, sessions, origins, headers
and client addresses behind a proxy."""

import time
from types import SimpleNamespace

import pytest

PASSWORD = "only-for-testing"


def sign_in(client, name="admin", password=PASSWORD, code=None, **headers):
    body = {"username": name, "password": password}
    if code is not None:
        body["code"] = code
    return client.post("/login", json=body, headers=headers or None)


def test_headers_and_origin_checks(client, monkeypatch):
    page = client.get("/")
    for name in (
        "x-frame-options",
        "referrer-policy",
        "permissions-policy",
        "cross-origin-opener-policy",
    ):
        assert name in page.headers
    assert "object-src 'none'" in page.headers["content-security-policy"]
    # The API schema needs a session now.
    assert client.get("/openapi.json").status_code == 401
    # Another site's page cannot post, even with the custom header.
    assert sign_in(client, Origin="https://evil.example").status_code == 403
    assert sign_in(client, **{"Sec-Fetch-Site": "cross-site"}).status_code == 403
    assert sign_in(client, Origin="https://test").is_success
    monkeypatch.setenv("STRATUM_PUBLIC_URL", "https://stratum.example.net")
    assert sign_in(client, Origin="https://stratum.example.net").is_success
    response = client.get("/")
    assert response.headers["strict-transport-security"].startswith("max-age=")


def test_client_address_behind_trusted_proxy(monkeypatch):
    import security

    request = SimpleNamespace(
        client=SimpleNamespace(host="172.18.0.5"),
        headers={"cf-connecting-ip": "8.8.4.4", "x-forwarded-for": "8.8.4.4"},
    )
    monkeypatch.delenv("STRATUM_TRUSTED_PROXIES", raising=False)
    assert security.client_ip(request) == "172.18.0.5"
    monkeypatch.setenv("STRATUM_TRUSTED_PROXIES", "172.18.0.0/16")
    assert security.client_ip(request) == "8.8.4.4"
    # Cloudflare, then another proxy here: it names Cloudflare, or the tunnel's host.
    for hop in ("172.67.1.2", "10.0.0.7"):
        request.headers["x-forwarded-for"] = "8.8.4.4, " + hop
        assert security.client_ip(request) == "8.8.4.4"
    # A visitor's own CF-Connecting-IP, passed on by a proxy that is not Cloudflare's.
    request.headers["x-forwarded-for"] = "8.8.4.4, 9.9.9.9"
    assert security.client_ip(request) == "9.9.9.9"
    request.headers = {"x-forwarded-for": "198.51.100.1, 172.18.0.9"}
    assert security.client_ip(request) == "198.51.100.1"
    monkeypatch.setenv("STRATUM_TRUSTED_PROXIES", "localhost")
    request.client.host = "127.0.0.1"
    request.headers = {"cf-connecting-ip": "203.0.113.10"}
    assert security.client_ip(request) == "203.0.113.10"


def test_unresolvable_proxy_name_does_not_slow_requests(monkeypatch):
    """The lookup runs once, then only in the background, also when it fails."""
    import socket
    import threading

    import security

    calls = []
    release = threading.Event()
    refreshed = threading.Event()

    def getaddrinfo(name, *_, **__):
        calls.append(name)
        if len(calls) == 1:
            raise socket.gaierror("no answer")
        release.wait(10)
        refreshed.set()
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("172.18.0.5", 0))]

    monkeypatch.setattr(security.socket, "getaddrinfo", getaddrinfo)
    monkeypatch.setenv("STRATUM_TRUSTED_PROXIES", "cloudflared")
    monkeypatch.setattr(security, "_resolved", {})
    monkeypatch.setattr(security, "_resolving", set())
    request = SimpleNamespace(
        client=SimpleNamespace(host="172.18.0.5"),
        headers={"cf-connecting-ip": "203.0.113.9"},
    )
    for _ in range(5):
        assert security.client_ip(request) == "172.18.0.5"
    assert calls == ["cloudflared"]

    # Expired: requests keep the old answer while one lookup runs elsewhere.
    security._resolved["cloudflared"] = (0, set())
    for _ in range(5):
        assert security.client_ip(request) == "172.18.0.5"
    release.set()
    assert refreshed.wait(5)
    for _ in range(500):
        if not security._resolving:
            break
        threading.Event().wait(0.01)
    assert calls == ["cloudflared"] * 2
    assert security.client_ip(request) == "203.0.113.9"


def test_failed_sign_ins_lock_the_account_from_that_address(client):
    import security

    for _ in range(security.LIMITS["account-ip"]):
        assert sign_in(client, password="wrong-password-123").status_code == 401
        security.reset_throttle()
    # Even the right password waits now, from this address.
    assert sign_in(client).status_code == 429
    import db

    with db.engine.connect() as c:
        actions = [r[0] for r in db.run(c, "SELECT action FROM audit")]
    assert "login blocked" in actions and "login failed" in actions


def test_attempt_pacing_per_address(client):
    import security

    for _ in range(security.ATTEMPTS_PER_MINUTE):
        sign_in(client, name="nobody", password="x" * 14)
    assert sign_in(client).status_code == 429


def test_two_step_sign_in(client):
    import security

    assert sign_in(client).is_success
    assert client.get("/account").json()["mfa"] is False
    # Turning it on asks for the password again.
    assert client.post("/account/mfa/start", json={}).status_code == 403
    started = client.post("/account/mfa/start", json={"password": PASSWORD}).json()
    secret = started["secret"]
    assert started["uri"].startswith("otpauth://totp/")
    assert started["qr"] is None or started["qr"].lstrip().startswith("<svg")
    assert (
        client.post("/account/mfa/confirm", json={"code": "000000"}).status_code == 422
    )
    confirmed_at = time.time()
    confirmation_code = security.totp(secret, confirmed_at)
    confirmed = client.post(
        "/account/mfa/confirm", json={"code": confirmation_code}
    ).json()
    recovery = confirmed["recovery"]
    assert len(recovery) == 10
    assert client.get("/account").json()["recovery_left"] == 10
    client.post("/logout")
    security.reset_throttle()

    # The password alone is not enough now.
    first = sign_in(client)
    assert first.status_code == 401 and first.json()["mfa"] is True
    # Replay the exact code even if the clock rolled to the next step.
    assert sign_in(client, code=confirmation_code).status_code == 401
    later = security.totp(secret, confirmed_at + security.STEP)
    assert sign_in(client, code=later).is_success
    client.post("/logout")
    security.reset_throttle()
    # A recovery code works once.
    assert sign_in(client, code=recovery[0]).is_success
    client.post("/logout")
    security.reset_throttle()
    assert sign_in(client, code=recovery[0]).status_code == 401
    assert sign_in(client, code=recovery[1].upper()).is_success
    assert client.get("/account").json()["recovery_left"] == 8
    # Turning it off needs the password and a code.
    assert (
        client.post(
            "/account/mfa/disable", json={"password": PASSWORD, "code": "123456"}
        ).status_code
        == 403
    )
    assert client.post(
        "/account/mfa/disable", json={"password": PASSWORD, "code": recovery[2]}
    ).is_success
    assert client.get("/account").json()["mfa"] is False


def test_required_two_step_setup(client, monkeypatch):
    import security

    monkeypatch.setenv("STRATUM_REQUIRE_MFA", "all")
    result = sign_in(client, name="viewer")
    assert result.json() == {"mfa_setup": True}
    # Only setup is possible until a second factor exists.
    assert client.get("/inventory").status_code == 401
    assert client.get("/account").json()["setup"] is True
    secret = client.post("/account/mfa/start", json={}).json()["secret"]
    # Required: cannot be turned off later.
    assert client.post(
        "/account/mfa/confirm", json={"code": security.totp(secret)}
    ).is_success
    assert client.get("/inventory").is_success
    assert (
        client.post(
            "/account/mfa/disable",
            json={"password": PASSWORD, "code": "000000"},
        ).status_code
        == 409
    )
    # "admins" leaves viewers alone but not administrators.
    monkeypatch.setenv("STRATUM_REQUIRE_MFA", "admins")
    client.post("/logout")
    client.cookies.clear()
    assert sign_in(client).json() == {"mfa_setup": True}


def test_sessions_end_when_idle_and_after_password_change(client, monkeypatch):
    import api
    import db

    assert sign_in(client).is_success
    other = client.cookies.get("__Host-session")
    client.cookies.clear()
    assert sign_in(client).is_success
    # Weak or reused passwords are refused.
    weak = client.post("/account/password", json={"current": PASSWORD, "new": "short"})
    assert weak.status_code == 422
    assert (
        client.post(
            "/account/password", json={"current": "nope", "new": "x" * 20}
        ).status_code
        == 403
    )
    assert client.post(
        "/account/password",
        json={"current": PASSWORD, "new": "a-much-better-passphrase"},
    ).is_success
    with db.engine.connect() as c:
        assert not db.run(
            c, "SELECT 1 FROM sessions WHERE token=:k", k=api.token(other)
        ).first()
    # Idle sessions end.
    with db.engine.begin() as c:
        db.run(c, "UPDATE sessions SET seen=:t", t=db.now() - 7200)
    assert client.get("/inventory").status_code == 401


@pytest.mark.parametrize("value,expected", [("", "off"), ("admins", "admins")])
def test_mfa_policy_defaults(monkeypatch, value, expected):
    import security

    monkeypatch.delenv("STRATUM_PUBLIC_URL", raising=False)
    monkeypatch.setenv("STRATUM_REQUIRE_MFA", value)
    assert security.mfa_policy() == expected
    monkeypatch.setenv("STRATUM_PUBLIC_URL", "https://stratum.example.net")
    monkeypatch.setenv("STRATUM_REQUIRE_MFA", "")
    assert security.mfa_policy() == "all"
    assert security.secure_cookies()


def test_cloudflare_access_gate(client, monkeypatch):
    """Behind Duo SSO through Cloudflare Access: console needs the Access token,
    site connectors and local health checks do not."""
    import base64
    import json

    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding, rsa

    import security

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    numbers = key.public_key().public_numbers()

    def b64(data):
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

    def num(value):
        return b64(value.to_bytes((value.bit_length() + 7) // 8))

    issuer = "https://acme.cloudflareaccess.com"
    monkeypatch.setattr(
        security,
        "_fetch_keys",
        lambda url: {
            "keys": [
                {"kty": "RSA", "kid": "k1", "n": num(numbers.n), "e": num(numbers.e)}
            ]
        },
    )
    security._jwks.clear()

    def token(**claims):
        head = b64(json.dumps({"alg": "RS256", "kid": "k1"}).encode())
        body = b64(
            json.dumps(
                {"aud": ["aud-tag"], "iss": issuer, "exp": time.time() + 300, **claims}
            ).encode()
        )
        signature = key.sign(
            f"{head}.{body}".encode(), padding.PKCS1v15(), hashes.SHA256()
        )
        return f"{head}.{body}.{b64(signature)}"

    monkeypatch.setenv("STRATUM_ACCESS_TEAM", "acme")
    monkeypatch.setenv("STRATUM_ACCESS_AUD", "aud-tag")
    monkeypatch.setenv("STRATUM_PUBLIC_URL", "https://stratum.example.net")
    monkeypatch.delenv("STRATUM_REQUIRE_MFA", raising=False)
    # SSO in front: built-in two-step sign-in defaults off (can still be forced).
    assert security.mfa_policy() == "off"
    # Requests arriving through the tunnel.
    monkeypatch.setattr(security, "trusted", lambda address: True)
    assert client.get("/").status_code == 403
    assert (
        client.get("/", headers={"cf-access-jwt-assertion": "x.y.z"}).status_code == 403
    )
    for bad in (
        token(aud=["other"]),
        token(iss="https://evil.cloudflareaccess.com"),
        token(exp=time.time() - 3600),
    ):
        assert (
            client.get("/", headers={"cf-access-jwt-assertion": bad}).status_code == 403
        )
    good = {"cf-access-jwt-assertion": token()}
    assert client.get("/", headers=good).status_code == 200
    assert sign_in(client, **good).is_success
    # Connectors and health checks are not Access users.
    assert client.get("/health").status_code == 200
    assert client.get("/stratum/site/install.sh").status_code == 404  # tunnel off here
    # Direct local requests (health checks, the updater) are not gated.
    monkeypatch.setattr(security, "trusted", lambda address: False)
    assert client.get("/").status_code == 200


def test_server_posture_for_platform_administrators(client, monkeypatch):
    """The Health page's server findings from the December 2026 review."""
    import json

    import db
    import security
    import updates
    from test_app import login

    monkeypatch.setenv("STRATUM_TRUSTED_PROXIES", "10.0.0.5/32,no-such-proxy.invalid")
    monkeypatch.delenv("STRATUM_LOG_FORWARD", raising=False)
    security._resolved.clear()
    login(client)
    found = {f["id"]: f for f in client.get("/system/posture").json()["findings"]}
    assert set(found) == {"proxy-trust", "logs-local", "two-step-off"}
    # Fixed text: the unresolved name is not echoed back.
    assert "no-such-proxy" not in json.dumps(found)

    # A running updater (fresh heartbeat) is reported; addresses that resolve are not.
    updates.folder().mkdir(parents=True, exist_ok=True)
    (updates.folder() / "status.json").write_text(json.dumps({"heartbeat": db.now()}))
    monkeypatch.setenv("STRATUM_TRUSTED_PROXIES", "10.0.0.5/32")
    monkeypatch.setenv("STRATUM_LOG_FORWARD", "tls://siem.example.net:6514")
    found = {f["id"] for f in client.get("/system/posture").json()["findings"]}
    assert found == {"updater", "two-step-off"}
    monkeypatch.setenv("STRATUM_REQUIRE_MFA", "all")
    plain = client.get("/system/posture", headers={"Origin": "http://10.0.0.5:8000"})
    assert {f["id"] for f in plain.json()["findings"]} == {"updater", "plain-http"}
    monkeypatch.setenv("STRATUM_REQUIRE_MFA", "off")

    client.post("/logout")
    login(client, "viewer")
    assert client.get("/system/posture").status_code == 403


def test_strangers_cannot_lock_the_owner_out(client):
    """A browser that signed in before has its own count of failed sign-ins."""
    import security

    owner = "203.0.113.50"

    def attempt(password=PASSWORD, name="admin"):
        security.reset_throttle()
        return sign_in(client, name, password).status_code

    assert attempt() == 200
    client.post("/logout")
    device = client.cookies["__Host-stratum_device"]
    # The account has 50 failures from many addresses.
    import db

    with db.engine.begin() as c:
        for n in range(50):
            security.failed(c, f"198.51.100.{n}", "admin")
        assert security.blocked(c, owner, "admin")
    client.cookies.clear()
    assert attempt() == 429
    client.cookies.set("__Host-stratum_device", device)
    assert attempt() == 200
    # It opens nothing, belongs to one account, and is still limited.
    client.post("/logout")
    assert client.get("/inventory").status_code == 401
    assert security.known_device("admin", device)
    for name, value in (
        ("viewer", device),
        ("admin", device[:-1] + ("0" if device[-1] != "0" else "1")),
        ("admin", "x"),
        ("admin", "1.2.é"),
        ("admin", ""),
    ):
        assert not security.known_device(name, value)
    assert [attempt("wrong") for _ in range(11)] == [401] * 10 + [429]
    assert attempt() == 429


def test_one_ipv6_network_counts_as_one_visitor(client):
    import db
    import security

    with db.engine.begin() as c:
        for n in range(5):
            security.failed(c, f"2001:db8:1:2::{n + 1:x}", "admin")
        assert security.blocked(c, "2001:db8:1:2:ffff::9", "admin")
        assert not security.blocked(c, "2001:db8:1:3::9", "admin")
    for n in range(10):
        assert not security.throttle(f"2001:db8:9:9::{n + 1:x}")
    assert security.throttle("2001:db8:9:9:1::")


def test_cookies_are_bound_to_this_address(client, monkeypatch):
    first = sign_in(client).headers["set-cookie"]
    assert first.startswith("__Host-session=")
    for part in ("Secure", "HttpOnly", "Path=/", "SameSite=strict"):
        assert part in first
    assert "domain" not in first.lower()
    session = client.cookies["__Host-session"]
    client.cookies.clear()
    # What a neighbouring name of the same domain could plant is not looked at.
    client.cookies.set("session", session)
    assert client.get("/inventory").status_code == 401
    # The way in on the server itself keeps the plain name.
    monkeypatch.setenv("STRATUM_PUBLIC_URL", "https://stratum.example.net")
    local = {"Host": "localhost:8000"}
    assert client.get("/inventory", headers=local).status_code == 200
    assert client.get("/inventory").status_code == 401
    # Plain http without a public address: a browser takes no __Host- cookie there.
    monkeypatch.delenv("STRATUM_PUBLIC_URL")
    monkeypatch.setenv("LOCAL_HTTP", "1")
    assert client.get("/inventory").status_code == 200


@pytest.mark.parametrize(
    "password",
    [
        "Password123456!",
        "StratumAdmin2026!",
        "Welcome-2026-Welcome",
        "qwertyuiop12345",
        "P@ssw0rd!P@ssw0rd!",
        "sam.montgomery-2026",
    ],
)
def test_guessable_passwords_are_refused(password):
    import security

    assert "easy to guess" in security.password_problem(password, "sam.montgomery")


@pytest.mark.parametrize(
    "password",
    [
        "a-much-better-passphrase",
        "correct horse battery",
        "k3vX9-qLp2z-Rm7tW",
        "829301847562910",
        "winter tractor violin",
    ],
)
def test_good_passwords_are_accepted(password):
    import security

    assert security.password_problem(password, "sam.montgomery") is None


def test_new_accounts_need_a_good_password(client):
    sign_in(client)
    body = {"username": "new-person", "access": "read", "password": "Welcome-2026-Welcome"}  # fmt: skip
    refused = client.post("/members", json=body)
    assert refused.status_code == 422 and "easy to guess" in refused.text
    body["password"] = "violet tractor canyon"
    assert client.post("/members", json=body).is_success


def test_large_requests_are_refused_before_they_are_kept(client, monkeypatch):
    import body_limit

    big = body_limit.STRANGER + 1
    post = {"content-type": "application/json"}

    def pieces(size):
        for _ in range(size // 65536 + 1):
            yield b" " * 65536

    # A stranger: by its Content-Length, or counted while it comes in without one.
    for path, size in (
        ("/login", body_limit.SIGN_IN + 1),
        ("/auth/passkey", body_limit.SIGN_IN + 1),
        ("/auth/saml/duo/acs", body_limit.SAML + 1),
        ("/flare/intended", big),
    ):
        for content in (b" " * size, pieces(size)):
            refused = client.post(path, content=content, headers=post)
            assert refused.status_code == 413, path
            assert refused.headers["connection"] == "close"
            assert "content-security-policy" in refused.headers
    # A made-up session does not raise the limit.
    client.cookies.set("session", "made-up")
    assert client.post("/flare/intended", content=b" " * big).status_code == 413
    client.cookies.clear()
    # A normal sign-in fits, and a valid session may send more, up to its own limit.
    assert sign_in(client).is_success
    assert client.post("/no-such-page", content=b" " * big).status_code in (404, 405)
    monkeypatch.setattr(body_limit, "MEMBER", big)
    assert client.post("/no-such-page", content=b" " * (big + 1)).status_code == 413
    # Image chunks go to a file and are counted there.
    chunk = "/software/uploads/" + "0" * 32
    assert client.put(chunk, content=b" " * (big + 1)).status_code != 413
    client.post("/logout")
    assert client.put(chunk, content=b" " * (big + 1)).status_code == 413


def test_older_access_gate_covers_the_console_socket(client, monkeypatch):
    import api
    import security

    ws = SimpleNamespace(headers={"cf-access-jwt-assertion": "a.b.c"})
    monkeypatch.setattr(security, "access_required", lambda request: True)
    monkeypatch.setattr(security, "access_identity", lambda token: None)
    assert api.access_websocket(ws) == "missing"
    monkeypatch.setattr(security, "access_identity", lambda token: {"email": "a@b.c"})
    assert api.access_websocket(ws) is None
