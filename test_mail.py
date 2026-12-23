"""Alert email over Google Workspace and Microsoft 365 OAuth (mail.py).

Every provider endpoint is an httpx.MockTransport: nothing reaches Google or Microsoft.
"""

import asyncio
import base64
import json
from email import message_from_bytes as _parse
from email import policy


def message_from_bytes(raw):
    return _parse(raw, policy=policy.default)


from urllib.parse import parse_qs, urlparse

import httpx
import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

import alerts
import automations
import db
import mail
from test_app import login
from test_delegation import grant
from test_tenant_isolation import provision


def _b64(part):
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


class Provider:
    """Google's and Microsoft's token, Gmail and Graph endpoints."""

    def __init__(self):
        self.requests = []
        self.sent = []
        self.token_status = 200
        self.send_status = None
        self.refresh = "refresh-1"

    def __call__(self, request):
        self.requests.append(request)
        url = str(request.url)
        if url.endswith("/token"):
            if self.token_status != 200:
                return httpx.Response(
                    self.token_status,
                    json={
                        "error": "invalid_client",
                        "error_description": "AADSTS7000215: Invalid client secret provided.",
                    },
                )
            form = parse_qs(request.content.decode())
            body = {"access_token": "at-" + form["grant_type"][0], "expires_in": 3599}
            if form["grant_type"][0] in ("authorization_code", "refresh_token"):
                body["refresh_token"] = self.refresh
                claims = {"email": "alerts@example.com", "email_verified": True}
                body["id_token"] = (
                    "e30."
                    + base64.urlsafe_b64encode(json.dumps(claims).encode())
                    .decode()
                    .rstrip("=")
                    + ".x"
                )
                body["scope"] = "openid email " + mail.GMAIL_SCOPE
            return httpx.Response(200, json=body)
        if url.startswith(mail.GRAPH + "/me?"):
            return httpx.Response(200, json={"mail": "Alerts@Contoso.com"})
        if url == mail.GMAIL_SEND:
            self.sent.append(("google", request))
            return httpx.Response(self.send_status or 200, json={"id": "m1"})
        if url.endswith("/sendMail"):
            self.sent.append(("microsoft", request))
            if self.send_status:
                return httpx.Response(
                    self.send_status, json={"error": {"code": "ErrorAccessDenied"}}
                )
            return httpx.Response(202)
        return httpx.Response(404)


@pytest.fixture
def provider(monkeypatch):
    p = Provider()
    monkeypatch.setattr(mail, "transport", httpx.MockTransport(p))
    mail._tokens.clear()
    return p


def service_key():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    return key, json.dumps(
        {
            "type": "service_account",
            "client_email": "stratum@project.iam.gserviceaccount.com",
            "client_id": "1234567890",
            "private_key_id": "kid-1",
            "private_key": pem,
            "token_uri": "https://oauth2.googleapis.com/token",
        }
    )


def test_google_service_account_sends_and_never_shows_the_key(client, provider):
    login(client)
    key, text = service_key()
    r = client.post(
        "/mail/sender",
        json={
            "provider": "google",
            "method": "service",
            "sender": "alerts@example.com",
            "service_key": text,
        },
    )
    assert r.is_success, r.text
    assert client.post(
        "/mail/recipients", json={"recipients": ["NOC@example.com", "noc@example.com"]}
    ).is_success
    view = client.get("/mail")
    assert "PRIVATE KEY" not in view.text and "kid-1" not in view.text
    org = view.json()["organization"]
    assert org["sender"]["secret_set"] and org["recipients"] == ["noc@example.com"]
    assert org["sender"]["status"] == "untested"
    r = client.post("/mail/test", json={})
    assert r.json() == {"sent": True, "recipients": 1}
    token = parse_qs(provider.requests[0].content.decode())
    assert token["grant_type"] == ["urn:ietf:params:oauth:grant-type:jwt-bearer"]
    header, claims, signature = token["assertion"][0].split(".")
    claims = json.loads(_b64(claims))
    assert claims["sub"] == "alerts@example.com"
    assert claims["scope"] == mail.GMAIL_SCOPE
    assert json.loads(_b64(header))["kid"] == "kid-1"
    key.public_key().verify(
        _b64(signature),
        f"{header}.{token['assertion'][0].split('.')[1]}".encode(),
        padding.PKCS1v15(),
        hashes.SHA256(),
    )
    kind, sent = provider.sent[0]
    raw = message_from_bytes(_b64(json.loads(sent.content)["raw"]))
    assert kind == "google" and raw["To"] == "noc@example.com"
    assert "alerts@example.com" in raw["From"]
    assert (
        sent.headers["authorization"]
        == "Bearer at-urn:ietf:params:oauth:grant-type:jwt-bearer"
    )
    assert client.get("/mail").json()["organization"]["sender"]["status"] == "ready"
    # Saving again without a new key keeps the stored one.
    assert client.post(
        "/mail/sender",
        json={
            "provider": "google",
            "method": "service",
            "sender": "alerts@example.com",
        },
    ).is_success
    bad = client.post(
        "/mail/sender",
        json={
            "provider": "google",
            "method": "service",
            "sender": "a@example.com",
            "service_key": "{}",
        },
    )
    assert bad.status_code == 422


def test_microsoft_app_certificate_and_secret(client, provider):
    login(client)
    r = client.post(
        "/mail/sender",
        json={
            "provider": "microsoft",
            "method": "app",
            "sender": "alerts@contoso.com",
            "directory": "11111111-2222-3333-4444-555555555555",
            "client_id": "app-id",
        },
    )
    assert r.is_success, r.text
    sender = client.get("/mail").json()["organization"]["sender"]
    assert sender["credential"] == "certificate"
    assert sender["certificate"].startswith("-----BEGIN CERTIFICATE-----")
    assert len(sender["certificate_thumbprint"]) == 40
    assert "PRIVATE" not in client.get("/mail").text
    assert client.post("/mail/test", json={"to": "ops@contoso.com"}).json()["sent"]
    form = parse_qs(provider.requests[0].content.decode())
    assert form["grant_type"] == ["client_credentials"]
    assert form["scope"] == ["https://graph.microsoft.com/.default"]
    assert "client_assertion" in form and "client_secret" not in form
    assert str(provider.requests[0].url).startswith(
        "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/"
    )
    _kind, sent = provider.sent[0]
    assert str(sent.url) == mail.GRAPH + "/users/alerts@contoso.com/sendMail"
    body = json.loads(sent.content)
    assert body["message"]["toRecipients"] == [
        {"emailAddress": {"address": "ops@contoso.com"}}
    ]
    assert body["saveToSentItems"] is False
    # Saving again keeps the certificate unless a new one is asked for.
    before = sender["certificate"]
    payload = {
        "provider": "microsoft",
        "method": "app",
        "sender": "alerts@contoso.com",
        "directory": "11111111-2222-3333-4444-555555555555",
        "client_id": "app-id",
    }
    assert client.post("/mail/sender", json=payload).is_success
    assert client.get("/mail").json()["organization"]["sender"]["certificate"] == before
    assert client.post(
        "/mail/sender", json=payload | {"new_certificate": True}
    ).is_success
    assert client.get("/mail").json()["organization"]["sender"]["certificate"] != before
    # A client secret; a wrong one gives a readable reason and is never echoed.
    assert (
        client.post("/mail/sender", json=payload | {"credential": "secret"}).status_code
        == 422
    )
    assert client.post(
        "/mail/sender",
        json=payload | {"credential": "secret", "client_secret": "s3cret-value"},
    ).is_success
    assert "s3cret-value" not in client.get("/mail").text
    provider.token_status = 401
    r = client.post("/mail/test", json={"to": "ops@contoso.com"}).json()
    assert not r["sent"] and "client secret is wrong" in r["problem"]
    org = client.get("/mail").json()["organization"]["sender"]
    assert org["status"] == "failing" and "client secret" in org["problem"]
    # Graph refusing the mailbox.
    provider.token_status = 200
    provider.send_status = 403
    mail._tokens.clear()
    r = client.post("/mail/test", json={"to": "ops@contoso.com"}).json()
    assert "denied sending" in r["problem"]
    # A shared directory name is refused for app-only access.
    assert (
        client.post("/mail/sender", json=payload | {"directory": "common"}).status_code
        == 422
    )


@pytest.mark.parametrize("which", ["google", "microsoft"])
def test_sign_in_flow(client, provider, which):
    login(client)
    body = {
        "provider": which,
        "method": "oauth",
        "client_id": "client-1",
        "client_secret": "cs",
    }
    if which == "microsoft":
        body["directory"] = "contoso.onmicrosoft.com"
    assert client.post("/mail/sender", json=body).is_success
    assert client.get("/mail").json()["organization"]["sender"]["status"] == "connect"
    r = client.post("/mail/test", json={"to": "a@example.com"}).json()
    assert not r["sent"] and "sign in" in r["problem"].lower()
    url = client.post("/mail/connect", json={}).json()["url"]
    query = parse_qs(urlparse(url).query)
    assert query["code_challenge_method"] == ["S256"]
    assert query["redirect_uri"][0].endswith("/mail/oauth/callback")
    if which == "google":
        assert url.startswith(mail.GOOGLE_AUTH) and query["access_type"] == ["offline"]
    else:
        assert "/contoso.onmicrosoft.com/oauth2/v2.0/authorize" in url
        assert "Mail.Send" in query["scope"][0]
    state = query["state"][0]
    # A wrong state changes nothing.
    assert (
        client.get(
            "/mail/oauth/callback", params={"state": "nope", "code": "c"}
        ).status_code
        == 400
    )
    done = client.get("/mail/oauth/callback", params={"state": state, "code": "code-1"})
    assert done.status_code == 200, done.text
    exchange = parse_qs(
        provider.requests[-2 if which == "microsoft" else -1].content.decode()
    )
    assert exchange["grant_type"] == ["authorization_code"]
    assert len(exchange["code_verifier"][0]) > 40
    # The state works once.
    assert (
        client.get(
            "/mail/oauth/callback", params={"state": state, "code": "code-1"}
        ).status_code
        == 400
    )
    sender = client.get("/mail").json()["organization"]["sender"]
    expected = "alerts@example.com" if which == "google" else "alerts@contoso.com"
    assert sender["connected"] and sender["sender"] == expected
    assert "refresh-1" not in client.get("/mail").text
    # Sending refreshes the token and keeps a rotated refresh token.
    provider.refresh = "refresh-2"
    assert client.post("/mail/test", json={"to": "a@example.com"}).json()["sent"]
    with db.engine.connect() as c:
        row = mail._row(c, "default", "")
    assert mail._open(row["secret"])["refresh_token"] == "refresh-2"
    if which == "microsoft":
        assert str(provider.sent[-1][1].url) == mail.GRAPH + "/me/sendMail"
    # keep_alive marks a revoked sign-in before an alert needs it.
    with db.engine.begin() as c:
        db.run(c, "UPDATE mail_settings SET checked=0")
    provider.token_status = 400
    mail._tokens.clear()
    mail.keep_alive()
    assert client.get("/mail").json()["organization"]["sender"]["status"] == "failing"


def test_site_overrides_and_site_admins(client, provider):
    login(client)
    for name in ("West", "East"):
        assert client.post("/sites", json={"name": name}).is_success
    _key, text = service_key()
    org = {
        "provider": "google",
        "method": "service",
        "sender": "org@example.com",
        "service_key": text,
    }
    assert client.post("/mail/sender", json=org).is_success
    assert client.post(
        "/mail/recipients", json={"recipients": ["org-noc@example.com"]}
    ).is_success
    assert grant(client, "west-admin", "admin", "West").is_success
    login(client, "west-admin")
    # A site administrator sees only their site and cannot change the organization.
    view = client.get("/mail").json()
    assert [s["site"] for s in view["sites"]] == ["West"] and not view[
        "can_organization"
    ]
    assert client.post("/mail/sender", json=org).status_code == 403
    assert client.post("/mail/recipients", json={"recipients": []}).status_code == 403
    assert (
        client.post(
            "/mail/recipients", json={"site": "East", "recipients": []}
        ).status_code
        == 403
    )
    west = view["sites"][0]
    assert west["effective_sender"] == "org@example.com"
    assert west["effective_recipients"] == ["org-noc@example.com"]
    # West uses its own Microsoft 365 mailbox and recipients.
    assert client.post(
        "/mail/sender",
        json={
            "site": "West",
            "provider": "microsoft",
            "method": "app",
            "sender": "west@contoso.com",
            "directory": "contoso.onmicrosoft.com",
            "client_id": "app",
            "credential": "secret",
            "client_secret": "x",
        },
    ).is_success
    assert client.post(
        "/mail/recipients", json={"site": "West", "recipients": ["west@example.com"]}
    ).is_success
    with db.engine.connect() as c:
        row, to = mail.effective(c, "default", "West")
        assert row["sender"] == "west@contoso.com" and to == ["west@example.com"]
        row, to = mail.effective(c, "default", "East")
        assert row["sender"] == "org@example.com" and to == ["org-noc@example.com"]
    # Back to the organization's recipients, then its mailbox: the row goes away.
    assert client.post(
        "/mail/recipients", json={"site": "West", "recipients": None}
    ).is_success
    assert client.post("/mail/sender", json={"site": "West", "provider": ""}).is_success
    with db.engine.connect() as c:
        assert db.run(c, "SELECT COUNT(*) FROM mail_settings").scalar() == 1
    # A renamed site keeps its override; a removed one loses it.
    login(client)
    assert client.post(
        "/mail/recipients", json={"site": "East", "recipients": ["e@example.com"]}
    ).is_success
    r = client.post("/sites", params={"original": "East"}, json={"name": "East 2"})
    assert r.is_success, r.text
    with db.engine.connect() as c:
        assert mail.effective(c, "default", "East 2")[1] == ["e@example.com"]
    assert client.post("/sites/remove", json={"name": "East 2"}).is_success
    with db.engine.connect() as c:
        assert not db.run(c, "SELECT 1 FROM mail_settings WHERE site='East 2'").first()


def test_other_organizations_cannot_see_or_use_the_mailbox(client, provider):
    provision(client)
    login(client)
    _key, text = service_key()
    assert client.post(
        "/mail/sender",
        json={
            "provider": "google",
            "method": "service",
            "sender": "alpha@example.com",
            "service_key": text,
        },
    ).is_success
    login(client, "bravo-admin")
    view = client.get("/mail").json()
    assert view["organization"]["sender"] is None and view["sites"] == []
    assert client.post("/mail/test", json={}).status_code == 409
    assert (
        client.post(
            "/mail/recipients", json={"site": "alphasite", "recipients": []}
        ).status_code
        == 404
    )
    login(client, "viewer")
    assert client.get("/mail").status_code == 403


def test_alerts_and_automations_use_the_mailbox(client, provider, monkeypatch):
    from test_automations import email
    from test_workflows import enroll

    login(client)
    enroll(client)
    _key, text = service_key()
    assert client.post(
        "/mail/sender",
        json={
            "provider": "google",
            "method": "service",
            "sender": "alerts@example.com",
            "service_key": text,
        },
    ).is_success
    assert client.post(
        "/mail/recipients", json={"recipients": ["noc@example.com"]}
    ).is_success
    monkeypatch.delenv("STRATUM_ALERT_ROUTES", raising=False)
    with db.engine.begin() as c:
        alerts.emit(c, "default", "sandbox", "device", ["email"], "core · down")
    assert asyncio.run(alerts.dispatch())
    raw = message_from_bytes(_b64(json.loads(provider.sent[-1][1].content)["raw"]))
    assert raw["Subject"] == "Stratum alert · sandbox · core · down"
    assert client.get("/alerts").json()["events"][0]["outcome"] == "sent"
    # Automation email: the destination's recipients, through the same mailbox.
    dest = email(client)
    assert client.post(f"/automations/destinations/{dest}/test").is_success
    assert asyncio.run(automations.deliver())
    raw = message_from_bytes(_b64(json.loads(provider.sent[-1][1].content)["raw"]))
    assert (
        raw["To"] == "noc@example.com" and raw["Subject"] == "Stratum test notification"
    )
    # Without a mailbox, an alert email is retried with a readable reason.
    assert client.post("/mail/sender", json={"provider": ""}).is_success
    with db.engine.begin() as c:
        alerts.emit(c, "default", "sandbox", "device", ["email"], "core · up")
    assert asyncio.run(alerts.dispatch())
    up = [
        e for e in client.get("/alerts").json()["events"] if e["message"] == "core · up"
    ]
    assert up[0]["outcome"] == "queued"


def test_one_click_sign_in_with_the_installation_app(client, provider, monkeypatch):
    login(client)
    assert client.post("/sites", json={"name": "West"}).is_success
    # Not set up yet: the button explains who sets it up.
    assert not client.get("/mail").json()["signin"]["google"]
    r = client.post("/mail/signin", json={"provider": "google"})
    assert r.status_code == 409 and "platform administrator" in r.json()["detail"]
    # The platform administrator registers the app once.
    saved = client.post(
        "/mail/apps",
        json={"google": {"client_id": "shared-google", "client_secret": "gsecret"}},
    )
    assert saved.is_success and saved.json()["google"]["secret_set"]
    assert "gsecret" not in client.get("/mail/apps").text
    assert client.get("/mail").json()["signin"] == {"google": True, "microsoft": False}
    url = client.post("/mail/signin", json={"provider": "google"}).json()["url"]
    query = parse_qs(urlparse(url).query)
    assert query["client_id"] == ["shared-google"]
    # Nothing is saved until the sign-in finishes.
    assert client.get("/mail").json()["organization"]["sender"] is None
    done = client.get(
        "/mail/oauth/callback", params={"state": query["state"][0], "code": "c"}
    )
    assert done.status_code == 200 and "first email" in done.text
    exchange = parse_qs(provider.requests[0].content.decode())
    assert exchange["client_id"] == ["shared-google"]
    assert exchange["client_secret"] == ["gsecret"]
    org = client.get("/mail").json()["organization"]
    assert org["sender"]["sender"] == "alerts@example.com"
    assert org["sender"]["label"] == "Signed in with Google"
    assert org["sender"]["status"] == "ready"
    # The first mailbox receives alerts until someone adds others.
    assert org["recipients"] == ["alerts@example.com"]
    raw = message_from_bytes(_b64(json.loads(provider.sent[-1][1].content)["raw"]))
    assert raw["Subject"] == "Stratum email is connected"
    # Refreshes use the installation's app too.
    mail._tokens.clear()
    assert client.post("/mail/test", json={}).json()["sent"]
    refresh = parse_qs(provider.requests[-2].content.decode())
    assert refresh["grant_type"] == ["refresh_token"]
    assert refresh["client_secret"] == ["gsecret"]
    # Environment variables win, and a site can sign in to its own mailbox.
    monkeypatch.setenv("STRATUM_MICROSOFT_CLIENT_ID", "env-ms")
    monkeypatch.setenv("STRATUM_MICROSOFT_CLIENT_SECRET", "env-secret")
    assert client.get("/mail/apps").json()["microsoft"]["from_environment"]
    url = client.post(
        "/mail/signin", json={"site": "West", "provider": "microsoft"}
    ).json()["url"]
    assert "/organizations/oauth2/v2.0/authorize" in url
    state = parse_qs(urlparse(url).query)["state"][0]
    assert client.get(
        "/mail/oauth/callback", params={"state": state, "code": "c"}
    ).is_success
    west = client.get("/mail").json()["sites"][0]
    assert west["sender"]["sender"] == "alerts@contoso.com"
    assert west["recipients"] is None  # still the organization's recipients
    # Only platform administrators see or change the apps.
    assert client.post(
        "/members",
        json={
            "username": "org-admin",
            "password": "only-for-testing",
            "access": "full",
        },
    ).is_success
    login(client, "org-admin")
    assert client.get("/mail/apps").status_code == 403
    assert (
        client.post("/mail/apps", json={"google": {"client_id": ""}}).status_code == 403
    )


def test_smtp_with_a_password(client, provider, monkeypatch):
    login(client)
    sent = []

    class Server:
        def __init__(self, host, port, timeout=None, context=None):
            sent.append(("connect", host, port))

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def starttls(self, context=None):
            sent.append("starttls")

        def login(self, user, password):
            if password != "pw":
                raise mail.smtplib.SMTPAuthenticationError(535, b"no")
            sent.append(("login", user))

        def send_message(self, message):
            sent.append(("send", message["To"], message["From"]))

    monkeypatch.setattr(mail.smtplib, "SMTP", Server)
    body = {
        "provider": "smtp",
        "method": "password",
        "host": "smtp.example.com",
        "port": 587,
        "security": "starttls",
        "username": "alerts",
        "password": "pw",
        "sender": "alerts@example.com",
    }
    assert client.post("/mail/sender", json=body | {"port": 8080}).status_code == 422
    assert client.post("/mail/sender", json=body | {"password": ""}).status_code == 422
    assert client.post("/mail/sender", json=body).is_success
    assert "pw" not in json.dumps(
        client.get("/mail").json()["organization"]["sender"]
    ).replace("password_set", "")
    assert client.get("/mail").json()["organization"]["sender"]["password_set"]
    assert client.post(
        "/mail/recipients", json={"recipients": ["noc@example.com"]}
    ).is_success
    assert client.post("/mail/test", json={}).json()["sent"]
    assert sent == [
        ("connect", "smtp.example.com", 587),
        "starttls",
        ("login", "alerts"),
        ("send", "noc@example.com", "Stratum <alerts@example.com>"),
    ]
    # Saving again keeps the password; a wrong one gives a readable reason.
    assert client.post(
        "/mail/sender", json=body | {"password": ""} | {"display": "NOC"}
    ).is_success
    assert client.post("/mail/test", json={}).json()["sent"]
    assert client.post("/mail/sender", json=body | {"password": "bad"}).is_success
    r = client.post("/mail/test", json={}).json()
    assert not r["sent"] and "user name or password" in r["problem"]


class Entra:
    """Microsoft's device code sign-in and the Graph calls that register an app."""

    def __init__(self):
        self.requests = []
        self.pending = 1
        self.token_error = None
        self.create_status = 201
        self.secret_refusals = 1  # the tenant's policy refuses a two-year secret
        self.secret_status = None
        self.sp_missing = 1  # the new app is not everywhere yet
        self.app_exists = True
        self.keys = 0

    def __call__(self, request):
        self.requests.append(request)
        url, method = str(request.url), request.method
        body = json.loads(request.content) if request.content and "graph" in url else {}
        if url.endswith("/devicecode"):
            form = parse_qs(request.content.decode())
            assert form["client_id"] == [mail.SETUP_CLIENT]
            assert "offline_access" not in form["scope"][0]
            return httpx.Response(
                200,
                json={
                    "device_code": "device-1",
                    "user_code": "ABCD-EFGH",
                    "verification_uri": "https://microsoft.com/devicelogin",
                    "expires_in": 900,
                    "interval": 5,
                },
            )
        if url.endswith("/token"):
            if self.token_error:
                return httpx.Response(
                    400,
                    json={
                        "error": "invalid_grant",
                        "error_description": self.token_error,
                    },
                )
            if self.pending:
                self.pending -= 1
                return httpx.Response(400, json={"error": "authorization_pending"})
            return httpx.Response(
                200, json={"access_token": "admin-token", "expires_in": 3599}
            )
        assert request.headers["authorization"] == "Bearer admin-token"
        path = url.split("/v1.0", 1)[1]
        if path == "/applications" and method == "POST":
            if self.create_status != 201:
                return httpx.Response(
                    self.create_status,
                    json={"error": {"code": "Authorization_RequestDenied"}},
                )
            self.created = body
            return httpx.Response(
                201, json={"id": "obj-1", "appId": "app-1", "web": body["web"]}
            )
        if path == "/applications/obj-1" and method == "GET":
            if not self.app_exists:
                return httpx.Response(
                    404, json={"error": {"code": "Request_ResourceNotFound"}}
                )
            return httpx.Response(
                200, json={"id": "obj-1", "appId": "app-1", "web": {"redirectUris": []}}
            )
        if path == "/applications/obj-1" and method == "PATCH":
            self.patched = body
            return httpx.Response(204)
        if path == "/applications/obj-1" and method == "DELETE":
            self.deleted = True
            return httpx.Response(204)
        if path.endswith("/addPassword"):
            if self.secret_status:
                return httpx.Response(self.secret_status, json={"error": {"code": "x"}})
            if self.secret_refusals:
                self.secret_refusals -= 1
                return httpx.Response(
                    400, json={"error": {"code": "CredentialLifetime"}}
                )
            self.keys += 1
            return httpx.Response(
                200,
                json={
                    "keyId": f"key-{self.keys}",
                    "secretText": f"generated-secret-{self.keys}",
                    "endDateTime": body["passwordCredential"]["endDateTime"],
                },
            )
        if path.endswith("/removePassword"):
            self.removed = body["keyId"]
            return httpx.Response(204)
        if path == "/servicePrincipals" and method == "POST":
            if self.sp_missing:
                self.sp_missing -= 1
                return httpx.Response(
                    400,
                    text='{"error":{"message":"does not reference a valid application object"}}',
                )
            return httpx.Response(201, json={"id": "sp-1"})
        if path.startswith("/servicePrincipals(appId='00000003"):
            return httpx.Response(200, json={"id": "graph-sp"})
        if path.startswith("/servicePrincipals(appId='app-1')"):
            return httpx.Response(200, json={"id": "sp-1"})
        if path == "/oauth2PermissionGrants":
            self.grant = body
            return httpx.Response(201, json={"id": "grant-1"} | body)
        return httpx.Response(404)


@pytest.fixture
def entra(monkeypatch):
    e = Entra()
    monkeypatch.setattr(mail, "transport", httpx.MockTransport(e))
    monkeypatch.setattr(mail, "sleep", lambda seconds: None)
    mail._tokens.clear()
    return e


def _setup(client):
    started = client.post("/mail/apps/microsoft/setup")
    assert started.is_success, started.text
    return started.json()


def test_stratum_registers_its_microsoft_app(client, entra):
    login(client)
    assert not client.get("/mail").json()["signin"]["microsoft"]
    started = _setup(client)
    assert started["user_code"] == "ABCD-EFGH"
    assert started["verification_uri"] == "https://microsoft.com/devicelogin"
    check = {"id": started["id"]}
    assert client.post("/mail/apps/microsoft/setup/check", json=check).json() == {
        "status": "waiting",
        "slow": False,
    }
    done = client.post("/mail/apps/microsoft/setup/check", json=check).json()
    assert done["status"] == "done", done
    # The app: multitenant, Stratum's redirect, delegated Mail.Send, User.Read,
    # offline_access (plus openid and email for the mailbox address).
    assert entra.created["signInAudience"] == "AzureADMultipleOrgs"
    assert entra.created["web"]["redirectUris"] == ["https://test/mail/oauth/callback"]
    access = entra.created["requiredResourceAccess"][0]
    assert access["resourceAppId"] == mail.GRAPH_APP
    assert {a["id"] for a in access["resourceAccess"]} == set(
        mail.GRAPH_SCOPES.values()
    )
    assert {a["type"] for a in access["resourceAccess"]} == {"Scope"}
    assert entra.grant == {
        "clientId": "sp-1",
        "consentType": "AllPrincipals",
        "resourceId": "graph-sp",
        "scope": "Mail.Send User.Read offline_access openid email",
    }
    ms = done["apps"]["microsoft"]
    assert ms["client_id"] == "app-1" and ms["secret_set"] and ms["automatic"]
    assert ms["directory"] == "organizations" and ms["consented"]
    # The policy refused two years, so the secret lasts one.
    assert 364 * 86400 < ms["secret_expires"] - db.now() <= 365 * 86400
    view = client.get("/mail/apps").text
    assert "generated-secret" not in view and "admin-token" not in view
    # Nothing of the administrator's sign-in is kept.
    with db.engine.connect() as c:
        assert not db.run(c, "SELECT * FROM mail_oauth_flows").first()
        stored = mail._open(automations.setting(c, "", "mail_apps"))
    assert "admin-token" not in json.dumps(stored)
    assert stored["microsoft"]["client_secret"] == "generated-secret-1"
    assert (
        client.post("/mail/apps/microsoft/setup/check", json=check).json()["status"]
        == "failed"
    )
    # Every organization can now sign in with Microsoft, with the new app.
    assert client.get("/mail").json()["signin"]["microsoft"]
    url = client.post("/mail/signin", json={"provider": "microsoft"}).json()["url"]
    assert parse_qs(urlparse(url).query)["client_id"] == ["app-1"]
    assert "/organizations/oauth2/v2.0/authorize" in url
    # Saving the panel unchanged keeps the secret and what the setup recorded.
    assert client.post(
        "/mail/apps",
        json={"microsoft": {"client_id": "app-1", "directory": "organizations"}},
    ).json()["microsoft"]["automatic"]
    # A warning before the secret expires, and renewal replaces the secret.
    assert client.get("/mail").json()["notice"] == ""
    with db.engine.begin() as c:
        stored["microsoft"]["secret_expires"] = db.now() + 5 * 86400
        automations.put_setting(c, "", "mail_apps", mail._seal(stored))
    assert "expires on" in client.get("/mail").json()["notice"]
    entra.pending = 0
    created = len([r for r in entra.requests if str(r.url).endswith("/applications")])
    renewed = client.post(
        "/mail/apps/microsoft/setup/check", json={"id": _setup(client)["id"]}
    ).json()
    assert renewed["status"] == "done"
    assert (
        len([r for r in entra.requests if str(r.url).endswith("/applications")])
        == created
    )
    assert entra.removed == "key-1"
    assert entra.patched == {
        "web": {"redirectUris": ["https://test/mail/oauth/callback"]}
    }
    assert client.get("/mail").json()["notice"] == ""
    with db.engine.connect() as c:
        stored = mail._open(automations.setting(c, "", "mail_apps"))
    assert stored["microsoft"]["client_secret"] == "generated-secret-2"


def test_microsoft_app_setup_failures_fall_back_to_the_manual_steps(client, entra):
    login(client)
    # Conditional Access blocks the device code sign-in.
    entra.token_error = (
        "AADSTS53003: Access has been blocked by Conditional Access policies."
    )
    check = {"id": _setup(client)["id"]}
    failed = client.post("/mail/apps/microsoft/setup/check", json=check).json()
    assert failed["status"] == "failed" and "Conditional Access" in failed["problem"]
    assert "manual steps" in failed["problem"]
    again = client.post("/mail/apps/microsoft/setup/check", json=check).json()
    assert again["problem"] == "This setup is no longer open. Start again."
    # The account may not create apps: nothing is saved.
    entra.token_error, entra.pending, entra.create_status = None, 0, 403
    failed = client.post(
        "/mail/apps/microsoft/setup/check", json={"id": _setup(client)["id"]}
    ).json()
    assert "may not create app registrations" in failed["problem"]
    assert not client.get("/mail").json()["signin"]["microsoft"]
    # No secret allowed: the half-made app is deleted again.
    entra.create_status, entra.secret_status = 201, 403
    failed = client.post(
        "/mail/apps/microsoft/setup/check", json={"id": _setup(client)["id"]}
    ).json()
    assert failed["status"] == "failed" and entra.deleted
    assert not client.get("/mail/apps").json()["microsoft"]["client_id"]
    # The setup code is not a mailbox sign-in.
    setup_id = _setup(client)["id"]
    assert (
        client.get(
            "/mail/oauth/callback", params={"state": setup_id, "code": "c"}
        ).status_code
        == 400
    )
    # Only platform administrators, and only over https.
    assert client.post(
        "/members",
        json={
            "username": "org-admin",
            "password": "only-for-testing",
            "access": "full",
        },
    ).is_success
    login(client, "org-admin")
    assert client.post("/mail/apps/microsoft/setup").status_code == 403
    assert (
        client.post(
            "/mail/apps/microsoft/setup/check", json={"id": setup_id}
        ).status_code
        == 403
    )
