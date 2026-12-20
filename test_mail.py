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
    kind, sent = provider.sent[0]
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
