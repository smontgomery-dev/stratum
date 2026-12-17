"""Single sign-on: Duo SAML and Microsoft Entra ID OpenID Connect, group mappings
and the local break-glass sign-in. Identity providers are simulated: SAML
responses are signed here with a throwaway key, Entra is an httpx.MockTransport."""

import base64
import datetime as dt
import json
import os
import subprocess
import sys
import time
import uuid
import zlib
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID

PASSWORD = "only-for-testing"
ACS = "https://test/auth/saml/duo/acs"
SP = "https://test/auth/saml/duo/metadata"
IDP = "https://sso-test.sso.duosecurity.com/saml2/sp/DIXXXXXXXX/metadata"
TENANT = "11111111-2222-3333-4444-555555555555"
CLIENT = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"


def keypair(name="Duo test"):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=365))
        .sign(key, hashes.SHA256())
    )
    return (
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
        cert.public_bytes(serialization.Encoding.PEM).decode(),
    )


@pytest.fixture(scope="module")
def duo_keys():
    return keypair()


def sign_in(client, name="admin", password=PASSWORD):
    return client.post("/login", json={"username": name, "password": password})


def settings(**overrides):
    body = {
        "local": "everyone",
        "duo": {"enabled": False, "mappings": []},
        "entra": {"enabled": False, "mappings": []},
    }
    for key, value in overrides.items():
        body[key] = value if not isinstance(value, dict) else body[key] | value
    return body


def add_site(client, name, tags=""):
    assert client.post("/sites", json={"name": name, "tags": tags}).is_success


def configure_duo(client, cert, mappings=None, local="everyone", **extra):
    mappings = mappings or [
        {
            "group": "net-admins",
            "level": "organization",
            "tenant": "default",
            "privilege": "full",
        }
    ]
    duo = {
        "enabled": True,
        "idp_entity_id": IDP,
        "sso_url": "https://sso-test.sso.duosecurity.com/saml2/sp/DIXXXXXXXX/sso",
        "certificate": cert,
        "mappings": mappings,
    } | extra
    response = client.post(
        "/settings/authentication", json=settings(duo=duo, local=local)
    )
    assert response.is_success, response.text
    return response.json()


def start(client, provider):
    response = client.get(f"/auth/sso/{provider}/start", follow_redirects=False)
    assert response.status_code == 302, response.text
    query = parse_qs(urlsplit(response.headers["location"]).query)
    return response, query


def authn_request_id(query):
    xml = zlib.decompress(base64.b64decode(query["SAMLRequest"][0]), -15).decode()
    assert f'AssertionConsumerServiceURL="{ACS}"' in xml
    return xml.split('ID="', 1)[1].split('"', 1)[0]


def saml_response(
    keys,
    request_id,
    name_id="alex@example.net",
    groups=("net-admins",),
    sign_response=True,
    audience=SP,
    recipient=ACS,
):
    from lxml import etree
    from signxml import XMLSigner

    key, cert = keys
    t = time.time()

    def stamp(offset):
        return dt.datetime.fromtimestamp(t + offset, dt.UTC).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )

    aid, rid = "_" + uuid.uuid4().hex, "_" + uuid.uuid4().hex
    values = "".join(f"<saml:AttributeValue>{g}</saml:AttributeValue>" for g in groups)
    assertion = f"""<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{aid}" Version="2.0" IssueInstant="{stamp(0)}"><saml:Issuer>{IDP}</saml:Issuer><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#" Id="placeholder"/><saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">{name_id}</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData InResponseTo="{request_id}" NotOnOrAfter="{stamp(300)}" Recipient="{recipient}"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="{stamp(-30)}" NotOnOrAfter="{stamp(300)}"><saml:AudienceRestriction><saml:Audience>{audience}</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AttributeStatement><saml:Attribute Name="groups">{values}</saml:Attribute></saml:AttributeStatement></saml:Assertion>"""

    def signer():
        return XMLSigner(
            signature_algorithm="rsa-sha256",
            digest_algorithm="sha256",
            c14n_algorithm="http://www.w3.org/2001/10/xml-exc-c14n#",
        )

    signed_assertion = signer().sign(
        etree.fromstring(assertion), key=key, cert=cert, reference_uri="#" + aid
    )
    response = etree.fromstring(
        f"""<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{rid}" Version="2.0" IssueInstant="{stamp(0)}" Destination="{ACS}" InResponseTo="{request_id}"><saml:Issuer>{IDP}</saml:Issuer>{'<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#" Id="placeholder"/>' if sign_response else ""}<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status></samlp:Response>"""
    )
    response.append(signed_assertion)
    if sign_response:
        response = signer().sign(response, key=key, cert=cert, reference_uri="#" + rid)
    return etree.tostring(response)


def post_acs(client, document, relay):
    # Posted by Duo's page: another site, without the console's header.
    return client.post(
        "/auth/saml/duo/acs",
        content="SAMLResponse="
        + base64.b64encode(document)
        .decode()
        .replace("+", "%2B")
        .replace("=", "%3D")
        .replace("/", "%2F")
        + "&RelayState="
        + relay,
        headers={
            "content-type": "application/x-www-form-urlencoded",
            "sec-fetch-site": "cross-site",
            "origin": "https://sso-test.sso.duosecurity.com",
            "x-stratum": "",
        },
    )


def finish_url(page):
    assert page.status_code == 200, page.text
    href = page.text.split('id="sso-continue" class="sso-link" href="', 1)[1].split(
        '"', 1
    )[0]
    return href.replace("&amp;", "&").removeprefix("https://test")


def duo_sign_in(client, keys, **kwargs):
    _, query = start(client, "duo")
    document = saml_response(keys, authn_request_id(query), **kwargs)
    page = post_acs(client, document, query["RelayState"][0])
    return page, query, document


def test_settings_validate_and_hide_secrets(client, duo_keys):
    assert client.get("/settings/authentication").status_code == 401
    sign_in(client)
    info = client.get("/settings/authentication").json()
    assert info["urls"]["duo_acs"] == ACS
    assert info["urls"]["entra_redirect"] == "https://test/auth/oidc/entra/callback"
    # Turning a provider on needs its settings and at least one mapping.
    bad = client.post("/settings/authentication", json=settings(duo={"enabled": True}))
    assert bad.status_code == 422
    bad = client.post(
        "/settings/authentication",
        json=settings(
            duo={
                "enabled": True,
                "idp_entity_id": IDP,
                "sso_url": "https://x.example/sso",
                "certificate": duo_keys[1],
            }
        ),
    )
    assert "map at least one group" in bad.json()["detail"]
    monitor_org = [
        {
            "group": "g",
            "level": "organization",
            "tenant": "default",
            "privilege": "monitor",
        }
    ]
    assert (
        client.post(
            "/settings/authentication", json=settings(duo={"mappings": monitor_org})
        ).status_code
        == 422
    )
    missing_site = [
        {
            "group": "g",
            "level": "site",
            "tenant": "default",
            "target": "Nowhere",
            "privilege": "read",
        }
    ]
    assert (
        client.post(
            "/settings/authentication", json=settings(duo={"mappings": missing_site})
        ).status_code
        == 422
    )
    saved = client.post(
        "/settings/authentication",
        json=settings(
            entra={
                "tenant_id": TENANT.upper(),
                "client_id": CLIENT,
                "client_secret": "s3cret-value",
            }
        ),
    ).json()
    assert saved["entra"]["has_secret"] and "client_secret" not in saved["entra"]
    assert saved["entra"]["tenant_id"] == TENANT
    assert "s3cret-value" not in json.dumps(saved)
    # A blank secret keeps the saved one.
    again = client.post(
        "/settings/authentication",
        json=settings(entra={"tenant_id": TENANT, "client_id": CLIENT}),
    ).json()
    assert again["entra"]["has_secret"]
    assert (
        client.post(
            "/settings/authentication", json=settings(entra={"tenant_id": "common"})
        ).status_code
        == 422
    )
    # Duo metadata fills in the identity provider fields.
    body = "".join(duo_keys[1].strip().splitlines()[1:-1])
    metadata = f"""<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{IDP}"><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>{body}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://sso-test.sso.duosecurity.com/saml2/sp/DIXXXXXXXX/sso"/></md:IDPSSODescriptor></md:EntityDescriptor>"""
    info = client.post(
        "/settings/authentication", json=settings(duo={"metadata_xml": metadata})
    ).json()
    assert (
        info["duo"]["idp_entity_id"] == IDP
        and info["duo"]["certificate"]["subject"] == "CN=Duo test"
    )
    assert client.post("/settings/authentication/test/duo").json()["ok"]
    # Only platform administrators.
    client.post("/logout")
    sign_in(client, "viewer")
    assert client.get("/settings/authentication").status_code == 403
    assert client.post("/settings/authentication", json=settings()).status_code == 403
    assert client.get("/auth/providers").json() == {
        "providers": [],
        "local": "everyone",
    }


def test_duo_sign_in_maps_groups_to_access(client, duo_keys):
    sign_in(client)
    add_site(client, "Harbor", "dc east")
    add_site(client, "Lab", "lab")
    configure_duo(
        client,
        duo_keys[1],
        [
            {
                "group": "noc",
                "level": "site",
                "tenant": "default",
                "target": "Harbor",
                "privilege": "monitor",
            },
            {
                "group": "noc",
                "level": "tag",
                "tenant": "default",
                "target": "lab",
                "privilege": "read",
            },
            {"group": "net-admins", "level": "platform"},
        ],
    )
    assert client.get("/auth/providers").json()["providers"] == [
        {"id": "duo", "label": "Duo"}
    ]
    assert client.get("/auth/saml/duo/metadata").text.count(ACS) == 1
    client.post("/logout")
    client.cookies.clear()

    page, _, document = duo_sign_in(client, duo_keys, groups=("noc", "other"))
    assert client.get("/inventory").status_code == 401  # no session yet
    done = client.get(finish_url(page), follow_redirects=False)
    assert done.status_code == 303 and done.headers["location"] == "https://test/"
    me = client.get("/inventory").json()["user"]
    assert me["name"] == "alex@example.net" and me["access"] == "none"
    assert me["sites"] == ["Harbor", "Lab"] and me["monitor_only"]
    assert client.get("/account").json()["sso"] == "duo"
    # The same response cannot be used again.
    replay = post_acs(client, document, "x")
    assert replay.status_code == 400

    # A group change applies at the next sign-in, and SSO accounts have no password.
    client.post("/logout")
    client.cookies.clear()
    page, _, _ = duo_sign_in(client, duo_keys, groups=("net-admins",))
    client.get(finish_url(page), follow_redirects=False)
    assert client.get("/inventory").json()["user"]["platform_admin"]
    client.post("/logout")
    assert sign_in(client, "alex@example.net", "anything-at-all-1").status_code == 401

    # No matching group: refused, and the access it had is removed.
    client.cookies.clear()
    page, _, _ = duo_sign_in(client, duo_keys, groups=("contractors",))
    refused = client.get(finish_url(page), follow_redirects=False)
    assert refused.status_code == 400 and "none of your groups" in refused.text
    import api
    from db import run

    with api.engine.connect() as c:
        assert not run(
            c, "SELECT 1 FROM memberships WHERE username='alex@example.net'"
        ).first()
        assert run(
            c,
            """SELECT 1 FROM audit WHERE action='sso sign-in failed'
            AND actor='alex@example.net'""",
        ).first()


def test_duo_rejects_forged_or_misdirected_responses(client, duo_keys):
    sign_in(client)
    configure_duo(client, duo_keys[1])
    client.post("/logout")
    client.cookies.clear()

    # Changed after signing.
    _, query = start(client, "duo")
    document = saml_response(duo_keys, authn_request_id(query)).replace(
        b"alex@example.net", b"admin@example.net"
    )
    assert "did not verify" in post_acs(client, document, query["RelayState"][0]).text

    # Signed by another key.
    _, query = start(client, "duo")
    other = saml_response(keypair("Attacker"), authn_request_id(query))
    assert post_acs(client, other, query["RelayState"][0]).status_code == 400

    # Only the assertion signed (allowed), but for another sign-in request.
    _, query = start(client, "duo")
    stray = saml_response(duo_keys, "_" + uuid.uuid4().hex, sign_response=False)
    assert "another sign-in" in post_acs(client, stray, query["RelayState"][0]).text

    # Wrong audience or recipient.
    for kwargs in (
        {"audience": "https://other.example"},
        {"recipient": "https://evil.example/acs"},
    ):
        _, query = start(client, "duo")
        bad = saml_response(duo_keys, authn_request_id(query), **kwargs)
        assert post_acs(client, bad, query["RelayState"][0]).status_code == 400

    # Assertion-only signature is accepted.
    _, query = start(client, "duo")
    good = saml_response(duo_keys, authn_request_id(query), sign_response=False)
    page = post_acs(client, good, query["RelayState"][0])
    # Finishing from another browser (no binding cookie) is refused.
    url = finish_url(page)
    client.cookies.delete("stratum_sso")
    assert "did not start in this browser" in client.get(url).text
    # A local account of the same name is never taken over.
    page, _, _ = duo_sign_in(client, duo_keys, name_id="viewer")
    assert "already exists" in client.get(finish_url(page), follow_redirects=False).text


def jwt(key, claims, kid="k1"):
    def enc(data):
        return base64.urlsafe_b64encode(json.dumps(data).encode()).decode().rstrip("=")

    head = enc({"alg": "RS256", "kid": kid, "typ": "JWT"})
    body = enc(claims)
    signature = key.sign(f"{head}.{body}".encode(), padding.PKCS1v15(), hashes.SHA256())
    return f"{head}.{body}." + base64.urlsafe_b64encode(signature).decode().rstrip("=")


@pytest.fixture
def entra(monkeypatch):
    import sso

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    numbers = key.public_key().public_numbers()

    def b64int(n):
        return (
            base64.urlsafe_b64encode(n.to_bytes((n.bit_length() + 7) // 8))
            .decode()
            .rstrip("=")
        )

    issuer = f"https://login.microsoftonline.com/{TENANT}/v2.0"
    state = {"claims": {}, "seen": []}

    def handler(request: httpx.Request):
        state["seen"].append(request.url.path)
        if request.url.path.endswith("openid-configuration"):
            return httpx.Response(
                200,
                json={
                    "issuer": issuer,
                    "authorization_endpoint": f"https://login.microsoftonline.com/{TENANT}/oauth2/v2.0/authorize",
                    "token_endpoint": f"https://login.microsoftonline.com/{TENANT}/oauth2/v2.0/token",
                    "jwks_uri": f"https://login.microsoftonline.com/{TENANT}/discovery/v2.0/keys",
                },
            )
        if request.url.path.endswith("/keys"):
            return httpx.Response(
                200,
                json={
                    "keys": [
                        {
                            "kty": "RSA",
                            "kid": "k1",
                            "use": "sig",
                            "n": b64int(numbers.n),
                            "e": b64int(numbers.e),
                        }
                    ]
                },
            )
        if request.url.path.endswith("/token"):
            form = parse_qs(request.content.decode())
            assert form["client_secret"] == ["s3cret-value"] and form["code"] == [
                "the-code"
            ]
            assert form["redirect_uri"] == ["https://test/auth/oidc/entra/callback"]
            state["verifier"] = form["code_verifier"][0]
            claims = {
                "iss": issuer,
                "aud": CLIENT,
                "tid": TENANT,
                "oid": "0b1c",
                "exp": time.time() + 600,
                "nbf": time.time() - 5,
                "nonce": state["nonce"],
                "preferred_username": "Sam@Example.net",
                "name": "Sam",
                "groups": ["9f00aa00-0000-0000-0000-000000000001"],
            } | state["claims"]
            return httpx.Response(
                200, json={"id_token": jwt(key, claims), "access_token": "graph-token"}
            )
        if request.url.host == "graph.microsoft.com":
            assert request.headers["authorization"] == "Bearer graph-token"
            return httpx.Response(
                200, json={"value": ["9f00aa00-0000-0000-0000-000000000002"]}
            )
        return httpx.Response(404)

    monkeypatch.setattr(sso, "transport", httpx.MockTransport(handler))
    sso._discovery.clear()
    sso._jwks.clear()
    return state


def configure_entra(client, mappings):
    response = client.post(
        "/settings/authentication",
        json=settings(
            entra={
                "enabled": True,
                "tenant_id": TENANT,
                "client_id": CLIENT,
                "client_secret": "s3cret-value",
                "mappings": mappings,
            }
        ),
    )
    assert response.is_success, response.text


def entra_sign_in(client, state, code="the-code"):
    _, query = start(client, "entra")
    assert query["code_challenge_method"] == ["S256"] and query["response_mode"] == [
        "query"
    ]
    assert query["redirect_uri"] == ["https://test/auth/oidc/entra/callback"]
    state["nonce"] = query["nonce"][0]
    page = client.get(
        "/auth/oidc/entra/callback",
        params={"code": code, "state": query["state"][0]},
        headers={"sec-fetch-site": "cross-site"},
    )
    return page, query


def test_entra_sign_in_with_groups_and_overage(client, entra):
    sign_in(client)
    add_site(client, "Harbor")
    configure_entra(
        client,
        [
            {
                "group": "9f00aa00-0000-0000-0000-000000000001",
                "level": "organization",
                "tenant": "default",
                "privilege": "read",
            },
            {
                "group": "9F00AA00-0000-0000-0000-000000000002",
                "level": "site",
                "tenant": "default",
                "target": "Harbor",
                "privilege": "full",
            },
            {"group": "Stratum.Admin", "level": "platform"},
        ],
    )
    assert client.post("/settings/authentication/test/entra").json()["ok"]
    client.post("/logout")
    client.cookies.clear()

    page, query = entra_sign_in(client, entra)
    client.get(finish_url(page), follow_redirects=False)
    me = client.get("/inventory").json()["user"]
    assert (
        me["name"] == "sam@example.net"
        and me["access"] == "read"
        and not me["platform_admin"]
    )
    import hashlib

    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(entra["verifier"].encode()).digest())
        .decode()
        .rstrip("=")
    )
    assert query["code_challenge"] == [challenge]

    # Too many groups: read from Microsoft Graph instead.
    client.post("/logout")
    client.cookies.clear()
    entra["claims"] = {"groups": None, "_claim_names": {"groups": "src1"}}
    page, _ = entra_sign_in(client, entra)
    client.get(finish_url(page), follow_redirects=False)
    me = client.get("/inventory").json()["user"]
    assert (
        me["access"] == "none" and me["sites"] == ["Harbor"] and me["role"] == "admin"
    )

    # App roles count as groups.
    client.post("/logout")
    client.cookies.clear()
    entra["claims"] = {"groups": [], "roles": ["Stratum.Admin"]}
    page, _ = entra_sign_in(client, entra)
    client.get(finish_url(page), follow_redirects=False)
    assert client.get("/inventory").json()["user"]["platform_admin"]


def test_entra_rejects_wrong_tokens(client, entra):
    sign_in(client)
    configure_entra(client, [{"group": "Stratum.Admin", "level": "platform"}])
    client.post("/logout")
    client.cookies.clear()
    for claims, reason in (
        ({"nonce": "other"}, "does not belong"),
        ({"aud": "someone-else"}, "another application"),
        ({"tid": "99999999-2222-3333-4444-555555555555"}, "another Microsoft tenant"),
        ({"exp": time.time() - 3600}, "expired"),
    ):
        entra["claims"] = {"roles": ["Stratum.Admin"]} | claims
        page, _ = entra_sign_in(client, entra)
        assert page.status_code == 400 and reason in page.text, page.text
    # An unknown state is refused before any code exchange.
    seen = len(entra["seen"])
    bad = client.get(
        "/auth/oidc/entra/callback", params={"code": "the-code", "state": "forged"}
    )
    assert bad.status_code == 400 and len(entra["seen"]) == seen
    # Errors from Microsoft are shown, not followed.
    _, query = start(client, "entra")
    denied = client.get(
        "/auth/oidc/entra/callback",
        params={
            "error": "access_denied",
            "error_description": "AADSTS50105: not assigned",
            "state": query["state"][0],
        },
    )
    assert "AADSTS50105" in denied.text


def test_break_glass_local_sign_in(client, duo_keys, monkeypatch, tmp_path):
    sign_in(client)
    configure_duo(client, duo_keys[1], local="admins")
    assert client.get("/auth/providers").json()["local"] == "admins"
    client.post("/logout")
    # Viewers must use SSO; platform administrators keep their passwords.
    assert sign_in(client, "viewer").status_code == 401
    assert sign_in(client).is_success
    # Refused when no local platform administrator would be left.
    import api
    from db import run

    with api.engine.begin() as c:
        run(c, "UPDATE users SET sso_provider='duo',sso_subject='x' WHERE name='admin'")
    response = client.post("/settings/authentication", json=settings(local="admins"))
    assert response.status_code == 409
    with api.engine.begin() as c:
        run(c, "UPDATE users SET sso_provider=NULL,sso_subject=NULL WHERE name='admin'")
    # Turned off from the host.
    # db.py already puts the project directory on sys.path. Preserve the
    # test interpreter's dependency paths for the recovery subprocess.
    env = os.environ.copy()
    result = subprocess.run(
        [sys.executable, "db.py", "--sso-off"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert client.get("/auth/providers").json() == {
        "providers": [],
        "local": "everyone",
    }
    assert sign_in(client, "viewer").is_success
