"""Single sign-on: SAML (Duo, a Microsoft 365 enterprise application) and OpenID
Connect (Entra app registration, a generic provider), group mappings and the local
break-glass sign-in. Identity providers are simulated: SAML responses are signed
here with throwaway keys, HTTP is an httpx.MockTransport."""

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
EXCLUSIVE = "http://www.w3.org/2001/10/xml-exc-c14n#"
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


@pytest.fixture(autouse=True)
def fresh_metadata():
    import sso

    sso._refreshed.clear()


@pytest.fixture(scope="module")
def duo_keys():
    return keypair()


def sign_in(client, name="admin", password=PASSWORD):
    return client.post("/login", json={"username": name, "password": password})


def settings(local="everyone", **methods):
    """Settings with one connection per keyword: duo (SAML), entra (OIDC), or any
    other id given as a full connection."""
    defaults = {
        "duo": {"protocol": "saml", "vendor": "duo"},
        "entra": {"protocol": "oidc", "vendor": "entra"},
    }
    connections = []
    for cid, value in methods.items():
        connections.append({"id": cid, "mappings": []} | defaults.get(cid, {}) | value)
    return {"local": local, "connections": connections}


def method(info, cid):
    return next(i for i in info["connections"] if i["id"] == cid)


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


def authn_request_id(query, acs=ACS):
    xml = zlib.decompress(base64.b64decode(query["SAMLRequest"][0]), -15).decode()
    assert f'AssertionConsumerServiceURL="{acs}"' in xml
    return xml.split('ID="', 1)[1].split('"', 1)[0]


def saml_response(
    keys,
    request_id,
    name_id="alex@example.net",
    groups=("net-admins",),
    sign_response=True,
    audience=SP,
    recipient=ACS,
    issuer=IDP,
    groups_name="groups",
    extra="",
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
    statement = (
        f'<saml:Attribute Name="{groups_name}">{values}</saml:Attribute>'
        if groups
        else ""
    ) + extra
    assertion = f"""<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{aid}" Version="2.0" IssueInstant="{stamp(0)}"><saml:Issuer>{issuer}</saml:Issuer><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#" Id="placeholder"/><saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">{name_id}</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData InResponseTo="{request_id}" NotOnOrAfter="{stamp(300)}" Recipient="{recipient}"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="{stamp(-30)}" NotOnOrAfter="{stamp(300)}"><saml:AudienceRestriction><saml:Audience>{audience}</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AttributeStatement>{statement}</saml:AttributeStatement></saml:Assertion>"""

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
        f"""<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{rid}" Version="2.0" IssueInstant="{stamp(0)}" Destination="{recipient}" InResponseTo="{request_id}"><saml:Issuer>{issuer}</saml:Issuer>{'<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#" Id="placeholder"/>' if sign_response else ""}<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status></samlp:Response>"""
    )
    response.append(signed_assertion)
    if sign_response:
        response = signer().sign(response, key=key, cert=cert, reference_uri="#" + rid)
    return etree.tostring(response)


def post_acs(client, document, relay, cid="duo"):
    # Posted by the identity provider's page: another site, without the console's header.
    return client.post(
        f"/auth/saml/{cid}/acs",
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
    assert info["connections"] == [] and info["urls"]["base"] == "https://test"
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
    entra = method(saved, "entra")
    assert entra["has_secret"] and "client_secret" not in entra
    assert entra["tenant_id"] == TENANT and entra["label"] == "Microsoft"
    assert entra["urls"]["redirect"] == "https://test/auth/oidc/entra/callback"
    assert "s3cret-value" not in json.dumps(saved)
    # A blank secret keeps the saved one.
    again = client.post(
        "/settings/authentication",
        json=settings(entra={"tenant_id": TENANT, "client_id": CLIENT}),
    ).json()
    assert method(again, "entra")["has_secret"]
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
    duo = method(info, "duo")
    assert (
        duo["idp_entity_id"] == IDP and duo["certificate"]["subject"] == "CN=Duo test"
    )
    assert duo["urls"]["acs"] == ACS and duo["urls"]["entity_id"] == SP
    # A second method may not reuse an id or a button label, and the id is URL-safe.
    for bad_settings in (
        {"connections": [{"id": "duo", "protocol": "saml"}] * 2},
        {"connections": [{"id": "Bad Id", "protocol": "saml"}]},
        {
            "connections": [
                {"id": "a1", "protocol": "saml", "label": "SSO"},
                {"id": "b2", "protocol": "oidc", "label": "sso"},
            ]
        },
    ):
        assert (
            client.post("/settings/authentication", json=bad_settings).status_code
            == 422
        )
    assert client.post("/settings/authentication/test/duo").json()["ok"]
    # Only platform administrators.
    client.post("/logout")
    sign_in(client, "viewer")
    assert client.get("/settings/authentication").status_code == 403
    assert client.post("/settings/authentication", json=settings()).status_code == 403
    assert client.get("/auth/providers").json() == {
        "passkeys": False,
        "keep_days": 14,
        "secure_url": "",
        "providers": [],
        "local": "everyone",
        "access": {"mode": "off", "password": True, "state": "none"},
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
        {"id": "duo", "label": "Duo", "vendor": "duo"}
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
    assert client.get("/account").json()["sso_label"] == "Duo"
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
    client.cookies.delete("__Host-stratum_sso")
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
            if "client_assertion" in form:
                state["assertion"] = form["client_assertion"][0]
                assert "client_secret" not in form
                assert form["client_assertion_type"] == [
                    "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
                ]
            else:
                assert form["client_secret"] == ["s3cret-value"]
            assert form["code"] == ["the-code"]
            assert form["redirect_uri"] == ["https://test/auth/oidc/entra/callback"]
            state["verifier"] = form["code_verifier"][0]
            claims = {
                "iss": issuer,
                "aud": CLIENT,
                "tid": TENANT,
                "oid": "0b1c",
                "exp": time.time() + 600,
                "iat": time.time() - 5,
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
    sso._jwks_refreshed.clear()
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
        ({"iat": None}, "no valid issue time"),
        ({"iat": time.time() + 3600}, "no valid issue time"),
        ({"aud": [CLIENT, "other-api"]}, "another application"),
        ({"tid": None}, "another Microsoft tenant"),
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


def _b64url(data):
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


def test_entra_certificate_credential(client, entra):
    """Microsoft 365 without a client secret: Stratum's own certificate signs a
    client assertion (PS256, x5t#S256) and the next certificate waits until the
    administrator switches."""
    sign_in(client)
    configure_entra(client, [{"group": "Stratum.Admin", "level": "platform"}])
    base = settings(
        entra={
            "enabled": True,
            "tenant_id": TENANT,
            "client_id": CLIENT,
            "credential": "certificate",
            "mappings": [{"group": "Stratum.Admin", "level": "platform"}],
        }
    )
    # Not ready until the certificate exists.
    refused = client.post("/settings/authentication", json=base)
    assert refused.status_code == 422 and "certificate" in refused.text
    off = json.loads(json.dumps(base))
    off["connections"][0]["enabled"] = False
    assert client.post("/settings/authentication", json=off).is_success
    made = client.post("/settings/authentication/entra/certificate", json={})
    assert made.is_success, made.text
    item = made.json()["connections"][0]
    first = item["client_certificate"]
    assert first["pem"].startswith("-----BEGIN CERTIFICATE-----")
    assert "PRIVATE" not in made.text and item["next_certificate"] is None
    assert client.post("/settings/authentication", json=base).is_success

    client.post("/logout")
    client.cookies.clear()
    entra["claims"] = {"roles": ["Stratum.Admin"]}
    page, _ = entra_sign_in(client, entra)
    assert page.status_code == 200, page.text
    head, body, signature = entra["assertion"].split(".")
    header, claims = json.loads(_b64url(head)), json.loads(_b64url(body))
    cert = x509.load_pem_x509_certificate(first["pem"].encode())
    der = cert.public_bytes(serialization.Encoding.DER)
    assert header["alg"] == "PS256" and header["typ"] == "JWT"
    import hashlib

    assert _b64url(header["x5t#S256"]) == hashlib.sha256(der).digest()
    assert claims["iss"] == claims["sub"] == CLIENT
    assert claims["aud"].endswith(f"/{TENANT}/oauth2/v2.0/token")
    assert claims["exp"] - claims["nbf"] <= 600 and claims["jti"]
    cert.public_key().verify(
        _b64url(signature),
        f"{head}.{body}".encode(),
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),
        hashes.SHA256(),
    )
    client.get(finish_url(page), follow_redirects=False)
    assert client.get("/inventory").json()["user"]["platform_admin"]

    # Rotation: the next certificate waits, sign-in keeps the current one.
    nxt = client.post("/settings/authentication/entra/certificate", json={}).json()
    item = nxt["connections"][0]
    assert item["client_certificate"]["sha256"] == first["sha256"]
    assert item["next_certificate"]["sha256"] != first["sha256"]
    switched = client.post(
        "/settings/authentication/entra/certificate", json={"activate": True}
    ).json()["connections"][0]
    assert (
        switched["client_certificate"]["sha256"] == item["next_certificate"]["sha256"]
    )
    assert switched["next_certificate"] is None
    # Saving the form again keeps the certificate (the browser never sends it).
    assert client.post("/settings/authentication", json=base).is_success
    kept = client.get("/settings/authentication").json()["connections"][0]
    assert (
        kept["client_certificate"]["sha256"] == switched["client_certificate"]["sha256"]
    )


def test_unknown_key_ids_do_not_hammer_microsoft(client, entra):
    import sso

    sign_in(client)
    configure_entra(client, [{"group": "Stratum.Admin", "level": "platform"}])
    client.post("/logout")
    client.cookies.clear()
    entra["claims"] = {"roles": ["Stratum.Admin"]}
    page, _ = entra_sign_in(client, entra)
    assert page.status_code == 200
    keys = sso.discovery({"vendor": "entra", "tenant_id": TENANT, "label": "M"})[
        "jwks_uri"
    ]
    before = entra["seen"].count(urlsplit(keys).path)
    for _ in range(5):
        with pytest.raises(sso.SignInError):
            sso.verify_id_token(
                jwt(
                    rsa.generate_private_key(public_exponent=65537, key_size=2048),
                    {"aud": CLIENT},
                    kid="forged",
                ),
                keys,
                "x",
                CLIENT,
                "n",
            )
    assert entra["seen"].count(urlsplit(keys).path) - before <= 1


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
    response = client.post(
        "/settings/authentication",
        json=settings(local="admins", duo={"certificate": duo_keys[1]}),
    )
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
        "passkeys": False,
        "keep_days": 14,
        "secure_url": "",
        "providers": [],
        "local": "everyone",
        "access": {"mode": "off", "password": True, "state": "none"},
    }
    assert sign_in(client, "viewer").is_success


# ------------------------------------------- Microsoft 365 enterprise application

MS_TENANT = "22222222-3333-4444-5555-666666666666"
MS_IDP = f"https://sts.windows.net/{MS_TENANT}/"
MS_METADATA = (
    f"https://login.microsoftonline.com/{MS_TENANT}/federationmetadata/2007-06/"
    "federationmetadata.xml?appid=77777777-8888-9999-aaaa-bbbbbbbbbbbb"
)
M365_ACS = "https://test/auth/saml/m365/acs"
M365_SP = "https://test/auth/saml/m365/metadata"
MS_GROUPS = "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups"
GROUP_ID = "9f00aa00-0000-0000-0000-0000000000aa"


def entra_metadata(*certs):
    """Federation metadata shaped like Entra's: WS-Fed role descriptors first,
    then the SAML IdP with every signing certificate and both bindings."""
    keys = "".join(
        '<KeyDescriptor use="signing"><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#">'
        f"<X509Data><X509Certificate>{''.join(c.strip().splitlines()[1:-1])}</X509Certificate>"
        "</X509Data></KeyInfo></KeyDescriptor>"
        for c in certs
    )
    sso = f"https://login.microsoftonline.com/{MS_TENANT}/saml2"
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        f'<EntityDescriptor ID="_x" entityID="{MS_IDP}" xmlns="urn:oasis:names:tc:SAML:2.0:metadata">'
        '<RoleDescriptor xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" '
        'xmlns:fed="http://docs.oasis-open.org/wsfed/federation/200706" '
        'xsi:type="fed:SecurityTokenServiceType" protocolSupportEnumeration="http://docs.oasis-open.org/wsfed/federation/200706"/>'
        f'<IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">{keys}'
        f'<SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="{sso}"/>'
        f'<SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="{sso}"/>'
        f'<SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="{sso}"/>'
        "</IDPSSODescriptor></EntityDescriptor>"
    )


@pytest.fixture
def microsoft(monkeypatch):
    import sso

    state = {"metadata": "", "fetches": 0}

    def handler(request: httpx.Request):
        if str(request.url) == MS_METADATA:
            state["fetches"] += 1
            return httpx.Response(200, text=state["metadata"])
        return httpx.Response(404)

    monkeypatch.setattr(sso, "transport", httpx.MockTransport(handler))
    return state


def m365_sign_in(client, keys, **kwargs):
    response = client.get("/auth/sso/m365/start", follow_redirects=False)
    assert response.status_code == 302, response.text
    assert response.headers["location"].startswith(
        f"https://login.microsoftonline.com/{MS_TENANT}/saml2?SAMLRequest="
    )
    query = parse_qs(urlsplit(response.headers["location"]).query)
    document = saml_response(
        keys,
        authn_request_id(query, M365_ACS),
        audience=M365_SP,
        recipient=M365_ACS,
        issuer=MS_IDP,
        groups_name=MS_GROUPS,
        **kwargs,
    )
    return post_acs(client, document, query["RelayState"][0], "m365")


def test_microsoft_365_enterprise_app(client, microsoft):
    current, upcoming = (
        keypair("Microsoft Azure Federated SSO Certificate"),
        keypair("Next certificate"),
    )
    microsoft["metadata"] = entra_metadata(current[1], upcoming[1])
    sign_in(client)
    m365 = {
        "id": "m365",
        "protocol": "saml",
        "vendor": "entra",
        "metadata_url": MS_METADATA,
    }
    # Saved as a draft first, as the guided setup does: no mappings, still off.
    info = client.post("/settings/authentication", json=settings(m365=m365)).json()
    item = method(info, "m365")
    assert item["idp_entity_id"] == MS_IDP and item["label"] == "Microsoft"
    assert item["sso_url"] == f"https://login.microsoftonline.com/{MS_TENANT}/saml2"
    assert item["certificate"]["count"] == 2 and item["status"]["ready"]
    assert item["groups_attribute"].startswith(MS_GROUPS)
    assert item["urls"]["acs"] == M365_ACS and item["urls"]["entity_id"] == M365_SP
    assert item["urls"]["login"] == "https://test/auth/sso/m365/start"
    assert client.get("/auth/saml/m365/metadata").text.count(M365_ACS) == 1
    assert client.get("/auth/saml/nothing/metadata").status_code == 404
    m365 |= {
        "enabled": True,
        "label": "Microsoft 365",
        "groups_attribute": item["groups_attribute"],
        "mappings": [{"group": GROUP_ID, "level": "platform"}],
    }
    saved = client.post("/settings/authentication", json=settings(m365=m365))
    assert saved.is_success, saved.text
    assert microsoft["fetches"] == 1  # an unchanged URL is not read again on save
    check = client.post("/settings/authentication/test/m365").json()
    assert check["ok"] and "Certificate valid" in check["detail"]
    client.post("/logout")
    client.cookies.clear()

    page = m365_sign_in(
        client,
        current,
        name_id="Jordan@Contoso.com",
        groups=(GROUP_ID,),
        extra='<saml:Attribute Name="http://schemas.microsoft.com/identity/claims/displayname"><saml:AttributeValue>Jordan</saml:AttributeValue></saml:Attribute>',
    )
    client.get(finish_url(page), follow_redirects=False)
    me = client.get("/inventory").json()["user"]
    assert me["name"] == "jordan@contoso.com" and me["platform_admin"]
    assert client.get("/account").json()["sso_label"] == "Microsoft 365"

    # Signed with the second certificate listed in the metadata (a rollover).
    client.post("/logout")
    client.cookies.clear()
    page = m365_sign_in(client, upcoming, groups=(GROUP_ID,))
    assert page.status_code == 200, page.text

    # Microsoft replaced its certificate: the metadata URL is read again once.
    newest = keypair("Rolled certificate")
    microsoft["metadata"] = entra_metadata(newest[1])
    fetches = microsoft["fetches"]
    page = m365_sign_in(client, newest, groups=(GROUP_ID,))
    assert page.status_code == 200, page.text
    assert microsoft["fetches"] == fetches + 1
    # A key the metadata does not publish is still refused.
    page = m365_sign_in(client, keypair("Attacker"), groups=(GROUP_ID,))
    assert "did not verify" in page.text

    # Too many groups: Entra sends a link instead, and the person is told the fix.
    page = m365_sign_in(
        client,
        newest,
        groups=(),
        extra='<saml:Attribute Name="http://schemas.microsoft.com/claims/groups.link"><saml:AttributeValue>https://graph.windows.net/x</saml:AttributeValue></saml:Attribute>',
    )
    assert "Groups assigned to the application" in page.text


def test_metadata_url_must_work(client, microsoft):
    sign_in(client)
    microsoft["metadata"] = "<not xml"
    bad = client.post(
        "/settings/authentication",
        json=settings(
            m365={"protocol": "saml", "vendor": "entra", "metadata_url": MS_METADATA}
        ),
    )
    assert bad.status_code == 422 and "not valid XML" in bad.json()["detail"]
    plain = client.post(
        "/settings/authentication",
        json=settings(
            m365={
                "protocol": "saml",
                "vendor": "entra",
                "metadata_url": "http://login.microsoftonline.com/x",
            }
        ),
    )
    assert plain.status_code == 422 and "https://" in plain.json()["detail"]
    missing = client.post(
        "/settings/authentication",
        json=settings(
            m365={
                "protocol": "saml",
                "vendor": "entra",
                "metadata_url": MS_METADATA.replace("appid", "app"),
            }
        ),
    )
    assert missing.status_code == 422 and "HTTP 404" in missing.json()["detail"]


# --------------------------------------------------- generic OpenID Connect


def test_generic_openid_connect(client, monkeypatch):
    import sso

    issuer = "https://example.okta.com"
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    numbers = key.public_key().public_numbers()

    def b64int(n):
        return (
            base64.urlsafe_b64encode(n.to_bytes((n.bit_length() + 7) // 8))
            .decode()
            .rstrip("=")
        )

    state = {"issuer": issuer, "claims": {}}

    def handler(request: httpx.Request):
        if request.url.path == "/.well-known/openid-configuration":
            return httpx.Response(
                200,
                json={
                    "issuer": state["issuer"],
                    "authorization_endpoint": issuer + "/oauth2/v1/authorize",
                    "token_endpoint": issuer + "/oauth2/v1/token",
                    "jwks_uri": issuer + "/oauth2/v1/keys",
                },
            )
        if request.url.path.endswith("/keys"):
            return httpx.Response(
                200,
                json={
                    "keys": [
                        {
                            "kty": "RSA",
                            "kid": "o1",
                            "n": b64int(numbers.n),
                            "e": b64int(numbers.e),
                        }
                    ]
                },
            )
        if request.url.path.endswith("/token"):
            # client_secret_basic, the OpenID Connect default.
            expected = base64.b64encode(b"0oaclient:okta-secret").decode()
            assert request.headers["authorization"] == "Basic " + expected
            assert "client_secret" not in request.content.decode()
            claims = {
                "iss": issuer,
                "aud": "0oaclient",
                "sub": "00u1",
                "exp": time.time() + 600,
                "iat": time.time() - 5,
                "nonce": state["nonce"],
                "email": "Riley@Example.org",
                "groups": ["Stratum Admins"],
            } | state["claims"]
            return httpx.Response(200, json={"id_token": jwt(key, claims, kid="o1")})
        return httpx.Response(404)

    monkeypatch.setattr(sso, "transport", httpx.MockTransport(handler))
    sso._discovery.clear()
    sso._jwks.clear()
    sign_in(client)
    okta = {
        "protocol": "oidc",
        "vendor": "okta",
        "enabled": True,
        "issuer": issuer + "/",
        "client_id": "0oaclient",
        "client_secret": "okta-secret",
        "username_claim": "email",
        "scopes": "profile email",
        "mappings": [{"group": "stratum admins", "level": "platform"}],
    }
    response = client.post("/settings/authentication", json=settings(okta=okta))
    assert response.is_success, response.text
    item = method(response.json(), "okta")
    assert item["issuer"] == issuer and item["scopes"] == "openid profile email"
    assert client.post("/settings/authentication/test/okta").json()["ok"]
    client.post("/logout")
    client.cookies.clear()

    def okta_sign_in():
        _, query = start(client, "okta")
        assert query["redirect_uri"] == ["https://test/auth/oidc/okta/callback"]
        assert query["scope"] == ["openid profile email"]
        state["nonce"] = query["nonce"][0]
        return client.get(
            "/auth/oidc/okta/callback",
            params={"code": "c", "state": query["state"][0]},
        )

    client.get(finish_url(okta_sign_in()), follow_redirects=False)
    me = client.get("/inventory").json()["user"]
    assert me["name"] == "riley@example.org" and me["platform_admin"]

    # An issuer that does not match the configuration is refused.
    client.post("/logout")
    client.cookies.clear()
    sso._discovery.clear()
    state["issuer"] = "https://elsewhere.example"
    refused = client.get("/auth/sso/okta/start", follow_redirects=False)
    assert refused.status_code == 400 and "names issuer" in refused.text


# ------------------------------------------------------ upgrade and removal


def test_settings_saved_before_connections_still_work(client, duo_keys):
    import api
    import db as stratum_db
    from db import now, run

    old = {
        "duo": {
            "enabled": True,
            "label": "Duo",
            "idp_entity_id": IDP,
            "sso_url": "https://sso-test.sso.duosecurity.com/saml2/sp/DIXXXXXXXX/sso",
            "certificate": duo_keys[1],
            "username_attribute": "",
            "groups_attribute": "groups",
            "mappings": [
                {
                    "group": "net-admins",
                    "level": "platform",
                    "tenant": "",
                    "target": "",
                    "privilege": "full",
                }
            ],
        },
        "entra": {
            "enabled": False,
            "label": "Microsoft",
            "tenant_id": TENANT,
            "client_id": CLIENT,
            "username_claim": "preferred_username",
            "mappings": [],
        },
        "local": "everyone",
    }
    with api.engine.begin() as c:
        run(
            c,
            "INSERT INTO sso_settings(name,config,secret,updated,actor) VALUES('sso',:cfg,:s,:t,'x')",
            cfg=json.dumps(old),
            s=stratum_db.vault()
            .encrypt(json.dumps({"entra_client_secret": "kept"}).encode())
            .decode(),
            t=now(),
        )
    sign_in(client)
    info = client.get("/settings/authentication").json()
    assert [i["id"] for i in info["connections"]] == ["duo", "entra"]
    assert (
        method(info, "entra")["has_secret"] and method(info, "duo")["status"]["ready"]
    )
    # The Duo application keeps working at the same address.
    client.post("/logout")
    client.cookies.clear()
    page, _, _ = duo_sign_in(client, duo_keys)
    client.get(finish_url(page), follow_redirects=False)
    assert client.get("/inventory").json()["user"]["platform_admin"]
    # Removing a sign-in method ends the sessions it started.
    client.post("/logout")
    client.cookies.clear()
    sign_in(client)
    other = TestClientFor(client)
    page, _, _ = duo_sign_in(other, duo_keys)
    other.get(finish_url(page), follow_redirects=False)
    assert other.get("/inventory").is_success
    saved = client.post("/settings/authentication", json=settings()).json()
    assert saved["connections"] == []
    assert other.get("/inventory").status_code == 401
    assert client.get("/auth/saml/duo/metadata").status_code == 404


def TestClientFor(client):
    from fastapi.testclient import TestClient

    import api

    return TestClient(api.app, base_url="https://test", headers={"x-stratum": "1"})


def crafted(namespaces=0, nodes=0, signatures=1, transform=EXCLUSIVE):
    """A response from a stranger whose signature is slow to check."""
    declared = " ".join(f'xmlns:a{i}="urn:u{i}"' for i in range(namespaces))
    signature = f"""<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#r"><ds:Transforms><ds:Transform Algorithm="{transform}">{"<x/>" * nodes}</ds:Transform></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>AAAA</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>{base64.b64encode(b"x" * 256).decode()}</ds:SignatureValue></ds:Signature>"""
    return f"""<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="r" {declared}><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>{signature * signatures}</samlp:Response>""".encode()


def test_responses_built_to_be_slow_are_refused_unchecked(duo_keys, monkeypatch):
    import sso

    item = {"label": "Duo", "certificate": duo_keys[1], "idp_entity_id": IDP}
    places = {"acs": ACS, "entity_id": SP}

    def read(document):
        encoded = base64.b64encode(document).decode()
        return sso.read_saml_response(encoded, item, "_1", places)

    # An ordinary shape gets as far as the signature, which is refused. So is one that
    # the signature schema does not allow, instead of failing.
    for document in (crafted(), crafted(transform="urn:x")):
        with pytest.raises(sso.SignatureMismatch):
            read(document)
    monkeypatch.setattr(sso, "_verify_signature", lambda *_: pytest.fail("checked"))
    for document in (
        crafted(namespaces=4000, nodes=8000),
        crafted(nodes=sso.MAX_SIGNED_INFO),
        crafted(signatures=sso.MAX_SIGNATURES + 1),
        crafted().replace(
            b"<ds:Signature ", b'<ds:Signature xmlns:q="urn:' + b"q" * 1100 + b'" '
        ),
    ):
        with pytest.raises(sso.SignInError, match="could not be read"):
            read(document)


def test_a_strangers_responses_do_not_fetch_metadata_each_time(monkeypatch):
    import sso

    fetched = []
    monkeypatch.setattr(sso, "open_flow", lambda *_: {"request_id": "_1"})
    item = {"id": "duo", "protocol": "saml", "enabled": True}
    monkeypatch.setattr(sso, "read", lambda c: ({"connections": [item]}, {}, {}))
    monkeypatch.setattr(sso, "urls", lambda *_: {"acs": ACS, "entity_id": SP})

    def refuse(*_):
        raise sso.SignatureMismatch("no")

    def refresh(c, cid, actor):
        fetched.append(cid)
        return False, ""

    monkeypatch.setattr(sso, "read_saml_response", refuse)
    monkeypatch.setattr(sso, "refresh_metadata", refresh)
    for _ in range(3):
        with pytest.raises(sso.SignatureMismatch):
            sso.saml_callback(None, None, "duo", {"RelayState": "x"})
    assert fetched == ["duo"]
    monkeypatch.setattr(sso, "REFRESH_SECONDS", 0)
    with pytest.raises(sso.SignatureMismatch):
        sso.saml_callback(None, None, "duo", {"RelayState": "x"})
    assert fetched == ["duo"] * 2
