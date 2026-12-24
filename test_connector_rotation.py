"""Connector overhaul (2026-12-19): certificate rotation, pushed settings, the
tunnel channel's record splitting, launcher API 2 and Cloudflare diagnostics.

Everything runs on loopback with temporary keys. The tunnel test uses uvicorn
as the public edge with an unrelated CA, as test_tunnel.py does.
"""

import asyncio
import datetime
import json
import socket

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from test_connectors import EMPTY, PAIR, SITE, STATUS, prepare
from test_tunnel import HOST, Pipe, edge_certificate, site_folder


@pytest.fixture
def fresh_connector(monkeypatch):
    """connector.py keeps site settings in module globals: start each test clean."""
    import connector
    import connector_release

    # The site runs this checkout: without an update in the middle of the test.
    monkeypatch.setattr(connector_release, "ADDED", ())

    saved = dict(connector.CONFIG), dict(connector.STATE)
    connector.CONFIG.update(digest=None, firewalls=set())
    connector.STATE.update(path=None)
    yield connector
    connector.CONFIG.clear()
    connector.CONFIG.update(saved[0])
    connector.STATE.clear()
    connector.STATE.update(saved[1])


# ------------------------------------------------------------------ hub side


def test_hub_rotates_in_two_steps(client, monkeypatch, tmp_path):
    import connector_hub as hub
    import connector_pki
    import connectors
    import db

    monkeypatch.setenv("CONNECTOR_HOST", "hub.example.net")
    connector_pki.hub_folder()
    pairing = prepare(client)
    _site, first = site_folder(tmp_path, connector_pki)
    session = connectors.authenticate(first, pairing["code"])
    session["rotate"] = True
    with db.engine.begin() as c:
        db.run(c, "UPDATE site_connectors SET certificate_issued=:t", t=db.now())

    # Not due yet, and a connector that cannot rotate is never asked.
    asks = dict(EMPTY, identity={"rotate": 1}, config=None)
    assert "rotate" not in hub.exchange(session, asks)
    assert "rotate" not in hub.exchange(dict(session, rotate=False), asks)
    assert (
        client.get(STATUS).json()["connectors"][0]["rotation"]["state"] == "automatic"
    )

    # Due after CONNECTOR_ROTATE_DAYS, or at once when an administrator asks.
    uid = client.get(STATUS).json()["connectors"][0]["id"]
    assert client.post(f"/connectors/{uid}/rotate").is_success
    assert hub.exchange(session, asks)["rotate"] is True
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "evil")]))
        .sign(key, hashes.SHA256())
        .public_bytes(serialization.Encoding.PEM)
        .decode()
    )
    granted = hub.exchange(session, dict(asks, renew=csr))["renewed"]
    cert = x509.load_pem_x509_certificate(granted["cert"].encode())
    # The hub decides the subject, usage and lifetime, never the request.
    assert cert.subject.rfc4514_string() == "CN=" + PAIR["name"]
    assert (
        ExtendedKeyUsageOID.CLIENT_AUTH
        in cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    )
    life = cert.not_valid_after_utc - cert.not_valid_before_utc
    assert life <= datetime.timedelta(days=connector_pki.client_days(), minutes=10)
    assert granted["ca"] == connector_pki.ca_pem()
    # One signature per request: a repeat right away gets nothing.
    assert "renewed" not in hub.exchange(session, dict(asks, renew=csr))
    new = (
        __import__("hashlib")
        .sha256(cert.public_bytes(serialization.Encoding.DER))
        .hexdigest()
    )

    # Step 1 done: the old certificate still works, the new one is known.
    assert connectors.known(first) and connectors.known(new)
    assert hub.exchange(session, EMPTY) is not None

    # Step 2: the first use of the new certificate makes it the only one
    # (the overlap window is off here; test_connector_keys.py covers it).
    monkeypatch.setenv("CONNECTOR_OVERLAP_HOURS", "0")
    assert connectors.promote(new)
    assert not connectors.promote(new)
    with pytest.raises(PermissionError):
        connectors.authenticate(first, "")
    with pytest.raises(PermissionError):
        hub.exchange(session, EMPTY)  # the old session ended with the old certificate
    fresh = connectors.authenticate(new, "")
    fresh["rotate"] = True
    hub.exchange(fresh, asks)
    view = client.get(STATUS).json()["connectors"][0]
    assert view["fingerprint"] == new and view["rotation"]["state"] == "automatic"
    assert view["rotation"]["next"] > db.now()
    # A retired certificate may still fetch install files, nothing else.
    assert connectors.known(first)
    assert not connectors.known("f" * 64)
    with db.engine.begin() as c:
        log = db.run(
            c, "SELECT action FROM audit WHERE action LIKE '%rotate%' ORDER BY stamp"
        ).all()
    assert [r.action for r in log] == [
        "rotate connector certificate",
        "rotate connector certificate",
    ]

    # A bad request is refused and reported; the session goes on.
    with db.engine.begin() as c:
        db.run(c, "UPDATE site_connectors SET next_issued=NULL")
    # A renewal nobody asked for is ignored: a copied key cannot rotate at will.
    assert "renewed" not in hub.exchange(fresh, dict(asks, renew=csr))
    with db.engine.begin() as c:
        db.run(c, "UPDATE site_connectors SET rotate_requested=1")
    refused = hub.exchange(fresh, dict(asks, renew="-----BEGIN NONSENSE-----"))
    assert refused["renewed"] == {"error": "The certificate request was refused."}
    assert client.get(STATUS).json()["connectors"][0]["rotation"]["state"] == "problem"


def test_hub_pushes_site_settings(client, monkeypatch):
    import connector_hub as hub
    import connectors

    pairing = prepare(client)
    session = connectors.authenticate("cert-a", pairing["code"])
    # Older connectors send no "config" key and get nothing new.
    assert "config" not in hub.exchange(session, EMPTY)
    config = hub.exchange(session, dict(EMPTY, config=None))["config"]
    assert config["networks"] == "192.0.2.0/25" and config["firewalls"] == []
    assert len(config["digest"]) == 64
    # Sent again only when it changes.
    assert "config" not in hub.exchange(session, dict(EMPTY, config=config["digest"]))
    assert client.post(
        "/firewalls",
        json={
            "site": SITE,
            "name": "Edge",
            "address": "192.0.2.1",
            "vendor": "pfsense",
        },
    ).is_success
    changed = hub.exchange(session, dict(EMPTY, config=config["digest"]))["config"]
    assert changed["firewalls"] == ["192.0.2.1/32"]


def test_hub_certificate_renews_without_restart(client, monkeypatch, tmp_path):
    import connector_hub as hub
    import connector_pki

    monkeypatch.setenv("CONNECTOR_HOST", "hub.example.net")
    folder = connector_pki.hub_folder()
    leaf = x509.load_pem_x509_certificate((folder / "cert.pem").read_bytes())
    life = leaf.not_valid_after_utc - leaf.not_valid_before_utc
    assert life <= datetime.timedelta(days=connector_pki.HUB_DAYS, minutes=10)

    # A hub certificate from before rotation (825 days) is replaced at once.
    monkeypatch.setattr(connector_pki, "HUB_DAYS", 825)
    (folder / "cert.pem").unlink()
    connector_pki.hub_folder()
    monkeypatch.setattr(connector_pki, "HUB_DAYS", 90)
    legacy = (folder / "cert.pem").read_bytes()
    context = hub.server_context(folder, True)
    assert not hub.reload_certificate(context, folder, True)  # first look
    renewed = (folder / "cert.pem").read_bytes()
    assert renewed != legacy
    # The running listener loads the new file on its next check, no restart.
    assert not hub.reload_certificate(context, folder, True)
    (folder / "cert.pem").unlink()
    connector_pki.hub_folder()
    assert hub.reload_certificate(context, folder, True)


# ------------------------------------------------------------------ tunnel channel


def test_channel_splits_large_messages_and_talks_to_old_peers(
    client, monkeypatch, tmp_path
):
    import connector_link as link
    import connector_pki

    monkeypatch.setenv("CONNECTOR_HOST", "hub.example.net")
    identity = link.HubIdentity(connector_pki.hub_folder())
    site, _ = site_folder(tmp_path, connector_pki)
    big = "x" * (3 * link.RECORD + 17)

    async def handshake(tamper_site=None):
        a, b = Pipe.pair()
        a.tamper = tamper_site
        return await asyncio.gather(
            link.tunnel_client(a, "hub.example.net", "site", folder=site),
            link.tunnel_server(b, identity),
        )

    async def scenario():
        (site_side, _), (hub_side, _, _) = await handshake()
        assert site_side.frag and hub_side.frag
        await site_side.send(big)
        assert await hub_side.recv() == big
        frames = [f for f in site_side.link.sent if isinstance(f, bytes)]
        assert len(frames) >= 4 and max(map(len, frames)) <= link.RECORD + 64
        await hub_side.send("")
        assert await site_side.recv() == ""
        # Bytes stay bytes, also when they would read as text, and in several records.
        for data in (b"7", b"", b"\xff\x00", b"7" * (2 * link.RECORD + 5)):
            await hub_side.send(data)
            assert await site_side.recv() == data
        await site_side.send(b"up")
        assert await hub_side.recv() == b"up"
        await hub_side.send("text again")
        assert await site_side.recv() == "text again"

        # A site from before record splitting sends no "frag": whole messages.
        def old(data):
            if isinstance(data, str) and '"frag"' in data:
                hello = json.loads(data)
                hello.pop("frag")
                return json.dumps(hello, separators=(",", ":"))
            return data

        (_site_old, _), (hub_old, _, _) = await handshake(old)
        # The hub signed the hello it received; the site's own copy differs, so
        # stripping fields in transit breaks the signature instead of downgrading.
        assert not hub_old.frag

    async def bounded():
        async with asyncio.timeout(30):
            with pytest.raises(link.TunnelRefused):
                await scenario()

    asyncio.run(bounded())

    async def legacy():
        # A genuine older site builds its hello without "frag" and signs that.
        original = link.json.dumps

        def without_frag(value, **options):
            if isinstance(value, dict) and value.get("frag") == 1 and "eph" in value:
                value = {k: v for k, v in value.items() if k != "frag"}
            return original(value, **options)

        monkeypatch.setattr(link.json, "dumps", without_frag)
        (site_old, _), (hub_old, _, _) = await handshake()
        monkeypatch.setattr(link.json, "dumps", original)
        assert not site_old.frag and not hub_old.frag
        await site_old.send("whole")
        assert await hub_old.recv() == "whole"

        # A site from before binary messages never gets the mark it would refuse.
        def without_bin(value, **options):
            if isinstance(value, dict) and value.get("bin") == 1 and "mode" in value:
                value = {k: v for k, v in value.items() if k != "bin"}
            return original(value, **options)

        monkeypatch.setattr(link.json, "dumps", without_bin)
        (site_old, _), (hub_old, _, _) = await handshake()
        monkeypatch.setattr(link.json, "dumps", original)
        assert hub_old.frag and not hub_old.binary
        await hub_old.send(b"abc")
        assert await site_old.recv() == "abc"

    asyncio.run(legacy())


def test_hub_refuses_server_certificate_as_site(client, monkeypatch, tmp_path):
    import connector_link as link
    import connector_pki

    monkeypatch.setenv("CONNECTOR_HOST", "hub.example.net")
    folder = connector_pki.hub_folder()
    identity = link.HubIdentity(folder)
    # The hub's own certificate is issued by the same CA but is for servers only.
    with pytest.raises(link.TunnelRefused):
        identity.client(
            x509.load_pem_x509_certificates((folder / "cert.pem").read_bytes())[0]
            .public_bytes(serialization.Encoding.PEM)
            .decode()
        )


# ------------------------------------------------------------------ site identity


def test_site_identity_store_confirm_and_revert(client, monkeypatch, tmp_path):
    import connector_link as link
    import connector_pki

    monkeypatch.setenv("CONNECTOR_HOST", "hub.example.net")
    connector_pki.hub_folder()
    install, original = site_folder(tmp_path, connector_pki)
    state = tmp_path / "state"
    state.mkdir()
    assert link.active_identity(install, state) == install

    def rotate():
        key, csr = link.rotation_request()
        pem, fingerprint, _ = connector_pki.sign(csr, "branch-1")
        assert (
            link.store_identity(install, state, key, pem, connector_pki.ca_pem())
            == fingerprint
        )
        return fingerprint

    first = rotate()
    folder = link.active_identity(install, state)
    assert folder != install and link.fingerprint_file(folder / "cert.pem") == first
    assert oct((folder / "key.pem").stat().st_mode & 0o777) == "0o600"
    # Refused before it ever worked: back to the install folder's certificate.
    assert link.revert_identity(state)
    assert link.active_identity(install, state) == install

    first = rotate()
    link.confirm_identity(state)
    assert not link.revert_identity(state)  # confirmed identities stay
    second = rotate()
    assert (
        link.fingerprint_file(link.active_identity(install, state) / "cert.pem")
        == second
    )
    assert link.revert_identity(state)
    assert (
        link.fingerprint_file(link.active_identity(install, state) / "cert.pem")
        == first
    )

    # A certificate for another key, or from another CA, is never stored.
    _key, csr = link.rotation_request()
    other, _ = link.rotation_request()
    pem, _, _ = connector_pki.sign(csr, "branch-1")
    with pytest.raises(link.TunnelRefused):
        link.store_identity(install, state, other, pem, connector_pki.ca_pem())

    # Pairing again (a new install certificate) wins over rotated keys.
    replacement, _ = site_folder(tmp_path, connector_pki, name="again")
    for name in ("cert.pem", "key.pem"):
        (install / name).write_bytes((replacement / name).read_bytes())
    assert link.active_identity(install, state) == install
    link.forget_identity(state)
    assert not (state / "identity").exists()
    assert original


# ------------------------------------------------------------------ end to end


def test_connector_rotates_through_tunnel(
    client, monkeypatch, tmp_path, fresh_connector
):
    import uvicorn

    import api
    import connector_enroll
    import connector_link as link
    import connector_pki
    import connector_runtime
    import connectors

    connector = fresh_connector
    edge_ca = edge_certificate(tmp_path)
    monkeypatch.setenv("CONNECTOR_TUNNEL", "1")
    monkeypatch.setenv("CONNECTOR_HOST", HOST)
    monkeypatch.setenv("CONNECTOR_TRANSPORT", "tunnel")
    monkeypatch.setenv("CONNECTOR_PUBLIC_CA", str(edge_ca))
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    monkeypatch.setenv("CONNECTOR_OVERLAP_HOURS", "0")
    monkeypatch.setenv("CONNECTOR_KEY_STORE", "file")
    api.prepare_tunnel()
    pairing = prepare(client)
    pin = connector_pki.pin()
    site = tmp_path / "site"
    state = tmp_path / "state"
    runtime = connector_runtime.Runtime(state, kind="native")
    states = []

    sock = socket.socket()
    sock.bind((HOST, 0))
    port = sock.getsockname()[1]
    server = uvicorn.Server(
        uvicorn.Config(
            api.app,
            ws="wsproto",
            lifespan="off",
            log_level="warning",
            ssl_certfile=str(tmp_path / "edge.pem"),
            ssl_keyfile=str(tmp_path / "edge.key"),
        )
    )

    async def until(check, seconds=25):
        async with asyncio.timeout(seconds):
            while not check():
                await asyncio.sleep(0.05)

    def row():
        return client.get(STATUS).json()["connectors"][0]

    async def exercise():
        task = asyncio.create_task(server.serve(sockets=[sock]))
        try:
            while not server.started:
                await asyncio.sleep(0.02)
            await asyncio.to_thread(
                connector_enroll.enroll, HOST, f"{pairing['code']}.{pin}", site, port
            )
            original = link.fingerprint_file(site / "cert.pem")
            agent = asyncio.create_task(
                connector.run(
                    HOST, site, port=port, notify=states.append, runtime=runtime
                )
            )
            try:
                await until(lambda: "connected" in states)
                # Settings arrive from the hub and are kept for restarts.
                await until(lambda: connector.CONFIG["digest"] is not None)
                saved = json.loads((state / connector.CONFIG_FILE).read_text())
                assert saved["networks"] == "192.0.2.0/25"
                await until(lambda: row()["rotation"]["state"] == "automatic")
                assert row()["fingerprint"] == original

                # An administrator rotates now: new key at the site, new certificate.
                assert client.post(f"/connectors/{row()['id']}/rotate").is_success
                await until(
                    lambda: (
                        row()["fingerprint"] != original
                        and row()["state"] == "connected"
                    )
                )
                rotated = link.active_identity(site, state)
                assert rotated != site
                assert row()["fingerprint"] == link.fingerprint_file(
                    rotated / "cert.pem"
                )
                # The hub lists it a moment before the site hears back.
                await until(lambda: link._pointer(state)["confirmed"])
                # The install folder's certificate no longer opens a session.
                with pytest.raises(PermissionError):
                    connectors.authenticate(original, "")
                # Signed install-file downloads work with the rotated key.
                out = tmp_path / "out"
                out.mkdir()
                monkeypatch.setenv("CONNECTOR_STATE", str(state))
                await asyncio.to_thread(
                    connector_enroll.fetch, HOST, site, out, ["install.sh"], port
                )
                assert (out / "install.sh").read_bytes()
            finally:
                agent.cancel()
                await asyncio.gather(agent, return_exceptions=True)
        finally:
            server.should_exit = True
            await task

    asyncio.run(exercise())
    assert "certificate" not in states and "rejected" not in states


# ------------------------------------------------------------------ launcher API 2


def test_launcher_api2_takes_site_modules_but_not_shadows(tmp_path):
    import base64

    import connector_release
    import connector_runtime

    runtime = connector_runtime.Runtime(tmp_path / "state")
    offer = connector_release.current(2)
    assert offer["manifest"]["runtime_api"] == 2
    assert "site_receiver.py" in offer["files"]
    key, raw = connector_release.signing_key()
    signature = base64.b64decode(offer["signature"])
    assert runtime.check(offer["manifest"], signature, raw)
    # API 1 releases (from a hub not yet updated) still verify on API 2.
    old = connector_release.current(1)
    assert old["manifest"]["runtime_api"] == 1
    assert runtime.check(old["manifest"], base64.b64decode(old["signature"]), raw)

    def signed(files):
        manifest = dict(
            offer["manifest"], files=files, version=connector_runtime.digest(files)
        )
        return manifest, key.sign(connector_runtime.canonical(manifest))

    for bad in ("json.py", "connector_runtime.py", "websockets.py", "events.py"):
        files = dict(offer["manifest"]["files"], **{bad: "0" * 64})
        with pytest.raises(connector_runtime.Rejected, match="malformed"):
            runtime.check(*signed(files), raw)
    missing = dict(offer["manifest"]["files"])
    missing.pop("drivers.py")
    with pytest.raises(connector_runtime.Rejected, match="malformed"):
        runtime.check(*signed(missing), raw)
    newer = dict(offer["manifest"], runtime_api=3)
    with pytest.raises(connector_runtime.Rejected, match="newer connector"):
        runtime.check(newer, key.sign(connector_runtime.canonical(newer)), raw)


def test_release_is_named_after_the_stratum_version(monkeypatch):
    import connector_release

    monkeypatch.delenv("STRATUM_VERSION", raising=False)
    assert connector_release.label().count(".") == 3  # 2026.12.19.N from releases.js
    monkeypatch.setenv("STRATUM_VERSION", "2027.1.2.3")
    assert connector_release.label() == "2027.1.2.3"
    assert connector_release.current(1)["manifest"]["label"] == "2027.1.2.3"
    monkeypatch.setenv("STRATUM_VERSION", "bad value; rm")
    assert connector_release.label() != "bad value; rm"


# ------------------------------------------------------------------ Cloudflare


def test_cloudflare_refusals_are_explained():
    from websockets.datastructures import Headers
    from websockets.exceptions import InvalidStatus
    from websockets.http11 import Response

    import connector

    def refused(status, **headers):
        return InvalidStatus(Response(status, "x", Headers(headers), b""))

    assert connector.refusal(refused(403, **{"cf-mitigated": "challenge"}))[0] == (
        "cloudflare-blocked"
    )
    assert (
        connector.refusal(refused(403, server="cloudflare"))[0] == "cloudflare-blocked"
    )
    assert connector.refusal(refused(530, **{"cf-ray": "1"}))[0] == "cloudflare-origin"
    assert connector.refusal(refused(404))[0] == "no-connector-path"
    assert connector.refusal(refused(401))[0] == "refused"
    assert connector.refusal(refused(418))[0] == "unexpected"


def test_proxy_setting_is_checked(monkeypatch):
    import connector

    monkeypatch.delenv("CONNECTOR_PROXY", raising=False)
    assert connector.proxy_address() is None
    monkeypatch.setenv("CONNECTOR_PROXY", "http://proxy.example.net:3128")
    assert connector.proxy_address() == "http://proxy.example.net:3128"
    monkeypatch.setenv("CONNECTOR_PROXY", "socks5://x; rm -rf /")
    with pytest.raises(ValueError):
        connector.proxy_address()


def test_pushed_settings_are_checked(fresh_connector, monkeypatch, tmp_path):
    connector = fresh_connector
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    connector.STATE["path"] = tmp_path
    good = {
        "digest": "a" * 64,
        "networks": "192.0.2.0/25",
        "firewalls": ["192.0.2.1/32"],
    }
    assert connector.apply_config(good)
    assert connector.drivers.permitted("192.0.2.5")
    assert not connector.drivers.permitted("192.0.2.200")
    assert connector.CONFIG["firewalls"] == {"192.0.2.1"}
    for bad in (
        dict(good, networks="0.0.0.0/0"),
        dict(good, networks="10.0.0.0/4"),
        dict(good, digest="nope"),
        dict(good, firewalls=["192.0.2.0/24"]),
        "not a dict",
    ):
        assert not connector.apply_config(bad)
    assert connector.drivers.permitted("192.0.2.5")
    # A restart without the hub keeps the last settings.
    connector.CONFIG.update(digest=None, firewalls=set())
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    connector.load_config()
    assert connector.CONFIG["digest"] == "a" * 64
    assert not connector.drivers.permitted("192.0.2.200")


def test_firewall_sources_get_a_larger_allowance(fresh_connector, monkeypatch):
    connector = fresh_connector
    if connector.site_receiver is None:
        pytest.skip("site receiver not installed")
    intake = connector.site_receiver.Intake(accept=lambda source: True)
    connector.CONFIG["firewalls"] = {"192.0.2.1"}
    connector.tune_intake(intake)
    for _ in range(connector.site_receiver.BURST + 500):
        intake.syslog(b"<134>filterlog: x", "192.0.2.1", "udp")
        intake.syslog(b"<134>switch: x", "192.0.2.9", "udp")
    sources = [r["source"] for r in intake.buffer]
    assert sources.count("192.0.2.1") == connector.site_receiver.BURST + 500
    # The switch keeps the normal allowance (plus what refills during the loop).
    assert (
        connector.site_receiver.BURST
        <= sources.count("192.0.2.9")
        < (connector.site_receiver.BURST + 200)
    )
    assert connector.batch_size() == connector.FIREWALL_BATCH
