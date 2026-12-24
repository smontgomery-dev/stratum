"""Remote sites through a TLS-terminating proxy (Cloudflare Tunnel).

The API serves the connector channel and install files itself. Here uvicorn plays
the tunnel's public edge with a certificate from an unrelated CA, so the site can
only trust the hub through the channel's own signatures.
"""

import asyncio
import datetime
import json
import socket
import ssl
import urllib.error
import urllib.request

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from test_connectors import PAIR, prepare

HOST = "127.0.0.1"


def edge_certificate(folder):
    """A public-edge style certificate for 127.0.0.1 from its own CA."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "edge CA")])
    start = datetime.datetime.now(datetime.UTC) - datetime.timedelta(minutes=5)
    ca = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(start + datetime.timedelta(days=2))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False
        )
        .sign(key, hashes.SHA256())
    )
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    import ipaddress

    leaf = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, HOST)]))
        .issuer_name(name)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(start + datetime.timedelta(days=2))
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(HOST))]),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    pem = serialization.Encoding.PEM
    (folder / "edge-ca.pem").write_bytes(ca.public_bytes(pem))
    (folder / "edge.pem").write_bytes(leaf.public_bytes(pem))
    (folder / "edge.key").write_bytes(
        leaf_key.private_bytes(
            pem,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return folder / "edge-ca.pem"


class Pipe:
    """An in-memory WebSocket pair for channel tests."""

    def __init__(self):
        self.inbox: asyncio.Queue = asyncio.Queue()
        self.peer: Pipe | None = None
        self.sent: list = []
        self.tamper = None

    @classmethod
    def pair(cls):
        a, b = cls(), cls()
        a.peer, b.peer = b, a
        return a, b

    async def send(self, data):
        self.sent.append(data)
        if self.tamper:
            data = self.tamper(data)
        await self.peer.inbox.put(data)

    async def recv(self):
        return await self.inbox.get()

    async def close(self, code=1000, reason=""):
        pass


def site_folder(tmp_path, connector_pki, name="site"):
    """A site certificate issued by the hub CA, as enrollment would leave it."""
    key = ec.generate_private_key(ec.SECP256R1())
    request = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "x")]))
        .sign(key, hashes.SHA256())
    )
    pem, fingerprint, _ = connector_pki.sign(
        request.public_bytes(serialization.Encoding.PEM).decode(), name
    )
    folder = tmp_path / name
    folder.mkdir()
    (folder / "cert.pem").write_text(pem)
    (folder / "key.pem").write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    (folder / "ca.pem").write_text(connector_pki.ca_pem())
    return folder, fingerprint


def test_channel_authenticates_and_protects_frames(client, monkeypatch, tmp_path):
    import connector_link as link
    import connector_pki

    monkeypatch.setenv("CONNECTOR_HOST", "hub.example.net")
    identity = link.HubIdentity(connector_pki.hub_folder())
    site, _ = site_folder(tmp_path, connector_pki)

    async def handshake(tamper_site=None, tamper_hub=None, host="hub.example.net"):
        a, b = Pipe.pair()
        a.tamper, b.tamper = tamper_site, tamper_hub
        return await asyncio.gather(
            link.tunnel_client(a, host, "site", folder=site),
            link.tunnel_server(b, identity),
            return_exceptions=True,
        )

    async def scenario():
        (client_side, _), (server_side, mode, cert) = await handshake()
        assert mode == "site" and cert is not None
        await client_side.send("hello hub")
        assert await server_side.recv() == "hello hub"
        await server_side.send("hello site")
        assert await client_side.recv() == "hello site"
        # Frames are ciphertext: the proxy never sees the text or the site certificate.
        sealed = [
            f
            for f in client_side.link.sent + server_side.link.sent
            if isinstance(f, bytes)
        ]
        assert sealed and not any(b"hello" in f for f in sealed)
        assert not any(
            "BEGIN CERTIFICATE" in (f if isinstance(f, str) else f.decode("latin-1"))
            for f in client_side.link.sent
        )

        # A changed frame is refused.
        client_side.link.tamper = lambda d: d[:-1] + bytes([d[-1] ^ 1])
        await client_side.send("changed")
        with pytest.raises(link.TunnelRefused):
            await server_side.recv()

        # A replayed frame is refused (the counter moved on).
        (c2, _), (s2, _, _) = await handshake()
        await c2.send("once")
        frame = c2.link.sent[-1]
        assert await s2.recv() == "once"
        await s2.link.inbox.put(frame)
        with pytest.raises(link.TunnelRefused):
            await s2.recv()

        # A proxy that swaps the site's ephemeral key breaks the hub signature.
        def swap(data):
            if isinstance(data, str) and '"eph"' in data and '"mode"' in data:
                hello = json.loads(data)
                hello["eph"] = link._b64(bytes(32))
                return json.dumps(hello)
            return data

        results = await handshake(tamper_site=swap)
        assert isinstance(results[0], link.TunnelRefused | TimeoutError)

        # The hub certificate must name the address the site dialled.
        results = await handshake(host="other.example.net")
        assert isinstance(results[0], link.TunnelRefused)

    async def bounded():
        async with asyncio.timeout(30):
            await scenario()

    asyncio.run(bounded())


def test_channel_rejects_foreign_site_certificate(client, monkeypatch, tmp_path):
    import connector_link as link
    import connector_pki

    monkeypatch.setenv("CONNECTOR_HOST", "hub.example.net")
    identity = link.HubIdentity(connector_pki.hub_folder())
    site, _ = site_folder(tmp_path, connector_pki)
    # Same file layout, but a self-made certificate for the site's key.
    key = serialization.load_pem_private_key((site / "key.pem").read_bytes(), None)
    start = datetime.datetime.now(datetime.UTC)
    rogue = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "rogue")]))
        .issuer_name(identity.ca.subject)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(start)
        .not_valid_after(start + datetime.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    (site / "cert.pem").write_bytes(rogue.public_bytes(serialization.Encoding.PEM))

    async def scenario():
        a, b = Pipe.pair()
        return await asyncio.gather(
            link.tunnel_client(a, "hub.example.net", "site", folder=site),
            link.tunnel_server(b, identity),
            return_exceptions=True,
        )

    results = asyncio.run(scenario())
    assert isinstance(results[1], link.TunnelRefused)


async def large_downloads(monkeypatch, tmp_path, site, port):
    """Switch software and installer packages are binary: they cross the signed
    channel as they are, whether or not a part happens to be readable text."""
    import hashlib
    import os

    import connector
    import connector_hub
    import outer_update

    context = connector.context_for(site)
    monkeypatch.setitem(connector.STATE, "path", None)
    for name, data in {
        "noise": os.urandom(2 * 1024 * 1024 + 11),
        "text": b"7" * (1024 * 1024 + 5),  # valid UTF-8 and valid JSON
        "mixed": b"\0" * 1024 * 1024 + os.urandom(700_000),
    }.items():
        source = tmp_path / f"{name}.image"
        source.write_bytes(data)
        sha = hashlib.sha256(data).hexdigest()
        image = {"size": len(data), "sha256": sha}
        monkeypatch.setattr(
            connector_hub.software_updates,
            "stream_check",
            lambda *_, image=image: image,
        )
        monkeypatch.setattr(
            connector_hub.software_updates, "path_of", lambda _, source=source: source
        )
        job = {"id": "lease", "filename": "cat9k.bin", **image}
        # A download that was cut off goes on where it stopped.
        partial = site / "software" / sha / "cat9k.bin.part"
        partial.parent.mkdir(parents=True)
        partial.write_bytes(data[:1000])
        steps = []
        got = await connector.download_image(
            HOST,
            port,
            context,
            site,
            job,
            lambda *step, steps=steps: steps.append(step),
        )
        assert got is not None and got.read_bytes() == data, name
        assert steps[-1] == ("download", len(data), len(data))

        monkeypatch.setattr(
            connector_hub.outer_release,
            "file",
            lambda _, source=source, data=data: (source, len(data)),
        )
        courier = outer_update.Courier(tmp_path / f"state-{name}", "docker")
        (tmp_path / f"state-{name}").mkdir()
        offer = {"manifest": {"files": {"outer.tar.gz": image}}}
        assert courier.apply(offer, "outer.tar.gz")
        await connector.outer_fetch(HOST, port, context, site, courier)
        assert courier.ready, courier.trouble
        assert (courier.folder / sha).read_bytes() == data

    # A site that leaves in the middle of a download is no fault of the hub.
    told = []
    monkeypatch.setattr(connector_hub.events, "emit", lambda *a, **k: told.append(a[0]))
    ended = asyncio.Event()
    stream = connector_hub.software_stream

    async def watched(*args):
        try:
            await stream(*args)
        finally:
            ended.set()

    monkeypatch.setattr(connector_hub, "software_stream", watched)
    source.write_bytes(bytes(24 * 1024 * 1024))
    image = {"size": source.stat().st_size, "sha256": sha}
    async with connector.outbound(HOST, port, context, site) as ws:
        await ws.send("software:lease:0")
        assert json.loads(await ws.recv())["offset"] == 0
        ws.link.transport.abort()
    await ended.wait()
    await asyncio.sleep(0.2)
    assert "connector.exchange.failed" not in told


def test_sites_pair_and_connect_through_tunnel(client, monkeypatch, tmp_path):
    import uvicorn

    import api
    import connector
    import connector_enroll
    import connector_pki
    import connectors
    import site_install

    edge_ca = edge_certificate(tmp_path)
    monkeypatch.setenv("CONNECTOR_TUNNEL", "1")
    monkeypatch.setenv("CONNECTOR_HOST", HOST)
    monkeypatch.setenv("CONNECTOR_TRANSPORT", "tunnel")
    monkeypatch.setenv("CONNECTOR_PUBLIC_CA", str(edge_ca))
    api.prepare_tunnel()
    pairing = prepare(client)
    install = pairing["install"]
    # No certificate pinning or -k through a tunnel: public TLS plus the script hash.
    assert install["transport"] == "tunnel"
    assert "--pinnedpubkey" not in install["linux"] and " -k" not in install["linux"]
    assert "fsSk" not in install["windows"]
    assert b"TRANSPORT=tunnel" in site_install.script("install.sh")
    assert b"'tunnel'" in site_install.script("install.ps1")
    pin = connector_pki.pin()
    site = tmp_path / "site"
    states = []

    sock = socket.socket()
    sock.bind((HOST, 0))
    port = sock.getsockname()[1]
    config = uvicorn.Config(
        api.app,
        ws="wsproto",
        lifespan="off",
        log_level="warning",
        ssl_certfile=str(tmp_path / "edge.pem"),
        ssl_keyfile=str(tmp_path / "edge.key"),
    )
    server = uvicorn.Server(config)

    def get(name, headers=None):
        context = ssl.create_default_context(cafile=edge_ca)
        request = urllib.request.Request(f"https://{HOST}:{port}/stratum/site/{name}")
        for key, value in (headers or {}).items():
            request.add_header(key, value)
        opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=context),
            urllib.request.ProxyHandler({}),
        )
        try:
            with opener.open(request, timeout=10) as response:
                return response.status, response.read()
        except urllib.error.HTTPError as error:
            return error.code, b""

    async def exercise():
        task = asyncio.create_task(server.serve(sockets=[sock]))
        try:
            while not server.started:
                await asyncio.sleep(0.02)

            # One hostname, one port: the browser console and the connector API.
            def console():
                context = ssl.create_default_context(cafile=edge_ca)
                opener = urllib.request.build_opener(
                    urllib.request.HTTPSHandler(context=context),
                    urllib.request.ProxyHandler({}),
                )
                with opener.open(f"https://{HOST}:{port}/", timeout=10) as page:
                    return page.status, page.read(), page.headers

            status, html, headers = await asyncio.to_thread(console)
            assert status == 200 and b'id="login"' in html
            assert "frame-ancestors 'none'" in headers["content-security-policy"]
            # install.sh asks for the setup code itself. The rest needs a code.
            status, body = await asyncio.to_thread(get, "install.sh")
            assert status == 200 and pairing["code"].encode() not in body
            assert (await asyncio.to_thread(get, "bundle.tar.gz"))[0] == 403
            assert (await asyncio.to_thread(get, "install.ps1"))[0] == 403
            assert (await asyncio.to_thread(get, "nothing"))[0] == 404
            ok, body = await asyncio.to_thread(
                get, "bundle.tar.gz", {"X-Stratum-Pair": pairing["code"]}
            )
            assert ok == 200 and body[:2] == b"\x1f\x8b"
            # A wrong CA pin stops before the code is sent.
            with pytest.raises(connector_enroll.Failed, match="does not match"):
                await asyncio.to_thread(
                    connector_enroll.enroll,
                    HOST,
                    f"{pairing['code']}.{'0' * 64}",
                    site,
                    port,
                )
            assert connectors.waiting(pairing["code"])
            outcome = await asyncio.to_thread(
                connector_enroll.enroll, HOST, f"{pairing['code']}.{pin}", site, port
            )
            assert outcome == f"paired as {PAIR['name']}"
            assert not connectors.waiting(pairing["code"])
            # Paired sites fetch updates with signed requests; unsigned ones fail.
            out = tmp_path / "out"
            out.mkdir()
            await asyncio.to_thread(
                connector_enroll.fetch, HOST, site, out, ["install.sh"], port
            )
            assert b"TRANSPORT=tunnel" in (out / "install.sh").read_bytes()
            # The hub signed that file for that request. A proxy that changes the
            # script, replays it for another request or strips the proof is refused.
            import connector_hub
            import connector_link

            script = (out / "install.sh").read_bytes()
            path = "/stratum/site/install.sh"
            asked = connector_link.fetch_headers(site, path)
            stamp = asked["X-Stratum-Time"]
            proof = connector_hub.tunnel_proof(
                path, {k.lower(): v for k, v in asked.items()}, script
            )
            connector_link.check_file(site, HOST, path, stamp, script, proof)
            for wrong in (
                (HOST, path, stamp, script + b"\nrm -rf /\n", proof),
                (HOST, path, str(int(stamp) + 1), script, proof),
                (HOST, "/stratum/site/install.ps1", stamp, script, proof),
                ("other.example.net", path, stamp, script, proof),
                (HOST, path, stamp, script, {}),
                (HOST, path, stamp, script, {**proof, "X-Stratum-Proof": "AAAA"}),
            ):
                with pytest.raises(connector_link.TunnelRefused):
                    connector_link.check_file(site, *wrong)
            assert connector_hub.tunnel_proof(path, {}, script) == {}
            forged = {
                "X-Stratum-Cert": "AAAA",
                "X-Stratum-Time": "1",
                "X-Stratum-Signature": "AAAA",
            }
            assert (await asyncio.to_thread(get, "install.sh", forged))[0] == 403
            agent = asyncio.create_task(
                connector.run(HOST, site, port=port, notify=states.append)
            )
            try:
                async with asyncio.timeout(20):
                    while "connected" not in states:
                        await asyncio.sleep(0.05)
            finally:
                agent.cancel()
                await asyncio.gather(agent, return_exceptions=True)
            async with asyncio.timeout(30):
                await large_downloads(monkeypatch, tmp_path, site, port)
        finally:
            server.should_exit = True
            await task

    asyncio.run(exercise())
    listed = client.get("/connectors?site=" + PAIR["site"]).json()["connectors"]
    assert listed[0]["certificate_expires"]


def test_windows_app_pairs_and_connects_through_tunnel(client, monkeypatch, tmp_path):
    """The Windows guided setup with the setup code a tunnel hub shows."""
    import uvicorn

    import api
    import connector
    from test_site_install import windows_modules

    site_pairing, site_setup = windows_modules(monkeypatch)
    edge_ca = edge_certificate(tmp_path)
    monkeypatch.setenv("CONNECTOR_TUNNEL", "1")
    monkeypatch.setenv("CONNECTOR_HOST", HOST)
    monkeypatch.delenv("CONNECTOR_TRANSPORT", raising=False)
    monkeypatch.setenv("CONNECTOR_PUBLIC_CA", str(edge_ca))
    api.prepare_tunnel()
    install = prepare(client)["install"]
    # One code for the app, marked as a tunnel hub by https://.
    assert install["app"].startswith(f"https://{HOST} ")
    assert install["apps"] == [{"host": HOST, "code": install["app"]}]
    parsed = site_pairing.read_code(install["app"])
    assert (parsed.host, parsed.transport) == (HOST, "tunnel")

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
    saved, transports = [], []

    class Loopback(site_pairing.InstallCode):
        def pair(self, host, secret, folder, transport="tls"):
            return super().pair(host, secret, folder, port, transport)

    def probe(host, stage):
        # The guided setup sets the transport for the test connection too.
        transports.append(connector.tunnel_mode())

        async def once():
            async with connector.outbound(
                host, port, connector.context_for(stage), stage
            ) as ws:
                await ws.send("probe")
                assert await ws.recv() == "ready"

        asyncio.run(once())

    def apply(host, networks, stage, code, routing, transport):
        saved.append((host, networks, transport))
        # What the Windows service does with the saved profile.
        monkeypatch.setenv("CONNECTOR_TRANSPORT", transport)
        site = tmp_path / "service"
        site.mkdir()
        for path in stage.iterdir():
            (site / path.name).write_bytes(path.read_bytes())
        saved.append(site)

    async def exercise():
        task = asyncio.create_task(server.serve(sockets=[sock]))
        try:
            while not server.started:
                await asyncio.sleep(0.02)
            setup = site_setup.Setup(
                Loopback(),
                apply=apply,
                probe=probe,
                status=lambda: "connected",
                home=tmp_path,
            )
            outcome = await asyncio.to_thread(
                lambda: setup.run(
                    parsed.host, parsed.secret, False, transport=parsed.transport
                )
            )
            assert outcome == "connected"
            assert transports == [True]
            assert saved[0] == (HOST, "192.0.2.0/25", "tunnel")
            states = []
            agent = asyncio.create_task(
                connector.run(HOST, saved[1], port=port, notify=states.append)
            )
            try:
                async with asyncio.timeout(20):
                    while "connected" not in states:
                        await asyncio.sleep(0.05)
            finally:
                agent.cancel()
                await asyncio.gather(agent, return_exceptions=True)
        finally:
            server.should_exit = True
            await task

    asyncio.run(exercise())
