"""Connector key protection (2026-12-22): keys in a TPM or Windows key storage,
the signed channel on the direct hub port, moving a paired site's key out of its
file without pairing again, the overlap window after a rotation, and revocation.

Everything runs on loopback. The protocol tests use a stand-in for the TPM that
keeps keys in this process; the tests marked swtpm drive tpm2-tools against a
software TPM and are skipped where it is not installed. Windows key storage
cannot run here: connector_keys.CngKey was checked on a Windows 11 PC with a
TPM (create, sign, reload, export refused, delete) on 2026-12-22.
"""

import asyncio
import shutil
import socket
import ssl
import subprocess
import time
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

import connector_keys as keys
from conftest import site_exchange
from test_connector_rotation import fresh_connector  # noqa: F401 - fixture
from test_connectors import EMPTY, PAIR, STATUS, prepare
from test_tunnel import HOST, edge_certificate, site_folder

# ------------------------------------------------------------------ stand-in TPM


class Vault:
    """Keys that exist only here, addressed by the blob a reference carries."""

    def __init__(self):
        self.keys = {}
        self.signatures = 0

    def create(self):
        key = ec.generate_private_key(ec.SECP256R1())
        numbers = key.public_key().public_numbers()
        body = (
            b"\x00\x23\x00\x0b\x00\x04\x00\x72\x00\x00\x00\x10\x00\x18\x00\x0b"
            + b"\x00\x03\x00\x10"
            + b"\x00\x20"
            + numbers.x.to_bytes(32, "big")
            + b"\x00\x20"
            + numbers.y.to_bytes(32, "big")
        )
        public = len(body).to_bytes(2, "big") + body
        self.keys[public] = key
        return keys.TpmKey(public, b"wrapped", keys._tpm_public(public))

    def sign(self, key, data):
        self.signatures += 1
        try:
            return self.keys[key.public].sign(data, ec.ECDSA(hashes.SHA256()))
        except KeyError:
            raise keys.Unavailable("The TPM refused the request") from None


@pytest.fixture
def vault(monkeypatch):
    """A host with a TPM: connector_keys chooses it, and the keys stay in the vault."""
    found = Vault()
    monkeypatch.setenv("CONNECTOR_KEY_STORE", "")
    monkeypatch.setattr(keys, "tpm_present", lambda: True)
    monkeypatch.setattr(keys.TpmKey, "create", classmethod(lambda cls: found.create()))
    monkeypatch.setattr(keys.TpmKey, "sign", lambda self, data: found.sign(self, data))
    return found


# ------------------------------------------------------------------ the module


def test_file_key_and_reference_round_trip(vault):
    file_key = keys.FileKey(ec.generate_private_key(ec.SECP256R1()))
    assert b"PRIVATE KEY" in file_key.pem() and not file_key.protected
    assert keys.load_pem(file_key.pem()).store == "file"

    assert keys.best() == "tpm"
    key = keys.generate()
    assert key.store == "tpm" and key.protected
    pem = key.pem()
    # The file names the key. It holds no private key in any form TLS could load.
    assert pem.startswith(b"-----BEGIN STRATUM KEY REFERENCE-----")
    assert b"PRIVATE KEY" not in pem
    again = keys.load_pem(pem)
    keys.check(again)
    request = x509.load_pem_x509_csr(keys.request(again).encode())
    assert request.is_signature_valid
    assert request.public_key().public_numbers() == key.public_key().public_numbers()
    # A request made for a file key is the same kind of request.
    assert x509.load_pem_x509_csr(keys.request(file_key).encode()).is_signature_valid


def test_bad_references_are_refused(vault):
    key = keys.generate()
    pem = key.pem().decode()
    for broken in (
        pem.replace("eyJ", "eyK", 1),
        "-----BEGIN STRATUM KEY REFERENCE-----\nbm90IGpzb24=\n-----END STRATUM KEY REFERENCE-----\n",
        keys._reference({"v": 2, "store": "tpm"}).decode(),
        keys._reference({"v": 1, "store": "elsewhere"}).decode(),
        keys._reference(
            {"v": 1, "store": "cng", "name": "SomeoneElse", "spki": ""}
        ).decode(),
        keys._reference(
            {"v": 1, "store": "tpm", "public": "AAAA", "private": "AAAA"}
        ).decode(),
    ):
        with pytest.raises((ValueError, TypeError)):
            keys.load_pem(broken.encode())
    assert keys.store_of("/nonexistent/key.pem") is None


def test_store_choice(monkeypatch, vault):
    assert keys.best() == "tpm"
    monkeypatch.setenv("CONNECTOR_KEY_STORE", "file")
    keys._best.clear()
    assert keys.best() == "file" and keys.generate().store == "file"
    # A TPM that stops answering: the next key is a file key, and the host says so.
    monkeypatch.setenv("CONNECTOR_KEY_STORE", "")
    keys._best.clear()

    def broken(cls):
        raise keys.Unavailable("The TPM refused the request")

    monkeypatch.setattr(keys.TpmKey, "create", classmethod(broken))
    assert keys.generate().store == "file"
    assert keys.best() == "file"


def test_a_key_with_a_wrong_signature_is_never_used(monkeypatch, vault):
    other = ec.generate_private_key(ec.SECP256R1())
    monkeypatch.setattr(
        keys.TpmKey,
        "sign",
        lambda self, data: other.sign(data, ec.ECDSA(hashes.SHA256())),
    )
    assert keys.best() == "file"
    assert keys.generate().store == "file"


# ------------------------------------------------------------------ real TPM

SWTPM = shutil.which("swtpm") and all(shutil.which(tool) for tool in keys.TPM_TOOLS)


def software_tpm(folder):
    """Start a software TPM with its own seed. Returns (process, TCTI setting).

    Unix sockets in the test's own folder: nothing else can end up on them."""
    folder.mkdir()
    state = folder / "state"
    state.mkdir()
    path = folder / "tpm.sock"
    process = subprocess.Popen(
        [
            "swtpm",
            "socket",
            "--tpm2",
            "--tpmstate",
            f"dir={state}",
            "--server",
            f"type=unixio,path={path}",
            "--ctrl",
            f"type=unixio,path={path}.ctrl",
            "--flags",
            "not-need-init,startup-clear",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    for _ in range(200):
        if path.exists() and Path(f"{path}.ctrl").exists():
            break
        time.sleep(0.05)
    assert process.poll() is None, "the software TPM did not start"
    return process, f"swtpm:path={path}"


@pytest.fixture
def swtpm(monkeypatch, tmp_path):
    if not SWTPM:
        pytest.skip("swtpm and tpm2-tools are not installed")
    process, tcti = software_tpm(tmp_path / "tpm")
    monkeypatch.setenv("TPM2TOOLS_TCTI", tcti)
    monkeypatch.setenv("CONNECTOR_KEY_STORE", "")
    monkeypatch.setenv("CONNECTOR_STATE", str(tmp_path))
    yield tmp_path / "tpm"
    process.terminate()
    process.wait(5)


def test_tpm_key_signs_and_cannot_leave_the_tpm(swtpm, tmp_path):
    assert keys.best() == "tpm"
    key = keys.generate()
    assert key.store == "tpm"
    again = keys.load_pem(key.pem())
    for _ in range(3):  # each signature loads the key again and releases it
        keys.check(again)
    assert x509.load_pem_x509_csr(keys.request(again).encode()).is_signature_valid
    # The TPM made it with the attributes that forbid duplication, and the only
    # private part outside the TPM is wrapped by a parent that never leaves it.
    (tmp_path / "k.pub").write_bytes(key.public)
    shown = subprocess.run(
        ["tpm2_print", "-t", "TPM2B_PUBLIC", str(tmp_path / "k.pub")],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    assert "fixedtpm" in shown and "fixedparent" in shown
    assert "sensitivedataorigin" in shown


def test_copied_tpm_reference_is_useless_elsewhere(swtpm, tmp_path, monkeypatch):
    key = keys.generate()
    pem = key.pem()
    keys.check(keys.load_pem(pem))
    # A second TPM with its own seed stands for the machine a thief copied the file to.
    process, tcti = software_tpm(tmp_path / "other")
    try:
        monkeypatch.setenv("TPM2TOOLS_TCTI", tcti)
        # That TPM works, and it cannot load the copied key.
        assert keys.generate().store == "tpm"
        with pytest.raises(keys.Unavailable):
            keys.load_pem(pem).sign(b"anything")
    finally:
        process.terminate()
        process.wait(5)


# ------------------------------------------------------------------ site identity


def test_rotation_moves_a_file_key_into_the_tpm(client, monkeypatch, tmp_path, vault):
    import connector_link as link
    import connector_pki

    monkeypatch.setenv("CONNECTOR_HOST", "hub.example.net")
    connector_pki.hub_folder()
    install, _ = site_folder(tmp_path, connector_pki)
    state = tmp_path / "state"
    state.mkdir()
    assert link.key_store(install) == "file" and not link.protected(install)

    key, csr = link.rotation_request()
    assert key.store == "tpm"
    pem, fingerprint, _ = connector_pki.sign(csr, "branch-1")
    link.store_identity(install, state, key, pem, connector_pki.ca_pem())
    folder = link.active_identity(install, state)
    assert link.fingerprint_file(folder / "cert.pem") == fingerprint
    assert link.protected(folder) and link.key_store(folder) == "tpm"
    assert b"PRIVATE KEY" not in (folder / "key.pem").read_bytes()
    assert link.channel_mode(folder) and not link.channel_mode(install)
    # A protected key cannot be a TLS client certificate.
    with pytest.raises(ssl.SSLError):
        link.tls(folder, server=False)
    link.hub_context(folder)

    # The TPM stops signing with the new key before the hub ever saw it: the
    # site goes back to the identity it had, which is still the valid one.
    held = dict(vault.keys)
    vault.keys.clear()
    assert link.drop_unusable(state)
    assert link.active_identity(install, state) == install
    assert not folder.exists()

    # Once the hub confirmed an identity it is kept through a TPM that does not
    # answer: the link fails and is tried again, and the pairing certificate,
    # retired long ago, is never presented in its place.
    vault.keys.update(held)
    key, csr = link.rotation_request()
    pem, _, _ = connector_pki.sign(csr, "branch-1")
    link.store_identity(install, state, key, pem, connector_pki.ca_pem())
    assert not link.drop_unusable(state)
    link.confirm_identity(state)
    confirmed = link.active_identity(install, state)
    vault.keys.clear()
    assert not link.drop_unusable(state)
    assert link.active_identity(install, state) == confirmed
    with pytest.raises(OSError):
        keys.load(confirmed / "key.pem").sign(b"x")


# ------------------------------------------------------------------ hub side


def csr_for(key=None):
    key = key or keys.FileKey(ec.generate_private_key(ec.SECP256R1()))
    return keys.request(key)


def test_overlap_window_and_retired_certificate(client, monkeypatch, tmp_path):
    import connectors
    import db

    monkeypatch.setenv("CONNECTOR_HOST", "hub.example.net")
    pairing = prepare(client)
    first = "a" * 64
    session = connectors.authenticate(first, pairing["code"], 2_000_000_000)
    session["rotate"] = True
    asks = dict(EMPTY, identity={"rotate": 1, "expires": 2_000_000_000})
    assert client.post(f"/connectors/{pairing['id']}/rotate").is_success
    assert site_exchange(session, asks).get("rotate") is True
    granted = site_exchange(session, dict(asks, renew=csr_for()))["renewed"]
    new = hashes_of(granted["cert"])
    assert connectors.promote(new)
    current = connectors.authenticate(new, "")
    current["rotate"] = True
    assert "rotate" not in site_exchange(current, asks)

    # Inside the window the certificate from before still opens a session, and
    # that session is told to rotate at once.
    back = connectors.authenticate(first, "")
    back["rotate"] = True
    with pytest.raises(PermissionError):
        site_exchange(current, asks)  # one session per connector, as always
    assert site_exchange(back, asks).get("rotate") is True
    granted = site_exchange(back, dict(asks, renew=csr_for()))["renewed"]
    third = hashes_of(granted["cert"])
    assert connectors.promote(third)
    view = client.get(STATUS).json()["connectors"][0]
    assert view["fingerprint"] == third and view["key"]["retired_used"] is None

    # After the window it is refused, and the console says an old one was tried.
    with db.engine.begin() as c:
        db.run(c, "UPDATE site_connectors SET previous_until=:t", t=db.now() - 1)
    for old in (first, new):
        with pytest.raises(PermissionError):
            connectors.authenticate(old, "")
    view = client.get(STATUS).json()["connectors"][0]
    assert view["key"]["retired_used"]
    assert view["fingerprint"] == third
    # A certificate the hub never issued is only refused, not recorded.
    with db.engine.begin() as c:
        db.run(c, "UPDATE site_connectors SET retired_used=NULL")
    with pytest.raises(PermissionError):
        connectors.authenticate("f" * 64, "")
    assert client.get(STATUS).json()["connectors"][0]["key"]["retired_used"] is None

    # No window at all when it is set to 0.
    monkeypatch.setenv("CONNECTOR_OVERLAP_HOURS", "0")
    live = connectors.authenticate(third, "")
    live["rotate"] = True
    assert client.post(f"/connectors/{pairing['id']}/rotate").is_success
    granted = site_exchange(live, dict(asks, renew=csr_for()))["renewed"]
    assert connectors.promote(hashes_of(granted["cert"]))
    with pytest.raises(PermissionError):
        connectors.authenticate(third, "")


def hashes_of(pem):
    import hashlib

    from cryptography.hazmat.primitives import serialization

    cert = x509.load_pem_x509_certificate(pem.encode())
    return hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()


def test_hub_moves_file_keys_and_shows_the_store(client, monkeypatch):
    import connectors
    import db

    monkeypatch.setenv("CONNECTOR_HOST", "hub.example.net")
    pairing = prepare(client)
    first = "b" * 64
    session = connectors.authenticate(first, pairing["code"], 2_000_000_000)
    session["rotate"] = True

    def asks(store=None, best=None):
        identity = {"rotate": 1, "expires": 2_000_000_000}
        if store:
            identity.update(store=store, best=best)
        return dict(EMPTY, identity=identity)

    def shown():
        return client.get(STATUS).json()["connectors"][0]["key"]

    # A connector from before this release reports nothing: a file key, not due.
    assert "rotate" not in site_exchange(session, asks())
    assert shown() == {
        "store": "file",
        "hardware": False,
        "protected": False,
        "moving": False,
        "retired_used": None,
    }
    # No TPM on that host: the key stays where it is until the weekly rotation.
    assert "rotate" not in site_exchange(session, asks("file", "file"))
    # A store it could use: rotate now, without waiting a week.
    assert site_exchange(session, asks("file", "tpm")).get("rotate") is True
    assert shown()["moving"] is True
    granted = site_exchange(session, dict(asks("file", "tpm"), renew=csr_for()))
    new = hashes_of(granted["renewed"]["cert"])
    assert connectors.promote(new)
    moved = connectors.authenticate(new, "")
    moved["rotate"] = True
    assert "rotate" not in site_exchange(moved, asks("tpm", "tpm"))
    assert shown() == {
        "store": "tpm",
        "hardware": True,
        "protected": True,
        "moving": False,
        "retired_used": None,
    }
    # A host that says it has a TPM but stays on a file key is asked once a day.
    stuck = connectors.authenticate(new, "")
    stuck["rotate"] = True
    assert "rotate" not in site_exchange(stuck, asks("file", "tpm"))
    with db.engine.begin() as c:
        db.run(c, "UPDATE site_connectors SET key_move_asked=:t", t=db.now() - 90000)
    assert site_exchange(stuck, asks("file", "tpm")).get("rotate") is True
    moved = stuck
    # Anything else a site claims is treated as a file key.
    site_exchange(moved, asks("vault-9000", "hsm"))
    assert shown()["store"] == "file"


def test_revocation_ends_everything_at_once(client, monkeypatch):
    import connectors

    monkeypatch.setenv("CONNECTOR_HOST", "hub.example.net")
    pairing = prepare(client)
    first = "c" * 64
    session = connectors.authenticate(first, pairing["code"], 2_000_000_000)
    session["rotate"] = True
    asks = dict(EMPTY, identity={"rotate": 1, "expires": 2_000_000_000})
    assert client.post(f"/connectors/{pairing['id']}/rotate").is_success
    granted = site_exchange(session, dict(asks, renew=csr_for()))["renewed"]
    new = hashes_of(granted["cert"])
    assert connectors.promote(new)
    live = connectors.authenticate(new, "")
    live["rotate"] = True
    site_exchange(live, asks)
    assert connectors.known(new) and connectors.known(first)

    assert client.post(f"/connectors/{pairing['id']}/revoke").is_success
    # The running session, the current certificate, the one inside its overlap
    # window, a pending renewal and install-file downloads all stop together.
    with pytest.raises(PermissionError):
        site_exchange(live, asks)
    for certificate in (new, first):
        with pytest.raises(PermissionError):
            connectors.authenticate(certificate, "")
        assert not connectors.known(certificate)
        assert not connectors.promote(certificate)


# ------------------------------------------------------------------ end to end


def run_site(connector, runtime, site, port, states):
    return asyncio.create_task(
        connector.run(HOST, site, port=port, notify=states.append, runtime=runtime)
    )


async def until(check, seconds=25):
    async with asyncio.timeout(seconds):
        while not check():
            await asyncio.sleep(0.05)


def test_paired_site_moves_to_the_tpm_on_the_direct_port(
    client,
    monkeypatch,
    tmp_path,
    fresh_connector,  # noqa: F811
    vault,
):
    """A site paired with a key in a file, on the hub's own TLS port (no tunnel):
    it moves its key into the TPM by itself, then proves it inside the signed
    channel, fetches install files with signed requests, and stops when revoked."""
    import connector_enroll
    import connector_hub
    import connector_link as link
    import connector_pki
    import connector_runtime
    import connectors

    connector = fresh_connector
    monkeypatch.setenv("CONNECTOR_HOST", HOST)
    monkeypatch.setenv("CONNECTOR_TUNNEL", "0")
    monkeypatch.setenv("CONNECTOR_TRANSPORT", "tls")
    monkeypatch.setitem(connector_hub.BUILT_IN, "ca", True)
    pairing = prepare(client)
    folder = connector_pki.hub_folder(HOST)
    pin = connector_pki.pin()
    site, state = tmp_path / "site", tmp_path / "state"
    runtime = connector_runtime.Runtime(state, kind="native")
    states = []

    def row():
        return client.get(STATUS).json()["connectors"][0]

    async def exercise():
        async with connector_hub.listener(HOST, 0, folder, True) as server:
            port = server.sockets[0].getsockname()[1]
            # Pairing still leaves a key file, as every installer does today.
            monkeypatch.setenv("CONNECTOR_KEY_STORE", "file")
            await asyncio.to_thread(
                connector_enroll.enroll, HOST, f"{pairing['code']}.{pin}", site, port
            )
            monkeypatch.setenv("CONNECTOR_KEY_STORE", "")
            original = link.fingerprint_file(site / "cert.pem")
            assert link.key_store(site) == "file"
            agent = run_site(connector, runtime, site, port, states)
            try:
                # Nobody asks for it: the hub sees a file key on a host with a TPM.
                await until(lambda: (row()["key"] or {}).get("store") == "tpm")
                await until(lambda: link._pointer(state).get("confirmed"))
                rotated = link.active_identity(site, state)
                assert rotated != site and link.protected(rotated)
                assert row()["fingerprint"] == link.fingerprint_file(
                    rotated / "cert.pem"
                )
                assert row()["fingerprint"] != original
                assert row()["key"]["hardware"] and not row()["key"]["moving"]
                assert row()["state"] == "connected"
                # No private key of the current identity is in any file. The relay's own
                # page (feed_serve.Page) has a key of its own, which opens nothing at
                # Stratum: it must be another one, and only the relay may read it.
                page = state / "page-tls" / "key.pem"
                for path in state.rglob("*"):
                    if path.is_file() and path != page:
                        assert b"PRIVATE KEY" not in path.read_bytes(), path
                if page.exists():
                    assert page.stat().st_mode & 0o077 == 0
                    alone = serialization.load_pem_private_key(page.read_bytes(), None)
                    mine = x509.load_pem_x509_certificate(
                        (rotated / "cert.pem").read_bytes()
                    )
                    assert alone.public_key() != mine.public_key()
                used = vault.signatures
                # Install files: a signed request, and a file the hub signed.
                out = tmp_path / "out"
                out.mkdir()
                monkeypatch.setenv("CONNECTOR_STATE", str(state))
                await asyncio.to_thread(
                    connector_enroll.fetch, HOST, site, out, ["install.sh"], port
                )
                assert (out / "install.sh").read_bytes()
                assert vault.signatures > used
                # The weekly rotation keeps the key in the TPM.
                before = row()["fingerprint"]
                assert client.post(f"/connectors/{row()['id']}/rotate").is_success
                await until(lambda: row()["fingerprint"] != before)
                await until(lambda: link._pointer(state).get("confirmed"))
                assert link.protected(link.active_identity(site, state))
                await until(lambda: row()["state"] == "connected")
                # The pairing key left in the install folder is the retired one:
                # inside the overlap window it works, after it nothing does.
                import db

                with db.engine.begin() as c:
                    db.run(
                        c,
                        "UPDATE site_connectors SET previous_until=:t",
                        t=db.now() - 1,
                    )
                with pytest.raises(PermissionError):
                    connectors.authenticate(original, "")

                # Revoked in the console: the site is refused within seconds.
                assert client.post(f"/connectors/{row()['id']}/revoke").is_success
                await until(lambda: "rejected" in states)
            finally:
                agent.cancel()
                await asyncio.gather(agent, return_exceptions=True)

    asyncio.run(exercise())
    assert "certificate" not in states


def test_direct_port_refuses_unproven_sites(client, monkeypatch, tmp_path, vault):
    """The signed channel on the direct port accepts only a paired key."""
    from websockets.asyncio.client import connect
    from websockets.exceptions import ConnectionClosed

    import connector_hub
    import connector_link as link
    import connector_pki

    monkeypatch.setenv("CONNECTOR_HOST", HOST)
    monkeypatch.setitem(connector_hub.BUILT_IN, "ca", True)
    prepare(client)
    folder = connector_pki.hub_folder(HOST)
    # A certificate from this CA for a key the hub never paired.
    stranger, _ = site_folder(tmp_path, connector_pki, name="stranger")
    context = ssl.create_default_context(cafile=folder / "ca.pem")

    async def attempt(port, first=None):
        async with connect(
            f"wss://{HOST}:{port}{link.PATH}", ssl=context, proxy=None
        ) as ws:
            if first is not None:
                await ws.send(first)
                return await asyncio.wait_for(ws.recv(), 5)
            channel, _ = await link.tunnel_client(ws, HOST, "site", folder=stranger)
            await channel.send("resume")
            return await asyncio.wait_for(channel.recv(), 5)

    async def exercise():
        async with connector_hub.listener(HOST, 0, folder, True) as server:
            port = server.sockets[0].getsockname()[1]
            for first in (None, "resume", "probe", '{"v":1}', "{}"):
                with pytest.raises((ConnectionClosed, link.TunnelRefused)):
                    await attempt(port, first)

    asyncio.run(exercise())


def test_site_rotates_into_a_real_tpm_through_the_tunnel(
    client,
    monkeypatch,
    tmp_path,
    fresh_connector,  # noqa: F811
    swtpm,
):
    """The whole path with tpm2-tools: paired with a file key through a tunnel,
    the site moves its key into the TPM and reconnects with it."""
    import uvicorn

    import api
    import connector_enroll
    import connector_link as link
    import connector_pki
    import connector_runtime

    connector = fresh_connector
    edge_ca = edge_certificate(tmp_path)
    monkeypatch.setenv("CONNECTOR_TUNNEL", "1")
    monkeypatch.setenv("CONNECTOR_HOST", HOST)
    monkeypatch.setenv("CONNECTOR_TRANSPORT", "tunnel")
    monkeypatch.setenv("CONNECTOR_PUBLIC_CA", str(edge_ca))
    api.prepare_tunnel()
    pairing = prepare(client)
    pin = connector_pki.pin()
    site, state = tmp_path / "site", tmp_path / "state"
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

    def row():
        return client.get(STATUS).json()["connectors"][0]

    async def exercise():
        task = asyncio.create_task(server.serve(sockets=[sock]))
        try:
            while not server.started:
                await asyncio.sleep(0.02)
            monkeypatch.setenv("CONNECTOR_KEY_STORE", "file")
            await asyncio.to_thread(
                connector_enroll.enroll, HOST, f"{pairing['code']}.{pin}", site, port
            )
            monkeypatch.setenv("CONNECTOR_KEY_STORE", "")
            agent = run_site(connector, runtime, site, port, states)
            try:
                await until(lambda: (row()["key"] or {}).get("store") == "tpm", 40)
                await until(lambda: link._pointer(state).get("confirmed"))
                rotated = link.active_identity(site, state)
                assert link.key_store(rotated) == "tpm"
                assert b"PRIVATE KEY" not in (rotated / "key.pem").read_bytes()
                await until(lambda: row()["state"] == "connected")
            finally:
                agent.cancel()
                await asyncio.gather(agent, return_exceptions=True)
        finally:
            server.should_exit = True
            await task

    asyncio.run(exercise())
    assert "certificate" not in states and "rejected" not in states
    assert PAIR["name"]
