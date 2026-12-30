"""One-line site installs: built-in hub CA, token enrollment and gated downloads.

Everything runs on loopback with an isolated database and a temporary state folder.
"""

import asyncio
import hashlib
import io
import os
import re
import shutil
import ssl
import subprocess
import tarfile
import urllib.error
import urllib.request
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from test_connectors import PAIR, prepare

HOST = "127.0.0.1"


def csr(key=None):
    key = key or ec.generate_private_key(ec.SECP256R1())
    request = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "admin")]))
        .sign(key, hashes.SHA256())
    )
    return request.public_bytes(serialization.Encoding.PEM).decode("ascii")


def test_authority_and_hub_certificate(client, monkeypatch):
    import connector_pki

    monkeypatch.setenv("CONNECTOR_HOST", "Hub.Example.NET")
    assert connector_pki.pin() is None and connector_pki.hub_pin() is None
    folder = connector_pki.hub_folder()
    assert (connector_pki.root() / "ca.key").stat().st_size
    leaf = x509.load_pem_x509_certificate((folder / "cert.pem").read_bytes())
    names = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert names.get_values_for_type(x509.DNSName) == ["hub.example.net"]
    pin = connector_pki.pin()
    assert re.fullmatch("[0-9a-f]{64}", pin)
    assert connector_pki.hub_pin().startswith("sha256//")
    # Same name: kept. New name: a new server key, the same CA.
    before = (folder / "key.pem").read_bytes()
    assert connector_pki.hub_folder() == folder
    assert (folder / "key.pem").read_bytes() == before
    connector_pki.hub_folder("192.0.2.10")
    leaf = x509.load_pem_x509_certificate((folder / "cert.pem").read_bytes())
    names = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert [str(ip) for ip in names.get_values_for_type(x509.IPAddress)] == [
        "192.0.2.10"
    ]
    assert (folder / "key.pem").read_bytes() != before
    assert connector_pki.pin() == pin
    monkeypatch.setenv("CONNECTOR_HOST", "")
    with pytest.raises(RuntimeError):
        connector_pki.hub_folder()


def test_sign_rules(client):
    import connector_pki

    pem, fingerprint, expires = connector_pki.sign(csr(), "branch-1")
    cert = x509.load_pem_x509_certificate(pem.encode())
    # The subject comes from the registration, not the request.
    assert cert.subject.rfc4514_string() == "CN=branch-1"
    usage = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    assert list(usage) == [ExtendedKeyUsageOID.CLIENT_AUTH]
    assert (
        fingerprint
        == hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()
    )
    assert expires == int(cert.not_valid_after_utc.timestamp())
    for bad in ("", "not a request", "x" * 9000, None):
        with pytest.raises((ValueError, TypeError)):
            connector_pki.sign(bad, "branch-1")
    small = csr(ec.generate_private_key(ec.SECP192R1()))
    with pytest.raises(ValueError):
        connector_pki.sign(small, "branch-1")


def test_enroll_is_single_use(client):
    import connector_pki
    import connectors

    pairing = prepare(client)
    code = pairing["code"]
    assert connectors.waiting(code) and not connectors.waiting("x" * 43)
    issued = connectors.enroll(code, lambda name: connector_pki.sign(csr(), name))
    assert issued["name"] == PAIR["name"] and issued["networks"] == "192.0.2.0/25"
    fingerprint = hashlib.sha256(
        x509.load_pem_x509_certificate(issued["cert"].encode()).public_bytes(
            serialization.Encoding.DER
        )
    ).hexdigest()
    assert connectors.known(fingerprint)
    assert not connectors.waiting(code)
    with pytest.raises(PermissionError):
        connectors.enroll(code, lambda name: connector_pki.sign(csr(), name))


def test_bundle_and_commands(client, monkeypatch):
    import connector_pki
    import site_install

    assert site_install.commands("x" * 43) is None
    first = site_install.bundle()
    assert first == site_install.bundle()
    with tarfile.open(fileobj=io.BytesIO(first)) as archive:
        names = set(archive.getnames())
        assert all(m.mtime == 0 and m.uid == 0 for m in archive.getmembers())
    # Every file the site image copies is in the bundle.
    copied = re.findall(
        r"^COPY (.+) \./", Path("Dockerfile.connector").read_text(), re.MULTILINE
    )
    for line in copied:
        assert set(line.split()) <= names, line
    assert {"compose.connector.yaml", "Dockerfile.connector", ".dockerignore"} <= names
    for script in ("install.sh", "install.ps1"):
        body = site_install.script(script)
        assert b"@HUB_PIN@" not in body and b"@BUNDLE_SHA256@" not in body
        assert site_install.sha256(first).encode() in body
        assert b"\r\n" not in body
    assert site_install.served("/stratum/site/install.sh") == "install.sh"
    assert site_install.served("/stratum/site/../db.py") is None
    assert site_install.served("/stratum/site/key.pem") is None

    monkeypatch.setenv("CONNECTOR_HOST", "hub.example.net")
    connector_pki.hub_folder()
    (connector_pki.root() / "enrollment").write_text("hub.example.net\n")
    code = prepare(client)["install"]
    assert code["host"] == "hub.example.net"
    token = client.post("/connectors", json=dict(PAIR, name="branch-2")).json()
    assert token["install"]["pin"] == connector_pki.pin()
    linux, windows = token["install"]["linux"], token["install"]["windows"]
    for command in (linux, windows):
        assert connector_pki.hub_pin() in command
        assert f"{token['code']}.{connector_pki.pin()}" in command
        assert "https://hub.example.net/stratum/site/" in command
    assert site_install.sha256(site_install.script("install.sh")) in linux
    assert site_install.sha256(site_install.script("install.ps1")) in windows
    assert (
        token["install"]["app"]
        == f"hub.example.net {token['code']}.{connector_pki.pin()}"
    )


def test_loopback_enrollment(client, monkeypatch, tmp_path):
    import connector
    import connector_enroll
    import connector_hub
    import connector_pki

    pairing = prepare(client)
    folder = connector_pki.hub_folder(HOST)
    pin = connector_pki.pin()
    site = tmp_path / "site"
    states = []

    def get(port, name, code=None, context=None):
        if context is None:
            context = ssl.create_default_context(cafile=folder / "ca.pem")
        request = urllib.request.Request(f"https://{HOST}:{port}/stratum/site/{name}")
        if code:
            request.add_header("X-Stratum-Pair", code)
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
        async with connector_hub.listener(HOST, 0, folder, True) as server:
            port = server.sockets[0].getsockname()[1]
            # install.sh asks for the code itself and holds public values only.
            status, body = await asyncio.to_thread(get, port, "install.sh")
            assert status == 200 and pairing["code"].encode() not in body
            # Everything else needs a pending code or a paired certificate.
            assert (await asyncio.to_thread(get, port, "bundle.tar.gz"))[0] == 403
            assert (await asyncio.to_thread(get, port, "install.ps1"))[0] == 403
            assert (await asyncio.to_thread(get, port, "bundle.tar.gz", "x" * 43))[
                0
            ] == 403
            assert (await asyncio.to_thread(get, port, "nothing"))[0] == 404
            status, body = await asyncio.to_thread(
                get, port, "bundle.tar.gz", pairing["code"]
            )
            assert status == 200 and body[:2] == b"\x1f\x8b"
            # A wrong pin stops before the code is sent: the code still works after.
            with pytest.raises(connector_enroll.Failed, match="does not match"):
                await asyncio.to_thread(
                    connector_enroll.enroll,
                    HOST,
                    f"{pairing['code']}.{'0' * 64}",
                    site,
                    port,
                )
            assert not (site / "key.pem").exists()
            outcome = await asyncio.to_thread(
                connector_enroll.enroll, HOST, f"{pairing['code']}.{pin}", site, port
            )
            assert outcome == f"paired as {PAIR['name']}"
            assert (site / "networks").read_text().strip() == "192.0.2.0/25"
            assert "PRIVATE KEY" in (site / "key.pem").read_text()
            # The code is spent: no second certificate, no anonymous downloads.
            again = tmp_path / "again"
            with pytest.raises(connector_enroll.Failed):
                await asyncio.to_thread(
                    connector_enroll.enroll,
                    HOST,
                    f"{pairing['code']}.{pin}",
                    again,
                    port,
                )
            assert (
                await asyncio.to_thread(get, port, "bundle.tar.gz", pairing["code"])
            )[0] == 403
            # The paired certificate fetches updates and connects as usual.
            out = tmp_path / "out"
            out.mkdir()
            await asyncio.to_thread(
                connector_enroll.fetch, HOST, site, out, ["install.sh"], port
            )
            assert b"@HUB_PIN@" not in (out / "install.sh").read_bytes()
            agent = asyncio.create_task(
                connector.run(HOST, site, port=port, notify=states.append)
            )
            try:
                async with asyncio.timeout(15):
                    while "connected" not in states:
                        await asyncio.sleep(0.05)
            finally:
                agent.cancel()
                await asyncio.gather(agent, return_exceptions=True)

    asyncio.run(exercise())
    listed = client.get("/connectors?site=" + PAIR["site"]).json()["connectors"]
    assert listed[0]["certificate_expires"]


@pytest.mark.parametrize("data", ['{"code":"fixture"}', '{"code":"fixture","csr":42}'])
def test_invalid_enrollment_rejected_before_pairing(monkeypatch, data):
    from unittest.mock import AsyncMock, Mock

    import connector_hub

    enroll = Mock(side_effect=AssertionError("must not attempt pairing"))
    monkeypatch.setattr(connector_hub.connectors, "enroll", enroll)
    ws = AsyncMock()
    ws.recv.return_value = data
    with pytest.raises(PermissionError):
        asyncio.run(connector_hub.grant(ws))
    enroll.assert_not_called()
    ws.send.assert_not_called()


def site_script(tmp_path):
    """install-site.sh with stub docker, curl, ss and firewalls, as root would run
    it. Returns run(**environment) -> (result, .env values, all calls so far)."""
    bash = shutil.which("bash")
    if not bash:
        pytest.skip("bash is not available")
    import site_install

    script = site_install.script("install.sh").decode()
    stubs = tmp_path / "bin"
    stubs.mkdir()
    log = tmp_path / "calls"
    bundle = site_install.bundle()
    (tmp_path / "bundle").write_bytes(bundle)
    (stubs / "curl").write_text(
        "#!/bin/sh\n"
        f'echo "curl $*" >> "{log.as_posix()}"\n'
        # A header given as @file is the pairing code, kept off the command line.
        f'for a in "$@"; do case $a in @*) cat "${{a#@}}" >> "{log.as_posix()}" ;; esac; done\n'
        'while [ $# -gt 0 ]; do [ "$1" = -o ] && out=$2; last=$1; shift; done\n'
        # The hub's install.sh, for a run that was piped in. Else the bundle.
        f'case $last in */install.sh) cp "{(tmp_path / "stratum-site.sh").as_posix()}" "$out" ;;\n'
        f'  *) cp "{(tmp_path / "bundle").as_posix()}" "$out" ;; esac\n'
    )
    (stubs / "docker").write_text(
        "#!/bin/sh\n"
        f'echo "docker $*" >> "{log.as_posix()}"\n'
        'case "$*" in *connector_enroll.py*) printf "192.0.2.0/25\\n" > "$SECRETS_DIR/networks" ;;\n'
        '  *" logs "*) echo connector.connected ;;\n'
        '  *" ps "*) echo connector ;; esac\n'
    )
    (stubs / "id").write_text("#!/bin/sh\necho 0\n")
    # Stand-ins, so the test never reaches this computer's firewall.
    (stubs / "ufw").write_text(
        f'#!/bin/sh\necho "ufw $*" >> "{log.as_posix()}"\n'
        '[ "$1" != status ] || echo "Status: active"\n'
    )
    (stubs / "firewall-cmd").write_text("#!/bin/sh\nexit 252\n")
    (stubs / "chown").write_text("#!/bin/sh\nexit 0\n")
    (stubs / "sleep").write_text("#!/bin/sh\nexit 0\n")
    # Lines of "port program" in the file busy are ports other programs hold.
    # This computer reaches the hub from 192.0.2.10, unless the file route says otherwise.
    (stubs / "ip").write_text(
        f'#!/bin/sh\necho "ip $*" >> "{log.as_posix()}"\n'
        f'src=$(cat "{(tmp_path / "route").as_posix()}" 2>/dev/null || echo 192.0.2.10)\n'
        '[ -z "$src" ] || echo "198.51.100.7 via 192.0.2.1 dev eth0 src $src uid 0"\n'
    )
    (stubs / "getent").write_text("#!/bin/sh\necho '198.51.100.7 STREAM hub'\n")
    (stubs / "ss").write_text(
        '#!/bin/sh\nfor a in "$@"; do want=${a##*:}; done\n'
        'while read -r port by; do [ "$port" != "$want" ] || '
        """echo "UNCONN 0 0 0.0.0.0:$port 0.0.0.0:* users:((\\"$by\\",pid=7,fd=3))"; done"""
        f' < "{(tmp_path / "busy").as_posix()}"\n'
    )
    (tmp_path / "busy").touch()
    for stub in stubs.iterdir():
        stub.write_text(stub.read_text(), newline="\n")
        stub.chmod(0o755)
    target = tmp_path / "site"
    path = tmp_path / "stratum-site.sh"
    path.write_text(script, newline="\n")

    def run(
        arguments=("hub.example.net", "code." + "a" * 64), piped=False, **environment
    ):
        # piped: as "wget -qO- .../linux.sh | sudo sh", the script on standard input.
        result = subprocess.run(
            [bash, "-s", "--", *arguments] if piped else [bash, path.name, *arguments],
            cwd=tmp_path,
            env={
                "PATH": os.pathsep.join((stubs.as_posix(), "/usr/bin", "/bin")),
                "TMPDIR": tmp_path.as_posix(),
                **({"SYSTEMROOT": os.environ["SYSTEMROOT"]} if os.name == "nt" else {}),
                "STRATUM_SITE_DIR": target.as_posix(),
                # Its log and the stratum-site command, away from this computer's own.
                "STRATUM_SITE_LOG": (tmp_path / "install.log").as_posix(),
                "STRATUM_SITE_HELPER": (
                    tmp_path / "helper" / "stratum-site"
                ).as_posix(),
                "SECRETS_DIR": (target / "connector-secrets" / "site").as_posix(),
                **environment,
            },
            **({"input": script} if piped else {"stdin": subprocess.DEVNULL}),
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        env = target / ".env"
        lines = env.read_text().splitlines() if env.exists() else []
        values = dict(i.split("=", 1) for i in lines if "=" in i and i[0] != "#")
        return result, values, log.read_text() if log.exists() else ""

    return run, target


def test_site_script_runs_with_stubs(tmp_path):
    """install-site.sh end to end."""
    run, target = site_script(tmp_path)
    result, _, calls = run()
    assert result.returncode == 0, result.stdout + result.stderr
    assert "--pinnedpubkey" in calls and "X-Stratum-Pair: code\n" in calls
    # The code is sent from a file: it never appears on curl's command line.
    assert not [i for i in calls.splitlines() if "curl" in i and "code" in i]
    assert "docker build" in calls
    # Syslog is allowed from the site's networks before the connector starts.
    rule = "ufw allow from 192.0.2.0/25 to any port 514 proto udp"
    assert calls.index(rule) < calls.index("up -d --force-recreate")
    env = (target / ".env").read_text()
    assert "CONNECTOR_HOST=hub.example.net" in env
    assert "MANAGEMENT_CIDRS=192.0.2.0/25" in env
    assert "a" * 64 not in env and "code." not in env
    # Kept for rebuilds, also when the script was started by a relative name.
    kept = (target / "install.sh").read_text()
    assert kept == (tmp_path / "stratum-site.sh").read_text()


def test_site_script_logs_steps_and_writes_the_command(tmp_path):
    """Numbered steps on the screen, the same with times in a log that never holds
    the code, and the stratum-site command for afterwards."""
    run, target = site_script(tmp_path)
    result, env, _ = run()
    assert result.returncode == 0, result.stdout + result.stderr
    for number, title in enumerate(
        (
            "Checking what this computer needs",
            "Downloading the Stratum Relay from hub.example.net",
            "Building the Stratum Relay image",
            "Pairing with hub.example.net",
            "Setting up ports and the firewall",
            "Starting the Stratum Relay",
        ),
        1,
    ):
        assert f"[{number}/6] {title}" in result.stdout
    assert "as a Docker container" in result.stdout
    assert "Connected to Stratum." in result.stdout
    assert env["SITE_MODE"] == "docker"
    log = (tmp_path / "install.log").read_text()
    assert "[6/6] Starting the Stratum Relay" in log and "install.sh finished" in log
    assert re.search(r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d  \[1/6\] ", log, re.MULTILINE)
    # Neither the code nor a setting from .env is in the log.
    assert "a" * 64 not in log and "code." not in log
    assert "MANAGEMENT_CIDRS=" not in log
    assert (tmp_path / "install.log").stat().st_mode & 0o077 == 0
    helper = tmp_path / "helper" / "stratum-site"
    assert "sudo stratum-site uninstall" in result.stdout
    said = subprocess.run(
        ["sh", helper, "status"],
        env={
            "PATH": os.pathsep.join(((tmp_path / "bin").as_posix(), "/usr/bin", "/bin"))
        },
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert said.returncode == 0, said.stdout + said.stderr
    assert "Docker container" in said.stdout
    assert "Running and connected to Stratum" in said.stdout
    assert "Syslog       UDP 514 and TLS 6514" in said.stdout
    # A second run is an update: it says so, gets the hub's current files over the
    # paired certificate (here the stub hands them over) and keeps the pairing.
    for name in ("cert.pem", "key.pem"):
        (target / "connector-secrets" / "site" / name).write_text("stub\n")
    docker = tmp_path / "bin" / "docker"
    docker.write_text(
        docker.read_text().replace(
            "#!/bin/sh\n",
            '#!/bin/sh\ncase "$*" in *" fetch "*) for a in "$@"; do case $a in *:/out) '
            f'cp "{(tmp_path / "stratum-site.sh").as_posix()}" "${{a%:/out}}/install.sh"; '
            f'cp "{(tmp_path / "bundle").as_posix()}" "${{a%:/out}}/bundle.tar.gz" ;; '
            "esac; done ;; esac\n",
            1,
        ),
        newline="\n",
    )
    result, env, _ = run(arguments=())
    assert result.returncode == 0, result.stdout + result.stderr
    assert "Updating the Stratum Relay (a Docker container)" in result.stdout
    assert "Already paired. The pairing is kept." in result.stdout
    assert result.stdout.count("[1/6] ") == 1
    # The other kind of install is refused here, with the way out.
    result, env, _ = run(arguments=("--linux",))
    assert result.returncode == 1
    assert "already runs the Stratum Relay as a docker install" in result.stderr
    assert "sudo stratum-site uninstall" in result.stderr
    assert env["SITE_MODE"] == "docker"


def test_site_script_piped_into_the_shell(tmp_path):
    """wget -qO- .../docker.sh | sudo sh: there is no file to keep, so the script
    for later rebuilds comes from the hub."""
    run, target = site_script(tmp_path)
    result, env, calls = run(
        arguments=(), piped=True, STRATUM_SETUP_CODE="hub.example.net code." + "a" * 64
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "Setting up this site with hub.example.net." in result.stdout
    assert env["SITE_MODE"] == "docker" and "up -d --force-recreate" in calls
    kept = (target / "install.sh").read_text()
    assert kept == (tmp_path / "stratum-site.sh").read_text()


def test_docker_install_tells_stratum_its_lan_address(tmp_path):
    """A container sees only Docker's network: the script gives the connector this
    computer's own address, or Stratum has none for agents and switches to aim at."""
    run, _ = site_script(tmp_path)
    result, env, calls = run()
    assert result.returncode == 0, result.stdout + result.stderr
    assert env["CONNECTOR_LAN_ADDRESS"] == "192.0.2.10"
    assert "ip -4 route get 198.51.100.7" in calls
    assert "reach this Stratum Relay at 192.0.2.10." in result.stdout
    # The computer got another address: the next run follows.
    (tmp_path / "route").write_text("192.0.2.44\n")
    _, env, _ = run()
    assert env["CONNECTOR_LAN_ADDRESS"] == "192.0.2.44"
    # One chosen by hand stays, also when the route says something else.
    result, env, _ = run(STRATUM_LAN_ADDRESS="192.0.2.99")
    assert result.returncode == 0, result.stdout + result.stderr
    _, env, _ = run()
    assert env["CONNECTOR_LAN_ADDRESS"] == "192.0.2.99"
    result, _, _ = run(STRATUM_LAN_ADDRESS="not-an-address")
    assert result.returncode == 1 and "STRATUM_LAN_ADDRESS" in result.stderr


def test_docker_install_keeps_a_lan_address_set_in_env(tmp_path):
    """An address someone wrote into .env before this was automatic is not replaced,
    and no address is invented when the computer's own cannot be found."""
    run, target = site_script(tmp_path)
    (tmp_path / "route").write_text("\n")
    result, env, _ = run()
    assert result.returncode == 0, result.stdout + result.stderr
    assert "CONNECTOR_LAN_ADDRESS" not in env
    assert "sudo STRATUM_LAN_ADDRESS=ADDRESS sh" in result.stdout
    with (target / ".env").open("a") as file:
        file.write("CONNECTOR_LAN_ADDRESS=192.0.2.5\n")
    (tmp_path / "route").write_text("192.0.2.44\n")
    _, env, _ = run()
    assert env["CONNECTOR_LAN_ADDRESS"] == "192.0.2.5"


def test_site_script_says_where_it_stopped(tmp_path):
    """A program that fails in the middle: the step, the last lines and the log."""
    run, _ = site_script(tmp_path)
    docker = tmp_path / "bin" / "docker"
    docker.write_text(
        docker.read_text().replace(
            "#!/bin/sh\n",
            '#!/bin/sh\ncase "$*" in build*) echo "no route to registry"; exit 1 ;; esac\n',
        ),
        newline="\n",
    )
    result, _, _ = run()
    assert result.returncode == 1
    assert "[3/6] Building the Stratum Relay image" in result.stdout
    assert "no route to registry" in result.stderr
    assert "Error: The image did not build." in result.stderr
    assert "Details are in " + (tmp_path / "install.log").as_posix() in result.stderr


@pytest.mark.parametrize(
    ("arguments", "environment", "said"),
    [
        (("--linux",), {"STRATUM_SITE_ARCH": "armv7l"}, "Use the Docker install"),
        (("--linux",), {}, "needs systemd"),
        (("--both",), {}, "Unknown option --both"),
        ((), {"STRATUM_SITE_MODE": "podman"}, "must be linux or docker"),
    ],
)
def test_site_script_refuses_before_it_asks(tmp_path, arguments, environment, said):
    """What cannot work is said before a setup code is asked for or spent."""
    run, target = site_script(tmp_path)
    (tmp_path / "bin" / "uname").write_text(
        '#!/bin/sh\n[ "$1" != -m ] || { echo "${STRATUM_SITE_ARCH:-x86_64}"; exit; }\n'
        "echo Linux\n",
        newline="\n",
    )
    (tmp_path / "bin" / "uname").chmod(0o755)
    # No systemd here: the stub answers that it is not running.
    (tmp_path / "bin" / "systemctl").write_text("#!/bin/sh\nexit 1\n", newline="\n")
    (tmp_path / "bin" / "systemctl").chmod(0o755)
    result, _, calls = run(arguments=arguments, **environment)
    assert result.returncode == 1 and said in result.stderr
    assert "curl" not in calls and not (target / ".env").exists()


def test_site_script_installs_a_linux_service(tmp_path):
    """--linux with stand-ins for uv, Python and the user tools: no Docker is called,
    the connector's settings and its systemd service are written, and the setup code
    reaches the pairing in the environment only."""
    run, target = site_script(tmp_path)
    stubs, log = tmp_path / "bin", tmp_path / "calls"
    python = (
        "#!/bin/sh\n"
        f'echo "python $*" >> "{log.as_posix()}"\n'
        'case "$*" in -V) echo "Python 3.12.0" ;;\n'
        f'  *connector_enroll.py) echo "token ${{STRATUM_TOKEN:+given}}" >> "{log.as_posix()}"\n'
        '    printf "192.0.2.0/25\\n" > "$SECRETS_DIR/networks"\n'
        '    echo "Stratum site connector paired as branch-1." ;; esac\n'
    )
    (tmp_path / "python").write_text(python, newline="\n")
    files = {
        # uv: "venv" makes the environment, everything else only says it ran.
        "uv": (
            f'#!/bin/sh\necho "uv $*" >> "{log.as_posix()}"\n'
            '[ "$1" = venv ] || exit 0\nfor a in "$@"; do last=$a; done\n'
            f'mkdir -p "$last/bin" && cp "{(tmp_path / "python").as_posix()}" "$last/bin/python"'
            ' && chmod 755 "$last/bin/python"\n'
        ),
        "runuser": f'#!/bin/sh\necho "runuser $1 $2" >> "{log.as_posix()}"\nshift 3\nexec "$@"\n',
        "docker": f'#!/bin/sh\necho "docker $*" >> "{log.as_posix()}"\nexit 1\n',
    }
    for name, text in files.items():
        (stubs / name).write_text(text, newline="\n")
        (stubs / name).chmod(0o755)
    settings = {
        "STRATUM_UV": (stubs / "uv").as_posix(),
        "STRATUM_SITE_NO_SYSTEMD": "1",
        "STRATUM_SITE_STATE": (tmp_path / "state").as_posix(),
        "STRATUM_SITE_UNITS": (tmp_path / "units").as_posix(),
        "STRATUM_SITE_USER": "site-user",
        "STRATUM_SITE_TPM": "0",
        "STRATUM_UPDATER_STATE": (tmp_path / "updater").as_posix(),
    }
    result, env, calls = run(
        arguments=("--linux",),
        STRATUM_SETUP_CODE=("hub.example.net code." + "a" * 64),
        STRATUM_DNS="0",
        **settings,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "as a system service" in result.stdout
    assert "[3/6] Building the Stratum Relay's Python" in result.stdout
    assert "Stratum site connector paired as branch-1." in result.stdout
    # Docker is neither installed nor used. (site-firewall.sh only looks for a volume.)
    assert not re.search(r"^docker (?!volume inspect)", calls, re.MULTILINE)
    assert "get.docker.com" not in calls
    assert "uv python install --no-bin 3.12" in calls
    assert "--require-hashes -r " in calls
    # Paired as the service's user, with the code in the environment only.
    assert "runuser -u site-user" in calls and "token given" in calls
    assert "code." not in calls.replace("X-Stratum-Pair: code", "")
    assert "code." not in (tmp_path / "install.log").read_text()
    assert env["SITE_MODE"] == "linux" and env["INTAKE_UDP_PUBLISH"] == "0.0.0.0:514"
    assert "TPM_DEVICE" not in env
    service = (target / "service.env").read_text().splitlines()
    assert "CONNECTOR_KIND=native" in service
    assert "CONNECTOR_HOST=hub.example.net" in service
    assert "MANAGEMENT_CIDRS=192.0.2.0/25" in service
    assert "CONNECTOR_INTAKE_PORTS=udp=514,tls=6514,snmp=162" in service
    assert "CONNECTOR_KEY_STORE=file" in service
    assert f"CONNECTOR_STATE={(tmp_path / 'state').as_posix()}" in service
    assert (target / "service.env").stat().st_mode & 0o077 == 0
    unit = (tmp_path / "units" / "stratum-site.service").read_text()
    assert "User=site-user" in unit and "Restart=on-failure" in unit
    assert f"EnvironmentFile={target.as_posix()}/service.env" in unit
    assert f"ReadWritePaths={(tmp_path / 'state').as_posix()}" in unit
    assert "CAP_NET_BIND_SERVICE" in unit and "ProtectSystem=strict" in unit
    # Syslog is allowed through the firewall as for Docker.
    assert "ufw allow from 192.0.2.0/25 to any port 514 proto udp" in calls
    # Another port for syslog reaches the service's settings on the next run.
    for name in ("cert.pem", "key.pem"):
        (target / "connector-secrets" / "site" / name).write_text("stub\n")
    # The second half of an update: the files were fetched by the first half.
    shutil.copy(tmp_path / "bundle", target / ".bundle.tar.gz")
    result, env, _ = run(
        arguments=(), STRATUM_SITE_FRESH="1", STRATUM_SYSLOG_PORT="5514", **settings
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert (
        "CONNECTOR_INTAKE_PORTS=udp=5514,tls=6514,snmp=162"
        in (target / "service.env").read_text()
    )
    # DNS blocking is a service of its own, without the connector's files.
    units = tmp_path / "units"
    assert not (units / "stratum-site-dns.service").exists()
    shutil.copy(tmp_path / "bundle", target / ".bundle.tar.gz")
    result, env, _ = run(
        arguments=(), STRATUM_SITE_FRESH="1", STRATUM_DNS="1", **settings
    )
    assert result.returncode == 0, result.stdout + result.stderr
    unit = (units / "stratum-site-dns.service").read_text()
    assert f"{target.as_posix()}/dns_block.py" in unit and "DynamicUser=true" in unit
    assert "CapabilityBoundingSet=CAP_NET_BIND_SERVICE\n" in unit
    assert "connector-secrets" in unit and "MemoryMax=256M" in unit
    shutil.copy(tmp_path / "bundle", target / ".bundle.tar.gz")
    result, _, _ = run(
        arguments=(), STRATUM_SITE_FRESH="1", STRATUM_DNS="0", **settings
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert not (units / "stratum-site-dns.service").exists()
    # The Docker line on this computer is refused, with the way out.
    result, _, _ = run(arguments=("--docker",), **settings)
    assert result.returncode == 1 and "as a linux install" in result.stderr


def test_doctor_asks_dns_only_for_a_name(tmp_path):
    """A hub at an address without a reverse name is no DNS problem. A name that
    this computer cannot find is one."""
    run, target = site_script(tmp_path)
    result, _, _ = run()
    assert result.returncode == 0, result.stdout + result.stderr
    stub = tmp_path / "bin" / "getent"
    stub.write_text("#!/bin/sh\nexit 2\n", newline="\n")
    stub.chmod(0o755)
    env = target / ".env"
    text = env.read_text()

    def doctor(hub):
        env.write_text(text.replace("hub.example.net", hub), newline="\n")
        return subprocess.run(
            [shutil.which("bash"), tmp_path / "helper" / "stratum-site", "doctor"],
            env={"PATH": os.pathsep.join(((tmp_path / "bin").as_posix(), "/usr/bin", "/bin"))},
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        ).stdout  # fmt: skip

    said = doctor("192.0.2.77")
    assert "The hub address is known (192.0.2.77)" in said and "DNS" not in said
    assert "FAIL  This computer finds hub.example.net (DNS)" in doctor(
        "hub.example.net"
    )


def test_site_script_help(tmp_path):
    run, target = site_script(tmp_path)
    result, _, calls = run(arguments=("--help",))
    assert result.returncode == 0 and not calls and not target.exists()
    assert "--linux" in result.stdout and "--docker" in result.stdout


@pytest.mark.parametrize(
    "pasted",
    [
        "https://hub.example.net code." + "a" * 64,
        "  Hub.Example.NET   code." + "a" * 64 + " \r",
    ],
)
def test_site_script_asks_for_the_setup_code(tmp_path, pasted):
    """sudo sh install.sh with no arguments: the code comes from the person (here
    from STRATUM_SETUP_CODE, as an unattended install gives it)."""
    run, target = site_script(tmp_path)
    result, values, calls = run((), STRATUM_SETUP_CODE=pasted)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "Setting up this site with hub.example.net." in result.stdout
    assert "X-Stratum-Pair: code\n" in calls
    assert "https://hub.example.net/stratum/site/bundle.tar.gz" in calls
    assert "connector_enroll.py" in calls
    assert values["CONNECTOR_HOST"] == "hub.example.net"
    assert "a" * 64 not in (target / ".env").read_text()
    assert "a" * 64 not in result.stdout + result.stderr
    # Paired now: the same command later never asks again.
    (target / "connector-secrets" / "site" / "cert.pem").touch()
    (target / "connector-secrets" / "site" / "key.pem").touch()
    result, _, _ = run(())
    assert "setup code" not in result.stdout + result.stderr


@pytest.mark.parametrize(
    "pasted,said",
    [
        ("", "No terminal to ask"),
        ("one two three", "not a setup code"),
        ("hub.example.net bad;code." + "a" * 64, "not a setup code"),
        ("c" * 43, "whole setup code"),
    ],
)
def test_site_script_refuses_what_is_not_a_code(tmp_path, pasted, said):
    run, target = site_script(tmp_path)
    result, _, calls = run((), STRATUM_SETUP_CODE=pasted)
    assert result.returncode == 1 and said in result.stderr
    # Nothing was installed, downloaded or written.
    assert not calls and not target.exists()


def test_served_script_knows_its_hub(client, monkeypatch):
    """The copy a hub serves pairs with that hub, and takes the bare code too."""
    import connector_pki
    import site_install

    monkeypatch.setenv("CONNECTOR_HOST", "hub.example.net")
    connector_pki.hub_folder()
    script = site_install.script("install.sh").decode()
    assert "HUB_DEFAULT='hub.example.net'" in script
    assert f"CA_PIN='{connector_pki.pin()}'" in script
    assert "@HUB@" not in script and "@CA_PIN@" not in script
    assert site_install.OPEN == {"install.sh", "linux.sh", "docker.sh"}
    # Tunnel: the short commands. Direct: only the one-liner that pins the hub key.
    (connector_pki.root() / "enrollment").write_text("hub.example.net\n")
    assert "simple" not in site_install.commands("x" * 43)
    monkeypatch.setenv("CONNECTOR_TUNNEL", "1")
    short = site_install.commands("x" * 43)
    # One line each: a system service on Linux itself, or a Docker container.
    assert short["simple"] == (
        "wget -qO- https://hub.example.net/stratum/site/linux.sh | sudo sh"
    )
    assert short["docker"] == (
        "wget -qO- https://hub.example.net/stratum/site/docker.sh | sudo sh"
    )
    # The same script three times, with the kind of install filled in.
    assert "MODE_DEFAULT='linux'" in site_install.script("linux.sh").decode()
    assert "MODE_DEFAULT='docker'" in site_install.script("docker.sh").decode()
    assert "MODE_DEFAULT=''" in script
    assert short["msi"] == (
        "https://hub.example.net/stratum/site/Stratum-Site-Connector-x64.msi"
    )
    assert short["app"].startswith("https://hub.example.net " + "x" * 43 + ".")


@pytest.mark.skipif(os.name == "nt", reason="needs a POSIX tool folder")
@pytest.mark.parametrize(
    "manager,packages",
    [
        ("apt-get", "curl tar iproute2 util-linux ca-certificates"),
        ("dnf", "curl tar iproute util-linux ca-certificates"),
        ("zypper", "curl tar iproute2 util-linux ca-certificates"),
    ],
)
def test_site_script_installs_what_is_missing(tmp_path, manager, packages):
    """A small install without curl, tar, ss or flock: the script adds them with
    the computer's own package manager before it does anything else."""
    run, _ = site_script(tmp_path)
    stubs, pool, bare = tmp_path / "bin", tmp_path / "pool", tmp_path / "bare"
    pool.mkdir()
    bare.mkdir()
    absent = {"curl", "tar", "ss", "flock", "apt-get", "dnf", "yum", "zypper"}
    for folder in ("/bin", "/usr/bin"):
        for tool in Path(folder).iterdir():
            skip = tool.name in absent | {"docker", "docker-compose"}
            if not skip and not (bare / tool.name).exists():
                (bare / tool.name).symlink_to(tool)
    # What the package manager brings: the stand-ins, and the real tar and flock.
    for name in ("curl", "ss"):
        (stubs / name).rename(pool / name)
    for name in ("tar", "flock"):
        (pool / name).symlink_to(shutil.which(name))
    log = tmp_path / "calls"
    (stubs / manager).write_text(
        f'#!/bin/sh\necho "{manager} $*" >> "{log.as_posix()}"\n'
        'case " $* " in *" install "*) ;; *) exit 0 ;; esac\n'
        'for word in "$@"; do case $word in\n'
        "  iproute|iproute2) word=ss ;; util-linux) word=flock ;; esac\n"
        f'  [ ! -e "{pool.as_posix()}/$word" ] || '
        f'cp -P "{pool.as_posix()}/$word" "{stubs.as_posix()}/$word"; done\n',
        newline="\n",
    )
    (stubs / manager).chmod(0o755)
    path = os.pathsep.join((stubs.as_posix(), bare.as_posix()))
    result, values, calls = run(PATH=path)
    assert result.returncode == 0, result.stdout + result.stderr
    assert f"Installing: {packages}" in result.stdout
    installed = [
        i for i in calls.splitlines() if i.startswith(manager) and " install " in i
    ]
    assert installed and installed[0].endswith(packages)
    # Asked for before the first download, and nothing is asked for twice.
    assert calls.index(installed[0]) < calls.index("curl ")
    assert values["CONNECTOR_HOST"] == "hub.example.net"
    result, _, calls = run(PATH=path)
    assert result.returncode == 0 and "Installing:" not in result.stdout


def test_site_script_says_what_it_could_not_install(tmp_path):
    """No package manager it knows: it names the missing tool and changes nothing."""
    run, target = site_script(tmp_path)
    bare = tmp_path / "bare"
    bare.mkdir()
    absent = {"curl", "apt-get", "dnf", "yum", "zypper", "docker", "docker-compose"}
    for folder in ("/bin", "/usr/bin"):
        for tool in Path(folder).iterdir():
            if tool.name not in absent and not (bare / tool.name).exists():
                (bare / tool.name).symlink_to(tool)
    (tmp_path / "bin" / "curl").unlink()
    path = os.pathsep.join(((tmp_path / "bin").as_posix(), bare.as_posix()))
    result, _, _ = run(PATH=path)
    assert result.returncode == 1
    assert "has no curl and it could not be installed" in result.stderr
    assert not target.exists()


def test_open_downloads_through_the_tunnel(client, monkeypatch):
    """What a site computer may fetch with no code and no sign-in: the script that
    asks for the code, and the Windows app. Never the connector bundle."""
    import connector_hub
    import site_install

    assert client.get("/stratum/site/install.sh").status_code == 404
    monkeypatch.setattr(connector_hub, "tunnel_enabled", lambda: True)
    client.cookies.clear()
    script = client.get("/stratum/site/install.sh")
    assert script.status_code == 200 and script.content.startswith(b"#!/bin/sh")
    assert client.get("/stratum/site/bundle.tar.gz").status_code == 403
    assert client.get("/stratum/site/install.ps1").status_code == 403
    assert client.get("/stratum/site/api.py").status_code == 404
    app = client.get("/stratum/site/" + site_install.WINDOWS)
    assert app.status_code == 200
    assert app.content == (site_install.ROOT / site_install.WINDOWS).read_bytes()
    assert site_install.WINDOWS in app.headers["content-disposition"]


@pytest.mark.skipif(os.name == "nt", reason="runs the command in a POSIX shell")
@pytest.mark.parametrize("damaged", [False, True])
def test_linux_command_on_a_bare_machine(client, monkeypatch, tmp_path, damaged):
    """The pasted line as root with neither curl nor sudo: it installs curl, checks the
    installer before running it, passes the setup code on and leaves nothing behind."""
    import connector_pki
    import site_install

    monkeypatch.setenv("CONNECTOR_TUNNEL", "0")
    monkeypatch.setenv("CONNECTOR_HOST", "hub.example.net")
    connector_pki.hub_folder()
    (connector_pki.root() / "enrollment").write_text("hub.example.net\n")
    log, bare, temp = tmp_path / "calls", tmp_path / "bin", tmp_path / "tmp"
    bare.mkdir()
    temp.mkdir()
    for tool in ("sh", "mktemp", "rm", "cp", "cat", "chmod", "sha256sum"):
        (bare / tool).symlink_to(shutil.which(tool, path=os.defpath))
    served = tmp_path / "served"
    body = f'#!/bin/sh\necho "ran $*" >> "{log}"\n'.encode()
    monkeypatch.setattr(site_install, "script", lambda name: body)
    served.write_bytes(b"echo tampered\n" if damaged else body)
    curl = tmp_path / "curl"
    curl.write_text(
        f'#!/bin/sh\necho "curl $*" >> "{log}"\n'
        'while [ $# -gt 0 ]; do [ "$1" = -o ] && out=$2; shift; done\n'
        f'cp "{served}" "$out"\n'
    )
    (bare / "id").write_text("#!/bin/sh\necho 0\n")
    (bare / "apt-get").write_text(
        f'#!/bin/sh\necho "apt-get $*" >> "{log}"\n'
        f'[ "$1" != install ] || {{ cp "{curl}" "{bare}/curl"; chmod 755 "{bare}/curl"; }}\n'
    )
    for stub in ("id", "apt-get"):
        (bare / stub).chmod(0o755)

    command = site_install.commands("x" * 43)["linux"]
    assert "\n" not in command
    result = subprocess.run(
        [shutil.which("sh"), "-c", command],
        env={"PATH": str(bare), "TMPDIR": str(temp)},
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    calls = log.read_text()
    assert "apt-get install -y -qq curl ca-certificates" in calls
    assert connector_pki.hub_pin() in calls and "X-Stratum-Pair: " + "x" * 43 in calls
    ran = f"ran hub.example.net {'x' * 43}.{connector_pki.pin()}"
    assert (ran in calls) is not damaged
    assert (result.returncode == 0) is not damaged, result.stderr
    assert not list(temp.iterdir())
    # The Windows app also accepts the whole command.
    site_pairing, _ = windows_modules(monkeypatch)
    assert site_pairing.read_code(command).host == "hub.example.net"


def test_site_script_port_held_by_another_program(tmp_path):
    """A busy 514 at install does not stay closed, unseen, for ever."""
    run, _ = site_script(tmp_path)
    (tmp_path / "busy").write_text("514 rsyslogd\n", newline="\n")
    result, env, calls = run()
    assert result.returncode == 0, result.stdout + result.stderr
    # Kept, not switched: the rest starts, and it says who and what to do.
    assert env["INTAKE_UDP_PUBLISH"] == "127.0.0.1:" and env["INTAKE_UDP_PORT"] == "514"
    assert env["INTAKE_BUSY"] == "udp:514:rsyslogd"
    assert env["INTAKE_SNMP_PUBLISH"] == "0.0.0.0:162"
    assert "UDP 514 is in use by rsyslogd" in result.stdout
    assert "sudo STRATUM_SYSLOG_PORT=5514 sh" in result.stdout
    assert "Point device syslog at this host on TLS 6514." in result.stdout
    assert "to any port 514 " not in calls and "up -d --force-recreate" in calls
    # Another port is chosen: published, and the firewall follows.
    result, env, calls = run(STRATUM_SYSLOG_PORT="5514")
    assert env["INTAKE_UDP_PUBLISH"] == "0.0.0.0:5514" and env["INTAKE_BUSY"] == ""
    assert "allow from 192.0.2.0/25 to any port 5514 proto udp" in calls
    assert "UDP 5514 or TLS 6514" in result.stdout
    # A later run keeps it. The connector itself holds the port by then.
    (tmp_path / "busy").write_text(
        "5514 docker-proxy\n162 docker-proxy\n", newline="\n"
    )
    _, again, _ = run()
    assert again == env
    # Something takes the port while the connector is stopped: the others still start.
    (tmp_path / "busy").write_text("5514 nxlog\n", newline="\n")
    result, env, _ = run()
    assert result.returncode == 0 and env["INTAKE_UDP_PUBLISH"] == "127.0.0.1:"
    assert env["INTAKE_BUSY"] == "udp:5514:nxlog"
    # Freed: the next run opens the chosen port again.
    (tmp_path / "busy").write_text("", newline="\n")
    _, env, _ = run()
    assert env["INTAKE_UDP_PUBLISH"] == "0.0.0.0:5514" and env["INTAKE_BUSY"] == ""


@pytest.mark.parametrize(
    "ports",
    [
        {"STRATUM_SYSLOG_PORT": "0"},
        {"STRATUM_SYSLOG_PORT": "70000"},
        {"STRATUM_SYSLOG_PORT": "6514"},
        {"STRATUM_TRAP_PORT": "5514;reboot"},
        {"STRATUM_SYSLOG_PORT": "5514", "STRATUM_TRAP_PORT": "5514"},
    ],
)
def test_site_script_refuses_unusable_ports(tmp_path, ports):
    run, _ = site_script(tmp_path)
    result, _, calls = run(**ports)
    assert result.returncode == 1 and "Error:" in result.stderr
    assert "up -d --force-recreate" not in calls


def windows_modules(monkeypatch):
    import sys

    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parent / "windows"))
    for name in ("site_pairing", "site_setup"):
        sys.modules.pop(name, None)
    import site_pairing
    import site_setup

    return site_pairing, site_setup


def test_setup_code_parsing(monkeypatch):
    site_pairing, _ = windows_modules(monkeypatch)
    token = "A" * 43 + "." + "f" * 64
    assert site_pairing.read_code(token) == site_pairing.Code(None, token)
    pasted = site_pairing.read_code(f"  Hub.Example.NET {token}\n")
    assert pasted == site_pairing.Code("hub.example.net", token, "tls")
    # https:// is a hub published through Cloudflare Tunnel.
    tunnel = site_pairing.read_code(f"https://Stratum.Example.NET/ {token}")
    assert tunnel == site_pairing.Code("stratum.example.net", token, "tunnel")
    # The whole Linux or Windows command works too.
    command = f"... && sudo sh stratum-site.sh hub.example.net {token}"
    assert site_pairing.read_code(command).host == "hub.example.net"
    with pytest.raises(ValueError, match="only the one-time code"):
        site_pairing.read_code("A" * 43)
    for bad in ("", "hello", token[:-1], "http://hub " + token, "https:// " + token):
        with pytest.raises(ValueError):
            site_pairing.read_code(bad)


def test_windows_guided_setup_pairs_on_loopback(client, monkeypatch, tmp_path):
    """The wizard's work without a window: pair, test, save, confirm, then retry safely."""
    import connector
    import connector_hub
    import connector_pki

    site_pairing, site_setup = windows_modules(monkeypatch)
    install = prepare(client)
    folder = connector_pki.hub_folder(HOST)
    saved = []

    async def exercise():
        async with connector_hub.listener(HOST, 0, folder, True) as server:
            port = server.sockets[0].getsockname()[1]

            class Loopback(site_pairing.InstallCode):
                def pair(self, host, secret, folder, transport="tls"):
                    return super().pair(host, secret, folder, port, transport)

            async def probe(host, stage):
                async with connector.outbound(
                    host, port, connector.tls(stage, server=False)
                ) as ws:
                    await ws.send("probe")
                    assert await ws.recv() == "ready"

            def apply(host, networks, stage, code, routing, transport):
                assert code == "" and (stage / "key.pem").is_file()
                assert transport == "tls"
                saved.append((host, networks, routing))

            # A wrong fingerprint stops before the code is used.
            wrong = site_setup.Setup(
                Loopback(), apply=apply, probe=None, status=None, home=tmp_path
            )
            with pytest.raises(site_pairing.Failed):
                await asyncio.to_thread(
                    wrong.run, HOST, install["code"] + "." + "0" * 64, False
                )
            assert wrong.done == set() and not saved
            wrong.cleanup()

            states = iter(["connecting", "connected"])
            setup = site_setup.Setup(
                Loopback(),
                apply=apply,
                probe=lambda host, stage: asyncio.run(probe(host, stage)),
                status=lambda: next(states),
                home=tmp_path,
            )
            monkeypatch.setattr(site_setup.time, "sleep", lambda _: None)
            seen = []
            token = install["code"] + "." + connector_pki.pin()
            code = await asyncio.to_thread(
                setup.run, HOST, token, True, None, seen.append
            )
            assert code == "connected"
            assert seen == ["pair", "test", "save", "confirm"]
            assert saved == [(HOST, "192.0.2.0/25", True)]
            assert setup.paired.name == PAIR["name"]
            # The staging folder with the new key is removed once saved.
            assert setup.stage is None and not list(tmp_path.glob("pairing-*"))
            # Running again does not pair or save twice.
            setup._status = lambda: "connected"
            await asyncio.to_thread(setup.run, HOST, token, True)
            assert len(saved) == 1

    asyncio.run(exercise())


def test_setup_asks_for_networks_when_the_site_has_none(monkeypatch, tmp_path):
    site_pairing, site_setup = windows_modules(monkeypatch)

    class Empty:
        def pair(self, host, secret, folder, transport):
            return site_pairing.Paired("branch-1", "")

    saved = []
    setup = site_setup.Setup(
        Empty(),
        apply=lambda *args, transport: saved.append(args[1]),
        probe=lambda *args: None,
        status=lambda: "connected",
        home=tmp_path,
    )
    with pytest.raises(site_setup.NeedNetworks):
        setup.run("hub.example.net", "x", False)
    assert "Enter them below" in site_setup.explain(site_setup.NeedNetworks())
    with pytest.raises(ValueError):
        setup.run("hub.example.net", "x", False, "not-a-network")
    assert setup.run("hub.example.net", "x", False, "192.0.2.0/25") == "connected"
    assert saved == ["192.0.2.0/25"]


def test_hub_aliases_share_one_certificate_and_code(client, monkeypatch):
    """A public name for remote sites and the LAN address next to the server."""
    import connector_pki
    import site_install

    monkeypatch.setenv("CONNECTOR_TUNNEL", "0")
    monkeypatch.setenv("CONNECTOR_HOST", "Hub.Example.NET")
    monkeypatch.setenv("CONNECTOR_ALIASES", "192.0.2.10, hub.example.net,192.0.2.10")
    assert connector_pki.aliases() == ["192.0.2.10"]
    folder = connector_pki.hub_folder()
    leaf = x509.load_pem_x509_certificate((folder / "cert.pem").read_bytes())
    names = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert names.get_values_for_type(x509.DNSName) == ["hub.example.net"]
    assert [str(ip) for ip in names.get_values_for_type(x509.IPAddress)] == [
        "192.0.2.10"
    ]
    # Dropping the alias issues a narrower certificate.
    before = (folder / "key.pem").read_bytes()
    monkeypatch.setenv("CONNECTOR_ALIASES", "")
    connector_pki.hub_folder()
    assert (folder / "key.pem").read_bytes() != before
    monkeypatch.setenv("CONNECTOR_ALIASES", "192.0.2.10")
    connector_pki.hub_folder()

    (connector_pki.root() / "enrollment").write_text("hub.example.net\n")
    install = site_install.commands("x" * 43)
    token = f"{'x' * 43}.{connector_pki.pin()}"
    assert install["app"] == f"hub.example.net {token}"
    assert [(a["host"], a["code"]) for a in install["apps"]] == [
        ("hub.example.net", f"hub.example.net {token}"),
        ("192.0.2.10", f"192.0.2.10 {token}"),
    ]
    # Linux next to the server needs the LAN address in its command as well.
    assert install["apps"][0]["linux"] == install["linux"]
    assert "https://192.0.2.10/stratum/site/" in install["apps"][1]["linux"]
    assert "hub.example.net" not in install["apps"][1]["linux"]


def test_setup_pairs_a_dhcp_dns_agent(monkeypatch):
    """The DHCP/DNS agent role: a clear sentence for a wrong code, the pairing
    result on success and the agent's own sentence on failure."""
    import dhcp_role

    _pairing, site_setup = windows_modules(monkeypatch)
    calls = []

    def apply(code):
        calls.append(code)
        return {"name": "DC01", "site": "HQ"}

    with pytest.raises(ValueError, match="not a DHCP/DNS agent setup code"):
        site_setup.pair_agent("stratum.example.net ABC", apply)
    assert not calls
    code = dhcp_role.setup_code("ABCD-EFGH", ["10.0.0.5"], None, "HQ")
    assert site_setup.pair_agent(f"  {code}\n", apply) == ("DC01", "HQ")
    assert calls == [code]

    def refuse(_code):
        raise dhcp_role.AgentError("Stratum did not accept this setup code.")

    with pytest.raises(dhcp_role.AgentError) as failed:
        site_setup.pair_agent(code, refuse)
    assert site_setup.agent_problem(failed.value) == (
        "Stratum did not accept this setup code."
    )
    assert "administrator" in site_setup.agent_problem(PermissionError())
    # Anything else never shows its own text.
    assert "secret" not in site_setup.agent_problem(RuntimeError("secret detail"))


def test_setup_opens_on_the_agent_role(monkeypatch):
    """A DHCP or DNS server, the agent installer, or a copied agent code opens
    setup on the DHCP/DNS agent role, with the code filled in."""
    import dhcp_role

    _pairing, site_setup = windows_modules(monkeypatch)
    assert site_setup.server_roles(lambda name: name == "DNS") == ["DNS Server"]
    assert site_setup.server_roles(lambda name: True) == ["DHCP Server", "DNS Server"]
    assert site_setup.server_roles(lambda name: False) == []
    code = dhcp_role.setup_code("ABCD-EFGH", ["10.0.0.5"], None, "HQ")
    assert site_setup.agent_code(f"  {code}\n") == code
    # Only an agent setup code is taken from the clipboard, never anything else.
    for other in ("", None, "hub.example.net " + "A" * 43, "stratum-dhcp:nonsense"):
        assert site_setup.agent_code(other) == ""
    opens = site_setup.opens_as_agent
    assert opens(True, "", [], False)
    assert opens(False, code, [], True)
    assert opens(False, "", ["DHCP Server"], False)
    # A paired site connector that also runs DNS keeps its own setup.
    assert not opens(False, "", ["DNS Server"], True)
    assert not opens(False, "", [], False)


def test_intrusion_detection_is_chosen_with_one_setting(tmp_path):
    """STRATUM_IDS starts the engine and the packet capture it needs, and takes only
    itself away again."""
    run, _ = site_script(tmp_path)
    result, env, _ = run(STRATUM_IDS="1", STRATUM_DECOYS="0", STRATUM_DNS="0")
    assert result.returncode == 0, result.stdout + result.stderr
    assert env["COMPOSE_PROFILES"] == "capture,ids"
    assert "Intrusion detection is installed" in result.stdout
    # The engine may use more on a computer that has more, and Stratum knows how much.
    told = tmp_path / "site" / "updater" / "engine-memory"
    info = tmp_path / "meminfo"
    for total, limit, number in (
        (4_000_000, "2g", "2048"),
        (8_000_000, "4g", "4096"),
        (16_300_000, "8g", "8192"),
        (4_000_000, "2g", "2048"),
    ):
        info.write_text(f"MemTotal: {total} kB\nMemAvailable: {total} kB\n")
        result, env, _ = run(STRATUM_IDS="1", STRATUM_MEMINFO=info.as_posix())
        assert result.returncode == 0, result.stdout + result.stderr
        assert env["IDS_MEMORY"] == limit and told.read_text().strip() == number
    # A limit that somebody chose stays.
    dotenv = tmp_path / "site" / ".env"
    dotenv.write_text(dotenv.read_text().replace("IDS_MEMORY=2g", "IDS_MEMORY=6000m"))
    result, env, _ = run(STRATUM_IDS="1", STRATUM_MEMINFO=info.as_posix())
    assert env["IDS_MEMORY"] == "6000m" and told.read_text().strip() == "6000"
    # Asking for packet capture again does not remove it.
    result, env, _ = run(STRATUM_CAPTURE="1")
    assert result.returncode == 0 and env["COMPOSE_PROFILES"] == "capture,ids"
    result, env, calls = run(STRATUM_IDS="0")
    assert result.returncode == 0 and env["COMPOSE_PROFILES"] == "capture"
    assert "--profile ids rm -sf ids" in calls
    result, _, _ = run(STRATUM_IDS="1", STRATUM_CAPTURE="0")
    assert result.returncode and "needs packet capture" in result.stdout + result.stderr
    result, _, _ = run(STRATUM_IDS="yes")
    assert result.returncode and "must be 1 or 0" in result.stdout + result.stderr


def test_dns_is_allowed_with_one_setting(tmp_path):
    run, _ = site_script(tmp_path)
    result, env, _ = run(STRATUM_DNS="1", STRATUM_DECOYS="1", STRATUM_CAPTURE="0")
    assert result.returncode == 0, result.stdout + result.stderr
    assert env["COMPOSE_PROFILES"] == "decoy,dns" and env["DNS"] == "1"
    assert "Security > DNS lookups" in result.stdout
    # An update keeps it, and it goes alone.
    result, env, calls = run()
    assert env["COMPOSE_PROFILES"] == "decoy,dns" and "rm -sf dns" not in calls
    result, env, calls = run(STRATUM_DNS="0")
    assert result.returncode == 0 and env["COMPOSE_PROFILES"] == "decoy"
    assert "--profile dns rm -sf dns" in calls
    result, _, _ = run(STRATUM_DNS="yes")
    assert result.returncode and "must be 1 or 0" in result.stdout + result.stderr


def test_a_new_install_offers_what_a_relay_from_the_iso_offers(tmp_path):
    """A new install on somebody's own Linux allows the same as box-setup.sh does on a
    relay from the ISO. A later run changes nothing that was not asked for, and a port
    that the server already uses keeps its feature off."""
    run, _ = site_script(tmp_path)
    info = tmp_path / "meminfo"
    info.write_text("MemTotal: 8000000 kB\nMemAvailable: 8000000 kB\n")
    result, env, _ = run(STRATUM_MEMINFO=info.as_posix())
    assert result.returncode == 0, result.stdout + result.stderr
    assert env["COMPOSE_PROFILES"] == "capture,ids,decoy,dns"
    assert env["DECOYS"] == "1" and env["DNS"] == "1"
    # Taken away once, it stays away on the next run.
    result, env, _ = run(STRATUM_DNS="0", STRATUM_IDS="0", STRATUM_MEMINFO=info.as_posix())
    assert result.returncode == 0 and env["COMPOSE_PROFILES"] == "capture,decoy"
    result, env, _ = run(STRATUM_MEMINFO=info.as_posix())
    assert result.returncode == 0 and env["COMPOSE_PROFILES"] == "capture,decoy"


def test_the_web_page_of_the_relay_is_published_on_447(tmp_path):
    """Every install opens TCP 447 for the relay's own web page: Docker publishes it,
    Windows has a firewall rule for it, and an older Docker install gets it with the
    update of the install. A port that is busy stays alone."""
    import yaml

    compose = yaml.safe_load(Path("compose.connector.yaml").read_text())
    connector = compose["services"]["connector"]
    assert "${WEB_PUBLISH:-127.0.0.1:}:8447/tcp" in connector["ports"]
    assert connector["environment"]["CONNECTOR_WEB_PUBLISHED"] == "${WEB_PUBLISH:-127.0.0.1:}"
    run, _ = site_script(tmp_path)
    result, env, _ = run()
    assert result.returncode == 0 and env["WEB_PUBLISH"] == "0.0.0.0:447"
    assert '("Web", "TCP", "447"' in Path("windows/site_firewall.py").read_text()
    update = Path("site-update.sh").read_text()
    assert "web_port\n    [ -f" in update and "WEB_PUBLISH=0.0.0.0:447" in update


def test_a_busy_port_447_stays_alone(tmp_path):
    run, _ = site_script(tmp_path)
    (tmp_path / "busy").write_text("447 other\n")
    result, env, _ = run()
    assert result.returncode == 0 and "WEB_PUBLISH" not in env
    assert "TCP 447 is in use by other" in result.stdout


def test_a_new_install_leaves_a_busy_server_alone(tmp_path):
    run, _ = site_script(tmp_path)
    (tmp_path / "busy").write_text("80 nginx\n53 named\n")
    info = tmp_path / "meminfo"
    info.write_text("MemTotal: 2000000 kB\nMemAvailable: 2000000 kB\n")
    result, env, _ = run(STRATUM_MEMINFO=info.as_posix())
    assert result.returncode == 0, result.stdout + result.stderr
    # Too little memory for intrusion detection, and the web and DNS servers stay alone.
    assert env["COMPOSE_PROFILES"] == "capture"
    assert "DECOYS" not in env and "DNS" not in env
    assert "nginx already uses" in result.stdout and "named already answers" in result.stdout
    # Somebody who asks for them gets them.
    result, env, _ = run(STRATUM_DECOYS="1")
    assert result.returncode == 0 and env["COMPOSE_PROFILES"] == "capture,decoy"


def test_dns_runs_apart_from_the_connector():
    import yaml

    compose = yaml.safe_load(Path("compose.connector.yaml").read_text())
    dns = compose["services"]["dns"]
    assert dns["profiles"] == ["dns"] and dns["read_only"] is True
    assert dns["cap_drop"] == ["ALL"] and dns["cap_add"] == ["NET_BIND_SERVICE"]
    assert dns["restart"] == "unless-stopped" and "privileged" not in dns
    # Nothing of the connector: no key, no settings, no state.
    assert [v.split(":")[0] for v in dns["volumes"]] == ["dns-control", "dns-state"]
    mine = [v for v in compose["services"]["connector"]["volumes"] if "dns" in str(v)]
    assert mine == ["dns-control:/run/stratum-dns:ro"]


def test_the_engine_has_no_network_and_no_rights():
    import yaml

    compose = yaml.safe_load(Path("compose.connector.yaml").read_text())
    ids = compose["services"]["ids"]
    assert "@sha256:" in ids["image"] and ids["profiles"] == ["ids"]
    assert ids["network_mode"] == "none" and ids["cap_drop"] == ["ALL"]
    assert ids["read_only"] is True and ids["user"] == "10001:10001"
    assert ids["volumes"] == ["ids:/run/stratum-ids:ro"]
    assert "cap_add" not in ids and "privileged" not in ids
