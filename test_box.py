"""The managed box: claim codes, its security report, the kit and the guard."""

import asyncio
import base64
import hashlib
import io
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

import box_guard
import connector_keys
import sealed
import site_box
from conftest import site_exchange
from test_connector_keys import run_site, swtpm, until  # noqa: F401
from test_connector_rotation import fresh_connector  # noqa: F401
from test_connectors import PAIR, STATUS, prepare

HOST = "127.0.0.1"
CODE = "ABCD-EFGH-2345-MNOP"


@pytest.fixture(autouse=True)
def umask():
    """box_guard.main() sets its own for the whole process: not for the tests after these."""
    before = os.umask(0o022)
    os.umask(before)
    yield
    os.umask(before)


def ready(client):
    """A site without a connector."""
    pairing = prepare(client)
    assert client.post(f"/connectors/{pairing['id']}/forget").is_success


def enter(client, code=CODE, name="box-1"):
    return client.post("/connectors", json={**PAIR, "name": name, "claim": code})


def request_for(key):
    return connector_keys.request(key)


@pytest.fixture
def file_key(monkeypatch):
    monkeypatch.setenv("CONNECTOR_KEY_STORE", "file")
    return connector_keys.generate


# ------------------------------------------------------------------ claim codes


def test_claim_code_names_the_key_and_forgives_typing(file_key):
    import connectors

    first, second = file_key(), file_key()
    code = connector_keys.claim_code(first.public_key())
    assert connectors.CLAIM_CODE.fullmatch(code.replace("-", ""))
    assert code == connector_keys.claim_code(first.public_key())
    assert code != connector_keys.claim_code(second.public_key())
    assert connectors.claim_code(" abcd efgh2345-mnop ") == CODE
    assert connectors.claim_code("O1CD-EFGH-2345-MN0P") == "OICD-EFGH-2345-MNOP"


@pytest.mark.parametrize("text", ["ABCD", CODE + "Q", "ABCD-EFGH-2345-MN9P", "'; --"])
def test_other_text_is_no_claim_code(client, text):
    ready(client)
    assert enter(client, text).status_code == 422


def test_entering_a_claim_code(client):
    ready(client)
    made = enter(client).json()
    # Nothing to hand out: the box brings its own key.
    assert made["claim"] == CODE and "code" not in made and "install" not in made
    row = client.get(STATUS).json()["connectors"][0]
    assert row["state"] == "pending" and row["claim"] == CODE
    assert row["expires"] - 80 * 86400 > row["expires"] - 90 * 86400
    # One box, one place.
    assert enter(client, name="box-2").status_code == 409
    assert client.post(f"/connectors/{made['id']}/forget").is_success
    assert enter(client, name="box-2").is_success


def test_only_the_holder_of_the_key_is_taken_in(client, file_key):
    import connector_pki
    import connectors

    ready(client)
    box, stranger = file_key(), file_key()
    code = connector_keys.claim_code(box.public_key())
    csr = request_for(box)
    assert connector_pki.claim_code(csr) == code
    other = connector_pki.claim_code(request_for(stranger))

    def ask(claimed, request):
        return connectors.claim(claimed, lambda name: connector_pki.sign(request, name))

    # Nobody entered it yet, and nothing is kept about the question.
    assert ask(code, csr) is None
    assert client.get(STATUS).json()["connectors"] == []
    assert enter(client, code).is_success
    # The stranger knows the code. Its own key gives another one.
    assert other != code and ask(other, request_for(stranger)) is None
    first = ask(code, csr)
    assert first["networks"] == "192.0.2.0/25" and first["name"] == "box-1"
    # The answer got lost: the same box asks again and the first certificate dies.
    second = ask(code, csr)
    assert second["cert"] != first["cert"]

    def fingerprint(pem):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes

        cert = x509.load_pem_x509_certificate(pem.encode())
        return cert.fingerprint(hashes.SHA256()).hex()

    with pytest.raises(PermissionError):
        connectors.authenticate(fingerprint(first["cert"]), "")
    assert connectors.authenticate(fingerprint(second["cert"]), "")
    # Connected once: the code is spent, even for the same key.
    assert ask(code, csr) is None
    row = client.get(STATUS).json()["connectors"][0]
    assert row["claim"] is None and row["state"] == "connected"


def test_an_expired_or_cancelled_claim_opens_nothing(client, file_key):
    import connector_pki
    import connectors
    import db

    ready(client)
    key = file_key()
    code, csr = connector_keys.claim_code(key.public_key()), request_for(key)

    def ask():
        return connectors.claim(code, lambda name: connector_pki.sign(csr, name))

    made = enter(client, code).json()
    with db.engine.begin() as c:
        db.run(c, "UPDATE site_connectors SET expires=:t", t=db.now() - 1)
    assert ask() is None
    # The same box can be entered again after that.
    again = enter(client, code, "box-2").json()
    assert client.post(f"/connectors/{again['id']}/forget").is_success
    assert ask() is None and made["id"] != again["id"]


@pytest.mark.parametrize("value", ["yes", 1, None, {}])
def test_hub_refuses_other_claims(value):
    import connector_hub

    class Link:
        async def recv(self):
            return json.dumps({"claim": value, "csr": "x"})

    with pytest.raises(PermissionError):
        asyncio.run(connector_hub.grant(Link()))


def test_box_waits_then_joins_its_site(
    client,
    monkeypatch,
    tmp_path,
    fresh_connector,  # noqa: F811
    swtpm,  # noqa: F811
):
    """The real thing on a loopback hub with a software TPM: the box asks before anyone
    entered its code, gets in after that, connects, and leaves no private key in a file."""
    import connector_enroll
    import connector_hub
    import connector_link
    import connector_pki
    import connector_runtime

    connector = fresh_connector
    monkeypatch.setenv("CONNECTOR_HOST", HOST)
    monkeypatch.setenv("CONNECTOR_TUNNEL", "0")
    monkeypatch.setenv("CONNECTOR_TRANSPORT", "tls")
    monkeypatch.setitem(connector_hub.BUILT_IN, "ca", True)
    ready(client)
    folder, site = connector_pki.hub_folder(HOST), tmp_path / "site"
    runtime = connector_runtime.Runtime(tmp_path / "state", kind="docker")
    states: list = []
    naps: list = []

    def nap(_seconds):
        # What the wait is for: someone reads the code on the screen and enters it.
        naps.append((site / "claim").read_text().strip())
        assert "Waiting" in (site / "claim-status").read_text()
        if len(naps) == 2:
            assert enter(client, naps[0].lower()).is_success

    # Only the pairing tool's clock: the TPM tools need the real one.
    monkeypatch.setattr(connector_enroll, "time", SimpleNamespace(sleep=nap))

    def row():
        return client.get(STATUS).json()["connectors"][0]

    async def exercise():
        async with connector_hub.listener(HOST, 0, folder, True) as server:
            port = server.sockets[0].getsockname()[1]
            token = f"claim.{connector_pki.pin()}"
            wrong = connector_enroll.enroll, HOST, "claim." + "0" * 64, site, port
            monkeypatch.setenv("CONNECTOR_CLAIM_WAIT", "0")
            with pytest.raises(connector_enroll.Failed, match="does not match"):
                await asyncio.to_thread(*wrong)
            kept = (site / "claim").read_text()
            monkeypatch.delenv("CONNECTOR_CLAIM_WAIT")
            said = await asyncio.to_thread(
                connector_enroll.enroll, HOST, token, site, port
            )
            assert said == "paired as box-1"
            assert len(naps) == 2 and naps[0] == naps[1] == kept.strip()
            assert not (site / "claim").exists()
            assert not (site / "claim-key.pem").exists()
            assert connector_link.key_store(site) == "tpm"
            agent = run_site(connector, runtime, site, port, states)
            try:
                await until(lambda: row()["state"] == "connected", 40)
                await until(lambda: (row()["key"] or {}).get("store") == "tpm")
                await until((tmp_path / "state" / "site-config.json").is_file)
            finally:
                agent.cancel()
                await asyncio.gather(agent, return_exceptions=True)

    asyncio.run(exercise())
    for path in [*site.rglob("*"), *(tmp_path / "state").rglob("*")]:
        if path.is_file():
            assert b"PRIVATE KEY" not in path.read_bytes(), path
    saved = json.loads((tmp_path / "state" / "site-config.json").read_text())
    assert sealed.usable(saved["seal"])


def test_box_joins_through_a_cloudflare_tunnel(client, monkeypatch, tmp_path):
    """The same claim over the public hostname: another certificate on the way, the
    hub still proven by the pin in the box kit."""
    import uvicorn

    import api
    import connector_enroll
    import connector_pki
    from test_tunnel import edge_certificate

    edge = edge_certificate(tmp_path)
    monkeypatch.setenv("CONNECTOR_TUNNEL", "1")
    monkeypatch.setenv("CONNECTOR_HOST", HOST)
    monkeypatch.setenv("CONNECTOR_TRANSPORT", "tunnel")
    monkeypatch.setenv("CONNECTOR_PUBLIC_CA", str(edge))
    api.prepare_tunnel()
    ready(client)
    site, naps = tmp_path / "site", []

    def nap(_seconds):
        naps.append((site / "claim").read_text().strip())
        assert "Waiting" in (site / "claim-status").read_text()
        assert enter(client, naps[0]).is_success

    monkeypatch.setattr(connector_enroll, "time", SimpleNamespace(sleep=nap))
    sock = socket.socket()
    sock.bind((HOST, 0))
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

    async def exercise():
        task = asyncio.create_task(server.serve(sockets=[sock]))
        try:
            while not server.started:
                await asyncio.sleep(0.02)
            port = sock.getsockname()[1]
            join = connector_enroll.enroll
            monkeypatch.setenv("CONNECTOR_CLAIM_WAIT", "0")
            with pytest.raises(connector_enroll.Failed, match="does not match"):
                await asyncio.to_thread(join, HOST, "claim." + "0" * 64, site, port)
            monkeypatch.delenv("CONNECTOR_CLAIM_WAIT")
            token = f"claim.{connector_pki.pin()}"
            said = await asyncio.to_thread(join, HOST, token, site, port)
            assert (said, len(naps)) == ("paired as box-1", 1)
        finally:
            server.should_exit = True
            await task

    asyncio.run(exercise())


# --------------------------------------------------------------- the box's report


@pytest.fixture
def box(client):
    """A connected connector. Returns (its id, a function for one check-in)."""
    import connectors

    pairing = prepare(client)
    identity = connectors.authenticate("a" * 64, pairing["code"])
    empty = {"poll": "busy", "check": "busy"}

    def say(**message):
        return site_exchange(identity, {**empty, "box": message}).get("box")

    return pairing["id"], say


EVENT = {"id": "ab" * 12, "at": 1_800_000_000, "kind": "login", "detail": "root"}
FACTS = {"encrypted": True, "unlock": "tpm", "secure_boot": True, "accounts": 0}


def panel(client):
    reply = client.get("/connectors/box?site=" + PAIR["site"])
    assert reply.is_success, reply.text
    return reply.json()


def test_an_ordinary_connector_says_nothing(client, box):
    _uid, say = box
    assert say(held=[]) is None
    assert panel(client) == {"boxes": [], "plain_snmp": []}


def test_report_is_checked_kept_and_acknowledged(client, box):
    uid, say = box
    bad = [
        {**EVENT, "id": "zz"},
        {**EVENT, "id": "cd" * 12, "kind": "other"},
        {**EVENT, "id": "cd" * 12, "at": "now"},
        "text",
    ]
    report = {
        "at": 1_700_000_000,
        "facts": {**FACTS, "system": "x" * 200, "ssh": "no", "made_up": 1},
        "events": [EVENT, *bad],
    }
    say(held=[], report=report)
    say(held=[], report=report)  # the same event twice counts once
    shown = panel(client)["boxes"][0]
    assert shown["managed"] and shown["facts"] == FACTS
    assert shown["open"] == 1 and len(shown["events"]) == 1
    assert shown["events"][0]["detail"] == "root"
    assert not shown["watched"]  # that report is old
    assert client.post(f"/connectors/{uid}/box/acknowledge").json() == {
        "acknowledged": 1
    }
    say(held=[], report=report)  # and does not come back
    shown = panel(client)["boxes"][0]
    assert shown["open"] == 0 and shown["events"][0]["acknowledged_by"]
    audit = client.get("/audit").text
    assert "possible tampering with a box" in audit and "acknowledge box" in audit


def test_tamper_alert_rule(client, box):
    import alerts
    import db

    _uid, say = box
    rule = {"site": PAIR["site"], "kind": "box", "channels": ["webhook"]}
    with db.engine.begin() as c:
        db.run(
            c,
            """INSERT INTO alert_rules(tenant,site,kind,channels,snapshot,due)
            VALUES('default',:s,'box',:ch,'{}',0)""",
            s=rule["site"],
            ch=json.dumps(rule["channels"]),
        )
    alerts.Rule(**rule)  # the page may save it

    def sent():
        with db.engine.begin() as c:
            db.run(c, "UPDATE alert_rules SET due=0")
        alerts.evaluate()
        with db.engine.connect() as c:
            return [
                r.message
                for r in db.run(
                    c, "SELECT message FROM alert_events WHERE kind='box' ORDER BY id"
                )
            ]

    assert not sent()
    say(held=[], report={"at": 1, "facts": {}, "events": [EVENT]})
    assert len(sent()) == 1 and "signed in on the relay (root)" in sent()[0]
    say(held=["access-token"])
    assert any("credential is stored" in m for m in sent())
    say(held=[])
    assert client.post(f"/connectors/{_uid}/box/acknowledge").is_success
    assert any(m.endswith("acknowledged") for m in sent())
    assert any(m.endswith("removed") for m in sent())


def test_credentials_at_a_site_are_named_never_sent(client, box, tmp_path, monkeypatch):
    _uid, say = box
    (tmp_path / "guard-grants.json").write_text('{"password":"Winter2026!"}')
    monkeypatch.setenv("CF_ACCESS_CLIENT_SECRET", "cf-secret-value")
    monkeypatch.setenv("CONNECTOR_PROXY", "http://user:proxy-pw@proxy:3128")
    monkeypatch.setenv("OUTER_STATUS", str(tmp_path / "none" / "status.json"))
    message = site_box.Box().message(tmp_path)
    assert message == {"held": ["switch-account", "access-token", "proxy-password"]}
    say(**message)
    assert len(panel(client)["boxes"][0]["held"]) == 3
    assert not panel(client)["boxes"][0]["managed"]
    assert "credential found at a site" in client.get("/audit").text


def test_a_proxy_with_a_password_is_refused(monkeypatch):
    import connector

    monkeypatch.setenv("CONNECTOR_PROXY", "http://proxy.example.net:3128")
    assert connector.proxy_address()
    monkeypatch.setenv("CONNECTOR_PROXY", "http://user:pw@proxy.example.net:3128")
    with pytest.raises(ValueError, match="without a password"):
        connector.proxy_address()


def test_recovery_key_travels_sealed_and_every_look_is_audited(
    client, box, tmp_path, monkeypatch
):
    import db

    uid, say = box
    monkeypatch.setenv("OUTER_STATUS", str(tmp_path / "status.json"))
    key = box_guard.recovery_key()
    blob = sealed.seal(key.encode(), sealed.target(uid))
    (tmp_path / "recovery.sealed").write_bytes(blob)
    (tmp_path / "box.json").write_text(json.dumps({"at": 1, "facts": FACTS}))
    clock = [0.0]
    carrier = site_box.Box(clock=lambda: clock[0])
    sent = carrier.message(tmp_path)
    assert sent["recovery"] == hashlib.sha256(blob).hexdigest() and "sealed" not in sent
    reply = say(**sent)
    # With it comes the box's serial number, for its own screen.
    assert reply == {"send": "recovery", "serial": reply["serial"]}
    monkeypatch.setenv("CONNECTOR_STATE", str(tmp_path / "state"))
    (tmp_path / "state").mkdir()
    carrier.answered(sent, reply)
    assert (tmp_path / "state" / "serial").read_text() == reply["serial"] + "\n"
    assert re.fullmatch(r"ST-\w{4}-\w{4}", reply["serial"])
    # Other text is not written anywhere.
    carrier.answered(sent, {"serial": "../../etc/passwd"})
    carrier.answered(sent, reply)
    assert [p.name for p in (tmp_path / "state").iterdir()] == ["serial"]
    second = carrier.message(tmp_path)
    assert base64.b64decode(second["sealed"]) == blob
    assert key not in json.dumps(second)
    carrier.answered(second, say(**second))
    # Said once. After that only when something changed, or every five minutes.
    assert carrier.message(tmp_path) is None
    clock[0] = 301
    assert "sealed" not in carrier.message(tmp_path)
    with db.engine.connect() as c:
        stored = db.run(c, "SELECT recovery FROM box_status").scalar()
    assert key not in stored
    assert panel(client)["boxes"][0]["recovery"] and key not in json.dumps(
        panel(client)
    )
    assert client.post(f"/connectors/{uid}/box/recovery").json() == {"key": key}
    assert "show disk recovery key" in client.get("/audit").text
    # Another box's seal, or rubbish, never replaces the good key.
    wrong = sealed.seal(b"A" * 32, sealed.target("other"))
    say(
        held=[],
        recovery=hashlib.sha256(wrong).hexdigest(),
        sealed=base64.b64encode(wrong).decode(),
    )
    say(held=[], recovery="x", sealed="not base64")
    assert client.post(f"/connectors/{uid}/box/recovery").json() == {"key": key}


def test_only_administrators_of_the_organization(client, box):
    from test_app import login

    uid, say = box
    say(held=[], report={"at": 1, "facts": FACTS, "events": [EVENT]})
    login(client, "viewer")
    assert client.get("/connectors/box?site=" + PAIR["site"]).status_code == 403
    assert client.get("/connectors/box-kit").status_code == 403
    for action in ("acknowledge", "recovery"):
        assert client.post(f"/connectors/{uid}/box/{action}").status_code == 403


def test_devices_with_a_readable_sign_in_are_listed(client, box):
    from test_app import device

    assert box
    assert client.post(
        "/devices",
        json=dict(
            device,
            name="ups-1",
            address="192.0.2.44",
            platform="ups",
            username="v2c",
            password="public",
        ),
    ).is_success
    assert panel(client)["plain_snmp"] == ["ups-1"]


# ------------------------------------------------------------------------ the kit


def test_kit_holds_everything_and_no_secret(client, monkeypatch):
    import box_kit
    import connector_pki
    import site_install

    monkeypatch.setenv("CONNECTOR_HOST", "hub.example.net")
    monkeypatch.setenv("CONNECTOR_TUNNEL", "0")
    ready(client)
    assert client.get("/connectors/box-kit").status_code == 409
    connector_pki.hub_folder("hub.example.net")
    (connector_pki.root() / "enrollment").touch()
    reply = client.get("/connectors/box-kit")
    assert reply.is_success and box_kit.NAME in reply.headers["content-disposition"]
    with zipfile.ZipFile(io.BytesIO(reply.content)) as kit:
        files = {name: kit.read(name) for name in kit.namelist()}
    script = files["stratum/box-setup.sh"].decode()
    assert "HUB='hub.example.net'" in script and "@" + "HUB@" not in script
    assert f"CA_PIN='{connector_pki.pin()}'" in script and "\r" not in script
    # install.sh checks the bundle that lies next to it.
    digest = hashlib.sha256(files["stratum/bundle.tar.gz"]).hexdigest()
    assert digest.encode() in files["stratum/install.sh"]
    assert files["stratum/bundle.tar.gz"] == site_install.bundle()
    everything = b"".join(files.values())
    assert b"BEGIN PRIVATE KEY" not in everything
    assert reply.content == client.get("/connectors/box-kit").content


def test_the_ubuntu_answers_leave_no_way_in():
    text = Path("box-user-data.yaml").read_text()
    assert text.startswith("#cloud-config\n")
    answers = yaml.safe_load(text)["autoinstall"]
    assert answers["ssh"] == {"install-server": False}
    # No account at all: subiquity then needs no identity section.
    assert "identity" not in answers and answers["user-data"]["users"] == []
    assert answers["storage"]["layout"]["name"] == "lvm"
    # Filled in on the box, in memory (box-setup.sh check).
    assert answers["storage"]["layout"]["password"] == "@DISK_PASSPHRASE@"
    assert "@DISK_PASSPHRASE@" in Path("box-setup.sh").read_text()
    # No quiet install without the package server: the disk could not unlock itself.
    assert answers["apt"]["fallback"] == "abort"


def test_a_box_takes_no_cloudflare_access_token():
    """The two lines that decide it, run as they are in the installer."""
    text = Path("install-site.sh").read_text(encoding="utf-8")
    start = text.index("# A box joined by a claim code keeps")
    check = text[start : text.index("esac\n", start) + 5]

    def outcome(token, secret):
        script = f'fail() {{ echo "$*"; exit 1; }}\n{check}echo went on\n'
        env = {
            "TOKEN": token,
            "CF_ACCESS_CLIENT_ID": secret,
            "CF_ACCESS_CLIENT_SECRET": secret,
        }
        done = subprocess.run(
            ["/bin/sh", "-c", script],
            check=False,
            env=env,
            capture_output=True,
            text=True,
        )
        return done.returncode, done.stdout.strip()

    assert outcome("claim." + "a" * 64, "") == (0, "went on")
    assert outcome("ABCD.ef", "id") == (0, "went on")
    code, said = outcome("claim." + "a" * 64, "id")
    assert code == 1 and "Bypass policy" in said


@pytest.mark.skipif(not shutil.which("shellcheck"), reason="shellcheck is missing")
def test_box_setup_is_clean_shell():
    done = subprocess.run(
        [shutil.which("shellcheck"), "-s", "sh", "box-setup.sh"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 0, done.stdout


# ---------------------------------------------------------------------- the guard


@pytest.fixture
def guard():
    state = {"ready": True}

    def make(now=1_800_000_000, mono=1000.0):
        return box_guard.Guard(state, now, mono)

    def kinds():
        found = [(e["kind"], e["detail"]) for e in state.get("events", [])]
        state["events"] = []
        return found

    return make, kinds, state


def test_guard_learns_before_the_box_is_ready(guard):
    make, kinds, state = guard
    state.clear()
    make().usb({"046d:c31c": "Keyboard"})
    make().ports({"tcp/22": "sshd"})
    make().boot("one", False)
    make().boot("two", False)
    assert not kinds()
    state["ready"] = True
    # Part of the box: not news later.
    make().usb({"046d:c31c": "Keyboard"})
    assert not kinds()
    make().usb({"0781:5583": "Ultra Fit"})
    assert kinds() == [("usb", "Ultra Fit (0781:5583)")]
    make().usb({"0781:5583": "Ultra Fit"})
    assert not kinds()  # again within the hour
    make(now=1_800_004_000).usb({"0781:5583": ""})
    assert kinds() == [("usb", "0781:5583")]


def test_guard_boot_clock_and_switches(guard):
    make, kinds, _state = guard
    assert make().boot("one", False) and not kinds()
    assert not make().boot("one", False)
    make().boot("two", True)
    assert not kinds()  # switched off properly
    make().boot("three", False)
    assert kinds() == [("boot", "")]
    make().clock(True)
    make(now=1_800_000_060, mono=1060.0).clock(True)
    assert not kinds()
    make(now=1_799_990_000, mono=1120.0).clock(True)
    assert kinds()[0][0] == "clock"
    for value in (True, False, False, True):
        make().turned_off("secure_boot", value, "secure_boot")
    assert kinds() == [("secure_boot", "")]


def test_guard_files_ports_and_network(guard):
    make, kinds, _state = guard
    make().files({"/a": "1"}, "v1", False)
    make().files({"/a": "2"}, "v1", True)  # an update is being installed
    make().files({"/a": "3"}, "v2", False)  # and it is done
    assert not kinds()
    make().files({"/a": "4", "/b": "1"}, "v2", False)
    assert kinds() == [("files", "new: /b; changed: /a")]
    make().ports({"tcp/4444": "nc"})
    assert not kinds()  # once is not enough
    make().ports({"tcp/4444": "nc"})
    make().ports({"tcp/4444": "nc"})
    assert kinds() == [("port", "TCP 4444 by nc")]
    for mac in ("aa", None, "aa", "bb", "aa"):
        make().network(mac)
    assert kinds() == [("moved", "router bb")]


def test_guard_reads_the_kernel_and_sign_ins(guard):
    make, kinds, _state = guard
    lines = [
        (
            "kernel",
            "usb 1-2: New USB device found, idVendor=0781, idProduct=5583, bcdDevice= 1.00",
        ),
        ("kernel", "usb 1-2: Product: Ultra Fit"),
        ("kernel", "usb 3-1: Product: Unrelated"),
        ("systemd-logind", "New session 3 of user root."),
        ("systemd-logind", "New session '4' of user 'mallory' with class 'user'."),
        ("systemd-logind", "Removed session 3."),
    ]
    assert box_guard.usb_devices(lines) == {"0781:5583": "Ultra Fit"}
    make().logins(lines)
    assert kinds() == [("login", "root"), ("login", "mallory")]


def test_guard_accounts(guard, tmp_path):
    make, kinds, _state = guard
    etc = tmp_path / "etc"
    (etc / "sudoers.d").mkdir(parents=True)
    (etc / "machine-id").write_text("1234\n")
    (etc / "passwd").write_text(
        "root:x:0:0:root:/root:/bin/bash\nsync:x:4:4::/bin:/bin/sync\n"
        "www:x:33:33::/var/www:/usr/sbin/nologin\n"
    )
    (etc / "shadow").write_text("root:!*:1::::::\nwww:*:1::::::\n")
    (etc / "group").write_text("sudo:x:27:\n")
    before = box_guard.accounts(tmp_path)
    assert list(before) == ["account root"] and box_guard.can_sign_in(before) == 0
    make().changed("accounts", before, "accounts", ("new", "removed", "changed"))
    (etc / "passwd").open("a").write("eve:x:1000:1000::/home/eve:/bin/bash\n")
    (etc / "shadow").open("a").write("eve:$6$salt$hash:1::::::\n")
    keys = tmp_path / "root/.ssh/authorized_keys"
    keys.parent.mkdir(parents=True)
    keys.write_text("ssh-ed25519 AAAA eve\n")
    after = box_guard.accounts(tmp_path)
    make().changed("accounts", after, "accounts", ("new", "removed", "changed"))
    ((kind, detail),) = kinds()
    assert kind == "accounts"
    for word in ("account eve", "password of eve", "SSH keys of root"):
        assert word in detail
    assert box_guard.can_sign_in(after) == 2
    assert "$6$" not in json.dumps(after)


def test_recovery_key_can_be_typed_and_is_kept():
    import box_security

    key = box_guard.recovery_key()
    assert box_security.RECOVERY_KEY.fullmatch(key) and len(key) == 39
    assert key != box_guard.recovery_key()


def test_guard_needs_nothing_but_ubuntus_python(tmp_path):
    """-I and only the standard library: no module of this repository, no package."""
    import ast
    import sys

    tree = ast.parse(Path("box_guard.py").read_text())
    names = {
        a.name.split(".")[0]
        for n in ast.walk(tree)
        if isinstance(n, ast.Import)
        for a in n.names
    } | {
        n.module.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)
    }
    assert names <= set(sys.stdlib_module_names)


# -------------------------------------------------- the guard restarts the relay


@pytest.fixture
def restarting(tmp_path, monkeypatch):
    """A box with nothing on it but the request and the folders."""
    for name in ("STATE", "SITE"):
        monkeypatch.setattr(box_guard, name, tmp_path / name)
    (tmp_path / "SITE/updater").mkdir(parents=True)
    (tmp_path / "STATE").mkdir()
    (tmp_path / "STATE/managed-disk").touch()
    monkeypatch.setattr(box_guard, "REQUEST", tmp_path / "request.json")
    monkeypatch.setattr(box_guard, "LOCKS", (tmp_path / "lock",))
    box = SimpleNamespace(now=1_800_000_000, ran=[], works=True, path=tmp_path)
    monkeypatch.setattr(
        box_guard, "look", lambda state: {"v": 1, "at": box.now, "facts": {}}
    )
    monkeypatch.setattr(box_guard, "updating", lambda: False)
    monkeypatch.setattr(box_guard, "warnings", lambda state: [])

    def command(*words, **options):
        # By now the order is on the disk, so that it never runs twice.
        kept = json.loads((tmp_path / "STATE/guard.json").read_text())
        assert kept["reboot"]["state"] == "taken"
        box.ran.append(words)
        return b"" if box.works else None

    monkeypatch.setattr(box_guard, "command", command)

    def ask(number="a" * 32, at=None):
        text = json.dumps({"id": number, "at": box.now if at is None else at})
        box_guard.REQUEST.write_text(text)

    def run():
        assert box_guard.main() == 0
        return json.loads((tmp_path / "SITE/updater/box.json").read_text())["reboot"]

    def ready(**more):
        (tmp_path / "STATE/guard.json").write_text(json.dumps({"ready": True, **more}))

    box.ask, box.run, box.ready = ask, run, ready
    ready()
    return box


def test_guard_restarts_the_box_once_for_an_order(restarting):
    box = restarting
    assert box.run() == {"able": True} and not box.ran
    box.ask()
    assert box.run() == {"able": True, "id": "a" * 32, "state": "taken"}
    assert box.ran == [("systemctl", "reboot")]
    # The request still lies there after the restart, and a minute later.
    box.now += 60
    assert box.run()["state"] == "taken" and len(box.ran) == 1
    box.ask("b" * 32)
    assert "less than 10 minutes" in box.run()["why"] and len(box.ran) == 1
    box.now += 600
    box.ask("c" * 32)
    assert box.run()["state"] == "taken" and len(box.ran) == 2


def test_guard_refuses_to_restart_at_a_bad_moment(restarting, monkeypatch):
    box = restarting
    box.ask("1" * 32, at=box.now - 3600)
    assert "too late" in box.run()["why"]
    box.ready(ready=False)
    box.ask("2" * 32)
    assert "being set up" in box.run()["why"]
    box.ready()
    monkeypatch.setattr(box_guard, "updating", lambda: True)
    box.ask("3" * 32)
    assert "installing updates" in box.run()["why"]
    monkeypatch.setattr(box_guard, "updating", lambda: False)
    monkeypatch.setattr(box_guard, "installing", lambda: True)
    box.ask("4" * 32)
    assert "installing updates" in box.run()["why"]
    assert not box.ran
    monkeypatch.setattr(box_guard, "installing", lambda: False)
    box.works = False
    box.ask("5" * 32)
    said = box.run()
    assert said["state"] == "refused" and "did not restart" in said["why"]


def test_guard_never_restarts_a_computer_somebody_else_set_up(restarting):
    (restarting.path / "STATE/managed-disk").unlink()
    restarting.ask()
    assert restarting.run() == {"able": False} and not restarting.ran


def test_guard_does_not_trust_the_request_file(restarting):
    box, place = restarting, box_guard.REQUEST
    # A folder of that name must not stop the guard.
    place.mkdir()
    assert box_guard.asked() is None
    place.rmdir()
    good = {"id": "a" * 32, "at": box.now}
    for bad in (
        "",
        "[]",
        "[" * 400,
        json.dumps({**good, "id": "../x"}),
        json.dumps({**good, "at": True}),
        json.dumps({**good, "at": "now"}),
        json.dumps({"x": "y" * 600, **good}),
    ):
        place.write_text(bad)
        assert box.run() == {"able": True}
    place.unlink()
    (box.path / "real").write_text(json.dumps(good))
    place.symlink_to(box.path / "real")
    assert box.run() == {"able": True}
    place.unlink()
    os.mkfifo(place)  # reading it would wait for ever
    assert box.run() == {"able": True}
    assert not box.ran


def test_guard_sees_ubuntus_package_manager_at_work(tmp_path, monkeypatch):
    lock = tmp_path / "lock"
    monkeypatch.setattr(box_guard, "LOCKS", (lock,))
    assert not box_guard.installing()
    lock.touch()
    assert not box_guard.installing()
    code = "import fcntl,sys; f=open(sys.argv[1],'r+b'); fcntl.lockf(f,fcntl.LOCK_EX); print(1,flush=True); input()"
    with subprocess.Popen(
        [sys.executable, "-c", code, str(lock)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
    ) as other:
        other.stdout.readline()
        assert box_guard.installing()
        other.stdin.close()


def test_guard_picks_the_systems_warnings_for_the_connectors_log(tmp_path, monkeypatch):
    def entry(cursor, message, priority="4", who="kernel"):
        return json.dumps(
            {
                "__CURSOR": cursor,
                "__REALTIME_TIMESTAMP": "1800000000123456",
                "PRIORITY": priority,
                "SYSLOG_IDENTIFIER": who,
                "MESSAGE": message,
            }
        )

    asked, answers = [], []

    def text(*words, **options):
        asked.append(words)
        return answers.pop(0)

    monkeypatch.setattr(box_guard, "text", text)
    state = {}
    answers.append(
        "\n".join(
            [
                entry("c1", "eth0: link is down"),
                entry("c2", "[UFW BLOCK] IN=eth0 SRC=192.0.2.9"),
                entry("c3", [1, 2]),
                "not json",
                entry("c4", "Out of memory", "2"),
                entry("c5", "Failed to start docker", "3", "systemd"),
            ]
        )
    )
    lines = box_guard.warnings(state)
    assert [(n["id"], n["l"], n["m"]) for n in lines] == [
        (1, "warning", "eth0: link is down"),
        (2, "critical", "Out of memory"),
        (3, "error", "Failed to start docker"),
    ]
    assert "--since=-1d" in asked[0] and state["log_cursor"] == "c5"
    # The journal was rotated away: numbers go on, so nothing is taken for old.
    answers += [None, entry("d1", "eth0: link is up")]
    assert box_guard.warnings(state)[0]["id"] == 4
    assert "--after-cursor=c5" in asked[1] and "--since=-1d" in asked[2]


def test_the_connector_reads_what_the_guard_writes(restarting, monkeypatch):
    """Both halves together: order, request file, report and log lines."""
    box = restarting
    folder = box.path / "SITE/updater"
    state = box.path / "connector"
    state.mkdir()
    monkeypatch.setattr(site_box, "folder", lambda: folder)
    monkeypatch.setattr(site_box, "_looked", {"at": None, "stamp": None})
    monkeypatch.setattr(box_guard, "REQUEST", state / site_box.REQUEST)
    monkeypatch.setattr(box_guard.time, "time", lambda: box.now)
    line = {"id": 1, "t": box.now, "s": "kernel", "l": "warning", "m": "link is down"}
    monkeypatch.setattr(box_guard, "warnings", lambda state: [line])
    power = site_box.Power(state, "docker")

    def report():
        box.run()
        power.guard(json.loads((folder / site_box.REPORT).read_text()))

    report()
    assert power.message()["reboot"] is True
    assert site_box.computer_log() == [line]
    monkeypatch.setattr(site_box.time, "time", lambda: box.now)
    power.take({"id": "e" * 32, "what": "computer"})
    assert power.message()["answer"]["state"] == "taken"
    report()
    assert box.ran == [("systemctl", "reboot")]
    power.take({"id": "f" * 32, "what": "computer"})
    report()
    answer = power.message()["answer"]
    assert answer["state"] == "refused" and "less than 10 minutes" in answer["why"]
