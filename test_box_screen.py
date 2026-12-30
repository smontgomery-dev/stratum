"""The repair menu on a box's own screen: what it changes, and that it is no way in."""

import ast
import errno
import json
import os
import pty
import random
import re
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
import yaml

import box_guard
import box_screen
import box_security

GOOD = ("enp1s0", "192.0.2.20", "255.255.255.0", "192.0.2.1", "192.0.2.53")
NOW = {
    "card": "enp1s0",
    "address": "192.0.2.7/24",
    "router": "192.0.2.1",
    "dns": ["192.0.2.53"],
    "fixed": False,
}


def used(tmp):
    """What network() would find: the fixed address once it is written."""
    fixed = tmp / "netplan" / box_screen.FIXED
    found = fixed.exists() and re.search(r"addresses: \[(.*?/.*?)\]", fixed.read_text())
    return {**NOW, "address": found[1], "fixed": True} if found else dict(NOW)


@pytest.fixture
def box(tmp_path, monkeypatch):
    """A made-up box: two cards, its folders, and every command it would run."""
    for name in ("SITE", "HOME", "STATE", "NETPLAN", "CARDS", "VOLUME"):
        folder = tmp_path / name.lower()
        folder.mkdir()
        monkeypatch.setattr(box_screen, name, folder)
    monkeypatch.setattr(box_screen, "LOG", tmp_path / "log")
    for name, cable in (("enp1s0", "1"), ("enp2s0", "0"), ("docker0", "1")):
        card = tmp_path / "cards" / name
        card.mkdir()
        (card / "type").write_text("1\n")
        (card / "carrier").write_text(cable + "\n")
        (card / "address").write_text("52:54:00:00:00:01\n")
        if name != "docker0":
            (card / "device").mkdir()
    (tmp_path / "home/box-setup.sh").write_text("HUB='hub.example.net'\n")
    (tmp_path / "state/managed-disk").touch()
    ran: list = []

    def command(*words, timeout=60):
        ran.append(words)
        return 0, ""

    monkeypatch.setattr(box_screen, "command", command)
    monkeypatch.setattr(box_screen, "network", lambda: used(tmp_path))
    monkeypatch.setattr(box_screen, "network_test", lambda say=None: None)
    monkeypatch.setattr(box_screen, "SETTLE", 0)
    return tmp_path, ran


# ------------------------------------------------------------- what may be typed


def test_settings_become_a_netplan_file(box):
    chosen = box_screen.settings(*GOOD[:4], "192.0.2.53, 9.9.9.9")
    card = yaml.safe_load(box_screen.plan(chosen))["network"]["ethernets"]["enp1s0"]
    assert card == {
        "dhcp4": False,
        "dhcp6": False,
        "addresses": ["192.0.2.20/24"],
        "routes": [{"to": "default", "via": "192.0.2.1"}],
        "nameservers": {"addresses": ["192.0.2.53", "9.9.9.9"]},
    }
    # The mask in either way of writing it, also behind the address.
    for typed in (("192.0.2.20", "24"), ("192.0.2.20", "/24"), ("192.0.2.20/24", "")):
        other = box_screen.settings("enp1s0", *typed, *GOOD[3:])
        assert other["address"] == "192.0.2.20/24"


@pytest.mark.parametrize(
    ("place", "value", "words"),
    [
        (0, "docker0", "socket"),
        (0, "../x", "socket"),
        (1, "", "Address"),
        (1, "192.0.2.300", "Address"),
        (1, "127.0.0.1", "Address"),
        (1, "224.0.0.5", "Address"),
        (1, "192.0.2.0", "Address"),
        (1, "192.0.2.255", "Address"),
        (1, "192.0.2.20]\n", "Address"),
        (2, "255.0.255.0", "Subnet mask"),
        (2, "33", "Subnet mask"),
        (2, "0", "Subnet mask"),
        (3, "198.51.100.1", "Router"),
        (3, "192.0.2.20", "Router"),
        (4, "", "DNS server"),
        (4, "1.1.1.1 1.0.0.1 9.9.9.9", "DNS server"),
        (4, "127.0.0.53", "DNS server"),
    ],
)
def test_settings_that_cannot_work_are_refused(box, place, value, words):
    typed = list(GOOD)
    typed[place] = value
    with pytest.raises(box_screen.Wrong, match=words):
        box_screen.settings(*typed)


# ----------------------------------------------------------- keeping and going back


def saved(tmp):
    return {p.name: p.read_text() for p in sorted((tmp / "netplan").iterdir())}


def test_a_kept_change_is_written_and_reported(box):
    tmp, ran = box
    change = box_screen.Change()
    assert change.hold() and change.fixed(box_screen.settings(*GOOD))
    change.keep("fixed address 192.0.2.20/24")
    change.release()
    assert list(saved(tmp)) == [box_screen.FIXED]
    assert (tmp / "netplan" / box_screen.FIXED).stat().st_mode & 0o777 == 0o600
    assert ("sh", str(tmp / "home/box-setup.sh"), "capture", "enp1s0") in ran
    assert not (tmp / "state/network.before").exists()
    event = json.loads((tmp / "state/screen-events").read_text())
    assert event["detail"] == "fixed address 192.0.2.20/24"


def test_an_undone_change_leaves_the_files_as_they_were(box):
    tmp, _ran = box
    (tmp / "netplan" / box_screen.CAPTURE).write_text("the listening cards\n")
    before = saved(tmp)
    for work in (
        lambda c: c.fixed(box_screen.settings(*GOOD)),
        lambda c: c.automatic(),
    ):
        change = box_screen.Change()
        assert change.hold()
        work(change)
        assert saved(tmp) != before
        change.undo()
        change.release()
        assert saved(tmp) == before


def test_a_power_cut_before_keeping_goes_back(box):
    tmp, ran = box
    change = box_screen.Change()
    assert change.hold() and change.fixed(box_screen.settings(*GOOD))
    change.release()  # the power went
    ran.clear()
    box_screen.recover()
    assert saved(tmp) == {} and ("netplan", "apply") in ran
    ran.clear()
    box_screen.recover()
    assert not ran


# ------------------------------------------------------------------- error codes


@pytest.fixture
def line(box, monkeypatch):
    """network_test with a line that can be broken in one place."""
    monkeypatch.undo()
    tmp, _ran = box
    state = {
        "now": dict(NOW),
        "wired": [{"name": "enp1s0", "cable": True, "mac": ""}],
        "finds": 0,
        "router": True,
        "answer": None,
    }
    monkeypatch.setattr(box_screen, "SITE", tmp / "site")
    monkeypatch.setattr(box_screen, "HOME", tmp / "home")
    monkeypatch.setattr(box_screen, "STATE", tmp / "state")
    monkeypatch.setattr(box_screen, "network", lambda: state["now"])
    monkeypatch.setattr(box_screen, "cards", lambda: state["wired"])
    monkeypatch.setattr(box_screen, "command", lambda *w, **k: (state["finds"], ""))
    monkeypatch.setattr(box_screen, "router_answers", lambda now: state["router"])
    monkeypatch.setattr(box_screen, "answers", lambda host: state["answer"])
    return tmp, state


def test_every_break_has_its_own_code(line):
    _tmp, state = line
    whole = dict(state)
    for broken, code in (
        ({}, None),
        ({"wired": [{"name": "enp1s0", "cable": False, "mac": ""}]}, "N1"),
        ({"now": {**NOW, "address": ""}}, "N2"),
        ({"finds": 2, "router": False}, "N3"),
        ({"answer": "N5", "router": False}, "N3"),
        ({"finds": 2}, "N4"),
        ({"answer": "N5"}, "N5"),
        ({"answer": "N6"}, "N6"),
        ({"answer": "N7"}, "N7"),
        # A router that answers no ping is no problem while Stratum answers.
        ({"router": False}, None),
    ):
        state.update(whole)
        state.update(broken)
        assert box_screen.network_test() == code, broken


def test_the_sensor_has_codes_too(line):
    tmp, _state = line
    assert box_screen.sensor_test() == "S1"
    (tmp / "site/connector-secrets/site").mkdir(parents=True)
    (tmp / "site/connector-secrets/site/claim").write_text("ABCD\n")
    assert box_screen.sensor_test() == "S4"
    (tmp / "state/ready").touch()
    # The words of stratum-site status (install-site.sh).
    said = re.findall(
        r'say "  State        (.*?)"', Path("install-site.sh").read_text("utf-8")
    )
    codes = [box_screen.sensor_test(words) for words in said]
    # Connected, rejected, uninstalled, no link now, nothing said yet, stopped.
    assert codes == [None, "S3", "S3", "S5", None, "S2"]


def test_every_code_is_in_the_guide():
    guide = Path("docs/connector-box.md").read_text("utf-8")
    rows = dict(re.findall(r"^\| ([NS]\d) \| ([^|]+) \|", guide, re.MULTILINE))
    assert rows == {code: what for code, (what, _todo) in box_screen.PROBLEMS.items()}


def test_who_answers_is_checked(box, tmp_path):
    """A server with another certificate is told from the one the box belongs to."""
    import datetime
    import ssl

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    def made(name, start=-1, end=1):
        key = ec.generate_private_key(ec.SECP256R1())
        who = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
        today = datetime.datetime.now(datetime.UTC)
        cert = (
            x509.CertificateBuilder()
            .subject_name(who)
            .issuer_name(who)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(today + datetime.timedelta(days=start))
            .not_valid_after(today + datetime.timedelta(days=end))
            .add_extension(x509.BasicConstraints(True, None), True)
            .sign(key, hashes.SHA256())
        )
        pem = tmp_path / f"{name}.pem"
        chain = cert.public_bytes(serialization.Encoding.PEM)
        pem.write_bytes(
            chain
            + key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        return pem, chain

    def ask(pem, authority):
        folder = tmp_path / "site/connector-secrets/site"
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "ca.pem").unlink(missing_ok=True)
        if authority:
            (folder / "ca.pem").write_bytes(authority)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(pem)
        with socket.create_server(("127.0.0.1", 0)) as server:

            def serve():
                while True:
                    try:
                        link, _ = server.accept()
                    except OSError:
                        return
                    try:
                        context.wrap_socket(link, server_side=True).close()
                    except OSError:
                        link.close()

            threading.Thread(target=serve, daemon=True).start()
            code = box_screen.answers("127.0.0.1", server.getsockname()[1])
            server.shutdown(socket.SHUT_RDWR)
        return code

    hub, own = made("hub")
    filter_, _ = made("filter")
    late, late_own = made("late", 5, 9)
    assert ask(hub, own) is None
    assert ask(filter_, own) == "N7"
    assert ask(late, late_own) == "N8"
    # Before pairing the box has nothing to compare with.
    assert ask(hub, None) is None
    with socket.create_server(("127.0.0.1", 0)) as gone:
        port = gone.getsockname()[1]
    assert box_screen.answers("127.0.0.1", port) == "N6"


# --------------------------------------------------------------- at the keyboard


class Terminal:
    """The menu on a real terminal, with somebody typing."""

    def __init__(self):
        self.person, self.box = pty.openpty()
        os.set_blocking(self.person, False)
        self.screen = box_screen.Screen(self.box, self.box)
        self.text = ""

    def read(self):
        try:
            while data := os.read(self.person, 65536):
                self.text += data.decode("ascii")
        except BlockingIOError:
            pass
        except OSError as error:
            assert error.errno == errno.EIO

    def wait(self, words, seconds=10):
        until = time.monotonic() + seconds
        while words not in self.text:
            assert time.monotonic() < until, (words, self.text[-1500:])
            self.read()
            time.sleep(0.01)

    def type(self, keys, words):
        """Press these, then wait until the screen shows the words."""
        self.read()
        self.text = ""
        os.write(self.person, keys.encode())
        self.wait(words)

    def close(self):
        for handle in (self.person, self.box):
            os.close(handle)


@pytest.fixture
def terminal():
    made = Terminal()
    box_screen.tty.setraw(made.box)
    yield made
    made.close()


DOWN, ENTER, ESC, BACK = "\x1b[B", "\r", "\x1b", "\x7f"


def opened(terminal):
    worker = threading.Thread(target=box_screen.Menu(terminal.screen).open, daemon=True)
    worker.start()
    terminal.wait("Restart this relay")
    return worker


def test_a_fixed_address_from_the_keyboard(box, terminal):
    tmp, ran = box
    worker = opened(terminal)
    terminal.type(ENTER, "Automatic (DHCP)")
    terminal.type(DOWN + ENTER, "Use these settings")
    # What is in use is filled in. Letters and shell signs are not taken.
    terminal.type(BACK * 12 + "10.0.0.5; rm -rf $(x)", "10.0.0.5")
    terminal.type(DOWN * 5 + ENTER, "Router: 192.0.2.1 is not in the relay's network")
    terminal.type(BACK * 12 + "10.0.0.1", "10.0.0.1_")
    terminal.type(DOWN * 3 + ENTER, "Saved. The relay reaches Stratum.")
    assert "addresses: [10.0.0.5/24]" in saved(tmp)[box_screen.FIXED]
    terminal.type(ENTER, "Repair menu")
    terminal.type(ESC, "")
    worker.join(5)
    assert not worker.is_alive()
    assert {words[0] for words in ran} == {"sh", "netplan"}


@pytest.mark.parametrize("answer", ["back", "keep", "nobody"])
def test_settings_without_a_connection(box, terminal, monkeypatch, answer):
    tmp, _ran = box
    monkeypatch.setattr(box_screen, "network_test", lambda say=None: "N5")
    if answer == "nobody":
        monkeypatch.setattr(box_screen, "DECIDE", 1)
    menu = box_screen.Menu(terminal.screen)
    wanted = box_screen.settings(*GOOD)
    worker = threading.Thread(
        target=menu.change, args=("words", lambda c: c.fixed(wanted)), daemon=True
    )
    worker.start()
    terminal.wait("Error code:   N5")
    if answer == "keep":
        terminal.type(DOWN + ENTER, "Saved, without a connection")
    elif answer == "back":
        terminal.type(ENTER, "The old settings are back.")
    else:
        terminal.wait("The old settings are back.")
    assert bool(saved(tmp)) == (answer == "keep")
    assert (tmp / "state/screen-events").exists() == (answer == "keep")
    terminal.type(ENTER, "")
    worker.join(5)
    assert not worker.is_alive()


def test_nobody_gets_out_of_the_menu(box, terminal, monkeypatch):
    """Ten thousand keys, signals, escape sequences and bytes: it goes on, and
    runs nothing but its own few commands with nothing but addresses in them."""
    _tmp, ran = box
    monkeypatch.setattr(box_screen.time, "sleep", lambda seconds: None)
    menu = box_screen.Menu(terminal.screen)
    stop, broke = threading.Event(), []

    def run():
        try:
            while not stop.is_set():
                menu.open()
        except Exception as error:  # noqa: BLE001 - the test is about any
            broke.append(repr(error))

    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    chance = random.Random(20261228)
    pieces = [DOWN, "\x1b[A", "\x1b[C", ENTER, ENTER, ESC, BACK, "\t", "\x03", "\x1a",
              "\x1c", "\x04", "\x1b[[A", "\x1b[15~", "\x1bOP", "\x1b[", "\x1b[999999999;",
              "\x00", "\xff", ";", "$(id)", "`", "|", "\n", "1", "9", ".", "/", ",", " ",
              "a", "{", "'", '"', "\x9b", "\x1b]0;x\x07"]  # fmt: skip
    for _ in range(10_000):
        try:
            os.write(terminal.person, chance.choice(pieces).encode("latin-1"))
        except BlockingIOError:
            time.sleep(0)
        terminal.read()
        assert not broke
    stop.set()
    until = time.monotonic() + 20
    while worker.is_alive() and time.monotonic() < until:
        try:
            os.write(terminal.person, ESC.encode())
        except BlockingIOError:
            pass
        terminal.read()
        worker.join(0.1)
    assert not worker.is_alive() and not broke
    assert ran
    for words in ran:
        assert words[0] in ("sh", "netplan", "systemctl", "stratum-site")
        assert words[0] != "sh" or words[2:] in (
            ("capture", "enp1s0"),
            ("capture", "enp2s0"),
        )


def test_settings_that_did_not_take_are_not_kept(box, terminal, monkeypatch):
    """Stratum answers, but the box still uses another address than the typed one."""
    tmp, _ran = box
    monkeypatch.setattr(box_screen, "network", lambda: dict(NOW))
    menu = box_screen.Menu(terminal.screen)
    wanted = box_screen.settings(*GOOD)
    worker = threading.Thread(
        target=menu.change,
        args=("words", lambda c: c.fixed(wanted), wanted["address"]),
        daemon=True,
    )
    worker.start()
    terminal.wait("The settings could not be used. The old ones are back.")
    assert saved(tmp) == {} and not (tmp / "state/screen-events").exists()
    terminal.type(ENTER, "")
    worker.join(5)


def test_what_it_runs_leaves_files_others_can_read():
    """systemd-networkd reads what netplan writes, and it is not root."""
    before = os.umask(0o077)
    try:
        assert box_screen.command("sh", "-c", "umask") == (0, "0022\n")
    finally:
        os.umask(before)


def test_the_chosen_socket_counts(box, monkeypatch):
    """Without its cable, the address of another card is not the box's own."""
    tmp, _ran = box
    monkeypatch.undo()
    monkeypatch.setattr(box_screen, "NETPLAN", tmp / "netplan")
    monkeypatch.setattr(box_screen, "CARDS", tmp / "cards")
    said = {
        "route": "default via 198.51.100.1 dev enp2s0\n",
        "address": "3: enp2s0 inet 198.51.100.9/24 scope global\n",
    }
    # As it stands without a fixed address, and with one on the first socket.
    monkeypatch.setattr(
        box_screen,
        "command",
        lambda *w, **k: (
            0,
            said["route"]
            if "route" in w
            else said["address"]
            if "address" in w
            else "",
        ),
    )
    assert box_screen.network()["address"] == "198.51.100.9/24"
    chosen = box_screen.settings(*GOOD)
    (tmp / "netplan" / box_screen.FIXED).write_text(box_screen.plan(chosen))
    now = box_screen.network()
    assert (now["card"], now["address"], now["router"]) == ("enp1s0", "", "")


def test_the_whole_program_takes_no_signal_and_ends_with_its_terminal(tmp_path):
    """Started as systemd does it. Ctrl-C, Ctrl-Z, Ctrl-\\ and Ctrl-D are only keys."""
    if not box_screen.shutil.which("ip", path=box_screen.PATH):
        pytest.skip("ip is missing")
    person, side = pty.openpty()
    program = subprocess.Popen(
        [sys.executable, "-I", "box_screen.py"],
        stdin=side,
        stdout=side,
        stderr=subprocess.PIPE,
        start_new_session=True,
        preexec_fn=lambda: box_screen.fcntl.ioctl(0, box_screen.termios.TIOCSCTTY, 0),  # noqa: PLW1509
    )
    os.close(side)
    try:
        until, text = time.monotonic() + 10, b""
        while b"Address:" not in text and time.monotonic() < until:
            text += os.read(person, 4096)
        assert b"Address:" in text
        # Not a box that Stratum installed: there is no menu to open.
        assert b"repair menu" not in text
        os.write(person, b"\x03\x1a\x1c\x04\r")
        time.sleep(1)
        assert program.poll() is None
    finally:
        os.close(person)
        program.wait(10)
        program.stderr.close()


def test_text_from_elsewhere_cannot_draw():
    assert box_screen.plain("a\x1b[2Jb\x9bc\nd\u202e") == "a [2Jb c d"


def test_the_first_screen(box, monkeypatch):
    tmp, _ran = box
    assert "Setting up. This takes about ten minutes." in box_screen.overview()
    (tmp / "log").write_text(
        "x\nStratum Relay: This relay has no network connection yet.\n"
    )
    assert "This relay has no network connection yet." in box_screen.overview()
    # The reason comes before the general word, and stays while it is tried again.
    (tmp / "log").write_text(
        "---- 2026-12-30 10:00:00 setting up\n"
        "Error: The image did not build. Check this computer's internet connection\n"
        "Error: GDBus.Error:org.freedesktop.systemd1.UnitMasked: Unit packagekit.service is masked.\n"
        "Details are in /var/log/stratum-site-install.log\n\n"
        "Stratum Relay: The Stratum Relay could not be installed. It is tried again in a minute.\n"
        "\n---- 2026-12-30 10:01:00 setting up\n"
    )
    shown = " ".join(box_screen.overview())
    assert "The image did not build." in shown and "could not be installed" not in shown
    secrets = tmp / "site/connector-secrets/site"
    secrets.mkdir(parents=True)
    (secrets / "claim").write_text("ABCD-EFGH-2345-MNOP\n")
    lines = box_screen.overview()
    assert lines[0] == "Claim code:   ABCD-EFGH-2345-MNOP"
    assert not any("Serial" in line for line in lines)
    # A container writes it, so nothing else than a serial number is shown.
    (tmp / "volume/serial").write_text("ST-7K3F-9Q2M Call 555-0100\n")
    assert not any("Serial" in line for line in box_screen.overview())
    (tmp / "volume/serial").write_text("ST-7K3F-9Q2M\n")
    (tmp / "state/ready").touch()
    said = "  State        Running and connected to Stratum\n"
    monkeypatch.setattr(box_screen, "command", lambda *w, **k: (0, said))
    assert box_screen.overview() == [
        "Connected to Stratum.",
        "",
        "Address:      192.0.2.7/24",
        "Serial:       ST-7K3F-9Q2M",
    ]


def test_it_needs_nothing_but_ubuntus_python_and_no_shell():
    text = Path("box_screen.py").read_text("utf-8")
    tree = ast.parse(text)
    for node in ast.walk(tree):
        names = (
            [a.name for a in node.names]
            if isinstance(node, ast.Import)
            else [node.module]
            if isinstance(node, ast.ImportFrom)
            else []
        )
        assert all(n.split(".")[0] in sys.stdlib_module_names for n in names), names
    # No shell, and nobody but command() starts a program.
    assert "shell=" not in text and "os.system" not in text and "popen" not in text
    assert text.count("subprocess.run(") == 1


# --------------------------------------------- asked for on the relay's own page


def ask(tmp, **more):
    """What the relay leaves in its folder for the page."""
    request = {
        "id": f"{random.getrandbits(128):032x}",
        "at": int(time.time()),
        "mode": "fixed",
        "card": "enp1s0",
        "address": "192.0.2.20",
        "mask": "255.255.255.0",
        "router": "192.0.2.1",
        "dns": "192.0.2.53",
    } | more
    (tmp / "volume" / box_screen.ASKED).write_text(json.dumps(request))
    return request


@pytest.fixture
def asking(box, monkeypatch):
    tmp, ran = box
    (tmp / "state/ready").touch()
    (tmp / "site/updater").mkdir()
    monkeypatch.setattr(box_screen, "UPDATING", tmp / "journal")
    monkeypatch.setattr(box_screen.threading.Thread, "start", lambda self: None)
    monkeypatch.setattr(box_screen.time, "sleep", lambda seconds: None)
    return tmp, ran, box_screen.Remote()


def told(tmp):
    place = tmp / "site/updater" / box_screen.SAID
    assert place.stat().st_mode & 0o777 == 0o644  # the relay is not root
    return json.loads(place.read_text())


def test_the_page_sets_a_fixed_address(asking):
    tmp, ran, remote = asking
    remote.look()
    first = told(tmp)
    assert first["able"] and first["now"] == NOW and first["order"] == {}
    assert [c["name"] for c in first["cards"]] == ["enp1s0", "enp2s0"]
    request = ask(tmp)
    remote.look()
    said = told(tmp)
    assert said["order"]["id"] == request["id"] and said["order"]["state"] == "kept"
    assert said["now"]["address"] == "192.0.2.20/24" and said["now"]["fixed"]
    written = yaml.safe_load((tmp / "netplan" / box_screen.FIXED).read_text())
    assert written["network"]["ethernets"]["enp1s0"]["addresses"] == ["192.0.2.20/24"]
    assert ("sh", str(tmp / "home/box-setup.sh"), "capture", "enp1s0") in ran
    assert not (tmp / "state/network.before").exists()
    # Stratum hears of it like of a change at the keyboard.
    event = json.loads((tmp / "state/screen-events").read_text())
    assert event["detail"].startswith("fixed address 192.0.2.20/24, router 192.0.2.1")
    assert event["detail"].endswith("set on the relay's own page")


def test_the_same_request_is_used_once(asking):
    tmp, ran, remote = asking
    ask(tmp)
    remote.look()
    (tmp / "netplan" / box_screen.FIXED).unlink()  # somebody went back to DHCP since
    done = len(ran)
    for _ in range(3):
        remote.look()
    # Also a new program, after a restart of the box, does not use it again.
    box_screen.Remote().look()
    assert len(ran) == done and not (tmp / "netplan" / box_screen.FIXED).exists()
    assert told(tmp)["order"]["state"] == "kept"


def test_without_stratum_the_old_settings_come_back(asking, monkeypatch):
    tmp, _ran, remote = asking
    (tmp / "netplan" / box_screen.CAPTURE).write_text("the listening cards\n")
    before = saved(tmp)
    monkeypatch.setattr(box_screen, "network_test", lambda say=None: "N5")
    for more in ({}, {"mode": "automatic"}):
        request = ask(tmp, **more)
        remote.look()
        said = told(tmp)["order"]
        assert said["id"] == request["id"] and said["state"] == "undone"
        assert said["why"] == "The relay did not reach Stratum: Stratum Core does not answer (N5)."  # fmt: skip
        assert saved(tmp) == before
        assert not (tmp / "state/network.before").exists()
    assert not (tmp / "state/screen-events").exists()
    # Reached, but with another address than the one asked for: not kept either.
    monkeypatch.setattr(box_screen, "network_test", lambda say=None: None)
    monkeypatch.setattr(box_screen, "network", lambda: dict(NOW))
    ask(tmp)
    remote.look()
    assert told(tmp)["order"]["why"] == "The relay did not get this address."
    assert saved(tmp) == before
    # Netplan does not take them: back as well.
    monkeypatch.setattr(box_screen, "command", lambda *w, **k: (1, ""))
    ask(tmp)
    remote.look()
    assert told(tmp)["order"]["state"] == "undone" and saved(tmp) == before


def test_a_power_cut_in_the_middle_goes_back_and_is_not_tried_again(asking, monkeypatch):  # fmt: skip
    tmp, _ran, remote = asking
    request = ask(tmp)

    def cut(say=None):
        raise KeyboardInterrupt  # the power goes while it tests

    with monkeypatch.context() as patch:
        patch.setattr(box_screen, "network_test", cut)
        patch.setattr(box_screen.Change, "undo", lambda self: None)
        with pytest.raises(KeyboardInterrupt):
            remote.look()
    assert (tmp / "netplan" / box_screen.FIXED).exists()
    assert json.loads((tmp / "state" / box_screen.ORDER).read_text())["state"] == "taken"  # fmt: skip
    # The box starts again: main() calls recover(), then the loop starts Remote.
    box_screen.recover()
    again = box_screen.Remote()
    again.look()
    assert not (tmp / "netplan" / box_screen.FIXED).exists()
    said = told(tmp)["order"]
    assert said["id"] == request["id"] and said["state"] == "undone"
    assert said["why"] == "The relay restarted in the middle."


@pytest.mark.parametrize(
    ("change", "words"),
    [
        ({"address": "192.0.2.20; reboot"}, "Address: type four numbers"),
        ({"address": "192.0.2.255"}, "is not for a device"),
        ({"router": "198.51.100.1"}, "is not in the relay's network"),
        ({"card": "docker0"}, "Choose a network socket"),
        ({"card": "../../etc/passwd"}, "Choose a network socket"),
        ({"card": "enp1s0:\n      dhcp4: true"}, "Choose a network socket"),
        ({"dns": "192.0.2.53\n      search: [evil.example]"}, "DNS server"),
        ({"mask": "0"}, "Subnet mask"),
        ({"mode": "bridge"}, "Choose a fixed or an automatic address"),
        ({"at": int(time.time()) - 700}, "came too late"),
        ({"at": int(time.time()) + 86400}, "came too late"),
    ],
)
def test_requests_that_cannot_work_are_refused(asking, change, words):
    tmp, ran, remote = asking
    request = ask(tmp, **change)
    remote.look()
    said = told(tmp)["order"]
    assert said["id"] == request["id"] and said["state"] == "refused"
    assert words in said["why"]
    assert not ran and not saved(tmp) and not (tmp / "state/screen-events").exists()


def test_when_no_request_is_taken(asking, monkeypatch):
    tmp, ran, remote = asking
    # During an update of the install.
    (tmp / "journal").touch()
    ask(tmp)
    remote.look()
    assert "installing an update" in told(tmp)["order"]["why"]
    (tmp / "journal").unlink()
    # Before the box is set up, and on a computer whose network is somebody else's.
    (tmp / "state/ready").unlink()
    ask(tmp)
    remote.look()
    assert "still being set up" in told(tmp)["order"]["why"]
    assert told(tmp)["able"] is False
    (tmp / "state/ready").touch()
    (tmp / "state/managed-disk").unlink()
    ask(tmp)
    remote.look()
    assert "not set by Stratum" in told(tmp)["order"]["why"]
    (tmp / "state/managed-disk").touch()
    # While somebody changes the network at the screen, or setup sorts the cards.
    monkeypatch.setattr(box_screen.Change, "hold", lambda self: False)
    ask(tmp)
    remote.look()
    assert "sorting its network cards" in told(tmp)["order"]["why"]
    assert not ran and not saved(tmp)


def test_what_lies_in_the_relays_folder_is_not_trusted(asking):
    tmp, ran, remote = asking
    place = tmp / "volume" / box_screen.ASKED
    good = ask(tmp)
    for content in (
        b"",
        b"not json",
        b"[1, 2]",
        b'"text"',
        b"[" * 5000,
        json.dumps(good | {"id": "A" * 32}).encode(),
        json.dumps(good | {"id": "../" * 8}).encode(),
        json.dumps(good | {"at": "now"}).encode(),
        json.dumps(good | {"at": True}).encode(),
        json.dumps(good | {"address": ["192.0.2.20"]}).encode(),
        json.dumps(good | {"dns": "1" * 65}).encode(),
        json.dumps(good | {"more": "x" * 3000}).encode(),
    ):
        place.write_bytes(content)
        assert box_screen.asked() is None, content[:40]
    # A link to a file only root reads, a folder and a pipe are not opened or read.
    secret = tmp / "state/secret"
    secret.write_text(json.dumps(good))
    place.unlink()
    place.symlink_to(secret)
    assert box_screen.asked() is None
    place.unlink()
    place.mkdir()
    assert box_screen.asked() is None
    place.rmdir()
    os.mkfifo(place)
    assert box_screen.asked() is None
    remote.look()
    assert not ran and told(tmp)["order"] == {}
    # Nothing of the request but checked values is ever written or run.
    place.unlink()
    ask(tmp, card="enp1s0", address="192.0.2.20/24", mask="", dns="192.0.2.53, 192.0.2.54")  # fmt: skip
    remote.look()
    assert told(tmp)["order"]["state"] == "kept"
    text = (tmp / "netplan" / box_screen.FIXED).read_text()
    assert text == box_screen.plan(box_screen.settings("enp1s0", "192.0.2.20/24", "", "192.0.2.1", "192.0.2.53 192.0.2.54"))  # fmt: skip
    for words in ran:
        assert words[0] in ("sh", "netplan") and "192.0.2" not in " ".join(words)


# --------------------------------------------------------------- setup and guard


def test_the_box_starts_it_on_its_screen(tmp_path):
    text = Path("box-setup.sh").read_text("utf-8")
    functions = text[: text.index("\ncase ${1:-} in\n    check|")]
    done = subprocess.run(
        ["sh", "-c", functions + "\nunits\n"],
        env={"STRATUM_BOX_ROOT": str(tmp_path), "PATH": os.environ["PATH"]},
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    unit = tmp_path / "etc/systemd/system/stratum-box-screen.service"
    lines = unit.read_text().splitlines()
    for line in ("StandardInput=tty-force", "TTYPath=/dev/tty1", "Restart=always",
                 "StandardError=journal", "NoNewPrivileges=yes"):  # fmt: skip
        assert line in lines
    start = next(line for line in lines if line.startswith("ExecStart="))
    assert "/opt/stratum-site/box_screen.py" in start
    assert "/opt/stratum-box/box_screen.py" in start and "python3 -I" in start
    assert "box_screen.py" in re.search(r'^FILES="(.*)"$', text, re.MULTILINE)[1]


def test_a_change_at_the_box_reaches_stratum():
    state = {"ready": True}
    guard = box_guard.Guard(state, 1_800_000_000, 1000.0)
    guard.screen(['{"at": 1, "detail": "fixed address 192.0.2.20/24"}', "{", "[]", ""])
    assert [(e["kind"], e["detail"]) for e in state["events"]] == [
        ("network", "fixed address 192.0.2.20/24")
    ]
    assert "network" in box_security.KINDS
    assert list(box_security._events(state["events"], 1_800_000_000))
