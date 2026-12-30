"""The screen of a Stratum box, and the small repair menu behind it.

A box has no accounts, no SSH and no login prompt, so a wrong network setting could
leave it out of reach. Whoever stands at the box with a keyboard can do four things
here, and nothing else: see the state and the claim code, set the box's own network
address, test the connection to Stratum, and restart the box.

Anyone who can touch the keyboard can use it, so it is made for strangers:
- It runs no command that was typed. Typed text is digits, dots, slashes, commas and
  spaces, becomes IPv4 addresses (ipaddress) or is refused, and only then is written.
- It shows nothing secret, and there is no way to change which Stratum server the box
  belongs to. A network that leads elsewhere gets nowhere: the sensor knows its server
  by the authority it was paired with.
- New network settings that do not reach Stratum are taken back by themselves unless
  someone says to keep them, also after a power cut in between.
- What was changed is reported to Stratum through the guard (box_guard.py).

The relay's own page on TCP 447 can ask for the same network settings (Remote, below).
The relay runs in a container without rights, so it leaves a request in its own folder,
and this program treats that file like the keyboard: as text from a stranger. Nobody
stands at the screen then, so such settings stay only when the relay reaches Stratum.

Run as root by stratum-box-screen.service (box-setup.sh) on tty1. The standard library
only, with "python3 -I" of Ubuntu.
"""

import fcntl
import ipaddress
import json
import os
import re
import select
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import termios
import threading
import time
import tty
from pathlib import Path

SITE = Path("/opt/stratum-site")
HOME = Path("/opt/stratum-box")
STATE = Path("/var/lib/stratum-box")
# The sensor's own state, as the host sees it.
VOLUME = Path("/var/lib/docker/volumes/stratum-site_updates/_data")
LOG = Path("/var/log/stratum-box.log")
NETPLAN = Path("/etc/netplan")
CARDS = Path("/sys/class/net")
FIXED = "70-stratum-address.yaml"  # a fixed address set here
CAPTURE = "60-stratum-capture.yaml"  # the cards that only listen (box-setup.sh)
PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
VT_LOCKSWITCH = 0x560B

LOOK_EVERY = 10  # seconds between looks at the state
IDLE = 180  # seconds without a key until the menu closes
DECIDE = 120  # seconds to say that settings without a connection stay
SETTLE = 45  # seconds a card gets for its address
WIDTH = 76

# The code someone reads out on the phone: (what is wrong, what to do).
# docs/connector-box.md has the same table.
PROBLEMS = {
    "N1": ("No network cable", "Plug in the cable, or try another socket and cable."),
    "N2": (
        "The relay has no network address",
        "Try the other socket. If this network has no DHCP, set a fixed address here.",
    ),
    "N3": (
        "The router does not answer",
        "Check the router's address and the subnet mask, and which socket is used.",
    ),
    "N4": (
        "The name of Stratum Core was not found",
        "Check the DNS server. The firewall may block DNS (port 53).",
    ),
    "N5": (
        "Stratum Core does not answer",
        "Allow outgoing TCP 443 from this relay in the firewall.",
    ),
    "N6": (
        "The connection was refused",
        "Check that Stratum Core runs, and that the firewall lets the relay out.",
    ),
    "N7": (
        "Something else answers in place of Stratum Core",
        "Turn off web filtering (HTTPS inspection) for this relay in the firewall.",
    ),
    "N8": (
        "The clock of the relay is wrong",
        "Allow outgoing NTP (UDP 123). The battery on the board may be empty.",
    ),
    "S1": (
        "The Stratum Relay is still being set up",
        "Wait ten minutes. The network is fine.",
    ),
    "S2": ("The Stratum Relay is not running", "Restart the relay from this menu."),
    "S3": (
        "Stratum does not accept this relay",
        "It was removed in Stratum. It has to be set up again.",
    ),
    "S4": (
        "The claim code was not entered yet",
        "Enter the code from the first screen in Stratum.",
    ),
    "S5": (
        "The network is fine, but the relay is not connected",
        "It keeps trying. Wait two minutes and test again.",
    ),
}


# ----------------------------------------------------------------- the computer


def command(*words, timeout=60):
    """(how it ended, its output). Never a shell, and never the keyboard."""
    try:
        done = subprocess.run(
            words,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=timeout,
            check=False,
            env={"LC_ALL": "C", "PATH": PATH},
            # Netplan's files have to stay readable for systemd-networkd.
            umask=0o022,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None, ""
    return done.returncode, done.stdout.decode("utf-8", "replace")


def read(path):
    try:
        return Path(path).read_text("utf-8", "replace")
    except OSError:
        return ""


def plain(words, limit=300):
    """Text from elsewhere, without anything a terminal would act on."""
    kept = "".join(ch if ch.isascii() and ch.isprintable() else " " for ch in words)
    return " ".join(kept.split())[:limit]


def server():
    """The Stratum server this box was made for. Shown and tested, never changed."""
    found = re.search(r"^CONNECTOR_HOST=(.*)$", read(SITE / ".env"), re.MULTILINE)
    if not found:
        found = re.search(r"^HUB='([^'@]*)'", read(HOME / "box-setup.sh"), re.MULTILINE)
    name = found[1].strip() if found else ""
    return name if re.fullmatch(r"[A-Za-z0-9.:-]{1,253}", name) else ""


def managed():
    """Installed by Stratum. Elsewhere the network belongs to somebody else."""
    return (STATE / "managed-disk").exists()


def cards():
    """The wired cards: [{name, cable, mac}], in the order of their names."""
    found = []
    for path in sorted(CARDS.glob("*")):
        if not (path / "device").exists() or (path / "wireless").exists():
            continue
        if read(path / "type").strip() != "1":
            continue
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,15}", path.name):
            continue
        found.append(
            {
                "name": path.name,
                "cable": read(path / "carrier").strip() == "1",
                "mac": plain(read(path / "address"), 17),
            }
        )
    return found


def network():
    """What is in use now: card, address, router, DNS and whether it is fixed."""
    route = command("ip", "-4", "route", "show", "default")[1]
    found = re.search(r"\bdev (\S+)", route)
    via = re.search(r"\bvia (\S+)", route)
    card = found[1] if found else ""
    # The socket somebody chose counts, whatever another one has.
    saved = re.search(r"^    (\S+):$", read(NETPLAN / FIXED), re.MULTILINE)
    if saved and card != saved[1]:
        card, via = saved[1], None
    address = ""
    listed = command("ip", "-4", "-o", "address", "show", "scope", "global")[1]
    for line in listed.splitlines():
        parts = line.split()
        if len(parts) < 4 or re.match(r"docker|br-|veth", parts[1]):
            continue
        if card in ("", parts[1]):
            card, address = parts[1], parts[3]
            break
    dns = []
    if card:
        said = command("resolvectl", "dns", card)[1]
        dns = re.findall(r"(?<![\d.])\d+(?:\.\d+){3}(?![\d.])", said.partition(":")[2])
    return {
        "card": card,
        "address": address,
        "router": via[1] if via else "",
        "dns": dns[:2],
        "fixed": (NETPLAN / FIXED).exists(),
    }


# ------------------------------------------------------------- what was typed


class Wrong(ValueError):
    """Typed settings that cannot work. Its text is for the person at the box."""


def address(words, name):
    try:
        value = ipaddress.IPv4Address(words.strip())
    except ValueError:
        raise Wrong(f"{name}: type four numbers with dots, like 192.168.1.20") from None
    if (
        value.is_multicast
        or value.is_loopback
        or value.is_unspecified
        or value.is_link_local
        or value.is_reserved
    ):
        raise Wrong(f"{name}: {value} cannot be used here")
    return value


def prefix(words):
    """24 of "255.255.255.0", "24" or "/24"."""
    words = words.strip().lstrip("/")
    try:
        if re.fullmatch(r"\d{1,2}", words):
            size = int(words)
        else:
            mask = int(ipaddress.IPv4Address(words))
            size = mask.bit_count()
            if mask != (0xFFFFFFFF << (32 - size)) & 0xFFFFFFFF:
                raise ValueError
    except ValueError:
        raise Wrong("Subnet mask: type it like 255.255.255.0 or 24") from None
    if not 8 <= size <= 30:
        raise Wrong("Subnet mask: between 255.0.0.0 (8) and 255.255.255.252 (30)")
    return size


def settings(card, typed_address, typed_mask, typed_router, typed_dns):
    """The checked settings, or Wrong with one sentence about the first mistake."""
    if card not in [c["name"] for c in cards()]:
        raise Wrong("Choose a network socket")
    own, _, size = typed_address.partition("/")
    own = address(own, "Address")
    net = ipaddress.IPv4Network((own, prefix(size or typed_mask)), strict=False)
    if own in (net.network_address, net.broadcast_address):
        raise Wrong(f"Address: {own} is not for a device in {net}")
    router = address(typed_router, "Router")
    if router not in net or router in (net.network_address, net.broadcast_address):
        raise Wrong(f"Router: {router} is not in the relay's network {net}")
    if router == own:
        raise Wrong("Router: this is the relay's own address")
    dns = [
        address(item, "DNS server") for item in re.split(r"[ ,]+", typed_dns) if item
    ]
    if not 1 <= len(dns) <= 2:
        raise Wrong("DNS server: type one address, or two with a space between them")
    return {
        "card": card,
        "address": f"{own}/{net.prefixlen}",
        "router": str(router),
        "dns": [str(item) for item in dns],
    }


def plan(chosen):
    """The settings as a netplan file. Every value went through settings()."""
    return (
        "# Written by box_screen.py: a fixed address set at the relay's own screen.\n"
        "network:\n  version: 2\n  ethernets:\n"
        f"    {chosen['card']}:\n"
        "      dhcp4: false\n      dhcp6: false\n"
        f"      addresses: [{chosen['address']}]\n"
        f"      routes: [{{to: default, via: {chosen['router']}}}]\n"
        f"      nameservers: {{addresses: [{', '.join(chosen['dns'])}]}}\n"
    )


# ---------------------------------------------------------- changing the network


def put(path, data, mode=0o600):
    """Write a file only root can read, in one step that a power cut cannot halve."""
    temporary = path.with_name(f".{path.name}.tmp")
    temporary.unlink(missing_ok=True)
    with os.fdopen(
        os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY, mode), "wb"
    ) as out:
        out.write(data)
        out.flush()
        os.fsync(out.fileno())
    os.chmod(temporary, mode)
    os.replace(temporary, path)
    folder = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(folder)
    finally:
        os.close(folder)


class Change:
    """One change of the network. It counts only after keep(). Until then the files as
    they were are in STATE/network.before, and undo() brings them back, also at the
    next start (recover)."""

    def __init__(self):
        self.lock = None

    def hold(self):
        """Not while box-setup.sh sorts the cards (its cards() and first())."""
        handle = open(STATE / "network.lock", "w")  # noqa: SIM115 - kept open
        until = time.monotonic() + 60
        while True:
            try:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                if time.monotonic() > until:
                    handle.close()
                    return False
                time.sleep(1)
            else:
                self.lock = handle
                return True

    def release(self):
        if self.lock:
            self.lock.close()
            self.lock = None

    def begin(self):
        before = {
            name: read(NETPLAN / name)
            for name in (FIXED, CAPTURE)
            if (NETPLAN / name).exists()
        }
        put(STATE / "network.before", json.dumps(before).encode())

    def undo(self):
        try:
            before = json.loads(read(STATE / "network.before"))
        except ValueError:
            return
        for name in (FIXED, CAPTURE):
            if name in before:
                put(NETPLAN / name, before[name].encode())
            else:
                (NETPLAN / name).unlink(missing_ok=True)
        command("netplan", "apply", timeout=120)
        (STATE / "network.before").unlink(missing_ok=True)

    def keep(self, words):
        (STATE / "network.before").unlink(missing_ok=True)
        # The guard passes it on to Stratum with its next look.
        with (STATE / "screen-events").open("a", encoding="utf-8") as out:
            out.write(json.dumps({"at": int(time.time()), "detail": words}) + "\n")

    def fixed(self, chosen):
        self.begin()
        put(NETPLAN / FIXED, plan(chosen).encode())
        return self._sort(chosen["card"])

    def automatic(self):
        """Every card asks for an address. The one that gets a router is the box's own."""
        self.begin()
        (NETPLAN / FIXED).unlink(missing_ok=True)
        (NETPLAN / CAPTURE).unlink(missing_ok=True)
        if command("netplan", "apply", timeout=120)[0] != 0:
            return False
        until = time.monotonic() + SETTLE
        while time.monotonic() < until:
            now = network()
            if now["router"]:
                return self._sort(now["card"])
            time.sleep(1)
        return True  # the test says what is wrong

    def _sort(self, card):
        """The other cards only listen. box-setup.sh knows how."""
        script = HOME / "box-setup.sh"
        if command("sh", str(script), "capture", card, timeout=120)[0] != 0:
            return False
        return command("netplan", "apply", timeout=120)[0] == 0


def recover():
    """The power went, or this program stopped, before anyone kept the settings."""
    if not (STATE / "network.before").exists():
        return
    change = Change()
    if change.hold():
        change.undo()
        change.release()


# --------------------------------------------------------- testing the connection


def answers(host, port=443):
    """None when the Stratum server answers there, else the code of the problem."""
    try:
        with socket.create_connection((host, port), 10):
            pass
    except ConnectionRefusedError:
        return "N6"
    except OSError:
        return "N5"
    return proven(host, port)


def proven(host, port=443):
    """Is it this box's server? By the authority it was paired with, or through a
    tunnel by a public certificate. Before pairing there is nothing to compare."""
    authority = SITE / "connector-secrets/site/ca.pem"
    paired = authority.is_file()
    wrong_time = False
    for own in (True, False):
        if own and not paired:
            continue
        try:
            context = ssl.create_default_context(cafile=str(authority) if own else None)
            # The hub's own certificates name it in their own way (connector_link),
            # and newer Pythons ask for more fields than its authority has.
            context.check_hostname = not own
            if own:
                context.verify_flags &= ~ssl.VERIFY_X509_STRICT
            with (
                socket.create_connection((host, port), 10) as sock,
                context.wrap_socket(sock, server_hostname=host),
            ):
                return None
        except ssl.SSLCertVerificationError as error:
            # 9: not valid yet, 10: expired
            wrong_time = wrong_time or error.verify_code in (9, 10)
        except (OSError, ValueError):
            continue
    if wrong_time:
        return "N8"
    return "N7" if paired else None


def network_test(say=lambda words: None):
    """The first thing that is wrong between this box and Stratum, or None."""
    now = network()
    wired = {c["name"]: c["cable"] for c in cards()}
    say("Network cable")
    if not (wired.get(now["card"]) if now["card"] else any(wired.values())):
        return "N1"
    say("Network address")
    if not now["address"]:
        return "N2"
    host = server()
    say("Name of Stratum Core")
    found = bool(re.fullmatch(r"[0-9.]+|[0-9a-fA-F:]*:[0-9a-fA-F:]*", host)) or (
        command("getent", "ahosts", host, timeout=20)[0] == 0
    )
    if not found:
        return "N4" if router_answers(now) else "N3"
    say("Stratum Core on TCP 443")
    code = answers(host)
    if code == "N5" and not router_answers(now):
        return "N3"
    return code


def router_answers(now):
    """Asked only when something is wrong: some routers never answer a ping, so what
    counts is that its hardware address is known."""
    if not now["router"]:
        return False
    command("ping", "-c", "2", "-W", "1", now["router"], timeout=10)
    seen = command("ip", "neigh", "show", now["router"], "dev", now["card"])[1]
    return "lladdr" in seen and "FAILED" not in seen


def sensor_state():
    """The line "State" of stratum-site, in the words it uses."""
    said = command("stratum-site", "status")[1]
    found = re.search(r"^  State\s+(.*)$", said, re.MULTILINE)
    return plain(found[1]) if found else ""


def sensor_test(state=None):
    """The network is fine: what about the Stratum Relay itself?"""
    if not (STATE / "ready").exists():
        waiting = (SITE / "connector-secrets/site/claim").is_file()
        return "S4" if waiting else "S1"
    state = sensor_state() if state is None else state
    if state.startswith("Running and connected"):
        return None
    if "NOT running" in state or not state:
        return "S2"
    if "does not accept" in state or state.startswith("Uninstalled"):
        return "S3"
    return "S5" if "not connected" in state else None


# ----------------------------------------------------------------- what is shown


def overview():
    """The first screen, as lines."""
    now = network()
    secrets = SITE / "connector-secrets/site"
    lines = []
    if (STATE / "ready").exists():
        state = sensor_state()
        # Only what helps at the box: there is no command line to use here.
        for start, words in (
            ("Running and connected", "Connected to Stratum."),
            ("NOT running", "The Stratum Relay is not running."),
            ("Uninstalled", "This relay was removed in Stratum."),
            ("Running, but Stratum does not", "Stratum does not accept this relay."),
            ("Running, not connected", "Not connected to Stratum. It keeps trying."),
            ("Running", "Running."),
        ):
            if state.startswith(start):
                lines.append(words)
                break
        else:
            lines.append("Starting")
    elif (secrets / "claim").is_file():
        lines += [
            f"Claim code:   {plain(read(secrets / 'claim'), 40)}",
            "",
            "Enter it in Stratum, under Stratum Relays.",
            "It is not a secret. It works for this relay only.",
        ]
        if said := plain(read(secrets / "claim-status")):
            lines += ["", *wrapped(said)]
    else:
        lines.append("Setting up. This takes about ten minutes.")
        # The reason ("Error: ...", from install.sh) comes before the general word that
        # it is tried again, and says more. While a new attempt runs, the reason of
        # the one before stays.
        said = []
        for attempt in reversed(read(LOG).split("\n---- ")[-2:]):
            tail = "\n".join(attempt.splitlines()[-20:])
            # apt says "Error: GDBus..." about a service this relay has turned off.
            said = re.findall(
                r"^Error: (?!GDBus)(.*)$", tail, re.MULTILINE
            ) or re.findall(
                r"^(?:Stratum Relay|Stratum box): (.*)$", tail, re.MULTILINE
            )
            if said:
                break
        if said:
            lines += ["", *wrapped(plain(said[-1]))]
    where = plain(now["address"]) or "no network. Check the cable."
    if now["address"] and now["fixed"]:
        where += "  (fixed)"
    lines += ["", f"Address:      {where}"]
    # Written by the sensor in its container (site_box.py) after the box has joined.
    serial = read(VOLUME / "serial").strip()
    if re.fullmatch(r"ST-[0-9A-Z]{4}-[0-9A-Z]{4}", serial):
        lines.append(f"Serial:       {serial}")
    return lines


def wrapped(words, width=WIDTH - 8):
    lines, line = [], ""
    for word in words.split():
        if line and len(line) + 1 + len(word) > width:
            lines.append(line)
            line = ""
        line = f"{line} {word}".strip()
    return [*lines, line] if line else lines


KEYS = {
    "\x1b[A": "up", "\x1bOA": "up", "\x1b[Z": "up",
    "\x1b[B": "down", "\x1bOB": "down", "\t": "down",
    "\x1b[C": "right", "\x1bOC": "right",
    "\x1b[D": "left", "\x1bOD": "left",
    "\r": "enter", "\n": "enter", "\x1bOM": "enter",
    "\x7f": "back", "\b": "back",
    "\x1b": "escape",
}  # fmt: skip
TYPED = "0123456789./, "


def keys(data):
    """What was pressed, in the few words this program knows. The rest is dropped."""
    data = data.decode("latin-1")
    for part in re.findall(r"\x1b\[[0-9;?\[]*[ -~]|\x1bO[ -~]|\x1b|[^\x1b]", data):
        if part in KEYS:
            yield KEYS[part]
        elif part in TYPED:
            yield part


class Closed(Exception):
    """The keyboard is gone, or this program was replaced by an update."""


class Screen:
    """One terminal: draw lines, wait for a key."""

    def __init__(self, source=0, target=1):
        self.source, self.target = source, target
        self.waiting: list = []
        self.pressed = time.monotonic()
        self.shown = None

    def draw(self, lines, foot=""):
        text = ["", "", "    Stratum", "    -------", ""]
        text += [f"    {line}" if line else "" for line in lines]
        if foot:
            text += ["", f"    {foot}"]
        fresh = self.shown is None or len(text) != len(self.shown)
        self.shown = text
        # In place, so that it does not flicker, and whole, so that a message of the
        # kernel is gone with the next look.
        body = "\x1b[?25l\x1b[H" + ("\x1b[2J" if fresh else "")
        body += "".join(f"{line}\x1b[0m\x1b[K\r\n" for line in text) + "\x1b[J"
        data = body.encode("ascii", "replace")
        while data:
            data = data[os.write(self.target, data) :]

    def key(self, wait):
        """The next key, or None after this many seconds."""
        if not self.waiting:
            if not select.select([self.source], [], [], max(0, wait))[0]:
                return None
            data = os.read(self.source, 256)
            if not data:
                raise Closed
            cut = re.search(rb"\x1b(?:[\[O][0-9;]*)?$", data)
            # The rest of an arrow key comes at once, or it was Esc.
            if cut and select.select([self.source], [], [], 0.05)[0]:
                data += os.read(self.source, 256)
            self.waiting = list(keys(data))[:32]
            self.pressed = time.monotonic()
        return self.waiting.pop(0) if self.waiting else ""

    def forget(self):
        """Keys pressed while the box was busy are not answers to what comes next."""
        self.waiting = []
        while select.select([self.source], [], [], 0)[0]:
            if not os.read(self.source, 256):
                raise Closed

    def idle(self):
        return time.monotonic() - self.pressed > IDLE


def marked(words, on):
    return f"\x1b[7m {words} \x1b[0m" if on else f" {words} "


class Menu:
    """Everything a person at the box can do."""

    def __init__(self, screen):
        self.screen = screen

    def choose(self, title, options, foot="Up and Down, then Enter. Esc goes back.",
               seconds=None):  # fmt: skip
        """The number of the option, or None for Esc or no answer."""
        at, until = 0, seconds and time.monotonic() + seconds
        while True:
            lines = [*title, ""]
            lines += [marked(option, n == at) for n, option in enumerate(options)]
            note = foot
            if until:
                left = until - time.monotonic()
                if left <= 0:
                    return None
                note = f"{foot} ({int(left)} s)"
            elif self.screen.idle():
                return None
            self.screen.draw(lines, note)
            key = self.screen.key(1 if until else 5)
            if key == "up":
                at = (at - 1) % len(options)
            elif key == "down":
                at = (at + 1) % len(options)
            elif key == "enter":
                return at
            elif key == "escape":
                return None
            elif key and key.isdigit() and 1 <= int(key) <= len(options):
                at = int(key) - 1

    def busy(self, title, work):
        """Run work(say) beside the screen, and show how far it is."""
        said, result = [], {}

        def run():
            try:
                result["value"] = work(said.append)
            except Exception as error:  # noqa: BLE001 - shown as "did not work"
                print(f"{type(error).__name__}: {error}", file=sys.stderr)
                result["failed"] = True

        worker = threading.Thread(target=run, daemon=True)
        worker.start()
        while worker.is_alive():
            steps = [f"{'done ' if n < len(said) - 1 else '...  '} {step}"
                     for n, step in enumerate(list(said))]  # fmt: skip
            self.screen.draw([title, "", *steps], "Please wait.")
            worker.join(0.5)
        self.screen.forget()
        self.screen.pressed = time.monotonic()
        return result.get("value"), result.get("failed", False)

    def tell(self, lines):
        self.choose(lines, ["Back"], foot="Enter goes back.")

    def problem(self, code):
        what, todo = PROBLEMS[code]
        return [f"Error code:   {code}", "", *wrapped(what + "."), *wrapped(todo)]

    # ---- the four things

    def open(self):
        while True:
            now = network()
            kind = "fixed" if now["fixed"] else "automatic"
            options = [
                f"Network address  ({kind}, {plain(now['address']) or 'none now'})",
                "Test the connection to Stratum",
                "Restart this relay",
            ]
            chosen = self.choose(["Repair menu"], options)
            if chosen is None:
                return
            (self.address, self.test, self.restart)[chosen]()

    def test(self):
        def work(say):
            code = network_test(say)
            if code:
                return code
            say("Stratum Relay")
            return sensor_test()

        code, failed = self.busy("Testing the connection", work)
        if failed:
            self.tell(["The test did not work. Restart the relay and try again."])
        elif code:
            self.tell(self.problem(code))
        else:
            self.tell(["Everything works.", "", f"Connected to {server()}"])

    def restart(self):
        title = ["Restart this relay?", "", "It is back in two or three minutes."]
        if self.choose(title, ["No", "Yes, restart"]) == 1:
            self.screen.draw(["Restarting."])
            command("systemctl", "reboot")
            time.sleep(60)

    def address(self):
        chosen = self.choose(
            ["Network address", "", "Ask the site's network administrator if unsure."],
            ["Automatic (DHCP)", "Fixed address"],
        )
        if chosen == 0:
            self.change("automatic address (DHCP)", lambda change: change.automatic())
        elif chosen == 1 and (wanted := self.form()):
            words = (
                f"fixed address {wanted['address']}, router {wanted['router']}, "
                f"DNS {' '.join(wanted['dns'])}, socket {wanted['card']}"
            )
            self.change(words, lambda change: change.fixed(wanted), wanted["address"])

    def form(self):
        now, wired = network(), cards()
        if not wired:
            self.tell(["This relay has no network socket that works."])
            return None
        names = [c["name"] for c in wired]
        cabled = [c["name"] for c in wired if c["cable"]]
        card = now["card"] if now["card"] in names else (cabled or names)[0]
        own, _, size = now["address"].partition("/")
        mask = str(ipaddress.IPv4Network(f"0.0.0.0/{size}").netmask) if size else ""
        fields = [
            ["Address", own],
            ["Subnet mask", mask or "255.255.255.0"],
            ["Router (gateway)", now["router"]],
            ["DNS server", " ".join(now["dns"])],
        ]
        at, wrong = 0, ""
        last = len(fields) + 1
        while True:
            wired = cards() or wired
            here = next((c for c in wired if c["name"] == card), wired[0])
            card = here["name"]
            socket_words = (
                f"{card}  {here['mac']}  {'cable in' if here['cable'] else 'no cable'}"
            )
            lines = ["Fixed address", ""]
            for n, (name, value) in enumerate(fields):
                shown = f"{value}_" if n == at else value
                lines.append(f"{name + ':':<18}{marked(f'{shown:<32}', n == at)}")
            lines.append(
                f"{'Socket:':<18}{marked(f'{socket_words:<42}', at == last - 1)}"
            )
            lines += ["", marked("Use these settings", at == last), ""]
            lines += wrapped(wrong)
            foot = "Up and Down move, Backspace deletes. Esc goes back."
            if at == last - 1 and len(wired) > 1:
                foot = "Left and Right choose the socket. Esc goes back."
            self.screen.draw(lines, foot)
            key = self.screen.key(5)
            if key is None:
                if self.screen.idle():
                    return None
            elif key == "escape":
                return None
            elif key == "up":
                at = (at - 1) % (last + 1)
            elif key == "down" or key == "enter" and at < last:
                at = (at + 1) % (last + 1)
            elif key == "enter":
                try:
                    return settings(card, *(value for _, value in fields))
                except Wrong as error:
                    wrong = str(error)
                    at = next((n for n, (name, _) in enumerate(fields)
                               if wrong.startswith(name.split()[0])), at)  # fmt: skip
            elif key in ("left", "right") and at == last - 1:
                order = [c["name"] for c in wired]
                step = 1 if key == "right" else -1
                card = order[(order.index(card) + step) % len(order)]
            elif key == "back" and at < len(fields):
                fields[at][1] = fields[at][1][:-1]
            elif key in (" ", ",") and at != 3:
                pass  # only between two DNS servers
            elif key and key in TYPED and at < len(fields):
                fields[at][1] = (fields[at][1] + key)[:31]

    def change(self, words, work, expected=None):
        """Use new settings. Without a connection to Stratum they go again, unless
        someone at the box says that they stay."""
        change = Change()

        def run(say):
            say("Changing the settings")
            if not change.hold():
                return "busy"
            if not work(change):
                return "refused"
            say("Testing the connection to Stratum")
            until = time.monotonic() + SETTLE
            while (code := network_test()) and time.monotonic() < until:
                time.sleep(3)
            # Reached with another address than the one that was typed?
            if code is None and expected not in (None, network()["address"]):
                return "refused"
            return code

        keep = False
        try:
            code, failed = self.busy("Network address", run)
            if code == "busy":
                self.tell(
                    ["The relay is sorting its network cards. Try again in a minute."]
                )
                return
            if failed or code == "refused":
                note = ["The settings could not be used. The old ones are back."]
            elif code is None:
                keep, note = True, ["Saved. The relay reaches Stratum."]
            else:
                title = ["The relay does not reach Stratum with these settings.", ""]
                options = ["Go back to the old settings", "Keep them anyway"]
                keep = (
                    self.choose(
                        [*title, *self.problem(code)],
                        options,
                        foot="Without an answer the old settings come back.",
                        seconds=DECIDE,
                    )
                    == 1
                )
                note = ["Saved, without a connection to Stratum." if keep
                        else "The old settings are back."]  # fmt: skip
            if keep:
                change.keep(words)
        finally:
            if change.lock:
                if not keep:
                    self.screen.draw(["Going back to the old settings."])
                    change.undo()
                change.release()
        self.tell(note)


# ------------------------------------------------ asked for on the relay's own page

ASKED = "network-request.json"  # written by the relay, in its own folder (VOLUME)
SAID = "box-network.json"  # for the relay's page, in the updater's folder
ORDER = "network-order.json"  # the last request and what became of it (STATE)
ASK_WITHIN = 600  # seconds a request counts
# There while an update of the install is under way (site-update.sh, box_guard.py).
UPDATING = Path("/var/lib/stratum-site-updater/journal")
ASK_BYTES = 2000
ASK_EVERY = 5  # seconds between looks for a request
SAY_EVERY = 60  # seconds after which the page hears the same again


def asked():
    """The request from the relay's page, or None. The folder is the relay's, so what
    lies there may be anything: a link, a pipe, a huge file."""
    try:
        handle = os.open(VOLUME / ASKED, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None
    if not stat.S_ISREG(os.fstat(handle).st_mode):
        os.close(handle)  # a folder cannot even be opened as a file
        return None
    with os.fdopen(handle, "rb") as file:
        try:
            data = file.read(ASK_BYTES + 1)
            request = json.loads(data) if len(data) <= ASK_BYTES else None
        except (OSError, ValueError, RecursionError):
            return None
    if not isinstance(request, dict):
        return None
    number, at = request.get("id"), request.get("at")
    if not isinstance(number, str) or not re.fullmatch(r"[0-9a-f]{32}", number):
        return None
    if type(at) is not int:
        return None
    typed = {
        name: request.get(name, "")
        for name in ("mode", "card", "address", "mask", "router", "dns")
    }
    if any(not isinstance(value, str) or len(value) > 64 for value in typed.values()):
        return None
    return {"id": number, "at": at, **typed}


def order():
    try:
        last = json.loads(read(STATE / ORDER))
    except ValueError:
        return {}
    return last if isinstance(last, dict) else {}


def remote(request):
    """Use network settings that were asked for on the relay's page: the same checks
    as at the keyboard, and they stay only when the relay reaches Stratum with them.
    The outcome: {"id", "state": kept, undone or refused, "why"}."""
    done = {"id": request["id"], "at": int(time.time())}

    def ended(state, why=""):
        done.update(state=state, why=why)
        put(STATE / ORDER, json.dumps(done).encode())
        return done

    if not managed():
        return ended("refused", "The network of this computer is not set by Stratum.")
    if abs(time.time() - request["at"]) > ASK_WITHIN:
        return ended("refused", "The request came too late. Try again.")
    if not (STATE / "ready").exists():
        return ended("refused", "The relay is still being set up.")
    if UPDATING.exists():
        why = "The relay is installing an update. Try again in a few minutes."
        return ended("refused", why)
    try:
        if request["mode"] == "fixed":
            chosen = settings(
                request["card"],
                request["address"],
                request["mask"],
                request["router"],
                request["dns"],
            )
            words = (
                f"fixed address {chosen['address']}, router {chosen['router']}, "
                f"DNS {' '.join(chosen['dns'])}, socket {chosen['card']}"
            )
        elif request["mode"] == "automatic":
            chosen, words = None, "automatic address (DHCP)"
        else:
            raise Wrong("Choose a fixed or an automatic address")
    except Wrong as error:
        return ended("refused", str(error))
    change = Change()
    if not change.hold():
        why = "The relay is sorting its network cards. Try again in a minute."
        return ended("refused", why)
    kept = False
    try:
        # On the disk first: after a power cut the request is not used a second time,
        # and recover() brings the old settings back.
        done.update(state="taken", why="")
        put(STATE / ORDER, json.dumps(done).encode())
        if not (change.fixed(chosen) if chosen else change.automatic()):
            return ended("undone", "The settings could not be used.")
        until = time.monotonic() + SETTLE
        while (code := network_test()) and time.monotonic() < until:
            time.sleep(3)
        if code is None and chosen and network()["address"] != chosen["address"]:
            return ended("undone", "The relay did not get this address.")
        if code is not None:
            said = PROBLEMS.get(code, ("",))[0]
            return ended("undone", f"The relay did not reach Stratum: {said} ({code}).")
        kept = True
        change.keep(words + ", set on the relay's own page")
        return ended("kept")
    finally:
        if not kept:
            change.undo()
        change.release()


def said(last):
    """What the relay's page may know about the network of this box."""
    now = network()
    return {
        "v": 1,
        "able": managed() and (STATE / "ready").exists(),
        "now": {
            "card": plain(now["card"], 15),
            "address": plain(now["address"], 18),
            "router": plain(now["router"], 15),
            "dns": [plain(item, 15) for item in now["dns"][:2]],
            "fixed": bool(now["fixed"]),
        },
        "cards": cards()[:8],
        "order": {
            name: last[name] for name in ("id", "at", "state", "why") if name in last
        },
    }


class Remote:
    """Looks for requests from the relay's page beside the screen, and tells the page
    how the network is set."""

    def __init__(self):
        self.told, self.at = None, 0.0
        last = order()
        if last.get("state") == "taken":
            # The power went in the middle. recover() has put the old settings back.
            last.update(state="undone", why="The relay restarted in the middle.")
            put(STATE / ORDER, json.dumps(last).encode())
        threading.Thread(target=self._run, daemon=True).start()

    def look(self):
        last, request = order(), asked()
        if request and request["id"] != last.get("id"):
            self.tell({**last, "id": request["id"], "state": "taken", "why": ""})
            last = remote(request)
        self.tell(last)

    def tell(self, last):
        folder = SITE / "updater"
        if not folder.is_dir():
            return
        now = said(last)
        if now != self.told or time.monotonic() - self.at > SAY_EVERY:
            put(
                folder / SAID,
                json.dumps({**now, "at": int(time.time())}).encode(),
                0o644,
            )
            self.told, self.at = now, time.monotonic()

    def _run(self):
        while True:
            try:
                self.look()
            except Exception as error:  # noqa: BLE001 - the screen goes on
                print(f"{type(error).__name__}: {error}", file=sys.stderr)
            time.sleep(ASK_EVERY)


# --------------------------------------------------------------------- the loop


class Watch:
    """Looks at the state beside the screen, so that a slow look stops no key."""

    def __init__(self):
        self.lines = ["Starting"]
        self.wake = threading.Event()
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        while True:
            try:
                self.lines = overview()
            except Exception as error:  # noqa: BLE001 - the screen goes on
                print(f"{type(error).__name__}: {error}", file=sys.stderr)
            self.wake.wait(LOOK_EVERY)
            self.wake.clear()


def version():
    """Changes when an update brings another copy of this file."""
    try:
        found = Path(__file__).stat()
    except OSError:
        return None
    return found.st_mtime_ns, found.st_ino


def serve(screen):
    watch, menu, started = Watch(), Menu(screen), version()
    repair = managed()
    if repair:
        Remote()
    foot = "Press Enter for the repair menu." if repair else ""
    while True:
        screen.draw(watch.lines, foot)
        if screen.key(2) == "enter" and repair:
            menu.open()
            screen.forget()
            watch.wake.set()
        if version() not in (None, started):
            raise Closed  # systemd starts the new one


def main():
    if not sys.stdin.isatty() or shutil.which("ip", path=PATH) is None:
        return 1
    # No signal keys (Ctrl-C, Ctrl-Z, Ctrl-\), no flow control, no echo.
    tty.setraw(0, termios.TCSAFLUSH)
    try:
        fcntl.ioctl(0, VT_LOCKSWITCH, 0)  # Alt-F2 leads nowhere
    except OSError:
        pass
    screen = Screen()
    screen.draw(["Starting"])
    recover()
    try:
        serve(screen)
    except Closed:
        return 0


if __name__ == "__main__":
    sys.exit(main())
