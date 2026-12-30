"""Looks for tampering with a Stratum box, as root on the box, once a minute.

box-setup.sh installs it with a systemd timer. It compares the computer with how it
was, writes what it found to box.json in the updater's folder, and the connector (which
can read that folder and not write it) passes the report on (site_box.py). On a box
that Stratum installed it also makes the recovery key of the disk, once.

What it can not do: whoever becomes root on the box can stop it or make it lie. It
shows what an intruder does on the way there, and what a visitor does at the box.

It also restarts the box when an administrator asks for that in Stratum, and picks the
warnings of the system out of its journal for the connector's log (box-log.json).

It opens no port, asks nothing of the network and keeps no credential. The standard
library only, run with "python3 -I" by Ubuntu's own Python.
"""

import base64
import fcntl
import glob
import hashlib
import json
import os
import re
import secrets
import stat
import subprocess
import sys
import time
from pathlib import Path

SITE = Path("/opt/stratum-site")
HOME = Path("/opt/stratum-box")
STATE = Path("/var/lib/stratum-box")
IMAGE = "stratum-site-connector"
CONFIG = Path("/var/lib/docker/volumes/stratum-site_updates/_data/site-config.json")
# Written by the connector, which has no other way to ask for anything.
REQUEST = CONFIG.with_name("reboot-request.json")
REBOOT_WITHIN = 600  # seconds a request counts
REBOOT_AGAIN = 600  # and at most one restart in this time
LOCKS = (Path("/var/lib/dpkg/lock-frontend"), Path("/var/lib/dpkg/lock"))
KEEP = 100  # events
LOG_KEEP = 100  # lines of the system's log
LOG_READ = 2000  # and as many are looked at in one go
SPEAKERS = (
    "kernel", "systemd", "dockerd", "containerd", "systemd-networkd",
    "systemd-resolved", "systemd-timesyncd", "unattended-upgrade",
)  # fmt: skip
USB_AGAIN = 3600  # the same device is reported once an hour at most
CLOCK = 300  # seconds the clock may drift between two looks
LOW_PORTS = 32768  # above are the ports programs get for asking, not for listening
SEAL = (
    "import sys, sealed; "
    "sys.stdout.buffer.write(sealed.seal(sys.stdin.buffer.read(), sys.argv[1]))"
)


def command(*words, feed=None, timeout=60, pass_fds=()):
    """The output of a program as text, or None when it failed or is missing."""
    try:
        done = subprocess.run(
            words,
            input=feed,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=timeout,
            pass_fds=pass_fds,
            check=False,
            env={**os.environ, "LC_ALL": "C", "PATH": PATH},
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    return done.stdout if done.returncode == 0 else None


PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"


def text(*words, **options):
    out = command(*words, **options)
    return None if out is None else out.decode("utf-8", "replace")


def read(path):
    try:
        return Path(path).read_text("utf-8", "replace")
    except OSError:
        return None


def digest(data):
    return hashlib.sha256(data).hexdigest()


# ------------------------------------------------------------- what is there now


def secure_boot():
    for name in glob.glob("/sys/firmware/efi/efivars/SecureBoot-*"):
        try:
            return Path(name).read_bytes()[-1:] == b"\x01"
        except OSError:
            continue
    return False


def disk():
    """The encrypted partition the running system is on, or None."""
    source = text("findmnt", "-no", "SOURCE", "/")
    if not source:
        return None
    listed = text("lsblk", "-srpno", "NAME,FSTYPE", source.strip().split("[")[0])
    for line in (listed or "").splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1] == "crypto_LUKS":
            return parts[0]
    return None


def key_slots(device):
    """What opens the disk: {slot: digest of its public description}."""
    dump = text("cryptsetup", "luksDump", "--dump-json-metadata", device)
    try:
        slots = json.loads(dump or "")["keyslots"]
    except (ValueError, KeyError, TypeError):
        return None
    return {
        str(n): digest(json.dumps(v, sort_keys=True).encode())[:16]
        for n, v in slots.items()
    }


def chip_slots(device):
    """The slots the security chip opens: {slot: tied to Secure Boot}."""
    listed = text("clevis", "luks", "list", "-d", device) or ""
    return {
        m[1]: '"pcr_ids":"7"' in m[2]
        for m in re.finditer(r"^(\d+): tpm2 (.*)$", listed, re.MULTILINE)
    }


def accounts(root="/"):
    """Everything that lets somebody in: {what: digest}. No password hash is kept,
    only the digest of the line it is in together with the machine's own id."""
    base, found = Path(root), {}
    salt = (read(base / "etc/machine-id") or "").strip()

    def note(name, content):
        found[name] = digest((salt + content).encode())[:16]

    homes = {}
    for line in (read(base / "etc/passwd") or "").splitlines():
        parts = line.split(":")
        if len(parts) < 7:
            continue
        name, uid, home, shell = parts[0], parts[2], parts[5], parts[6]
        homes[name] = home
        if uid == "0" or not shell.endswith(("/nologin", "/false", "/sync")):
            note(f"account {name}", f"{uid}:{shell}")
    for line in (read(base / "etc/shadow") or "").splitlines():
        parts = line.split(":")
        if len(parts) > 1 and parts[1] and not parts[1].startswith(("!", "*")):
            note(f"password of {parts[0]}", parts[1])
    for name, home in homes.items():
        for file in ("authorized_keys", "authorized_keys2"):
            keys = read(base / home.lstrip("/") / ".ssh" / file)
            if keys and keys.strip():
                note(f"SSH keys of {name}", keys)
    for line in (read(base / "etc/group") or "").splitlines():
        parts = line.split(":")
        if len(parts) == 4 and parts[0] in ("sudo", "docker", "adm") and parts[3]:
            note(f"members of {parts[0]}", parts[3])
    for path in [base / "etc/sudoers", *sorted((base / "etc/sudoers.d").glob("*"))]:
        rules = read(path)
        if rules is not None:
            note(f"sudo rules in {path.name}", rules)
    return found


def can_sign_in(found):
    """How many accounts can be used: with a password, or with an SSH key."""
    return len(
        {k.split(" of ", 1)[1] for k in found if k.startswith(("password", "SSH"))}
    )


def program_files():
    """Stratum's own files on the box and their digest, by path."""
    found = {}
    for base, patterns in (
        (SITE, ("*.py", "*.sh", "*.yaml", "Dockerfile*", "*.lock")),
        (HOME, ("*.py", "*.sh")),
        (Path("/etc/systemd/system"), ("stratum-*",)),
    ):
        for pattern in patterns:
            for path in base.glob(pattern):
                if path.is_file():
                    try:
                        found[str(path)] = digest(path.read_bytes())[:16]
                    except OSError:
                        continue
    return found


def release():
    """The version of the signed install, which an update changes with the files."""
    return digest((read(SITE / "outer_version.py") or "").encode())[:16]


def updating():
    return Path("/var/lib/stratum-site-updater/journal").exists()


def listening():
    """Ports open to the network: {"tcp/22": "sshd"}. Containers are left out: they
    run the signed connector and nothing else."""
    found = {}
    for flag, kind in (("-t", "tcp"), ("-u", "udp")):
        for line in (text("ss", "-Hlnp", flag) or "").splitlines():
            parts = line.split()
            if len(parts) < 5:
                continue
            address, _, port = parts[3].rpartition(":")
            address = address.strip("[]").split("%")[0]
            if not port.isdigit() or address.startswith("127.") or address == "::1":
                continue
            if kind == "udp" and int(port) >= LOW_PORTS:
                continue
            who = re.search(r'\(\("([^"]+)",pid=(\d+)', line)
            name = who[1] if who else "unknown"
            if name == "docker-proxy" or (who and in_container(who[2])):
                continue
            found[f"{kind}/{port}"] = name[:40]
    return found


def in_container(pid):
    return "docker" in (read(f"/proc/{pid}/cgroup") or "")


def router():
    """The hardware address of the network's router, or None."""
    route = text("ip", "-4", "route", "show", "default") or ""
    match = re.search(r"\bvia (\S+) dev (\S+)", route)
    if not match:
        return None
    seen = text("ip", "neigh", "show", match[1], "dev", match[2]) or ""
    mac = re.search(r"\blladdr ([0-9a-f:]{17})\b", seen)
    return mac[1] if mac else None


def machine():
    """Whether this is a virtual machine (Stratum VRelay) or a computer."""
    found = (text("systemd-detect-virt", "--vm", timeout=10) or "").strip()
    return "virtual" if found and found != "none" else "physical"


def case():
    """The switch in the case: "open", "closed", or "none" when there is none."""
    values = [
        (read(p) or "").strip()
        for p in glob.glob("/sys/class/hwmon/*/intrusion*_alarm")
    ]
    if not values:
        return "none"
    return "open" if "1" in values else "closed"


def journal(state):
    """Kernel and sign-in messages since the last look, as (tag, message)."""
    words = ["journalctl", "-o", "json", "--no-pager", "-q"]
    words += ["-t", "kernel", "-t", "systemd-logind"]
    if state.get("cursor"):
        words.append("--after-cursor=" + state["cursor"])
    else:
        words.append("-b")
    out = text(*words)
    if out is None and state.get("cursor"):
        # The journal was rotated away or deleted: start again with this boot.
        state["cursor"] = None
        return journal(state)
    lines = []
    for line in (out or "").splitlines():
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        state["cursor"] = entry.get("__CURSOR", state.get("cursor"))
        message = entry.get("MESSAGE")
        if isinstance(message, str):
            lines.append((entry.get("SYSLOG_IDENTIFIER"), message))
    return lines


USB = re.compile(
    r"New USB device found, idVendor=([0-9a-f]{4}), idProduct=([0-9a-f]{4})"
)
USB_NAME = re.compile(r"usb (\S+): Product: (.{1,60})")
USB_PORT = re.compile(r"usb (\S+): New USB device found")
LOGIN = re.compile(r"New session '?[\w.-]+'? of user '?([\w.-]+?)'?(?:[ .]|$)")


def usb_devices(lines):
    """{"046d:c31c": name} of the devices the kernel reported in these messages."""
    ports, names = {}, {}
    for tag, message in lines:
        if tag != "kernel":
            continue
        if (found := USB.search(message)) and (port := USB_PORT.search(message)):
            ports[port[1]] = f"{found[1]}:{found[2]}"
            names.setdefault(ports[port[1]], "")
        elif (named := USB_NAME.search(message)) and named[1] in ports:
            names[ports[named[1]]] = named[2].strip()
    return names


def warnings(state):
    """Warnings and errors of the system since the last look, as numbered lines. The
    first look goes back a day, so that it also shows how the last start ended."""
    words = ["journalctl", "-o", "json", "--no-pager", "-q", "-p", "warning"]
    words += [f"--lines={LOG_READ}"]
    for name in SPEAKERS:
        words += ["-t", name]
    cursor = state.get("log_cursor")
    out = text(*words, "--after-cursor=" + cursor if cursor else "--since=-1d")
    if out is None and cursor:
        state["log_cursor"] = None
        return warnings(state)
    lines, number = [], int(state.get("log_id") or 0)
    for line in (out or "").splitlines():
        try:
            entry = json.loads(line)
            at = int(entry["__REALTIME_TIMESTAMP"]) // 1_000_000
            level = int(entry["PRIORITY"])
        except (ValueError, KeyError, TypeError):
            continue
        state["log_cursor"] = entry.get("__CURSOR", state.get("log_cursor"))
        said = entry.get("MESSAGE")
        # The firewall reports every packet it drops, which is its work.
        if not isinstance(said, str) or said.startswith("[UFW "):
            continue
        number += 1
        lines.append(
            {
                "id": number,
                "t": at,
                "s": str(entry.get("SYSLOG_IDENTIFIER"))[:40],
                "l": "critical" if level < 3 else "error" if level == 3 else "warning",
                "m": said[:300],
            }
        )
    state["log_id"] = number
    return lines


# ----------------------------------------------------------------------- restarting


def asked():
    """The connector's request to restart the box: (id, time), or None. The folder is
    the connector's, so what lies there may be anything: a link, a pipe, a huge file."""
    try:
        handle = os.open(REQUEST, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None
    if not stat.S_ISREG(os.fstat(handle).st_mode):
        os.close(handle)  # a folder cannot even be opened as a file
        return None
    with os.fdopen(handle, "rb") as file:
        try:
            request = json.loads(file.read(500))
            number, at = request["id"], request["at"]
        except (OSError, ValueError, KeyError, TypeError, RecursionError):
            return None
    if not isinstance(number, str) or not re.fullmatch(r"[0-9a-f]{32}", number):
        return None
    return (number, at) if type(at) is int else None


def installing():
    """Whether Ubuntu's package manager is at work: a restart could break the system."""
    for name in LOCKS:
        try:
            with open(name, "r+b") as file:
                fcntl.lockf(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except FileNotFoundError:
            continue
        except OSError:
            return True
    return False


def restart(state, now):
    """Decide about the connector's request, once for each. True: restart now."""
    last = state.get("reboot") or {}
    request = asked()
    if not request or request[0] == last.get("id"):
        return False
    number, at = request
    why = None
    if abs(now - at) > REBOOT_WITHIN:
        why = "The order came too late."
    elif not state.get("ready"):
        why = "The relay is still being set up."
    elif 0 <= now - (state.get("rebooted") or 0) < REBOOT_AGAIN:
        why = "It was restarted less than 10 minutes ago."
    elif updating() or installing():
        why = "It is installing updates. Try again in a few minutes."
    state["reboot"] = {"id": number, "state": "refused" if why else "taken"}
    if why:
        state["reboot"]["why"] = why
        return False
    state["rebooted"] = now
    return True


# ------------------------------------------------------------------ comparing


class Guard:
    def __init__(self, state, now, mono):
        self.state, self.now, self.mono = state, int(now), mono
        # Until the box is set up everything changes: only remember.
        self.learning = not state.get("ready")

    def event(self, kind, detail=""):
        if self.learning:
            return
        self.state.setdefault("events", []).append(
            {
                "id": secrets.token_hex(12),
                "at": self.now,
                "kind": kind,
                "detail": detail[:200],
            }
        )
        self.state["events"] = self.state["events"][-KEEP:]

    def turned_off(self, name, value, kind):
        """An event when something that was on is off."""
        if self.state.get(name) and value is False:
            self.event(kind)
        self.state[name] = value

    def screen(self, lines):
        """What somebody changed in the menu on the box's screen (box_screen.py)."""
        for line in lines[-20:]:
            try:
                detail = json.loads(line)["detail"]
            except (ValueError, KeyError, TypeError):
                continue
            self.event("network", str(detail))

    def boot(self, boot_id, clean):
        if self.state.get("boot") not in (None, boot_id) and not clean:
            self.event("boot")
        fresh = self.state.get("boot") != boot_id
        self.state["boot"] = boot_id
        return fresh

    def clock(self, same_boot):
        last = self.state.get("clock")
        if last and same_boot:
            jump = (self.now - last[0]) - (self.mono - last[1])
            if abs(jump) > CLOCK:
                way = "forward" if jump > 0 else "back"
                self.event("clock", f"{way} by {int(abs(jump) // 60)} minutes")
        self.state["clock"] = [self.now, self.mono]

    def usb(self, devices):
        known = self.state.setdefault("usb", {})
        for device, name in devices.items():
            if self.learning:
                known[device] = None  # part of the box
                continue
            if device in known and known[device] is None:
                continue
            if self.now - (known.get(device) or 0) >= USB_AGAIN:
                known[device] = self.now
                self.event("usb", f"{name} ({device})" if name else device)

    def logins(self, lines):
        users = [
            m[1]
            for tag, message in lines
            if tag == "systemd-logind" and (m := LOGIN.search(message))
        ]
        for user in dict.fromkeys(users):
            self.event("login", user)

    def changed(self, name, value, kind, words):
        """Compare a {what: digest} with the last one."""
        before = self.state.get(name)
        self.state[name] = value
        if before is None or before == value:
            return
        added = sorted(value.keys() - before.keys())
        gone = sorted(before.keys() - value.keys())
        other = sorted(k for k in value.keys() & before.keys() if value[k] != before[k])
        parts = [
            f"{label}: {', '.join(items[:4])}{' and more' if len(items) > 4 else ''}"
            for label, items in zip(words, (added, gone, other), strict=True)
            if items
        ]
        self.event(kind, "; ".join(parts))

    def files(self, value, version, busy):
        """Files may change with an update, which also changes the version."""
        if busy or self.state.get("release") != version:
            self.state["files"] = value
            self.state["release"] = version
            return
        self.changed("files", value, "files", ("new", "gone", "changed"))

    def ports(self, value):
        """A port counts when it was open at two looks in a row."""
        last = self.state.get("ports_last", {})
        known = self.state.setdefault("ports", {})
        self.state["ports_last"] = value
        for port, program in value.items():
            if self.learning:
                known[port] = program
            elif known.get(port) != program and last.get(port) == program:
                known[port] = program
                self.event("port", f"{port.replace('/', ' ').upper()} by {program}")

    def network(self, mac):
        if not mac:
            return
        known = self.state.setdefault("routers", [])
        if mac not in known:
            if known:
                self.event("moved", f"router {mac}")
            self.state["routers"] = [*known, mac][-8:]


# ---------------------------------------------------------- the disk's recovery key


def recovery_key():
    """160 random bits in groups that can be typed: letters and the digits 2 to 7."""
    plain = base64.b32encode(secrets.token_bytes(20)).decode()
    return "-".join(plain[i : i + 4] for i in range(0, 32, 4))


def make_recovery(device, state):
    """Give the disk one more key and seal it to the Stratum server. The key is in
    this program's memory only: not on the disk, not on a command line."""
    try:
        target = json.loads(CONFIG.read_text("utf-8")).get("seal")
    except (OSError, ValueError):
        return False
    if not isinstance(target, str) or not re.fullmatch(r"v1\.[\w.=-]{40,140}", target):
        return False
    chip = chip_slots(device)
    tied = [slot for slot, bound in chip.items() if bound]
    slots = key_slots(device)
    if not tied or slots is None:
        return False
    opens = command("clevis", "luks", "pass", "-d", device, "-s", tied[0])
    if not opens:
        return False
    # Left over from a try that was cut off: nobody has that key.
    for slot in sorted(set(slots) - set(chip)):
        command(
            "cryptsetup", "luksKillSlot", "-q", "--key-file=-", device, slot, feed=opens
        )
    key = recovery_key()
    sealed = command(
        "docker", "run", "--rm", "-i", "--network", "none", "--read-only",
        "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
        "--log-driver", "none", IMAGE, "python", "-c", SEAL, target,
        feed=key.encode(), timeout=120,
    )  # fmt: skip
    if not sealed or key.encode() in sealed:
        return False
    handle = os.memfd_create("key")
    try:
        os.write(handle, key.encode())
        os.lseek(handle, 0, os.SEEK_SET)
        added = command(
            "cryptsetup", "luksAddKey", "-q", "--key-file=-", device,
            f"/proc/self/fd/{handle}", feed=opens, timeout=180, pass_fds=(handle,),
        )  # fmt: skip
    finally:
        os.close(handle)
    if added is None:
        return False
    put(SITE / "updater" / "recovery.sealed", sealed)
    state["recovery"] = target
    state["slots"] = key_slots(device)
    return True


def put(path, data, mode=0o644):
    """Write a file in one step that a power cut cannot halve."""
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


# ------------------------------------------------------------------------ a look


def look(state):
    boot_id = (read("/proc/sys/kernel/random/boot_id") or "").strip()
    clean = STATE / "clean"
    guard = Guard(state, time.time(), time.monotonic())
    fresh = guard.boot(boot_id, clean.exists())
    clean.unlink(missing_ok=True)
    guard.clock(not fresh)
    lines = journal(state)
    guard.usb(usb_devices(lines))
    guard.logins(lines)
    changes = STATE / "screen-events"
    if changes.exists():
        # Moved first, so that a line written meanwhile waits for the next look.
        taken = changes.replace(STATE / "screen-events.taken")
        guard.screen((read(taken) or "").splitlines())
        taken.unlink()
    people = accounts()
    guard.changed("accounts", people, "accounts", ("new", "removed", "changed"))
    guard.files(program_files(), release(), updating())
    guard.ports(listening())
    guard.network(router())
    boots = secure_boot()
    guard.turned_off("secure_boot", boots, "secure_boot")
    fire = "Status: active" in (text("ufw", "status") or "")
    guard.turned_off("firewall", fire, "firewall")
    lid = case()
    if lid == "open" and state.get("case") != "open":
        guard.event("case")
    state["case"] = lid
    device = disk()
    chip = chip_slots(device) if device else {}
    if device:
        slots = key_slots(device)
        if slots is not None:
            guard.changed(
                "slots", slots, "disk", ("keys added", "keys gone", "changed")
            )
        managed = (STATE / "managed-disk").exists()
        if managed and (STATE / "ready").exists() and not state.get("recovery"):
            make_recovery(device, state)
    # Everything after this look counts, once the box is set up.
    if (STATE / "ready").exists():
        state["ready"] = True
    system = re.search(
        r'^PRETTY_NAME="?([^"\n]{1,60})', read("/etc/os-release") or "", re.MULTILINE
    )
    started = re.search(r"^btime (\d+)", read("/proc/stat") or "", re.MULTILINE)
    facts = {
        "encrypted": bool(device),
        "recovery": bool(state.get("recovery")),
        "tpm": os.path.exists("/dev/tpmrm0"),
        "secure_boot": boots,
        "firewall": fire,
        "ssh": any(name == "sshd" for name in listening().values()),
        "accounts": can_sign_in(people),
        "case": lid,
        "machine": machine(),
        "system": system[1] if system else "",
        "booted": int(started[1]) if started else 0,
    }
    if device:
        facts["unlock"] = (
            "tpm" if any(chip.values()) else "other" if chip else "passphrase"
        )
    return {"v": 1, "at": guard.now, "facts": facts, "events": state.get("events", [])}


def main():
    os.umask(0o077)
    STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
    place, folder = STATE / "guard.json", SITE / "updater"
    try:
        state = json.loads(place.read_text("utf-8"))
    except (OSError, ValueError):
        state = {}
    report = look(state)
    # A computer that somebody else set up runs other things too: never restarted.
    able = (STATE / "managed-disk").exists()
    going = able and restart(state, report["at"])
    lines = warnings(state)

    def keep():
        report["reboot"] = {"able": able, **(state.get("reboot") or {})}
        put(place, json.dumps(state).encode(), 0o600)
        if folder.is_dir():
            put(folder / "box.json", json.dumps(report).encode())

    # Before the restart: what is not on the disk by then would restart it for ever.
    keep()
    if lines and folder.is_dir():
        try:
            before = json.loads((folder / "box-log.json").read_text("utf-8"))["lines"]
        except (OSError, ValueError, KeyError, TypeError):
            before = []
        kept = {"lines": [*before, *lines][-LOG_KEEP:]}
        put(folder / "box-log.json", json.dumps(kept).encode())
    if going and command("systemctl", "reboot") is None:
        state["reboot"].update(state="refused", why="The computer did not restart.")
        keep()
    return 0


if __name__ == "__main__":
    sys.exit(main())
