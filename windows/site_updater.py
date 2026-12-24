"""The updater of the Windows app: installs a signed new version, watches it, and
puts the old one back when it does not work.

It is the only part of Stratum on this computer that installs anything, and it
listens to nobody: it looks for a file the connector or the DHCP/DNS agent left
in its own folder, copies it out of their reach and lets outer_update.take()
check both signatures. Everything it keeps is in the Updater folder, which only
SYSTEM and administrators can open.

Two processes:

- UpdaterService, a Windows service. It checks, prepares and writes the status
  the connector reports. It is part of the app, so an installation replaces it.
- run(), a scheduled task of SYSTEM. It is a copy of the *old* program in the
  Updater folder, so the old version watches the new one. The task also starts
  after a restart of the computer, until the journal says it is finished.
"""

import logging
import os
import shutil
import sys
import time
from pathlib import Path

import installer_names as names

import outer_update
import outer_version
from outer_update import Refused, read_small, write_json

LOG = logging.getLogger("stratum.updater")
RUNNER = "StratumUpdate.exe"
JOURNAL = "journal.json"
STATE = "state.json"
KEY = "server.pub"
CONFIRM_SECONDS = 600
CONFIRM_READS = 3
READ_EVERY = 20
RETRY_SECONDS = 6 * 3600
BUSY = 1618  # another installation is running
DONE = (0, 3010, 1641)  # installed; the last two ask for a restart, which waits
HEALTHY = {
    "connector": ("connected", "standby"),
    "agent": ("agent", "agent-problem"),
}


class Installation:
    """One update, step by step, with every step on disk before it is taken.

    host does what touches Windows, so all of this runs in a test."""

    def __init__(
        self, folder, host, clock=time.time, sleep=time.sleep, timer=time.monotonic
    ):
        self.folder, self.host = Path(folder), host
        self.clock, self.sleep, self.timer = clock, sleep, timer

    def journal(self):
        return read_small(self.folder / JOURNAL) or {}

    def note(self, **values):
        write_json(self.folder / JOURNAL, {**self.journal(), **values})

    def begin(self, version, issued, installer, previous, roles):
        write_json(
            self.folder / JOURNAL,
            {
                "phase": "installing",
                "version": version,
                "issued": issued,
                "before": self.host.version(),
                "installer": str(installer),
                "previous": str(previous),
                "roles": roles,
                "tries": 0,
                # A status written before this moment is the old version's.
                "since": self.clock(),
            },
        )

    def run(self):
        """From wherever the journal stands to the end. Safe to call again."""
        steps = {
            "installing": self.installing,
            "watching": self.watching,
            "restoring": self.restoring,
            "checking": self.checking,
        }
        while (step := steps.get(self.journal().get("phase"))) is not None:
            step()

    def install(self, path, back=False):
        for _ in range(60):
            code = self.host.install(path, back)
            if code != BUSY:
                return code
            self.sleep(60)
        return BUSY

    def installing(self):
        said = self.journal()
        if self.host.version() == said["version"]:
            # A restart came between the installation and this line.
            return self.note(phase="watching")
        if said["tries"] >= 2:
            return self.after_failure("The installation was interrupted twice.")
        self.note(tries=said["tries"] + 1)
        code = self.install(said["installer"])
        if code in DONE and self.host.version() == said["version"]:
            return self.note(phase="watching")
        if code == BUSY:
            return self.finish("Another installation was running for an hour.", False)
        self.after_failure(f"Windows Installer stopped with code {code}.")

    def after_failure(self, reason):
        """Windows Installer undid its changes. Make sure the old version is there."""
        if self.host.version() == self.journal()["before"]:
            self.host.start()
            return self.finish(reason, True)
        self.note(phase="restoring", reason=reason, tries=0, since=self.clock())

    def confirmed(self, roles):
        """Every role that worked before works again, several looks in a row."""
        since = self.journal()["since"]
        good = 0
        # The ten minutes start again after a restart of the computer.
        end = self.timer() + CONFIRM_SECONDS
        while self.timer() < end:
            if all(self.host.healthy(r, since) for r in roles):
                good += 1
                if good >= CONFIRM_READS:
                    return True
            else:
                good = 0
            self.sleep(READ_EVERY)
        return False

    def watching(self):
        if self.confirmed(self.journal()["roles"]):
            return self.finish(None, False)
        self.note(
            phase="restoring",
            reason="It did not reach Stratum within 10 minutes.",
            tries=0,
            since=self.clock(),
        )

    def restoring(self):
        said = self.journal()
        if self.host.version() == said["before"]:
            return self.note(phase="checking")
        if said["tries"] >= 3:
            return self.finish(
                f"{said['reason']} The earlier version could not be put back: "
                "run its installer by hand.",
                True,
            )
        self.note(tries=said["tries"] + 1)
        self.install(said["previous"], back=True)
        if self.host.version() != said["before"]:
            self.sleep(60)

    def checking(self):
        said = self.journal()
        self.host.start()
        if self.confirmed(said["roles"]):
            return self.finish(said["reason"], True)
        # The old version does not get through either: the network, not the update.
        self.finish("Stratum could not be reached. The update is tried again.", False)

    def finish(self, problem, reject):
        """Remember the outcome. A rejected version waits for an administrator."""
        said = self.journal()
        state = read_small(self.folder / STATE) or {}
        rejected = [v for v in state.get("rejected") or [] if v != said["version"]]
        if reject:
            rejected.append(said["version"])
        write_json(
            self.folder / STATE,
            {
                **state,
                "rejected": rejected[-5:],
                "problem": problem,
                "after": self.clock() + RETRY_SECONDS if problem and not reject else 0,
            },
        )
        LOG.info("Update to %s: %s", said["version"], problem or "confirmed")
        self.note(phase="done")


class NotYet(Refused):
    """Refused for something that may pass within a minute, such as a restart."""


# The connector takes no new work for this long after it left an offer (Courier.LOOK),
# so until then the same offer may be looked at again.
PATIENCE = outer_update.Courier.LOOK - 20


class Watch:
    """What the service does every half minute."""

    def __init__(self, folder, sources, host, clock=time.time):
        self.folder, self.sources, self.host = Path(folder), sources, host
        self.clock = clock

    def server_key(self):
        """This computer's own copy of the server's public key, taken once. The
        folder the connector itself can write comes last."""
        own = self.folder / KEY
        if not own.is_file():
            for path in self.host.server_keys():
                try:
                    with outer_update._plain(path) as source:
                        text = source.read(200).decode("ascii").strip()
                except (OSError, ValueError):
                    continue
                own.write_text(text, encoding="ascii")
                break
            else:
                return None
        return own.read_text(encoding="ascii").strip()

    def step(self):
        """Take an update that is waiting. Returns whether one was started."""
        journal = read_small(self.folder / JOURNAL) or {}
        if journal.get("phase") not in (None, "done"):
            if not self.host.running():
                self.host.launch()  # the task was lost; the journal goes on
            return False
        state = read_small(self.folder / STATE) or {}
        if self.clock() < state.get("after", 0):
            return False
        if not self.host.allowed():
            return False
        for source in self.sources:
            offer = read_small(Path(source) / outer_update.OFFER)
            manifest = offer.get("manifest") if isinstance(offer, dict) else None
            if not isinstance(manifest, dict):
                continue
            version = manifest.get("version")
            seen = [str(source), offer.get("issued")]
            if version == self.host.version() or seen in state.get("seen", []):
                continue
            if not self.recent(source):
                continue
            if self.consider(source, offer, version, state, seen):
                return True
            state = read_small(self.folder / STATE) or {}
        return False

    def recent(self, source):
        """Whether the offer was left here just now. The connector has gone back to
        work after that, and the server makes a new offer when it still wants to."""
        return self.age(source) < outer_update.Courier.WAIT

    def age(self, source):
        try:
            left = (Path(source) / outer_update.OFFER).lstat().st_mtime
        except OSError:
            return float("inf")
        return abs(self.clock() - left)

    def consider(self, source, offer, version, state, seen):
        again = version in (state.get("rejected") or [])
        if again and offer.get("retry") is not True:
            return False
        seen = [*state.get("seen", []), seen][-10:]
        work = self.folder / "work"
        shutil.rmtree(work, ignore_errors=True)
        work.mkdir()
        try:
            manifest, installer, issued = outer_update.take(
                source,
                work,
                "windows",
                self.host.wants(),
                self.server_key(),
                minimum=outer_version.MINIMUM,
                # Trying a rejected version again takes a newer offer, not a kept one.
                issued=state.get("issued", 0) + again,
            )
            roles = [r for r in HEALTHY if self.host.healthy(r, 0)]
            if not roles:
                raise NotYet("The Stratum app on this computer is not working yet.")
            previous = self.host.keep(work)
        except (Refused, OSError) as problem:
            text = (
                str(problem)
                if isinstance(problem, Refused)
                else "The update could not be prepared. Check the free space."
            )
            if isinstance(problem, NotYet) and self.age(source) < PATIENCE:
                return False
            LOG.warning("Update not taken: %s", text)
            write_json(self.folder / STATE, {**state, "problem": text, "seen": seen})
            return False
        write_json(
            self.folder / STATE,
            {
                **state,
                "issued": issued,
                "seen": seen,
                "problem": None,
                "rejected": [
                    v for v in state.get("rejected") or [] if v != manifest["version"]
                ],
            },
        )
        Installation(self.folder, self.host, clock=self.clock).begin(
            manifest["version"], issued, installer, previous, roles
        )
        self.host.launch()
        return True

    def status(self):
        """For the connector and the agent to report. Nothing private is in it."""
        journal = read_small(self.folder / JOURNAL) or {}
        state = read_small(self.folder / STATE) or {}
        phase = journal.get("phase")
        return {
            "at": int(self.clock()),
            "running": self.host.running_version(),
            "state": "off"
            if phase in (None, "done") and not self.host.allowed()
            else {
                "installing": "installing",
                "watching": "watching",
                "restoring": "restoring",
                "checking": "restoring",
            }.get(phase, "refused" if state.get("problem") else "idle"),
            "problem": state.get("problem")
            if self.host.allowed()
            else "Automatic updates are turned off on this computer.",
            "rejected": state.get("rejected") or [],
            "wants": self.host.wants(),
        }


# Windows --------------------------------------------------------------------


class Windows:  # pragma: no cover - exercised by verify_install.py on Windows
    """The Windows side of an installation."""

    def __init__(self, home, folder):
        self.home, self.folder = Path(home), Path(folder)

    # What is installed

    def value(self, name):
        import winreg

        try:
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                names.PLACE,
                0,
                winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
            ) as key:
                return winreg.QueryValueEx(key, name)[0]
        except OSError:
            return None

    def version(self):
        return self.value(names.OUTER)

    def wants(self):
        return "agent.msi" if self.value(names.EDITION) == "agent" else "connector.msi"

    def allowed(self):
        return self.value(names.OFF) in (None, 0, "0")

    def product(self):
        import ctypes

        code = ctypes.create_unicode_buffer(39)
        if ctypes.WinDLL("msi.dll").MsiEnumRelatedProductsW(names.UPGRADE, 0, 0, code):
            return None
        return code.value

    def keep(self, work):
        """A copy of the installed version's installer, to go back to. Windows keeps
        the whole package of every installed app."""
        import ctypes

        product = self.product()
        size = ctypes.c_ulong(1024)
        place = ctypes.create_unicode_buffer(size.value)
        if not product or ctypes.WinDLL("msi.dll").MsiGetProductInfoW(
            product, "LocalPackage", place, ctypes.byref(size)
        ):
            raise Refused("Windows has no copy of the installed version to go back to.")
        target = Path(work) / "previous.msi"
        shutil.copyfile(place.value, target)
        if target.stat().st_size < 5_000_000:
            raise Refused(
                "Windows kept only a part of the installed version's installer."
            )
        return target

    # Doing it

    def install(self, path, back=False):
        import subprocess

        log = self.folder / ("back.log" if back else "install.log")
        command = [
            str(outer_update.system_program("msiexec.exe")),
            "/i",
            str(path),
            "/qn",
            "/norestart",
            "/l*v",
            str(log),
            # Also over a newer version: the updater goes back, and follows a
            # Stratum server that was itself put back. A person is still stopped.
            "STRATUM_ROLLBACK=1",
        ]
        try:
            return subprocess.run(command, check=False, timeout=3600).returncode
        except subprocess.TimeoutExpired:
            return -1

    def start(self):
        import pywintypes
        import win32serviceutil
        from site_service import AGENT_SERVICE
        from site_service import SERVICE as CONNECTOR

        for name in (CONNECTOR, AGENT_SERVICE):
            try:
                win32serviceutil.StartService(name)
            except pywintypes.error:
                pass  # already running, or not set up on this computer

    def healthy(self, role, since):
        """The role's service runs and has said since then that it works."""
        import site_status
        from site_service import AGENT_SERVICE
        from site_service import SERVICE as CONNECTOR

        root = self.home / ("Agent" if role == "agent" else "Site")
        try:
            if (root / "status").stat().st_mtime < since:
                return False
        except OSError:
            return False
        name = AGENT_SERVICE if role == "agent" else CONNECTOR
        return site_status.read(name, root) in HEALTHY[role]

    def server_keys(self):
        return (
            self.home / "Agent" / "release.pub",
            self.home / "Agent" / "updates" / "release.pub",
            self.home / "Site" / "release.pub",
            self.home / "Site" / "updates" / "release.pub",
        )

    # The scheduled task

    def runner(self):
        return self.folder / "runner"

    def launch(self):
        """Copy this program aside under another name (the installer closes every
        StratumConnector.exe) and run the copy as a task of SYSTEM."""
        place = self.runner()
        if not (place / RUNNER).is_file():
            shutil.rmtree(place, ignore_errors=True)
            half = self.folder / "runner.new"
            shutil.rmtree(half, ignore_errors=True)
            half.mkdir()
            shutil.copytree(self.home / "_internal", half / "_internal")
            shutil.copyfile(sys.executable, half / RUNNER)
            os.replace(half, place)
        outer_update.start_task(
            names.UPDATE_TASK,
            place / RUNNER,
            f'--apply-update "{self.home}"',
            self.folder,
            boot=True,
        )

    def running(self):
        import subprocess

        out = subprocess.run(
            [
                str(outer_update.system_program("tasklist.exe")),
                "/FI",
                f"IMAGENAME eq {RUNNER}",
                "/NH",
            ],
            check=False,
            capture_output=True,
            timeout=60,
        ).stdout
        return RUNNER.encode().lower() in out.lower()

    def tidy(self):
        """After the end: the task, the copy of the program and the installers."""
        outer_update.remove_task(names.UPDATE_TASK)
        for name in ("runner", "runner.new", "work"):
            shutil.rmtree(self.folder / name, ignore_errors=True)

    def tidy_first(self):
        """What the agent's own first install left (outer_update.bootstrap)."""
        folder = self.home / "Agent" / "first-install"
        try:
            old = time.time() - folder.stat().st_mtime > outer_update.FIRST_WAIT
        except OSError:
            return
        if old:
            outer_update.remove_task(outer_update.FIRST_TASK)
            shutil.rmtree(folder, ignore_errors=True)

    def show_tray(self):
        """The installer closed the tray icon. Open it again as each signed-in user,
        with that person's own rights."""
        import pywintypes
        import win32con
        import win32process
        import win32ts

        for session in win32ts.WTSEnumerateSessions(None):
            if session["State"] not in (win32ts.WTSActive, win32ts.WTSDisconnected):
                continue
            try:
                token = win32ts.WTSQueryUserToken(session["SessionId"])
            except pywintypes.error:
                continue  # nobody is signed in there
            try:
                look = win32process.STARTUPINFO()
                look.lpDesktop = "winsta0\\default"
                for handle in win32process.CreateProcessAsUser(
                    token,
                    sys.executable,
                    f'"{sys.executable}" --tray',
                    None,
                    None,
                    False,
                    win32con.CREATE_UNICODE_ENVIRONMENT,
                    None,
                    str(self.home),
                    look,
                )[:2]:
                    handle.Close()
            except pywintypes.error:
                pass
            finally:
                token.Close()

    def running_version(self):
        """The Stratum version of the newest agent code on this computer. The app's
        own until the first release has arrived."""
        found = [code_version(self.home / r / "updates") for r in ("Site", "Agent")]
        return max(filter(None, found), key=outer_update.order, default=self.version())

    def show_version(self):
        """Windows' Installed apps shows that version too."""
        import winreg

        running = self.running_version()
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            names.APP,
            0,
            winreg.KEY_READ | winreg.KEY_WRITE | winreg.KEY_WOW64_64KEY,
        ) as key:
            if running and winreg.QueryValueEx(key, "DisplayVersion")[0] != running:
                winreg.SetValueEx(key, "DisplayVersion", 0, winreg.REG_SZ, running)


def code_version(updates):
    """The Stratum version of the release a connector or agent runs, from its own
    folder. Only text that is a version is taken from there."""
    current = read_small(Path(updates) / "current.json") or {}
    name = current.get("version") if isinstance(current, dict) else None
    if not isinstance(name, str) or not outer_update.SHA.match(name):
        return None
    manifest = read_small(Path(updates) / "releases" / name / "manifest.json") or {}
    label = manifest.get("label") if isinstance(manifest, dict) else None
    return label if outer_update.order(label) else None


def serve(home, stop, every=30):  # pragma: no cover - Windows service loop
    """The updater service, until stopped."""
    from site_service import SYSTEM, secure

    folder, public = Path(home) / names.WORK_FOLDER, Path(home) / names.STATUS_FOLDER
    folder.mkdir(exist_ok=True)
    secure(folder, SYSTEM)
    public.mkdir(exist_ok=True)
    host = Windows(home, folder)
    watch = Watch(
        folder,
        [Path(home) / r / "updates" / outer_update.FOLDER for r in ("Agent", "Site")],
        host,
    )
    tidied = False
    while not stop.is_set():
        try:
            journal = read_small(folder / JOURNAL) or {}
            phase = journal.get("phase")
            active = phase not in (None, "done")
            if not active and not tidied and not host.running():
                host.tidy()
                tidied = True
                if phase == "done" and not journal.get("tray"):
                    write_json(folder / JOURNAL, {**journal, "tray": True})
                    host.show_tray()
            if (active or tidied) and watch.step():
                tidied = False
            host.tidy_first()
            host.show_version()
        except Exception as problem:  # noqa: BLE001 - try again; say only what kind
            LOG.warning("Updater: %s", type(problem).__name__)
        try:
            write_json(public / "status.json", watch.status())
        except OSError:
            pass
        stop.wait(every)


def run(home):  # pragma: no cover - the scheduled task on Windows
    """--apply-update: go on with the journal, from the copy in the Updater folder."""
    folder = Path(home) / names.WORK_FOLDER
    Installation(folder, Windows(home, folder)).run()
    # The service of the installed version removes this task and the copy.
