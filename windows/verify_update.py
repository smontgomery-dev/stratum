"""The self-updating Windows app on a real computer that has no Stratum app.

    python windows/verify_update.py build FOLDER [OLD]   without elevation
    python FOLDER/first/windows/verify_update.py connector|agent FOLDER   elevated

build makes three versions with a throwaway publisher key: first, second, and bad,
whose services never start working. OLD is a folder with the installers of the last
release that could not update itself. The two trials install them for real against a
Stratum server on this computer's loopback address, and remove the app at the end.
"""

import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "windows"), str(ROOT), str(ROOT / "tests")]

import outer_update

FIRST, SECOND, BAD = "2026.1.1.1", "2026.1.2.1", "2026.1.3.1"
VERSIONS = {"first": FIRST, "second": SECOND, "bad": BAD}
CONNECTOR, AGENT = outer_update.SOURCES["connector.msi"], outer_update.SOURCES["agent.msi"]  # fmt: skip


def replace(path, pattern, text):
    given = path.read_text(encoding="utf-8")
    made, count = re.subn(pattern, lambda _: text, given, flags=re.MULTILINE)
    assert count == 1, (path, pattern)
    path.write_text(made, encoding="utf-8", newline="\n")


def build(folder, old=None):
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    folder.mkdir()
    key = ec.generate_private_key(ec.SECP256R1())
    public = base64.b64encode(
        key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    ).decode()
    if old:
        (folder / "old").mkdir()
        for name in (CONNECTOR, AGENT):
            shutil.copyfile(Path(old) / name, folder / "old" / name)
    archive = folder / "source.tar"
    subprocess.run(["git", "archive", "-o", str(archive), "HEAD"], cwd=ROOT, check=True)
    jobs = []
    for name, version in VERSIONS.items():
        place = folder / name
        shutil.unpack_archive(archive, place)
        replace(
            place / "outer_update.py",
            r"^PUBLISHERS: tuple\[str, \.\.\.\] = \([^)]*\)$",
            f'PUBLISHERS: tuple[str, ...] = ("{public}",)',
        )
        for word, value in (("WINDOWS", version), ("MINIMUM", FIRST)):
            replace(
                place / "outer_version.py",
                rf'^{word} = "[\d.]+"$',
                f'{word} = "{value}"',
            )
        replace(
            place / "windows" / "site_updater.py",
            r"^CONFIRM_SECONDS = 600$",
            "CONFIRM_SECONDS = 240",
        )
        if name == "bad":
            for line in (
                r"^async def work\(root\):$",
                r"^def agent_work\(root, stop, every=None\):$",
            ):
                given = (place / "windows" / "site_service.py").read_text("utf-8")
                found = re.search(line, given, re.MULTILINE)[0]
                replace(
                    place / "windows" / "site_service.py",
                    line,
                    found
                    + '\n    raise RuntimeError("a version that does not work")\n',
                )
        jobs.append(
            subprocess.Popen(
                [sys.executable, "windows/build.py"], cwd=place, env=clean()
            )
        )
    assert [job.wait() for job in jobs] == [0] * len(jobs)
    for name, version in VERSIONS.items():
        files = {}
        for short in outer_update.FILES["windows"]:
            path = folder / name / "dist" / outer_update.SOURCES[short]
            files[short] = {
                "sha256": outer_update.digest(path),
                "size": path.stat().st_size,
            }
        manifest = {
            "format": 1,
            "kind": "windows",
            "version": version,
            "files": files,
        }
        signature = key.sign(
            outer_update.canonical(manifest), ec.ECDSA(hashes.SHA256())
        )
        (folder / name / "outer-windows.json").write_text(
            json.dumps(
                {
                    "manifest": manifest,
                    "signature": base64.b64encode(signature).decode(),
                }
            )
        )
        for file in (CONNECTOR, AGENT):
            shutil.copyfile(folder / name / "dist" / file, folder / name / file)
    print("Built", ", ".join(VERSIONS))


def clean():
    return {k: v for k, v in os.environ.items() if k.upper() != "PYTHONPATH"}


def say(text):
    print(time.strftime("%H:%M:%S"), text, flush=True)


def wait(what, check, seconds=1200):
    end, shown = time.monotonic() + seconds, None
    status = Path(os.environ["ProgramFiles"]) / "Stratum Site Connector/UpdateStatus"
    while time.monotonic() < end:
        said = outer_update.read_small(status / "status.json") or {}
        now = {k: said.get(k) for k in ("state", "problem", "rejected")}
        if now != shown:
            shown = now
            say(f"  updater: {now}")
        try:
            if check():
                return say("ok: " + what)
        except (OSError, ValueError, KeyError, TypeError):
            pass
        time.sleep(2)
    raise RuntimeError("Timed out: " + what)


class Computer:
    """The installed app, looked at from outside."""

    def __init__(self, folder):
        import site_updater

        self.folder = folder
        self.home = Path(os.environ["ProgramFiles"]) / "Stratum Site Connector"
        self.host = site_updater.Windows(self.home, self.home / "Updater")

    def kept(self, name):
        return outer_update.read_small(self.home / "Updater" / name) or {}

    def shown(self):
        import winreg

        import installer_names

        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, installer_names.APP) as key:
            return winreg.QueryValueEx(key, "DisplayVersion")[0]

    def install(self, path, remove=False):
        log = self.folder / f"trial-{int(time.time())}.log"
        done = subprocess.run(
            ["msiexec", "/x" if remove else "/i", str(path), "/qn", "/norestart",
             "/l*v", str(log)],
            check=False,
        )  # fmt: skip
        assert done.returncode in (0, 3010), (done.returncode, log)

    def serve(self, central, name):
        """The server now ships this version."""
        for file in (CONNECTOR, AGENT, "outer-windows.json"):
            shutil.copyfile(self.folder / name / file, central / (file + ".new"))
        for file in (CONNECTOR, AGENT, "outer-windows.json"):
            (central / (file + ".new")).replace(central / file)

    def settled(self, version, role):
        return (
            self.host.version() == version
            and self.kept("journal.json").get("phase") == "done"
            and self.host.healthy(role, 0)
        )

    def report(self):
        for name in ("journal.json", "state.json"):
            say(f"{name}: {json.dumps(self.kept(name))}")
        say(f"installed: {self.host.version()}")


def updates(computer, central, role):
    """From first to second, a bad one, a forged one, a cut and a way back."""
    computer.serve(central, "second")
    wait("the second version installed itself", lambda: computer.settled(SECOND, role))
    wait("Installed apps shows a Stratum version", lambda: outer_update.order(computer.shown()))  # fmt: skip
    wait("the update's task and copy are gone",
         lambda: not (computer.home / "Updater" / "runner").exists())  # fmt: skip

    computer.serve(central, "bad")
    wait("the bad version was installed", lambda: computer.host.version() == BAD)
    wait("the second version is back",
         lambda: BAD in computer.kept("state.json").get("rejected", [])
         and computer.settled(SECOND, role))  # fmt: skip

    root = (
        computer.home / ("Agent" if role == "agent" else "Site") / "updates" / "outer"
    )
    offer = json.loads((computer.folder / "first" / "outer-windows.json").read_text())
    offer["manifest"]["files"]["connector.msi"]["sha256"] = hashlib.sha256(b"").hexdigest()  # fmt: skip
    outer_update.write_json(root / "offer.json", {**offer, "issued": 1, "server": ""})
    wait("a forged offer is refused",
         lambda: "publisher" in (computer.kept("state.json").get("problem") or ""))  # fmt: skip
    assert computer.host.version() == SECOND

    # The server goes back to its first version; the power goes during the install.
    computer.serve(central, "first")
    wait("the way back began",
         lambda: computer.kept("journal.json").get("phase") == "installing")  # fmt: skip
    time.sleep(6)
    for name in ("StratumUpdate.exe", "msiexec.exe"):
        subprocess.run(
            ["taskkill", "/F", "/IM", name], check=False, capture_output=True
        )
    say("cut: the updater and Windows Installer were killed")
    if not services_running():
        # What a restart of the computer does: the boot task goes on.
        subprocess.run(["schtasks", "/Run", "/TN", "Stratum Update"], check=False)
    wait("the first version is installed after the cut",
         lambda: computer.settled(FIRST, role))  # fmt: skip
    computer.report()


def services_running():
    import win32serviceutil

    try:
        return win32serviceutil.QueryServiceStatus("StratumUpdater")[1] == 4
    except Exception:  # noqa: BLE001 - not registered in the middle of an install
        return False


def connector(folder):
    """The last old app, paired; the first new one by hand; then by itself."""
    import site_menu
    import site_status
    from connector_install import main as harness
    from site_service import SERVICE, SETTINGS  # noqa: F401 - the names are checked

    computer = Computer(folder)
    settings = computer.home / "Site"

    class Installed:
        def __init__(self, source, host):
            old = folder / "old" / CONNECTOR
            computer.install(old if old.is_file() else folder / "first" / CONNECTOR)
            self.settings, self.central = settings, source.parents[1] / "central"
            code = (source / "pairing-code").read_text()
            site_menu.apply(host, "192.0.2.0/25", source, code, False, settings)

        def poll(self):
            return None

        def stop(self):
            site_menu.stop()

        def intake(self):
            pass

        def check_user(self):
            pass

        def upgrade(self):
            before = (settings / "connection.json").read_bytes()
            computer.install(folder / "first" / CONNECTOR)
            wait("the first self-updating app connects",
                 lambda: site_status.read(SERVICE, settings) == "connected")  # fmt: skip
            updates(computer, self.central, "connector")
            assert (settings / "connection.json").read_bytes() == before
            return True

    harness(installed_service=Installed)


def agent(folder):
    """An old agent, paired, gets its first self-updating app without anybody."""
    import site_menu
    import site_service
    import site_status
    from connector_install import main as harness
    from site_service import AGENT_SERVICE

    import dhcp_role

    computer = Computer(folder)
    settings = computer.home / "Agent"

    def after(api, central):
        computer.serve(central, "first")
        computer.install(folder / "old" / AGENT)
        time.sleep(10)  # the connector's agent listener
        made = api.post("/dhcp-servers", json={"site": "Branch", "name": "lab"})
        made = made.raise_for_status().json()
        # On loopback the connector has no address that Stratum would hand out.
        code = made["setup"] or dhcp_role.setup_code(
            made["code"], ["127.0.0.1"], None, "Branch", None
        )
        site_service.save_agent(settings, code, None, computer.home / "Site")
        site_menu.stop(AGENT_SERVICE)
        site_menu.start(AGENT_SERVICE)
        wait("the old agent reports", lambda: site_status.read(AGENT_SERVICE, settings) in ("agent", "agent-problem"))  # fmt: skip
        wait("it installed the first self-updating app by itself",
             lambda: computer.host.version() == FIRST
             and computer.host.healthy("agent", 0), 1200)  # fmt: skip
        updates(computer, central, "agent")

    harness(after=after)


def main():
    command, folder = sys.argv[1], Path(sys.argv[2]).resolve()
    if command == "build":
        return build(folder, *sys.argv[3:4])
    import ctypes

    computer = Computer(folder)
    if not ctypes.windll.shell32.IsUserAnAdmin():
        raise SystemExit("Run this from an administrator window.")
    if computer.home.exists() or computer.host.product():
        raise SystemExit("This computer has the Stratum app. Not touching it.")
    try:
        {"connector": connector, "agent": agent}[command](folder)
        say(f"PASSED: {command}")
    except BaseException:
        computer.report()
        for name in ("Updater", "UpdateStatus"):
            shutil.copytree(
                computer.home / name, folder / f"failed-{command}" / name,
                dirs_exist_ok=True, ignore=shutil.ignore_patterns("runner", "work"),
            )  # fmt: skip
        raise
    finally:
        product = computer.host.product()
        if product:
            computer.install(product, remove=True)
        say(
            f"removed: folder left {computer.home.exists()}, updater {services_running()}"
        )
        for task in ("Stratum Update", outer_update.FIRST_TASK):
            found = subprocess.run(
                ["schtasks", "/Query", "/TN", task], check=False, capture_output=True
            )
            say(f"task {task!r} left: {found.returncode == 0}")
    return None


if __name__ == "__main__":
    main()
