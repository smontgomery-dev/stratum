"""Exercise the real Windows service only on a fresh hosted Windows runner."""

import os
import subprocess
import sys
from pathlib import Path

import pywintypes
import site_menu
import win32service
import win32serviceutil as scm
from site_service import SERVICE

ROOT = Path(__file__).resolve().parents[1]
MSI = ROOT / "dist" / "Stratum-Site-Connector-x64.msi"


def absent():
    try:
        scm.QueryServiceStatus(SERVICE)
    except pywintypes.error as exc:
        if exc.winerror == 1060:
            return
        raise
    raise RuntimeError("Unexpected existing connector service.")


def install(action):
    log = ROOT / ("msi-" + action + ".log")
    process = subprocess.run(
        ["msiexec.exe", "/" + action, str(MSI), "/qn", "/norestart", "/L*v", str(log)],
        timeout=100,
        check=False,
    )
    raw = log.read_bytes()
    text = raw.decode(
        "utf-16" if raw.startswith(b"\xff\xfe") else "mbcs", errors="replace"
    )
    for line in text.splitlines():
        if any(
            term in line.lower()
            for term in (
                "component: servicehost",
                "feature: connector",
                "installservices",
                "op: serviceinstall",
                "servicecontrol(",
                "op: servicestop",
                "op: servicedelete",
                "installation completed",
                "installation failed",
                "skipping action: install",
                "return value 3",
            )
        ):
            print(line[:320])
    process.check_returncode()


class Installed:
    def __init__(self, source, host):
        mgr = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_CONNECT)
        handle = win32service.OpenService(
            mgr, SERVICE, win32service.SERVICE_QUERY_CONFIG
        )
        try:
            config = win32service.QueryServiceConfig(handle)
        finally:
            win32service.CloseServiceHandle(handle)
            win32service.CloseServiceHandle(mgr)
        assert config[1] == win32service.SERVICE_AUTO_START
        assert config[7].lower() == r"nt authority\localservice"
        assert config[3].endswith("--service")
        exe = Path(config[3].removesuffix("--service").strip().strip('"'))
        assert exe.is_file()
        self.settings = exe.parent / "Site"
        assert not self.settings.exists()
        code = (source / "pairing-code").read_text()
        site_menu.apply(host, "192.0.2.0/25", source, code, False, self.settings)

    def poll(self):
        return None if site_menu.running() == win32service.SERVICE_RUNNING else 1

    def stop(self):
        site_menu.stop()
        assert site_menu.running() == win32service.SERVICE_STOPPED


def main():
    if (
        os.getenv("GITHUB_ACTIONS") != "true"
        or os.getenv("STRATUM_RUNNER") != "github-hosted"
    ):
        raise SystemExit("Use the disposable Windows workflow only.")
    sys.path.insert(0, str(ROOT / "tests"))
    from connector_install import main as smoke

    absent()
    install("i")
    try:
        print(
            "Service executable present:",
            (
                Path(os.environ["ProgramFiles"])
                / "Stratum Site Connector"
                / "StratumConnector.exe"
            ).is_file(),
        )
        smoke(installed_service=Installed)
    finally:
        install("x")
    absent()
    print(
        "Windows service install, automatic startup setting, monitoring link, stop and uninstall passed."
    )


if __name__ == "__main__":
    main()
