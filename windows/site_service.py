"""Windows SCM host and installation-local connector configuration."""

import asyncio
import ctypes
import json
import logging
import os
import re
import sys
import tempfile
import threading
from pathlib import Path

import servicemanager
import win32security
import win32service
import win32serviceutil

SERVICE = "StratumSiteConnector"
DISPLAY = "Stratum Site Connector"
HOME = (
    Path(sys.executable).parent
    if getattr(sys, "frozen", False)
    else Path(__file__).resolve().parent
)
SETTINGS = HOME / "Site"
REQUIRED = ("ca.pem", "cert.pem", "key.pem")
OPTIONAL = ("devices.pem", "known_hosts", "release.pub", "guard-grants.json")
# Signed connector updates from the hub. Only this folder is writable by the service.
UPDATES = "updates"
PROFILE = "connection.json"


def secure(path, sid, extra=""):
    """Protect the profile and expose only the sanitized status token."""
    inherit = "OICI" if path.is_dir() else ""
    acl = f"D:P(A;{inherit};FA;;;SY)(A;{inherit};FA;;;BA)(A;{inherit};FRFX{extra};;;{sid})"
    # Interactive users can read only the fixed status token by exact path.
    if path.name == "status" and extra == "FW":
        acl += "(A;;FR;;;IU)"
    sd = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(acl, 1)
    win32security.SetNamedSecurityInfo(
        str(path),
        win32security.SE_FILE_OBJECT,
        win32security.DACL_SECURITY_INFORMATION
        | win32security.PROTECTED_DACL_SECURITY_INFORMATION,
        None,
        None,
        sd.GetSecurityDescriptorDacl(),
        None,
    )


def service_identity():
    manager = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_CONNECT)
    try:
        handle = win32service.OpenService(
            manager, SERVICE, win32service.SERVICE_CHANGE_CONFIG
        )
        try:
            win32service.ChangeServiceConfig2(
                handle,
                win32service.SERVICE_CONFIG_SERVICE_SID_INFO,
                win32service.SERVICE_SID_TYPE_UNRESTRICTED,
            )
        finally:
            win32service.CloseServiceHandle(handle)
    finally:
        win32service.CloseServiceHandle(manager)
    sid, _, _ = win32security.LookupAccountName(None, "NT SERVICE\\" + SERVICE)
    return win32security.ConvertSidToStringSid(sid)


def updates_folder(root, sid):
    folder = root / UPDATES
    folder.mkdir(exist_ok=True)
    acl = f"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{sid})"
    sd = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(acl, 1)
    win32security.SetNamedSecurityInfo(
        str(folder),
        win32security.SE_FILE_OBJECT,
        win32security.DACL_SECURITY_INFORMATION
        | win32security.PROTECTED_DACL_SECURITY_INFORMATION,
        None,
        None,
        sd.GetSecurityDescriptorDacl(),
        None,
    )


def config(root):
    return json.loads((root / PROFILE).read_text(encoding="utf-8"))


def check_inputs(host, networks, source, code):
    import connector
    from connector_link import tls

    ranges = connector.validate(host, networks)
    if code and not re.fullmatch(r"[a-zA-Z0-9_-]{43}", code):
        raise ValueError("Invalid pairing code")
    if any(not (source / name).is_file() for name in REQUIRED):
        raise FileNotFoundError()
    tls(source, server=False)
    return ranges


def save(root, sid, host, networks, source, code, routing):
    """Stage and validate before replacing the last working profile."""
    from connector_link import tls

    ranges = check_inputs(host, networks, source, code)
    root.mkdir(exist_ok=True)
    secure(root, sid)
    updates_folder(root, sid)
    with tempfile.TemporaryDirectory(dir=root) as temp:
        stage = Path(temp)
        for name in REQUIRED + OPTIONAL:
            path = source / name
            if path.is_file():
                (stage / name).write_bytes(path.read_bytes())
        tls(stage, server=False)
        data = {"host": host, "networks": ranges, "routing": bool(routing)}
        (stage / PROFILE).write_text(json.dumps(data), encoding="utf-8")
        (stage / "status").write_text("connecting", encoding="ascii")
        for name in (*REQUIRED, *OPTIONAL, PROFILE):
            if (stage / name).is_file():
                secure(stage / name, sid)
        secure(stage / "status", sid, "FW")
        if code:
            (stage / "pairing-code").write_text(code, encoding="ascii")
            secure(stage / "pairing-code", sid, "SD")
        names = (*REQUIRED, *OPTIONAL, "pairing-code", "status", PROFILE)
        previous = stage / "previous"
        previous.mkdir()
        replaced = []
        try:
            for name in names:
                target = root / name
                if target.is_file():
                    target.replace(previous / name)
                replaced.append(name)
                if (stage / name).is_file():
                    (stage / name).replace(target)
        except OSError:
            for name in reversed(replaced):
                (root / name).unlink(missing_ok=True)
                if (previous / name).is_file():
                    (previous / name).replace(root / name)
            raise


def state(root, value):
    from site_status import STATES

    if value not in STATES:
        value = "running"
    if value in ("connected", "standby", "updating"):
        # The code is already invalidated at the hub before this acknowledgement.
        try:
            (root / "pairing-code").unlink(missing_ok=True)
        except OSError:
            value = "cleanup"
    try:
        (root / "status").write_text(value, encoding="ascii")
    except OSError:
        logging.getLogger(__name__).warning("Unable to update the local status.")


def trace(step):
    """Record installer progress by step name only, for upgrade diagnostics."""
    try:
        with open(Path(tempfile.gettempdir()) / "stratum-resume.log", "a") as out:
            out.write(f"{step}\n")
    except OSError:
        pass


def resume(root=SETTINGS):
    """Prepare the service and any saved profile before the installer starts it.

    A major upgrade removes and re-registers the service, which drops its
    unrestricted service SID. Earlier releases also did not grant interactive
    users read access to the status token. Runs as LocalSystem from the
    installer, before StartServices. Without a saved profile the service exits
    as soon as it starts, so fresh installs still wait for Save & connect.
    """
    trace("start")
    sid = service_identity()
    trace("sid")
    if not (root / PROFILE).is_file():
        return False
    updates_folder(root, sid)
    trace("updates")
    status = root / "status"
    status.write_text("connecting", encoding="ascii")
    secure(status, sid, "FW")
    trace("status")
    return True


async def work(root):
    import connector_runtime

    profile = config(root)
    os.environ["MANAGEMENT_CIDRS"] = profile["networks"]
    os.environ["STRATUM_ROUTING"] = "1" if profile["routing"] else "0"
    # Never inherit unrelated device trust paths from the Windows host.
    for key in ("NX_CA", "DEVICE_CA", "DEVICE_KNOWN_HOSTS"):
        os.environ.pop(key, None)
    for key, file in (
        ("DEVICE_CA", "devices.pem"),
        ("DEVICE_KNOWN_HOSTS", "known_hosts"),
    ):
        if (root / file).is_file():
            os.environ[key] = str(root / file)
    state(root, "connecting")
    runtime = connector_runtime.Runtime(
        root / UPDATES, kind="windows", pinned=root / "release.pub"
    )
    await runtime.serve(profile["host"], root, notify=lambda value: state(root, value))


class SiteService(win32serviceutil.ServiceFramework):
    _svc_name_ = SERVICE
    _svc_display_name_ = DISPLAY

    def __init__(self, args):
        super().__init__(args)
        self.stop = threading.Event()
        self.loop = None
        self.task = None

    def SvcStop(self):
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING, waitHint=20000)
        self.stop.set()
        if self.loop and self.task and not self.loop.is_closed():
            self.loop.call_soon_threadsafe(self.task.cancel)

    SvcShutdown = SvcStop

    async def serve(self):
        self.loop = asyncio.get_running_loop()
        self.task = asyncio.create_task(work(SETTINGS))
        if self.stop.is_set():
            self.task.cancel()
        try:
            await self.task
        except asyncio.CancelledError:
            state(SETTINGS, "stopped")

    def SvcDoRun(self):
        if not (SETTINGS / PROFILE).is_file():
            return
        try:
            asyncio.run(self.serve())
        except Exception:  # noqa: BLE001 - SCM must never receive secrets or vendor exceptions
            state(SETTINGS, "configuration")
            servicemanager.LogErrorMsg(
                "Stratum connector could not start. Check the site settings and certificate files."
            )


def main():
    if sys.argv[1:] == ["--service"]:
        servicemanager.Initialize()
        servicemanager.PrepareToHostSingle(SiteService)
        servicemanager.StartServiceCtrlDispatcher()
    elif sys.argv[1:] == ["--foreground"]:
        # Diagnostic run of exactly the installed profile, without SCM.
        asyncio.run(work(SETTINGS))
    elif sys.argv[1:] == ["--resume"]:
        # Installer custom action. Exit codes only, never details or secrets.
        trace("launched")
        try:
            resume()
            trace("done")
        except Exception:  # noqa: BLE001 - an upgrade must not roll back on a site fault
            raise SystemExit(1) from None
    elif sys.argv[1:] == ["--tray"]:
        from site_tray import run

        run()
    elif not sys.argv[1:] or sys.argv[1:] == ["--settings"]:
        frozen = getattr(sys, "frozen", False)
        if frozen and not sys.argv[1:]:
            # Launch the session helper before elevating the settings process.
            ctypes.windll.shell32.ShellExecuteW(
                None, "open", sys.executable, "--tray", str(HOME), 1
            )
        if frozen and not ctypes.windll.shell32.IsUserAnAdmin():
            ctypes.windll.shell32.ShellExecuteW(
                None, "runas", sys.executable, "--settings", str(HOME), 1
            )
            return
        ctypes.windll.user32.SetProcessDPIAware()
        from site_menu import show

        show()


if __name__ == "__main__":
    main()
