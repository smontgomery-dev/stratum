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
import time
from pathlib import Path

import servicemanager
import site_firewall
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
# Present when this computer is a DHCP/DNS agent instead of a site connector.
AGENT = "dhcp-agent.json"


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


def set_account(system):
    """Run the service as LocalSystem (DHCP/DNS agent: it reads the DHCP and DNS
    server roles) or as LocalService (site connector)."""
    manager = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_CONNECT)
    try:
        handle = win32service.OpenService(
            manager, SERVICE, win32service.SERVICE_CHANGE_CONFIG
        )
        try:
            win32service.ChangeServiceConfig(
                handle,
                win32service.SERVICE_NO_CHANGE,
                win32service.SERVICE_NO_CHANGE,
                win32service.SERVICE_NO_CHANGE,
                None,
                None,
                0,
                None,
                "LocalSystem" if system else "NT AUTHORITY\\LocalService",
                "",
                None,
            )
        finally:
            win32service.CloseServiceHandle(handle)
    finally:
        win32service.CloseServiceHandle(manager)


def save_agent(root, sid, code, pair=None):
    """Pair this server as a DHCP/DNS agent. Returns the pairing (name, site).

    Raises dhcp_role.AgentError with a sentence that is safe to show."""
    import dhcp_role

    root.mkdir(exist_ok=True)
    secure(root, sid)
    updates_folder(root, sid)
    config = (pair or dhcp_role.pair)(code, state=root)
    (root / "status").write_text("agent-starting", encoding="ascii")
    secure(root / "status", sid, "FW")
    # One role per computer: a connector profile here stops being used.
    (root / PROFILE).unlink(missing_ok=True)
    return config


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


def save(root, sid, host, networks, source, code, routing, transport=None):
    """Stage and validate before replacing the last working profile.

    transport is "tls" (direct to the hub) or "tunnel" (through Cloudflare
    Tunnel or another HTTPS proxy). None keeps what the profile already has.
    """
    from connector_link import tls

    ranges = check_inputs(host, networks, source, code)
    if transport is None:
        try:
            transport = config(root).get("transport", "tls")
        except (OSError, ValueError):
            transport = "tls"
    if transport not in ("tls", "tunnel"):
        raise ValueError("Unknown transport")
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
        # One role per computer: saving a connector profile ends the agent role.
        (root / AGENT).unlink(missing_ok=True)
        data = {
            "host": host,
            "networks": ranges,
            "routing": bool(routing),
            "transport": transport,
        }
        (stage / PROFILE).write_text(json.dumps(data), encoding="utf-8")
        (stage / "status").write_text("connecting", encoding="ascii")
        for name in (*REQUIRED, *OPTIONAL, PROFILE):
            if (stage / name).is_file():
                # The service may delete its own key when Stratum uninstalls it,
                # but never change it.
                secure(
                    stage / name, sid, "SD" if name in ("key.pem", "cert.pem") else ""
                )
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


async def work(root):
    import connector_runtime

    profile = config(root)
    os.environ["MANAGEMENT_CIDRS"] = profile["networks"]
    # Routing reads are decided on the Stratum server (per site), not here.
    os.environ["STRATUM_ROUTING"] = "1"
    # Through Cloudflare Tunnel the hub proves its key inside the channel.
    os.environ["CONNECTOR_TRANSPORT"] = profile.get("transport", "tls")
    # Never inherit unrelated device trust paths from the Windows host.
    for key in ("NX_CA", "DEVICE_CA", "DEVICE_KNOWN_HOSTS"):
        os.environ.pop(key, None)
    for key, file in (
        ("DEVICE_CA", "devices.pem"),
        ("DEVICE_KNOWN_HOSTS", "known_hosts"),
    ):
        if (root / file).is_file():
            os.environ[key] = str(root / file)
    # Syslog and SNMPv3 traps from this site's devices. There is no port mapping
    # as in Docker, so listen on the ports devices send to (UDP 514 and 162 unless
    # changed in the settings); the same setting opens them in Windows Firewall.
    # A port set in the Stratum console wins over both (site_receiver.request_ports).
    # A port another program holds is reported and tried again. The receiver keeps
    # its TLS certificate in the one folder the service may write. Set CONNECTOR_INTAKE to "" for the service to stop it.
    os.environ.setdefault("CONNECTOR_INTAKE", "udp,tls,snmp")
    syslog, traps = site_firewall.ports(root)
    os.environ.setdefault(
        "CONNECTOR_INTAKE_PORTS", f"udp={syslog},tls=6514,snmp={traps}"
    )
    os.environ["CONNECTOR_STATE"] = str(root / UPDATES / "intake")
    state(root, "connecting")
    runtime = connector_runtime.Runtime(
        root / UPDATES, kind="windows", pinned=root / "release.pub"
    )
    await runtime.serve(profile["host"], root, notify=lambda value: state(root, value))


def agent_work(root, stop, every=None):
    """The DHCP/DNS agent role: report to the site connector until stopped.

    Updates come from the connector as the hub's signed release. The launcher
    checks the signature, runs the new code on trial and goes back if it fails."""
    import importlib

    import connector_runtime

    runtime = connector_runtime.Runtime(
        root / UPDATES, kind="windows", pinned=root / "release.pub"
    )
    declined = None
    while not stop.is_set():
        version, mode = runtime.choose()
        runtime.version, runtime.mode, runtime.healthy_at = version, mode, None
        try:
            runtime.activate(version)
            role = importlib.import_module("dhcp_role")
        except Exception:  # a broken release goes back and never logs its text
            if mode != "trial":
                raise
            runtime.drop("trial.json")
            runtime.reject(version, "The update failed to start and was rolled back.")
            continue
        collector = role.Collector(root)
        staged = []

        def install(bundle, staged=staged):
            nonlocal declined
            if runtime.stage(bundle):
                staged.append(True)
            else:
                manifest = bundle.get("manifest") if isinstance(bundle, dict) else None
                declined = (manifest or {}).get("version")

        while not stop.is_set() and not staged:
            config = role.load_config(root)
            if config is None:
                status = {"ok": False, "problem": "Not paired.", "at": int(time.time())}
                state(root, "agent-unpaired")
            else:
                status = role.run_once(
                    config, collector, declined or version or "installed", install
                )
                state(root, "agent" if status["ok"] else "agent-waiting")
                if status["ok"]:
                    runtime.healthy()
            try:
                (root / "dhcp-agent-status.json").write_text(
                    json.dumps(status), encoding="utf-8"
                )
            except OSError:
                pass
            if not staged:
                stop.wait(every or role.EVERY)


class EventLog(logging.Handler):
    """Puts a listener that could not open (a port another program holds) in the
    Windows Application log. After a silent install there is no window to say it."""

    def emit(self, record):
        if getattr(record, "event", None) != "syslog.listener.failed":
            return
        try:
            servicemanager.LogWarningMsg(record.getMessage()[:1000])
        except Exception:  # noqa: BLE001 - logging must not stop the listener
            self.handleError(record)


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
        agent = (SETTINGS / AGENT).is_file()
        if not agent and not (SETTINGS / PROFILE).is_file():
            return
        logging.getLogger("stratum.event").addHandler(EventLog())
        # An unexpected failure must not leave the site dark until someone logs
        # in: say so, wait, and start again. Stopping the service ends the wait.
        delay = 15
        while not self.stop.is_set():
            started = time.monotonic()
            try:
                if agent:
                    agent_work(SETTINGS, self.stop)
                    state(SETTINGS, "stopped")
                else:
                    asyncio.run(self.serve())
                return
            except (OSError, ValueError, KeyError) as problem:
                # Unreadable or incomplete settings. Saving them restarts the service.
                state(SETTINGS, "configuration")
                self.report(problem, "Check the site settings and certificate files.")
            except Exception as problem:  # noqa: BLE001 - SCM must never receive secrets or vendor exceptions
                state(SETTINGS, "retrying")
                self.report(problem, "It will start again by itself.")
            if time.monotonic() - started > 600:
                delay = 15
            self.stop.wait(delay)
            delay = min(300, delay * 2)

    def report(self, problem, advice):
        # Only the kind of failure: messages can carry addresses or file contents.
        servicemanager.LogErrorMsg(
            f"Stratum connector stopped unexpectedly ({type(problem).__name__}). {advice}"
        )


def main():
    if sys.argv[1:] == ["--service"]:
        servicemanager.Initialize()
        servicemanager.PrepareToHostSingle(SiteService)
        servicemanager.StartServiceCtrlDispatcher()
    elif sys.argv[1:] == ["--foreground"]:
        # Diagnostic run of exactly the installed profile, without SCM.
        asyncio.run(work(SETTINGS))
    elif sys.argv[1:] == ["--tray"]:
        from site_tray import run

        run()
    elif set(sys.argv[1:]) <= {"--settings", "--agent"}:
        # --agent: started by the DHCP/DNS Agent installer, open on that role.
        hint = "--agent" in sys.argv[1:]
        frozen = getattr(sys, "frozen", False)
        if frozen and "--settings" not in sys.argv[1:]:
            # Launch the session helper before elevating the settings process.
            ctypes.windll.shell32.ShellExecuteW(
                None, "open", sys.executable, "--tray", str(HOME), 1
            )
        if frozen and not ctypes.windll.shell32.IsUserAnAdmin():
            ctypes.windll.shell32.ShellExecuteW(
                None,
                "runas",
                sys.executable,
                "--settings --agent" if hint else "--settings",
                str(HOME),
                1,
            )
            return
        ctypes.windll.user32.SetProcessDPIAware()
        from site_menu import show
        from site_setup import show as guided

        # First run opens the guided setup. Either view can hand over to the other.
        # The DHCP/DNS agent role has no advanced settings: always the guided setup.
        agent = (SETTINGS / AGENT).is_file()
        paired = (SETTINGS / PROFILE).is_file() and not agent
        view = "menu" if paired else "setup"
        while view:
            view = guided(hint, paired) if view == "setup" else show()
            hint = False


if __name__ == "__main__":
    main()
