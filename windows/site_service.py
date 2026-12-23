"""Windows SCM host and installation-local connector configuration."""

import asyncio
import contextlib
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

import installer_names
import servicemanager
import site_firewall
import win32security
import win32service
import win32serviceutil

SERVICE = "StratumSiteConnector"
DISPLAY = "Stratum Site Connector"
# The DHCP/DNS agent is a service of its own, so one computer can have either
# role or both. It runs as LocalSystem, because it reads the DHCP and DNS server
# roles; the connector stays LocalService. They share the program, never a folder:
# nothing the connector's account can write is read by the agent.
AGENT_SERVICE = "StratumDhcpDnsAgent"
AGENT_DISPLAY = "Stratum DHCP/DNS Agent"
HOME = (
    Path(sys.executable).parent
    if getattr(sys, "frozen", False)
    else Path(__file__).resolve().parent
)
SETTINGS = HOME / "Site"
AGENT_SETTINGS = HOME / "Agent"
REQUIRED = ("ca.pem", "cert.pem", "key.pem")
OPTIONAL = ("devices.pem", "known_hosts", "release.pub", "guard-grants.json")
# Signed connector updates from the hub. Only this folder is writable by the service.
UPDATES = "updates"
PROFILE = "connection.json"
# The agent's pairing, in AGENT_SETTINGS. Until 0.10.0 one service had one role
# and kept this file in SETTINGS (see adopt_agent).
AGENT = "dhcp-agent.json"
AGENT_STATE = "dhcp-agent-state.json"
AGENT_STATUS = "dhcp-agent-status.json"
# LocalSystem in an ACL: the agent's folder has no service account to add.
SYSTEM = "SY"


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


def connector_paired(root=SETTINGS):
    return (root / PROFILE).is_file()


def agent_paired(root=AGENT_SETTINGS):
    return (root / AGENT).is_file()


def agent_folder(root):
    root.mkdir(exist_ok=True)
    secure(root, SYSTEM)


def forget_server(root):
    """A new pairing may be with another Stratum server: the updater takes that
    server's public key again. Only an administrator gets here."""
    (root.parent / installer_names.WORK_FOLDER / "server.pub").unlink(missing_ok=True)


def save_agent(root, code, pair=None, connector=SETTINGS):
    """Pair this server as a DHCP/DNS agent. Returns the pairing (name, site).

    A site connector on this computer is left as it is. Raises
    dhcp_role.AgentError with a sentence that is safe to show."""
    import dhcp_role

    agent_folder(root)
    config = (pair or dhcp_role.pair)(
        code, state=root, beside_connector=connector_paired(connector)
    )
    forget_server(root)
    # Stratum starts a new pairing empty: send every lease again, not only changes.
    (root / AGENT_STATE).unlink(missing_ok=True)
    (root / "status").write_text("agent-starting", encoding="ascii")
    secure(root / "status", SYSTEM, "FW")
    return config


def adopt_agent(root=AGENT_SETTINGS, old=SETTINGS):
    """Take over an agent paired by 0.7.0 to 0.9.1, which kept it in the
    connector's folder. Only LocalSystem and administrators can write there."""
    if agent_paired(root) or not (old / AGENT).is_file():
        return False
    agent_folder(root)
    (root / "status").write_text("agent-starting", encoding="ascii")
    secure(root / "status", SYSTEM, "FW")
    # The pairing last: until it has moved, the next start tries again.
    # Copied, not renamed: a rename would keep the old folder's permissions.
    for name in (AGENT_STATE, AGENT):
        if (old / name).is_file():
            temporary = root / (name + ".tmp")
            temporary.write_bytes((old / name).read_bytes())
            os.replace(temporary, root / name)
    for name in (AGENT, AGENT_STATE, AGENT_STATUS):
        (old / name).unlink(missing_ok=True)
    if not connector_paired(old):
        (old / "status").unlink(missing_ok=True)  # it was the agent's
    return True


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
    if code:
        forget_server(root)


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


# What the agent's last run says (dhcp_role.run_once "state") as the status word
# the tray shows. A release newer than this app may say more: that reads as waiting.
AGENT_STATES = {
    "ok": "agent",
    "problem": "agent-problem",
    "unreachable": "agent-waiting",
    "starting": "agent-waiting",
    "certificate": "agent-certificate",
    "rejected": "agent-rejected",
    "refused": "agent-refused",
    "stopped": "stopped",
}
# One line in the Windows Application log when the agent's state changes. Fixed
# words only: the sentence in the status file can name addresses.
AGENT_EVENTS = {
    "agent": "The Stratum DHCP/DNS agent is reporting to the site connector.",
    "agent-problem": "The Stratum DHCP/DNS agent cannot read the DHCP or DNS server in full. Stratum shows what it could not read, under Sites, DHCP/DNS agents.",
    "agent-waiting": "The Stratum DHCP/DNS agent cannot reach the site connector. It tries again every two minutes.",
    "agent-certificate": "The Stratum DHCP/DNS agent does not trust the site connector's certificate. Run the agent setup again with a new setup code.",
    "agent-rejected": "Stratum does not know this DHCP/DNS agent any more. Run the agent setup again with a new setup code.",
    "agent-refused": "The site connector refused the Stratum DHCP/DNS agent: this server's address is not in the site's management networks.",
    "agent-unpaired": "The Stratum DHCP/DNS agent is not paired. Run its setup with a setup code from Stratum.",
}


def agent_state(status):
    """The status word for what a run of the agent returned."""
    word = AGENT_STATES.get(status.get("state"))
    return word or ("agent" if status.get("ok") else "agent-waiting")


def agent_event(word, last):
    """Say a change of the agent's state in the Windows Application log."""
    if word == last or word not in AGENT_EVENTS:
        return
    if word == "agent" and last is None:
        return  # a normal start is not news
    log = servicemanager.LogInfoMsg if word == "agent" else servicemanager.LogWarningMsg
    with contextlib.suppress(Exception):  # the log must never stop the agent
        log(AGENT_EVENTS[word])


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
    shown = None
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
        try:
            # Stopping the service ends a read of the server at once.
            collector = role.Collector(root, stop=stop)
        except TypeError:  # a release older than this app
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
                word = "agent-unpaired"
            else:
                status = role.run_once(
                    config, collector, declined or version or "installed", install
                )
                word = agent_state(status)
                if status["ok"]:
                    runtime.healthy()
            state(root, word)
            agent_event(word, shown)
            shown = word
            try:
                temporary = root / (AGENT_STATUS + ".tmp")
                temporary.write_text(json.dumps(status), encoding="utf-8")
                os.replace(temporary, root / AGENT_STATUS)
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


class Host(win32serviceutil.ServiceFramework):
    """One role as a Windows service: runs until stopped, starts again after a failure."""

    root = None
    kind = ""
    # The status words for a failure: the connector's speak of the hub.
    failed = "retrying"

    def __init__(self, args):
        super().__init__(args)
        self.stop = threading.Event()

    def SvcStop(self):
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING, waitHint=20000)
        self.stop.set()
        self.interrupt()

    SvcShutdown = SvcStop

    def interrupt(self):
        pass

    def ready(self):
        """Whether this computer has the role. Without it the service stops at once."""
        raise NotImplementedError

    def perform(self):
        raise NotImplementedError

    def SvcDoRun(self):
        if not self.ready():
            return
        # An unexpected failure must not leave the site dark until someone logs
        # in: say so, wait, and start again. Stopping the service ends the wait.
        delay = 15
        while not self.stop.is_set():
            started = time.monotonic()
            try:
                self.perform()
                return
            except (OSError, ValueError, KeyError) as problem:
                # Unreadable or incomplete settings. Saving them restarts the service.
                state(self.root, "configuration")
                self.report(problem, "Check the settings and certificate files.")
            except Exception as problem:  # noqa: BLE001 - SCM must never receive secrets or vendor exceptions
                state(self.root, self.failed)
                self.report(problem, "It will start again by itself.")
            if time.monotonic() - started > 600:
                delay = 15
            self.stop.wait(delay)
            delay = min(300, delay * 2)

    def report(self, problem, advice):
        # Only the kind of failure: messages can carry addresses or file contents.
        servicemanager.LogErrorMsg(
            f"{self.kind} stopped unexpectedly ({type(problem).__name__}). {advice}"
        )


class SiteService(Host):
    _svc_name_ = SERVICE
    _svc_display_name_ = DISPLAY
    root = SETTINGS
    kind = "Stratum connector"

    def __init__(self, args):
        super().__init__(args)
        self.loop = None
        self.task = None

    def interrupt(self):
        if self.loop and self.task and not self.loop.is_closed():
            self.loop.call_soon_threadsafe(self.task.cancel)

    async def serve(self):
        self.loop = asyncio.get_running_loop()
        self.task = asyncio.create_task(work(self.root))
        if self.stop.is_set():
            self.task.cancel()
        try:
            await self.task
        except asyncio.CancelledError:
            state(self.root, "stopped")

    def ready(self):
        if not connector_paired(self.root):
            return False
        logging.getLogger("stratum.event").addHandler(EventLog())
        return True

    def perform(self):
        asyncio.run(self.serve())


class AgentService(Host):
    _svc_name_ = AGENT_SERVICE
    _svc_display_name_ = AGENT_DISPLAY
    root = AGENT_SETTINGS
    kind = "Stratum DHCP/DNS agent"
    failed = "agent-retrying"

    def ready(self):
        try:
            adopt_agent(self.root, SETTINGS)
        except OSError as problem:
            self.report(problem, "Run the agent setup again with a new setup code.")
        return agent_paired(self.root)

    def perform(self):
        agent_work(self.root, self.stop)
        state(self.root, "stopped")


class UpdaterService(Host):
    """Installs signed new versions of this app (site_updater.py)."""

    _svc_name_ = installer_names.UPDATER
    _svc_display_name_ = installer_names.UPDATER_TITLE

    def SvcDoRun(self):
        import site_updater

        delay = 15
        while not self.stop.is_set():
            try:
                site_updater.serve(HOME, self.stop)
            except Exception as problem:  # noqa: BLE001 - never leave a computer without it
                self.report(problem, "It will start again by itself.")
            self.stop.wait(delay)
            delay = min(300, delay * 2)

    kind = "Stratum updater"


SERVICES = {
    "--service": SiteService,
    "--agent-service": AgentService,
    "--updater-service": UpdaterService,
}


def main():
    if len(sys.argv) == 2 and sys.argv[1] in SERVICES:
        servicemanager.Initialize()
        servicemanager.PrepareToHostSingle(SERVICES[sys.argv[1]])
        servicemanager.StartServiceCtrlDispatcher()
    elif len(sys.argv) == 3 and sys.argv[1] == "--apply-update":
        # The copy of this program that installs an update (site_updater.launch).
        from site_updater import run as apply_update

        apply_update(sys.argv[2])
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

        # First run opens the guided setup. A paired connector opens its settings,
        # unless the agent was asked for. Each view can hand over to the others.
        view = first_view(hint, connector_paired(), agent_paired())
        while view:
            view = (
                show()
                if view == "menu"
                else guided(view == "agent", connector_paired(), agent_paired())
            )


def first_view(hint, connector, agent):
    """What the settings program opens: "agent", "menu" or "setup"."""
    if hint or (agent and not connector):
        return "agent"
    return "menu" if connector else "setup"


if __name__ == "__main__":
    main()
