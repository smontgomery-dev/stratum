"""Exercise the real Windows service only on a fresh hosted Windows runner."""

import os
import secrets
import socket
import subprocess
import sys
import time
from pathlib import Path

import pywintypes
import site_menu
import site_service
import site_status
import win32con
import win32net
import win32netcon
import win32security
import win32service
import win32serviceutil as scm
from site_firewall import DEFAULT, firewall
from site_service import AGENT_SERVICE, SERVICE
from site_status import STATES

import dhcp_role

ROOT = Path(__file__).resolve().parents[1]
MSI = ROOT / "dist" / "Stratum-Site-Connector-x64.msi"
# Optional checkout of an earlier release whose MSI is installed first and upgraded.
PREVIOUS = os.getenv("STRATUM_PREVIOUS")
TRAY_LINK = (
    Path(os.environ.get("ProgramData", r"C:\ProgramData"))
    / "Microsoft/Windows/Start Menu/Programs/StartUp/Stratum Connector Tray.lnk"
)
PAIR_WITH = """import sys
from pathlib import Path
sys.path[:0] = [sys.argv[1] + "/windows", sys.argv[1]]
import site_menu
site_menu.apply(sys.argv[2], "192.0.2.0/25", Path(sys.argv[3]), Path(sys.argv[3], "pairing-code").read_text(), False, Path(sys.argv[4]))
"""


def absent():
    for service in (SERVICE, AGENT_SERVICE):
        try:
            scm.QueryServiceStatus(service)
        except pywintypes.error as exc:
            if exc.winerror == 1060:
                continue
            raise
        raise RuntimeError("Unexpected existing connector service.")


def startup_message(exe):
    """Run the installed executable in this session and read any startup dialog."""
    import time

    import win32gui
    import win32process

    process = subprocess.Popen([str(exe), "--diagnose"])
    texts = []
    try:
        time.sleep(8)

        def child(hwnd, _):
            if text := win32gui.GetWindowText(hwnd):
                texts.append(text)

        def top(hwnd, _):
            if win32process.GetWindowThreadProcessId(hwnd)[1] == process.pid:
                texts.append("[" + win32gui.GetWindowText(hwnd) + "]")
                win32gui.EnumChildWindows(hwnd, child, None)

        win32gui.EnumWindows(top, None)
    finally:
        process.kill()
    return " | ".join(texts) or ("exited " + str(process.poll()))


def install(action, msi=MSI, label=""):
    log = ROOT / ("msi-" + action + label + ".log")
    try:
        process = subprocess.run(
            [
                "msiexec.exe",
                "/" + action,
                str(msi),
                "/qn",
                "/norestart",
                "/L*v!",
                str(log),
            ],
            timeout=180,
            check=False,
        )
    except subprocess.TimeoutExpired:
        # The flushed log shows which action is still waiting.
        raw = log.read_bytes()
        text = raw.decode(
            "utf-16" if raw.startswith(b"\xff\xfe") else "mbcs", errors="replace"
        )
        print("\n".join(line[:320] for line in text.splitlines()[-60:]), flush=True)
        subprocess.run(
            ["tasklist", "/V", "/FI", "IMAGENAME eq StratumConnector.exe"], check=False
        )
        kept = [line for line in text.splitlines() if "won't overwrite" in line.lower()]
        print(len(kept), "files kept from the earlier install:", *kept[:5], sep="\n")
        target = Path(os.environ["ProgramFiles"]) / "Stratum Site Connector"
        print("Installed files:", sum(1 for f in target.rglob("*") if f.is_file()))
        print(
            "python312.dll present:", (target / "_internal" / "python312.dll").is_file()
        )
        print("Startup message:", startup_message(target / "StratumConnector.exe"))
        subprocess.run(["tasklist", "/FI", "IMAGENAME eq msiexec.exe"], check=False)
        raise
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
                "action start",
                "removeexistingproducts",
                "return value 3",
            )
        ):
            print(line[:320])
    if process.returncode:
        lines = text.splitlines()
        first = next(
            (i for i, line in enumerate(lines) if "return value 3" in line.lower()),
            len(lines),
        )
        print("\n".join(line[:320] for line in lines[max(0, first - 40) : first + 1]))
    sys.stdout.flush()
    process.check_returncode()


def registered():
    """Return the service executable and SID type after checking its registration."""
    mgr = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_CONNECT)
    handle = win32service.OpenService(mgr, SERVICE, win32service.SERVICE_QUERY_CONFIG)
    try:
        config = win32service.QueryServiceConfig(handle)
        sid_type = win32service.QueryServiceConfig2(
            handle, win32service.SERVICE_CONFIG_SERVICE_SID_INFO
        )
    finally:
        win32service.CloseServiceHandle(handle)
        win32service.CloseServiceHandle(mgr)
    assert config[1] == win32service.SERVICE_AUTO_START
    assert config[7].lower() == r"nt authority\localservice"
    assert config[3].endswith("--service")
    exe = Path(config[3].removesuffix("--service").strip().strip('"'))
    assert exe.is_file()
    return exe, sid_type


def service_config(name):
    """(account, command line, process id) of a registered service."""
    mgr = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_CONNECT)
    handle = win32service.OpenService(
        mgr,
        name,
        win32service.SERVICE_QUERY_CONFIG | win32service.SERVICE_QUERY_STATUS,
    )
    try:
        config = win32service.QueryServiceConfig(handle)
        process = win32service.QueryServiceStatusEx(handle)["ProcessId"]
    finally:
        win32service.CloseServiceHandle(handle)
        win32service.CloseServiceHandle(mgr)
    return config[7].lower(), config[3], process


def firewall_rules():
    """Names of this product's inbound firewall rules that exist."""
    found = []
    for *_, rule in firewall():
        shown = subprocess.run(
            ["netsh", "advfirewall", "firewall", "show", "rule", f"name={rule}"],
            capture_output=True,
            text=True,
            check=False,
        )
        if shown.returncode == 0:
            found.append(rule)
            # One rule each (an upgrade or repair adds no second one), and never
            # open to every address.
            assert shown.stdout.count(rule) == 1, shown.stdout
            for source in DEFAULT.split(",")[1:]:
                assert source in shown.stdout, shown.stdout
    return found


def in_use(kind, port):
    """True when another process (the service) holds the port."""
    probe = socket.socket(
        socket.AF_INET, socket.SOCK_DGRAM if kind == "udp" else socket.SOCK_STREAM
    )
    try:
        probe.bind(("0.0.0.0", port))
    except OSError:
        return True
    finally:
        probe.close()
    return False


def standard_user(settings, secrets_of=("connection.json", "key.pem", "cert.pem")):
    """Read the site folder as a fresh standard interactive user.

    Returns the status token, or None if it was denied, and the secret files
    that were readable (which must always be none).
    """
    name = "stratum-" + secrets.token_hex(4)
    password = "Aa1!" + secrets.token_urlsafe(18)
    win32net.NetUserAdd(
        None,
        1,
        {
            "name": name,
            "password": password,
            "priv": win32netcon.USER_PRIV_USER,
            "flags": win32netcon.UF_SCRIPT | win32netcon.UF_DONT_EXPIRE_PASSWD,
        },
    )
    try:
        token = win32security.LogonUser(
            name,
            ".",
            password,
            win32con.LOGON32_LOGON_INTERACTIVE,
            win32con.LOGON32_PROVIDER_DEFAULT,
        )
        try:
            win32security.ImpersonateLoggedOnUser(token)
            try:
                try:
                    code = (settings / "status").read_text(encoding="ascii")
                except PermissionError:
                    code = None
                leaked = []
                for secret in secrets_of:
                    try:
                        (settings / secret).read_bytes()
                        leaked.append(secret)
                    except PermissionError:
                        pass
            finally:
                win32security.RevertToSelf()
        finally:
            token.Close()
    finally:
        win32net.NetUserDel(None, name)
    return code, leaked


class Installed:
    # What the installed launcher takes from the hub: 0.1.0 is an API 1 launcher.
    launcher_api = 1 if PREVIOUS else 2
    upgraded = False

    def __init__(self, source, host):
        exe, _ = registered()
        self.settings = exe.parent / "Site"
        self.source, self.host = source, host
        assert not self.settings.exists()
        if PREVIOUS:
            # Pair with the earlier release's own code so its profile is genuine.
            subprocess.run(
                [
                    sys.executable,
                    "-c",
                    PAIR_WITH,
                    PREVIOUS,
                    host,
                    str(source),
                    str(self.settings),
                ],
                check=True,
                timeout=120,
            )
        else:
            code = (source / "pairing-code").read_text()
            site_menu.apply(host, "192.0.2.0/25", source, code, False, self.settings)
            self.check_user()

    def check_user(self):
        code, leaked = standard_user(self.settings)
        if code is None and PREVIOUS:
            # A 0.1.0 profile keeps its status ACL until an administrator
            # saves once. The paired site needs no new pairing code for that.
            print("Status needs one Save & connect after upgrading from 0.1.0.")
            site_menu.apply(
                self.host, "192.0.2.0/25", self.source, "", False, self.settings
            )
            code, leaked = standard_user(self.settings)
        assert leaked == [], leaked
        assert code in STATES, code
        assert TRAY_LINK.is_file()
        print("Standard user read status", repr(code), "and no site secrets.")

    def upgrade(self):
        """Install this build over the paired earlier release and check it resumes."""
        if not PREVIOUS:
            return False
        code, leaked = standard_user(self.settings)
        assert leaked == [], leaked
        print("Earlier release status readable by a standard user:", code is not None)
        before = (self.settings / "connection.json").read_bytes()
        install("i", MSI, "-upgrade")
        Installed.upgraded = True
        exe, sid_type = registered()
        assert exe.parent / "Site" == self.settings
        assert sid_type == win32service.SERVICE_SID_TYPE_UNRESTRICTED, sid_type
        assert (self.settings / "connection.json").read_bytes() == before
        # The installer starts the service without waiting for it.
        scm.WaitForServiceStatus(SERVICE, win32service.SERVICE_RUNNING, 25)
        print(
            "Upgrade kept the profile, restored the service SID and restarted the service."
        )
        return True

    def intake(self):
        """The service receives syslog and traps, and the MSI opened the firewall."""
        if PREVIOUS and not self.upgraded:
            return  # The earlier release has no listeners; checked after the upgrade.
        assert len(firewall_rules()) == len(firewall()), firewall_rules()
        # A Save & connect just before this restarts the service; give it time.
        wanted = (("udp", 514), ("tcp", 6514), ("udp", 162))
        for _ in range(60):
            free = [item for item in wanted if not in_use(*item)]
            if not free:
                break
            time.sleep(0.5)
        assert not free, free
        with socket.create_connection(("127.0.0.1", 6514), timeout=5):
            pass
        assert (
            self.settings / "updates" / "intake" / "syslog-tls" / "cert.pem"
        ).is_file()
        print(
            "Service listens on UDP 514, TCP 6514 and UDP 162; firewall rules present."
        )
        self.agent_too()

    def agent_too(self):
        """The DHCP/DNS agent starts and goes beside the running connector."""
        account, command, process = service_config(AGENT_SERVICE)
        assert account == "localsystem" and command.endswith("--agent-service")
        assert process == 0  # stops at once while it is not paired
        connector = service_config(SERVICE)[2]
        assert connector
        before = (self.settings / "connection.json").read_bytes()
        root = self.settings.parent / "Agent"

        def pair(code, state, beside_connector):
            # A pairing with another connector's certificate: the one on this computer
            # answers on loopback, and the agent must refuse it and keep running.
            assert beside_connector
            config = {
                "addresses": ["127.0.0.1"],
                "fingerprint": "0" * 64,
                "id": "fixture",
                "secret": "fixture",
                "name": "fixture",
            }
            dhcp_role.save_config(state, config)
            return config

        site_service.save_agent(root, "", pair, self.settings)
        # A refused agent reads no leases, so it writes no progress file of its own.
        # This one shows that a standard user cannot read what the agent keeps.
        progress = '{"full": 0, "names": 0, "hashes": {}}'
        (root / "dhcp-agent-state.json").write_text(progress, encoding="ascii")
        site_menu.start(AGENT_SERVICE)
        for _ in range(120):
            shown = site_status.read(AGENT_SERVICE, root)
            if shown == "agent-certificate":
                break
            time.sleep(0.5)
        assert shown == "agent-certificate", shown
        code, leaked = standard_user(root, ("dhcp-agent.json", "dhcp-agent-state.json"))
        assert code == "agent-certificate" and leaked == [], (code, leaked)
        site_menu.remove_agent(root)
        assert not root.exists()
        assert service_config(SERVICE)[2] == connector, "the connector restarted"
        assert (self.settings / "connection.json").read_bytes() == before
        print("The DHCP/DNS agent ran beside the connector and was removed alone.")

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
    first = MSI
    if PREVIOUS:
        first = Path(PREVIOUS) / "dist" / "Stratum-Site-Connector-x64.msi"
        install("i", first, "-previous")
    else:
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
        # A check that failed before the upgrade leaves the earlier release here.
        install("x", MSI if Installed.upgraded else first)
    absent()
    assert firewall_rules() == [], firewall_rules()
    print(
        "Windows service install, automatic startup setting, monitoring link, stop and uninstall passed."
    )


if __name__ == "__main__":
    main()
