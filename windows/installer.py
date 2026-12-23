"""Native per-machine MSI with a private payload and standard SCM actions."""

import hashlib
import msilib as m
import sys
import uuid
from msilib import schema, sequence
from pathlib import Path

from installer_names import (
    APP,
    EDITION,
    OUTER,
    PLACE,
    STATUS_FOLDER,
    UPDATE_TASK,
    UPDATER,
    UPDATER_TITLE,
    UPGRADE,
    WORK_FOLDER,
    msi_version,
)
from site_firewall import (
    DEFAULT,
    KEY,
    OLD_RULE,
    PORT_VALUES,
    RESERVED,
    SYSLOG_PORT,
    TITLE,
    TRAP_PORT,
    VALUE,
    add_rule,
    delete_rule,
    firewall,
)

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import outer_version
from outer_update import FIRST_TASK

VERSION = msi_version(outer_version.WINDOWS)
SERVICE = "StratumSiteConnector"
# The DHCP/DNS agent's own service, so a computer can have both roles.
AGENT_SERVICE = "StratumDhcpDnsAgent"
AGENT_TITLE = "Stratum DHCP/DNS Agent"
EXE = "StratumConnector.exe"
CONNECTOR_MSI = "Stratum-Site-Connector-x64.msi"
AGENT_MSI = "Stratum-DHCP-DNS-Agent-x64.msi"


# One program, two installers. The DHCP/DNS Agent installer is the same program
# and upgrade family under its own name: setup opens on the agent role, and it
# opens no inbound ports (an agent only connects out to its site connector),
# except on a computer that is already a site connector, where it keeps that
# connector's rules. Both install both services, and each stops at once until its
# role is set up. So either installer upgrades the other and no role is lost.
class Product:
    def __init__(self, agent=False):
        self.agent = agent
        self.title = AGENT_TITLE if agent else TITLE
        self.code = guid(("agent-product-" if agent else "product-") + VERSION)
        self.launch = "--agent" if agent else ""
        if agent:
            self.welcome = (
                "This adds a Windows service that reads this server's DHCP leases and "
                "DNS names and sends them to the Stratum site connector at this site. "
                "It never connects to the internet and opens no ports. A site connector "
                "already on this computer keeps running.\r\n\r\n"
                "After installing, paste the setup code from Sites > Connectors > "
                "DHCP/DNS agents."
            )
            self.steps = r"{\Dim}Install  >  Paste setup code  >  Paired"
            self.complete = (
                "The agent setup opens next. If you chose Add agent in Stratum, the "
                "setup code is already copied: it is filled in for you.\r\n\r\n"
                "You can open it later from the Start menu: Stratum DHCP-DNS Agent."
            )
        else:
            self.welcome = (
                "This adds a Windows service that connects this computer out to your Stratum "
                "hub on TCP 443, so Stratum can monitor the switches at this site. Nothing "
                "needs to reach this computer.\r\n\r\nAfter installing, a short guided setup "
                "asks for the hub address and the setup code from Sites > Connectors."
            )
            self.steps = r"{\Dim}Install  >  Hub address  >  Setup code  >  Connect"
            self.complete = (
                "The guided setup opens next. Have the hub address and a setup code ready: in "
                "Stratum, open Sites > Connectors and choose Create pairing code.\r\n\r\n"
                "You can open it later from the Start menu: Stratum Site Connector."
            )


# Executable in a directory (34), deferred (1024), as LocalSystem (2048),
# ignoring the exit code (64): deleting a rule that is not there fails.
NETSH = 34 + 1024 + 2048 + 64
# Type 34 takes the full path of the program, then its arguments.
NETSH_EXE = "[System64Folder]netsh.exe "
# The addresses the rules allow (site_firewall.py). An administrator can set it:
#   msiexec /i Stratum-Site-Connector-x64.msi STRATUM_SYSLOG_FROM=LocalSubnet,10.1.0.0/16
# It is kept in the registry, so an upgrade or repair brings back the same rules.
# Not in SecureCustomProperties: the text reaches netsh as LocalSystem, so a
# standard user who starts a repair must not be able to choose it.
SOURCES = "STRATUM_SYSLOG_FROM"
# The UDP ports, for a computer where another program holds 514 or 162:
#   msiexec /i Stratum-Site-Connector-x64.msi STRATUM_SYSLOG_PORT=5514 STRATUM_TRAP_PORT=5162
PORT, TRAPS = "STRATUM_SYSLOG_PORT", "STRATUM_TRAP_PORT"
# Kept settings: (key, property, what was saved, registry value, default).
KEPT = (
    ("Sources", SOURCES, "STRATUM_SAVED_FROM", VALUE, DEFAULT),
    ("Port", PORT, "STRATUM_SAVED_PORT", PORT_VALUES[0], str(SYSLOG_PORT)),
    ("Traps", TRAPS, "STRATUM_SAVED_TRAPS", PORT_VALUES[1], str(TRAP_PORT)),
)
GOOD_PORTS = " AND ".join(
    [f"{p} >= 1 AND {p} <= 65535" for p in (PORT, TRAPS)]
    + [f"{p} <> {used}" for p in (PORT, TRAPS) for used in RESERVED]
    + [f"{PORT} <> {TRAPS}"]
)
BAD_PORTS = (
    f"{PORT} and {TRAPS} must be two different ports from 1 to 65535, and not "
    + " or ".join(str(port) for port in RESERVED)
    + ", which the connector already uses."
)


def rules():
    """The firewall rules with the ports as MSI properties."""
    return firewall(f"[{PORT}]", f"[{TRAPS}]")


# Only the installation's own check knows whether this computer is a paired
# connector: Site is closed to the person who runs the installer.
IF_CONNECTOR = '[System64Folder]cmd.exe /c if exist "[SiteRoot]Site\\connection.json" '


def firewall_actions(program, agent=False):
    """Delete and add every rule. The agent installer adds them only where this
    computer is a paired site connector."""
    add = (IF_CONNECTOR if agent else "") + NETSH_EXE
    rows = [("FwDelOld", NETSH, "System64Folder", NETSH_EXE + delete_rule(OLD_RULE))]
    for name, protocol, ports, rule in rules():
        rows.append(
            (
                "FwDel" + name,
                NETSH,
                "System64Folder",
                NETSH_EXE + delete_rule(rule),
            )
        )
        rows.append(
            (
                "FwAdd" + name,
                NETSH,
                "System64Folder",
                add + add_rule(rule, protocol, ports, program, f"[{SOURCES}]"),
            )
        )
    return rows


def service_actions():
    """Close the tray before files are replaced, and have Windows restart the service."""
    return [
        # Immediate, as the installing user, before the files-in-use check: the
        # tray and settings windows hold the program open. The services are left to
        # the standard stop action. An older tray would otherwise keep running
        # the old program after an upgrade.
        (
            "CloseTray",
            34 + 64,
            "System64Folder",
            (
                f'[System64Folder]taskkill.exe /F /IM {EXE} /FI "SERVICES ne {SERVICE}"'
                f' /FI "SERVICES ne {AGENT_SERVICE}" /FI "SERVICES ne {UPDATER}"'
            ),
        ),
        # Removing the app also removes this site's pairing, keys and downloaded
        # updates, which Windows Installer does not know about. Not on an upgrade.
        (
            "ForgetSite",
            NETSH,
            "System64Folder",
            (
                '[System64Folder]cmd.exe /c rd /s /q "[SiteRoot]Site" "[SiteRoot]Agent"'
                f' "[SiteRoot]{WORK_FOLDER}" "[SiteRoot]{STATUS_FOLDER}"'
            ),
        ),
        # An update that was under way when the app was removed.
        (
            "ForgetTask",
            NETSH,
            "System64Folder",
            f'[System64Folder]schtasks.exe /Delete /TN "{UPDATE_TASK}" /F',
        ),
        # The task with which an older DHCP/DNS agent installed this app.
        (
            "ForgetFirst",
            NETSH,
            "System64Folder",
            f'[System64Folder]schtasks.exe /Delete /TN "{FIRST_TASK}" /F',
        ),
        # If the service process ever dies, start it again after 5, 30 and 60
        # seconds. The count resets after a day without a failure.
        *(
            (
                name,
                NETSH,
                "System64Folder",
                (
                    f"[System64Folder]sc.exe failure {service} reset= 86400"
                    " actions= restart/5000/restart/30000/restart/60000"
                ),
            )
            for name, service in (
                ("SvcRecover", SERVICE),
                ("AgentRecover", AGENT_SERVICE),
                ("UpdaterRecover", UPDATER),
            )
        ),
        # Also when it exits with an error without crashing.
        *(
            (
                name,
                NETSH,
                "System64Folder",
                f"[System64Folder]sc.exe failureflag {service} 1",
            )
            for name, service in (
                ("SvcRecoverFlag", SERVICE),
                ("AgentRecoverFlag", AGENT_SERVICE),
                ("UpdaterRecoverFlag", UPDATER),
            )
        ),
    ]


def guid(name):
    return "{" + str(uuid.uuid5(uuid.UUID(UPGRADE), name)).upper() + "}"


def key(path):
    return hashlib.sha256(path.as_posix().lower().encode()).hexdigest()[:24]


def dialogs(db, product):
    m.add_data(
        db,
        "TextStyle",
        [
            ("Normal", "Segoe UI", 9, None, 0),
            ("Header", "Segoe UI", 13, None, 1),
            ("Dim", "Segoe UI", 8, 0x707070, 0),
        ],
    )

    def page(name, title, words, attributes=3, cancel="Cancel", first="Next"):
        dlg = m.Dialog(
            db, name, 50, 50, 370, 200, attributes, product.title, first, first, cancel
        )
        dlg.text("Header", 18, 14, 330, 22, 3, r"{\Header}" + title)
        dlg.text("Detail", 18, 44, 334, 72, 3, words)
        dlg.line("Divider", 0, 160, 370, 1)
        return dlg

    welcome = page("Welcome", "Install the " + product.title, product.welcome)
    welcome.text("Steps", 18, 124, 334, 28, 3, product.steps)
    welcome.pushbutton("Next", 276, 170, 76, 20, 3, "Install", "Cancel").event(
        "EndDialog", "Return"
    )
    welcome.pushbutton("Cancel", 194, 170, 76, 20, 3, "Cancel", "Next").event(
        "EndDialog", "Exit"
    )

    # Modeless, so the installer updates it while files are copied.
    progress = page(
        "Progress",
        "Installing",
        "Copying files and registering the Windows service.",
        attributes=1,
        first="Cancel",
    )
    action = progress.text("ActionText", 18, 92, 334, 14, 3, "")
    action.mapping("ActionText", "Text")
    bar = progress.control(
        "ProgressBar",
        "ProgressBar",
        18,
        110,
        334,
        12,
        65537,
        None,
        "Progress",
        None,
        None,
    )
    bar.mapping("SetProgress", "Progress")
    progress.pushbutton("Cancel", 276, 170, 76, 20, 3, "Cancel", "Cancel").event(
        "SpawnDialog", "CancelInstall"
    )

    ask = m.Dialog(
        db, "CancelInstall", 50, 50, 260, 85, 3, product.title, "No", "No", "No"
    )
    ask.text("Text", 16, 15, 230, 30, 3, f"Stop installing the {product.title}?")
    ask.pushbutton("Yes", 64, 57, 60, 18, 3, "Yes", "No").event("EndDialog", "Exit")
    ask.pushbutton("No", 136, 57, 60, 18, 3, "No", "Yes").event("EndDialog", "Return")

    complete = page(
        "Complete",
        "Installed. Now pair this server"
        if product.agent
        else "Installed. Now connect this site",
        product.complete,
        cancel="Next",
    )
    complete.checkbox(
        "Launch",
        18,
        124,
        334,
        16,
        3,
        "LAUNCHSETUP",
        "Open the guided setup now",
        "Next",
    )
    finish = complete.pushbutton("Next", 276, 170, 76, 20, 3, "Finish", "Launch")
    finish.event("DoAction", "LaunchSetup", 'LAUNCHSETUP = "1"', 1)
    finish.event("EndDialog", "Return", "1", 2)


def package(payload, destination, agent=False):
    product = Product(agent)
    if not m.Win64 or not (payload / EXE).is_file():
        raise ValueError("An x64 connector bundle is required")
    destination.parent.mkdir(exist_ok=True)
    db = m.init_database(
        str(destination), schema, product.title, product.code, VERSION, "Stratum"
    )
    summary = db.GetSummaryInformation(2)
    summary.SetProperty(m.PID_TEMPLATE, "x64;1033")
    summary.SetProperty(m.PID_PAGECOUNT, 500)
    summary.Persist()
    m.add_data(
        db,
        "Property",
        [
            ("ALLUSERS", "1"),
            ("INSTALLLEVEL", "1"),
            ("DefaultUIFont", "Normal"),
            ("UpgradeCode", UPGRADE),
            ("ARPPRODUCTICON", "Stratum.ico"),
            ("SecureCustomProperties", "STRATUM_OLD;STRATUM_NEW"),
            # Costing runs before the earlier release is removed, so files of
            # equal version (python312.dll, the VC runtime) were skipped and
            # then deleted with it. Always copy this release's private files.
            ("REINSTALLMODE", "amus"),
            ("LAUNCHSETUP", "1"),
            # Hides Windows Installer's own line in Installed apps. APP below is the
            # one people see: it carries the Stratum version.
            ("ARPSYSTEMCOMPONENT", "1"),
        ],
    )
    m.add_data(db, "CheckBox", [("LAUNCHSETUP", "1")])
    m.add_data(
        db,
        "Upgrade",
        [
            # Up to and including this version: the other installer of the same
            # release is replaced too. FindRelatedProducts runs only on a first
            # install, so a repair never finds itself.
            (UPGRADE, None, VERSION, None, 512, None, "STRATUM_OLD"),
            # A newer version is replaced only when the updater says so.
            (UPGRADE, VERSION, None, None, 0, None, "STRATUM_NEW"),
        ],
    )
    m.add_data(
        db,
        "LaunchCondition",
        [
            (
                "VersionNT64 AND (NOT STRATUM_NEW OR STRATUM_ROLLBACK)",
                "This installer requires x64 Windows and cannot downgrade the installed connector.",
            )
        ],
    )
    execute = [
        (
            name,
            condition,
            {"RemoveExistingProducts": 1510, "LaunchConditions": 300}.get(name, seq),
        )
        for name, condition, seq in sequence.InstallExecuteSequence
    ]
    ui = [
        (name, condition, 300 if name == "LaunchConditions" else seq)
        for name, condition, seq in sequence.InstallUISequence
        # AppSearch runs once. Its result has to reach the execute sequence.
        if seq > 0 and name != "AppSearch"
    ]
    m.add_data(db, "AdminExecuteSequence", sequence.AdminExecuteSequence)
    m.add_data(
        db, "AdminUISequence", [row for row in sequence.AdminUISequence if row[2] > 0]
    )
    # Windows Installer 5 sets the unrestricted service SID itself on install
    # and repair, between InstallServices (5800) and StartServices (5900). A
    # major upgrade re-registers the service, so the menu cannot keep it.
    # It also runs on removal, where the service is already gone, so skip it then.
    execute.append(("MsiConfigureServices", "NOT REMOVE", 5850))
    # Windows Firewall: let devices reach the syslog (UDP 514, TLS 6514) and
    # SNMPv3 trap (UDP 162) listeners, for this program and private sources only
    # (site_firewall.DEFAULT); setup adds site networks outside those. The
    # connector still drops senders outside the management ranges. Rules are
    # deleted and re-added on install, repair and upgrade, and deleted on removal.
    # The agent installer adds them only on a paired site connector (IF_CONNECTOR).
    execute.append(("FwDelOld", "1", 6100))
    for name, *_ in rules():
        execute.append(("FwDel" + name, "1", 6100))
        execute.append(("FwAdd" + name, 'NOT REMOVE~="ALL"', 6110))
    # Given on the command line, else kept from before, else the default. In both
    # installers: one that did not write them would lose them for the connector.
    for name, prop, saved, value, _ in KEPT:
        execute.append(("Keep" + name, f"{saved} AND NOT {prop}", 410))
        execute.append(("Default" + name, f"NOT {prop}", 411))
        m.add_data(db, "AppSearch", [(saved, "Saved" + name)])
        # Type 2 is a plain value, 16 the 64-bit registry.
        m.add_data(db, "RegLocator", [("Saved" + name, 2, KEY, value, 2 + 16)])
        m.add_data(db, "Registry", [(value, 2, KEY, value, f"[{prop}]", "ServiceHost")])
    execute.append(("BadPorts", f"NOT REMOVE AND NOT ({GOOD_PORTS})", 412))
    execute.append(("CloseTray", "1", 1390))
    execute.append(("ForgetSite", 'REMOVE="ALL" AND NOT UPGRADINGPRODUCTCODE', 2100))
    execute.append(("ForgetTask", 'REMOVE="ALL" AND NOT UPGRADINGPRODUCTCODE', 2099))
    execute.append(("ForgetFirst", 'REMOVE="ALL" AND NOT UPGRADINGPRODUCTCODE', 2098))
    # After an upgrade or repair with someone at the screen, show the icon again
    # at once instead of at the next sign-in. A first install opens it from Finish.
    execute.append(
        ("ShowTray", "(Installed OR STRATUM_OLD) AND NOT REMOVE AND UILevel > 2", 6650)
    )
    execute.append(("SvcRecover", "NOT REMOVE", 5860))
    execute.append(("SvcRecoverFlag", "NOT REMOVE", 5861))
    execute.append(("AgentRecover", "NOT REMOVE", 5862))
    execute.append(("AgentRecoverFlag", "NOT REMOVE", 5863))
    execute.append(("UpdaterRecover", "NOT REMOVE", 5864))
    execute.append(("UpdaterRecoverFlag", "NOT REMOVE", 5865))
    remove = "[System64Folder]msiexec.exe /x [ProductCode]"
    m.add_data(
        db,
        "Registry",
        [
            ("OuterVersion", 2, PLACE, OUTER, outer_version.WINDOWS, "ServiceHost"),
            (
                "Edition",
                2,
                PLACE,
                EDITION,
                "agent" if agent else "connector",
                "ServiceHost",
            ),
            *(
                ("App" + name, 2, APP, name, value, "ServiceHost")
                for name, value in (
                    ("DisplayName", product.title),
                    ("DisplayVersion", outer_version.WINDOWS),
                    ("DisplayIcon", f"[#F{key(Path(EXE))}]"),
                    ("Publisher", "Stratum"),
                    ("InstallLocation", "[SiteRoot]"),
                    ("UninstallString", remove),
                    ("NoModify", "#1"),
                    ("NoRepair", "#1"),
                )
            ),
        ],
    )
    m.add_data(db, "InstallExecuteSequence", execute)
    m.add_data(
        db,
        "InstallUISequence",
        [
            *ui,
            ("Welcome", "NOT Installed", 1230),
            ("Progress", None, 1280),
            ("Complete", "NOT Installed AND NOT REMOVE", -1),
        ],
    )
    dialogs(db, product)
    m.add_data(
        db,
        "Icon",
        [("Stratum.ico", m.Binary(str(payload / "_internal" / "icons" / "brand.ico")))],
    )
    m.add_data(
        db,
        "Directory",
        [
            ("TARGETDIR", None, "SourceDir"),
            ("ProgramFiles64Folder", "TARGETDIR", "."),
            ("ProgramMenuFolder", "TARGETDIR", "."),
            ("StartupFolder", "TARGETDIR", "."),
            ("SiteRoot", "ProgramFiles64Folder", "STRATUM|Stratum Site Connector"),
            ("System64Folder", "TARGETDIR", "."),
        ],
    )
    m.add_data(db, "Feature", [("Connector", None, product.title, None, 1, 1, None, 8)])
    cab = m.CAB("Site.cab")
    folders = {Path("."): "SiteRoot"}
    paths = sorted(payload.rglob("*"), key=lambda p: (len(p.parts), str(p).lower()))
    for n, path in enumerate(paths, 1):
        relative = path.relative_to(payload)
        parent = folders[relative.parent]
        identifier = key(relative)
        short = f"S{n:07d}"
        if path.is_dir():
            folders[relative] = "D" + identifier
            m.add_data(
                db, "Directory", [(folders[relative], parent, short + "|" + path.name)]
            )
            continue
        component = "ServiceHost" if relative == Path(EXE) else "C" + identifier
        index, file = cab.append(str(path), path.name, "F" + identifier)
        m.add_data(
            db, "Component", [(component, guid(identifier), parent, 256, None, file)]
        )
        m.add_data(db, "FeatureComponents", [("Connector", component)])
        m.add_data(
            db,
            "File",
            [
                (
                    file,
                    component,
                    short + "|" + path.name,
                    path.stat().st_size,
                    None,
                    None,
                    512,
                    index,
                )
            ],
        )
    m.add_data(
        db,
        "Shortcut",
        [
            (
                "StartMenu",
                "ProgramMenuFolder",
                "STRATUM|" + TITLE,
                "ServiceHost",
                "[#F" + key(Path(EXE)) + "]",
                None,
                "Configure the site connector",
                None,
                None,
                None,
                1,
                "SiteRoot",
            ),
            (
                "AgentMenu",
                "ProgramMenuFolder",
                # A file name: no slash.
                "STRAGENT|" + AGENT_TITLE.replace("/", "-"),
                "ServiceHost",
                "[#F" + key(Path(EXE)) + "]",
                "--agent",
                "Configure the DHCP/DNS agent",
                None,
                None,
                None,
                1,
                "SiteRoot",
            ),
            (
                "TrayAtSignIn",
                "StartupFolder",
                "STRAY|Stratum Connector Tray",
                "ServiceHost",
                "[#F" + key(Path(EXE)) + "]",
                "--tray",
                "Show Stratum connector status in the notification area",
                None,
                None,
                None,
                1,
                "SiteRoot",
            ),
        ],
    )
    m.add_data(
        db,
        "ServiceInstall",
        [
            (
                "Agent",
                SERVICE,
                TITLE,
                16,
                2,
                0x8000
                | 1,  # msidbServiceInstallErrorControlVital | SERVICE_ERROR_NORMAL
                None,
                None,
                r"NT AUTHORITY\LocalService",
                None,
                "--service",
                "ServiceHost",
                "Stratum site monitoring over mutual TLS on TCP 443, with syslog and SNMPv3 trap intake.",
            ),
            (
                "DhcpAgent",
                AGENT_SERVICE,
                AGENT_TITLE,
                16,
                2,
                0x8000 | 1,
                None,
                None,
                # LocalSystem: LocalService cannot read the DHCP and DNS server roles.
                None,
                None,
                "--agent-service",
                "ServiceHost",
                "Sends this server's DHCP leases and DNS names to the Stratum site connector. Read-only.",
            ),
            (
                "Updater",
                UPDATER,
                UPDATER_TITLE,
                16,
                2,
                0x8000 | 1,
                None,
                None,
                # LocalSystem: only it may install programs.
                None,
                None,
                "--updater-service",
                "ServiceHost",
                "Installs new versions of the Stratum app that carry both the publisher's and your Stratum server's signature.",
            ),
        ],
    )
    # Stop before replacing files, and stop and remove on uninstall. Start after
    # install without waiting: a paired site resumes after an upgrade, and with
    # no saved profile the service stops again at once. The menu starts it after
    # provisioning. Later boots use automatic startup.
    db.OpenView(
        "CREATE TABLE `MsiServiceConfig` (`MsiServiceConfig` CHAR(72) NOT NULL, "
        "`Name` CHAR(255) NOT NULL LOCALIZABLE, `Event` SHORT NOT NULL, "
        "`ConfigType` LONG NOT NULL, `Argument` CHAR(0) LOCALIZABLE, "
        "`Component_` CHAR(72) NOT NULL PRIMARY KEY `MsiServiceConfig`)"
    ).Execute(None)
    # Event 3 is install and reinstall. ConfigType 5 is
    # SERVICE_CONFIG_SERVICE_SID_INFO and 1 is SERVICE_SID_TYPE_UNRESTRICTED.
    m.add_data(
        db, "MsiServiceConfig", [("AgentSid", SERVICE, 3, 5, "1", "ServiceHost")]
    )
    m.add_data(
        db,
        "ServiceControl",
        [
            ("Agent", SERVICE, 0xA2, None, 1, "ServiceHost"),
            ("AgentStart", SERVICE, 0x1, None, 0, "ServiceHost"),
            ("DhcpAgent", AGENT_SERVICE, 0xA2, None, 1, "ServiceHost"),
            ("DhcpAgentStart", AGENT_SERVICE, 0x1, None, 0, "ServiceHost"),
            ("Updater", UPDATER, 0xA2, None, 1, "ServiceHost"),
            ("UpdaterStart", UPDATER, 0x1, None, 0, "ServiceHost"),
        ],
    )
    # Finish starts the app as the signed-in user, without waiting. It opens
    # the tray icon and asks for elevation only for the guided setup.
    m.add_data(
        db,
        "CustomAction",
        [
            ("LaunchSetup", 18 + 192, "F" + key(Path(EXE)), product.launch),
            ("ShowTray", 18 + 192, "F" + key(Path(EXE)), "--tray"),
        ]
        + firewall_actions("[#F" + key(Path(EXE)) + "]", agent)
        + [("Keep" + n, 51, p, f"[{s}]") for n, p, s, _, _ in KEPT]
        + [("Default" + n, 51, p, d) for n, p, _, _, d in KEPT]
        # Stops the installation with this message before anything changes.
        + [("BadPorts", 19, None, BAD_PORTS)]
        + service_actions(),
    )
    cab.commit(db)
    db.Commit()
    print("Built", destination)


if __name__ == "__main__":
    dist = Path(__file__).resolve().parents[1] / "dist"
    package(Path(sys.argv[1]), dist / CONNECTOR_MSI)
    package(Path(sys.argv[1]), dist / AGENT_MSI, agent=True)
