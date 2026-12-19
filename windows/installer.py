"""Native per-machine MSI with a private payload and standard SCM actions."""

import hashlib
import msilib as m
import sys
import uuid
from msilib import schema, sequence
from pathlib import Path

VERSION = "0.7.0"
UPGRADE = "{18F1E15D-1AC3-418E-936B-C4061C00AB50}"
TITLE = "Stratum Site Connector"
SERVICE = "StratumSiteConnector"
EXE = "StratumConnector.exe"


# Inbound rules for the syslog and trap listeners: (key, protocol, ports).
# TCP 6516 is where this site's DHCP/DNS agents push to the connector.
FIREWALL = (
    ("Udp", "UDP", "514,162"),
    ("Tls", "TCP", "6514"),
    ("Agents", "TCP", "6516"),
)
# Executable in a directory (34), deferred (1024), as LocalSystem (2048),
# ignoring the exit code (64): deleting a rule that is not there fails.
NETSH = 34 + 1024 + 2048 + 64
# Type 34 takes the full path of the program, then its arguments.
NETSH_EXE = "[System64Folder]netsh.exe advfirewall firewall"


def firewall_actions(program):
    rows = []
    for name, protocol, ports in FIREWALL:
        rule = f'name="{TITLE} ({protocol} {ports})"'
        rows.append(
            (
                "FwDel" + name,
                NETSH,
                "System64Folder",
                f"{NETSH_EXE} delete rule {rule}",
            )
        )
        rows.append(
            (
                "FwAdd" + name,
                NETSH,
                "System64Folder",
                (
                    f"{NETSH_EXE} add rule {rule} dir=in action=allow"
                    f' protocol={protocol} localport={ports} program="{program}"'
                    " profile=any enable=yes"
                ),
            )
        )
    return rows


def service_actions():
    """Close the tray before files are replaced, and have Windows restart the service."""
    return [
        # Immediate, as the installing user, before the files-in-use check: the
        # tray and settings windows hold the program open. The service is left to
        # the standard stop action. An older tray would otherwise keep running
        # the old program after an upgrade.
        (
            "CloseTray",
            34 + 64,
            "System64Folder",
            f'[System64Folder]taskkill.exe /F /IM {EXE} /FI "SERVICES ne {SERVICE}"',
        ),
        # Removing the app also removes this site's pairing, keys and downloaded
        # updates, which Windows Installer does not know about. Not on an upgrade.
        (
            "ForgetSite",
            NETSH,
            "System64Folder",
            '[System64Folder]cmd.exe /c rd /s /q "[SiteRoot]Site"',
        ),
        # If the service process ever dies, start it again after 5, 30 and 60
        # seconds. The count resets after a day without a failure.
        (
            "SvcRecover",
            NETSH,
            "System64Folder",
            (
                f"[System64Folder]sc.exe failure {SERVICE} reset= 86400"
                " actions= restart/5000/restart/30000/restart/60000"
            ),
        ),
        # A DHCP/DNS agent reads the DHCP and DNS server roles, which LocalService
        # cannot. An upgrade re-registers the service, so set the account again
        # where this computer is paired as an agent.
        (
            "AgentAccount",
            NETSH,
            "System64Folder",
            (
                '[System64Folder]cmd.exe /c if exist "[SiteRoot]Site\\dhcp-agent.json" '
                f"sc.exe config {SERVICE} obj= LocalSystem"
            ),
        ),
        # Also when it exits with an error without crashing.
        (
            "SvcRecoverFlag",
            NETSH,
            "System64Folder",
            f"[System64Folder]sc.exe failureflag {SERVICE} 1",
        ),
    ]


def guid(name):
    return "{" + str(uuid.uuid5(uuid.UUID(UPGRADE), name)).upper() + "}"


def key(path):
    return hashlib.sha256(path.as_posix().lower().encode()).hexdigest()[:24]


def dialogs(db):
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
            db, name, 50, 50, 370, 200, attributes, TITLE, first, first, cancel
        )
        dlg.text("Header", 18, 14, 330, 22, 3, r"{\Header}" + title)
        dlg.text("Detail", 18, 44, 334, 72, 3, words)
        dlg.line("Divider", 0, 160, 370, 1)
        return dlg

    welcome = page(
        "Welcome",
        "Install the Stratum Site Connector",
        "This adds a Windows service that connects this computer out to your Stratum "
        "hub on TCP 443, so Stratum can monitor the switches at this site. Nothing "
        "needs to reach this computer.\r\n\r\nAfter installing, a short guided setup "
        "asks for the hub address and the setup code from Sites > Connectors.",
    )
    welcome.text(
        "Steps",
        18,
        124,
        334,
        28,
        3,
        r"{\Dim}Install  >  Hub address  >  Setup code  >  Connect",
    )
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

    ask = m.Dialog(db, "CancelInstall", 50, 50, 260, 85, 3, TITLE, "No", "No", "No")
    ask.text("Text", 16, 15, 230, 30, 3, "Stop installing the Stratum Site Connector?")
    ask.pushbutton("Yes", 64, 57, 60, 18, 3, "Yes", "No").event("EndDialog", "Exit")
    ask.pushbutton("No", 136, 57, 60, 18, 3, "No", "Yes").event("EndDialog", "Return")

    complete = page(
        "Complete",
        "Installed. Now connect this site",
        "The guided setup opens next. Have the hub address and a setup code ready: in "
        "Stratum, open Sites > Connectors and choose Create pairing code.\r\n\r\n"
        "You can open it later from the Start menu: Stratum Site Connector.",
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


def package(payload, destination):
    if not m.Win64 or not (payload / EXE).is_file():
        raise ValueError("An x64 connector bundle is required")
    destination.parent.mkdir(exist_ok=True)
    db = m.init_database(
        str(destination), schema, TITLE, guid("product-" + VERSION), VERSION, "Stratum"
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
        ],
    )
    m.add_data(db, "CheckBox", [("LAUNCHSETUP", "1")])
    m.add_data(
        db,
        "Upgrade",
        [
            (UPGRADE, None, VERSION, None, 0, None, "STRATUM_OLD"),
            (UPGRADE, VERSION, None, None, 2, None, "STRATUM_NEW"),
        ],
    )
    m.add_data(
        db,
        "LaunchCondition",
        [
            (
                "VersionNT64 AND NOT STRATUM_NEW",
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
        if seq > 0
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
    # SNMPv3 trap (UDP 162) listeners, for this program only. The connector
    # still drops senders outside the site's management ranges. Rules are
    # deleted and re-added on install, repair and upgrade, and deleted on removal.
    for name, _, _ in FIREWALL:
        execute.append(("FwDel" + name, "1", 6100))
        execute.append(("FwAdd" + name, 'NOT REMOVE~="ALL"', 6110))
    execute.append(("CloseTray", "1", 1390))
    execute.append(("ForgetSite", 'REMOVE="ALL" AND NOT UPGRADINGPRODUCTCODE', 2100))
    # After an upgrade or repair with someone at the screen, show the icon again
    # at once instead of at the next sign-in. A first install opens it from Finish.
    execute.append(
        ("ShowTray", "(Installed OR STRATUM_OLD) AND NOT REMOVE AND UILevel > 2", 6650)
    )
    execute.append(("SvcRecover", "NOT REMOVE", 5860))
    execute.append(("SvcRecoverFlag", "NOT REMOVE", 5861))
    execute.append(("AgentAccount", "NOT REMOVE", 5862))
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
    dialogs(db)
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
    m.add_data(db, "Feature", [("Connector", None, TITLE, None, 1, 1, None, 8)])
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
            )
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
        ],
    )
    # Finish starts the app as the signed-in user, without waiting. It opens
    # the tray icon and asks for elevation only for the guided setup.
    m.add_data(
        db,
        "CustomAction",
        [
            ("LaunchSetup", 18 + 192, "F" + key(Path(EXE)), ""),
            ("ShowTray", 18 + 192, "F" + key(Path(EXE)), "--tray"),
        ]
        + firewall_actions("[#F" + key(Path(EXE)) + "]")
        + service_actions(),
    )
    cab.commit(db)
    db.Commit()
    print("Built", destination)


if __name__ == "__main__":
    package(
        Path(sys.argv[1]),
        Path(__file__).resolve().parents[1] / "dist" / "Stratum-Site-Connector-x64.msi",
    )
