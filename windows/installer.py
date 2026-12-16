"""Native per-machine MSI with a private payload and standard SCM actions."""

import hashlib
import msilib as m
import sys
import uuid
from msilib import schema, sequence
from pathlib import Path

VERSION = "0.2.1"
UPGRADE = "{18F1E15D-1AC3-418E-936B-C4061C00AB50}"
TITLE = "Stratum Site Connector"
SERVICE = "StratumSiteConnector"
EXE = "StratumConnector.exe"


def guid(name):
    return "{" + str(uuid.uuid5(uuid.UUID(UPGRADE), name)).upper() + "}"


def key(path):
    return hashlib.sha256(path.as_posix().lower().encode()).hexdigest()[:24]


def dialogs(db):
    m.add_data(
        db,
        "TextStyle",
        [("Normal", "Segoe UI", 9, None, 0), ("Header", "Segoe UI", 13, None, 1)],
    )
    for name, title, words, button in (
        (
            "Welcome",
            "Install the Stratum Site Connector",
            "This installs a Windows service on this computer. It connects out to your Stratum hub on TCP 443. The Stratum tray icon shows connection status at sign-in. Open the Start menu to configure the connector.",
            "Install",
        ),
        (
            "Complete",
            "Installation complete",
            "Open Stratum Site Connector from the Start menu. Enter the hub hostname, site networks, client certificate folder and pairing code. Choose Save & connect to start monitoring.",
            "Finish",
        ),
    ):
        dlg = m.Dialog(
            db,
            name,
            50,
            50,
            340,
            160,
            3,
            TITLE,
            "Next",
            "Next",
            "Cancel" if name == "Welcome" else "Next",
        )
        dlg.text("Header", 16, 13, 305, 22, 3, r"{\Header}" + title)
        dlg.text("Detail", 16, 45, 306, 60, 3, words)
        dlg.line("Divider", 0, 118, 340, 1)
        nxt = dlg.pushbutton(
            "Next",
            248,
            128,
            76,
            20,
            3,
            button,
            "Cancel" if name == "Welcome" else "Next",
        )
        nxt.event("EndDialog", "Return")
        if name == "Welcome":
            dlg.pushbutton("Cancel", 165, 128, 76, 20, 3, "Cancel", "Next").event(
                "EndDialog", "Exit"
            )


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
        ],
    )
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
    m.add_data(db, "InstallExecuteSequence", execute)
    m.add_data(
        db,
        "InstallUISequence",
        [
            *ui,
            ("Welcome", "NOT Installed", 1230),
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
                "Outbound Stratum site monitoring over mutual TLS on TCP 443.",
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
    cab.commit(db)
    db.Commit()
    print("Built", destination)


if __name__ == "__main__":
    package(
        Path(sys.argv[1]),
        Path(__file__).resolve().parents[1] / "dist" / "Stratum-Site-Connector-x64.msi",
    )
