"""Verify tray resources, menu wiring and status isolation without a desktop or service."""

import msilib
import sys
import tempfile
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import installer_names
import site_icons
import site_service
import site_status
import site_tray
import win32gui as gui
import win32security
import win32service
from PIL import Image


def verify_status(root):
    running = win32service.SERVICE_RUNNING
    assert site_status.status(running, root) == "running"
    for code in (
        "connected",
        "standby",
        "updating",
        "rejected",
        "certificate",
        "retrying",
    ):
        site_service.state(root, code)
        assert site_status.status(running, root) == code
        assert site_status.status(win32service.SERVICE_STOPPED, root) == "stopped"
    # A remote uninstall stops the service and stays visible.
    site_service.state(root, "uninstalled")
    assert site_status.status(win32service.SERVICE_STOPPED, root) == "uninstalled"
    site_service.state(root, "unrecognized fixture text")
    assert (root / "status").read_text() == "running"
    # Parse the real Windows ACL without applying it to the host.
    with patch.object(win32security, "SetNamedSecurityInfo") as setter:
        for name, extra in [
            ("status", "FW"),
            ("connection.json", ""),
            ("guard-grants.json", ""),
            ("key.pem", ""),
        ]:
            site_service.secure(root / name, "S-1-5-80-123", extra)
            acl = setter.call_args.args[5]
            interactive = [
                mask
                for _, mask, sid in (acl.GetAce(i) for i in range(acl.GetAceCount()))
                if win32security.ConvertSidToStringSid(sid) == "S-1-5-4"
            ]
            assert interactive == ([0x120089] if name == "status" else [])


def verify_panel():
    """The flyout with either role and with both."""
    import tkinter as tk

    panel = site_tray.Panel(tk.Tk())
    try:
        one = ("Stratum Sensor", "connected", "Connected", "Fixture")
        two = ("DHCP/DNS agent", "agent", "Reporting", "Fixture")
        for found, title, action in (
            ([one], "Stratum Sensor", "Stratum Sensor settings…"),
            ([two], "DHCP/DNS agent", "Agent settings…"),
            ([one, two], "Stratum Sensor and agent", "Stratum Sensor settings…"),
        ):
            panel.update(found)
            shown = [row for row, *_ in panel.rows if row.winfo_manager()]
            assert len(shown) == len(found)
            assert panel.name.cget("text") == title
            assert panel.action.cget("text") == action
    finally:
        panel.root.destroy()


def verify_menu():
    tray = Mock(hwnd=1, found=[("Stratum Sensor", "connected", "Connected", "")])
    with (
        patch.object(gui, "SetForegroundWindow"),
        patch.object(gui, "PostMessage"),
        patch.object(gui, "GetCursorPos", return_value=(0, 0)),
        patch.object(gui, "TrackPopupMenu", side_effect=[1, 2, 3]),
        patch.object(site_tray, "settings") as launch,
    ):
        for _ in range(3):
            site_tray.Tray.menu(tray)
        launch.assert_called_once()
        tray.refresh.assert_any_call(True)
        tray.root.quit.assert_called_once()


def verify_package(msi):
    db = msilib.OpenDatabase(str(msi), msilib.MSIDBOPEN_READONLY)
    view = db.OpenView(
        "SELECT `Directory_`, `Arguments` FROM `Shortcut` WHERE `Shortcut` = 'TrayAtSignIn'"
    )
    view.Execute(None)
    entry = view.Fetch()
    assert entry.GetString(1) == "StartupFolder" and entry.GetString(2) == "--tray"
    view.Close()
    view = db.OpenView("SELECT `FileName` FROM `File`")
    view.Execute(None)
    files = set()
    while row := view.Fetch():
        files.add(row.GetString(1).split("|")[-1])
    view.Close()
    assert {name + ".ico" for name in site_icons.BADGES} <= files
    # Either installer registers all three services, each with its own account.
    view = db.OpenView("SELECT `Name`, `StartName`, `Arguments` FROM `ServiceInstall`")
    view.Execute(None)
    services = {}
    while row := view.Fetch():
        services[row.GetString(1)] = row.GetString(2), row.GetString(3)
    view.Close()
    assert services == {
        site_service.SERVICE: (r"NT AUTHORITY\LocalService", "--service"),
        site_service.AGENT_SERVICE: ("", "--agent-service"),
        installer_names.UPDATER: ("", "--updater-service"),
    }
    # Finish offers the guided setup, which runs the installed app without waiting.
    view = db.OpenView(
        "SELECT `Type`, `Source` FROM `CustomAction` WHERE `Action` = 'LaunchSetup'"
    )
    view.Execute(None)
    launch = view.Fetch()
    assert launch.GetInteger(1) == 18 + 192 and launch.GetString(2).startswith("F")
    view.Close()
    view = db.OpenView(
        "SELECT `Event` FROM `ControlEvent` WHERE `Dialog_` = 'Complete' AND `Argument` = 'LaunchSetup'"
    )
    view.Execute(None)
    assert view.Fetch().GetString(1) == "DoAction"
    view.Close()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as temp:
        folder = Path(temp)
        verify_status(folder)
        site_icons.build_icons(folder)
        with patch.object(site_status, "ICONS", folder):
            verify_panel()
        for name in site_icons.BADGES:
            with Image.open(folder / (name + ".ico")) as resource:
                assert resource.ico.sizes() == {(n, n) for n in site_icons.SIZES}
    verify_menu()
    # The guided setup imports the site modules from the repository root.
    sys.path.append(str(Path(__file__).resolve().parents[1]))
    import site_setup

    assert site_setup.PAGES[0] == "Setup code" and site_setup.PAGES[-1] == "Finish"
    verify_package(Path(sys.argv[1]))
    print("Tray icons, status permissions, native menu and startup shortcut passed.")
