"""Public status vocabulary. Never display arbitrary file contents or profile fields."""

import sys
from pathlib import Path

import pywintypes
import win32service
from site_service import SERVICE, SETTINGS

ICONS = (
    Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parents[1] / ".ui_cache"))
    / "icons"
)
COLORS = {
    "connected": "#47e39c",
    "standby": "#67bdff",
    "waiting": "#ffcf50",
    "attention": "#ff797d",
    "stopped": "#aab5c2",
}
STATES = {
    "connected": (
        "connected",
        "Connected",
        "Secure link to the Stratum hub over TCP 443.",
    ),
    "standby": (
        "standby",
        "Standby",
        "Connected and ready to take over if the active connector goes offline.",
    ),
    "connecting": (
        "waiting",
        "Connecting",
        "Establishing a secure connection to the hub.",
    ),
    "updating": (
        "waiting",
        "Updating",
        "Installing a signed connector update from the hub.",
    ),
    "uninstalling": (
        "waiting",
        "Uninstalling",
        "Stratum asked this connector to uninstall. Finishing current work.",
    ),
    "uninstalled": (
        "attention",
        "Removed from Stratum",
        "This connector was uninstalled from Stratum and no longer connects. You can remove the app from this computer.",
    ),
    "agent": (
        "connected",
        "Reporting",
        "Sending DHCP leases and DNS names to the site connector.",
    ),
    "agent-starting": (
        "waiting",
        "Starting",
        "Paired. The first report goes out within two minutes.",
    ),
    "agent-waiting": (
        "waiting",
        "Cannot reach the site connector",
        "The agent tries again every two minutes. Check that the site connector is running and that TCP 6516 is open to it.",
    ),
    "agent-unpaired": (
        "attention",
        "Not paired",
        "Open setup and paste a DHCP/DNS agent setup code from Stratum.",
    ),
    "retrying": (
        "waiting",
        "Reconnecting",
        "The hub is unavailable. The connector will retry automatically.",
    ),
    "rejected": (
        "attention",
        "Pairing rejected",
        "Check the pairing code and connector registration in Stratum.",
    ),
    "certificate": (
        "attention",
        "Certificate error",
        "Verify the hub hostname, certificate and trusted CA.",
    ),
    "cleanup": (
        "waiting",
        "Pairing complete",
        "Remove the used pairing-code file from the site folder.",
    ),
    "configuration": (
        "attention",
        "Check settings",
        "Review the saved connection settings and certificate files.",
    ),
    "stopped": (
        "stopped",
        "Service stopped",
        "Open settings to pair this site or start the Windows service.",
    ),
    "changing": (
        "waiting",
        "Starting or stopping",
        "Waiting for Windows to finish the service transition.",
    ),
    "running": (
        "stopped",
        "Service running",
        "Open settings to check the connection to the hub.",
    ),
    "unavailable": (
        "attention",
        "Service unavailable",
        "Check the Stratum installation and Windows service permissions.",
    ),
}


def service_state():
    manager = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_CONNECT)
    try:
        handle = win32service.OpenService(
            manager, SERVICE, win32service.SERVICE_QUERY_STATUS
        )
        try:
            return win32service.QueryServiceStatus(handle)[1]
        finally:
            win32service.CloseServiceHandle(handle)
    finally:
        win32service.CloseServiceHandle(manager)


def status(current, root=SETTINGS):
    try:
        with (root / "status").open("r", encoding="ascii") as stream:
            code = stream.read(32).strip()
    except (OSError, UnicodeError):
        code = ""
    # The service stops itself after a remote uninstall and keeps saying so.
    if code == "uninstalled":
        return code
    if current == win32service.SERVICE_STOPPED:
        return "stopped"
    if current != win32service.SERVICE_RUNNING:
        return "changing"
    if not code:
        return "running"
    return code if code in STATES and code not in ("stopped", "changing") else "running"


def read():
    try:
        return status(service_state())
    except (OSError, pywintypes.error):
        return "unavailable"
