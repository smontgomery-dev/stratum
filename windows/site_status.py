"""Public status vocabulary. Never display arbitrary file contents or profile fields."""

import sys
from pathlib import Path

import pywintypes
import win32service
from installer_names import STATUS_FOLDER
from site_service import AGENT_SERVICE, AGENT_SETTINGS, HOME, SERVICE, SETTINGS

import outer_update
import outer_version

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
        "Connected and ready to take over if the active Stratum Sensor goes offline.",
    ),
    "connecting": (
        "waiting",
        "Connecting",
        "Establishing a secure connection to the hub.",
    ),
    "updating": (
        "waiting",
        "Updating",
        "Installing a signed Stratum Sensor update from the hub.",
    ),
    "uninstalling": (
        "waiting",
        "Uninstalling",
        "Stratum asked this Stratum Sensor to uninstall. Finishing current work.",
    ),
    "uninstalled": (
        "attention",
        "Removed from Stratum",
        "This Stratum Sensor was uninstalled from Stratum and no longer connects. You can remove the app from this computer.",
    ),
    "agent": (
        "connected",
        "Reporting",
        "Sending DHCP leases and DNS names to the Stratum Sensor.",
    ),
    "agent-starting": (
        "waiting",
        "Starting",
        "Paired. The first report goes out within two minutes.",
    ),
    "agent-waiting": (
        "waiting",
        "Cannot reach the Stratum Sensor",
        "The agent tries again every two minutes. Check that the Stratum Sensor is running and that TCP 6516 is open to it.",
    ),
    "agent-problem": (
        "waiting",
        "Reporting, with a problem",
        "The agent reaches the Stratum Sensor but could not read the DHCP or DNS server in full. Stratum shows what is wrong under Sites › DHCP/DNS agents.",
    ),
    "agent-certificate": (
        "attention",
        "Stratum Sensor certificate changed",
        "The Stratum Sensor was reinstalled or another computer answers at its address. In Stratum choose New setup code for this agent, then run setup again.",
    ),
    "agent-rejected": (
        "attention",
        "Removed from Stratum",
        "Stratum removed this agent or gave it a new setup code. Open setup and paste the new code.",
    ),
    "agent-refused": (
        "attention",
        "Refused by the Stratum Sensor",
        "This server's address is not in the site's management networks. Add its network to the site in Stratum. The agent tries again by itself.",
    ),
    "agent-retrying": (
        "waiting",
        "Restarting",
        "The agent stopped unexpectedly and starts again by itself.",
    ),
    "agent-unpaired": (
        "attention",
        "Not paired",
        "Open setup and paste a DHCP/DNS agent setup code from Stratum.",
    ),
    "retrying": (
        "waiting",
        "Reconnecting",
        "The hub is unavailable. The Stratum Sensor will retry automatically.",
    ),
    "rejected": (
        "attention",
        "Pairing rejected",
        "Check the pairing code and Stratum Sensor registration in Stratum.",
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


# For the agent, "stopped" has its own words: there is no site to pair.
AGENT_STOPPED = "Start the Stratum DHCP/DNS Agent service, or run its setup again."


def service_state(service=SERVICE):
    manager = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_CONNECT)
    try:
        handle = win32service.OpenService(
            manager, service, win32service.SERVICE_QUERY_STATUS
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


def read(service=SERVICE, root=SETTINGS):
    try:
        return status(service_state(service), root)
    except (OSError, pywintypes.error):
        return "unavailable"


def has_role(root):
    """Whether this computer was set up in the role. Anyone signed in may read the
    status word, and nothing else in the folder."""
    try:
        return bool((root / "status").read_text(encoding="ascii").strip())
    except (OSError, UnicodeError):
        return False


def roles():
    """[(name, status code, title, detail)] of the roles this computer has: the
    site connector, the DHCP/DNS agent or both. The connector when it has none."""
    found = []
    agent = has_role(AGENT_SETTINGS)
    if has_role(SETTINGS) or not agent:
        code = read()
        _, title, detail = STATES[code]
        if code == "uninstalled" and agent:
            detail = "This Stratum Sensor no longer connects. The DHCP/DNS agent on this computer keeps running."
        found.append(("Stratum Sensor", code, title, detail))
    if agent:
        code = read(AGENT_SERVICE, AGENT_SETTINGS)
        _, title, detail = STATES[code]
        if code == "stopped":
            detail = AGENT_STOPPED
        found.append(("DHCP/DNS agent", code, title, detail))
    return found


def version():
    """The Stratum version this computer runs, as Stratum itself and Windows'
    Installed apps show it. The app's own until its updater has written it."""
    said = outer_update.read_small(HOME / STATUS_FOLDER / "status.json")
    running = said.get("running") if isinstance(said, dict) else None
    return running if outer_update.order(running) else outer_version.WINDOWS


# Which status the one icon shows when the roles differ: the one to look at first.
URGENCY = ("attention", "stopped", "waiting", "standby", "connected")


def worst(found):
    return min((STATES[code][0] for _, code, *_ in found), key=URGENCY.index)
