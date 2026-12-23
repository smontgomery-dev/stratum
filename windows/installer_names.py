"""Names the installer writes and the updater reads. No Windows imports."""

UPGRADE = "{18F1E15D-1AC3-418E-936B-C4061C00AB50}"
# What the installer says about itself, and what an administrator may set by hand:
# UpdaterOff = 1 stops automatic installs on this one computer.
PLACE = r"SOFTWARE\Stratum\Site Connector"
OUTER, EDITION, OFF = "OuterVersion", "Edition", "UpdaterOff"
# The one entry in Windows' Installed apps. Windows Installer's own is hidden: its
# version number cannot be a Stratum version.
APP = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\StratumSiteConnector"
UPDATE_TASK = "Stratum Update"
UPDATER, UPDATER_TITLE = "StratumUpdater", "Stratum Updater"
STATUS_FOLDER = "UpdateStatus"  # anyone signed in may read it
WORK_FOLDER = "Updater"  # SYSTEM and administrators only


def msi_version(version):
    """A Stratum version as Windows Installer can compare it: 2026.12.24.1 is
    26.12.24001. Its three numbers stop at 255, 255 and 65535."""
    year, month, day, build = (int(part) for part in version.split("."))
    if not (
        2000 <= year <= 2255 and 1 <= month <= 12 and 1 <= day <= 31 and build < 1000
    ):
        raise ValueError("Not a Stratum version")
    return f"{year - 2000}.{month}.{day * 1000 + build}"
