"""Build the x64 connector with CPython 3.12 on Windows, from the repository root."""

import subprocess
import sys
import tempfile
from pathlib import Path

from site_icons import build_icons

ROOT = Path(__file__).resolve().parents[1]
CACHE = ROOT / ".ui_cache"
NAME = "StratumConnector"


def bundle():
    CACHE.mkdir(exist_ok=True)
    out = Path(tempfile.mkdtemp(prefix="site-msi-", dir=CACHE))
    icons = out / "icons"
    build_icons(icons)
    subprocess.run(
        [
            sys.executable,
            "-m",
            "PyInstaller",
            "--log-level",
            "WARN",
            "--onedir",
            "--windowed",
            "--noupx",
            "--name",
            NAME,
            "--icon",
            str(icons / "brand.ico"),
            "--paths",
            str(ROOT),
            "--add-data",
            str(icons) + ";icons",
            "--hidden-import",
            "win32timezone",
            "--workpath",
            str(out / "work"),
            "--specpath",
            str(out),
            "--distpath",
            str(out),
            str(ROOT / "windows" / "site_service.py"),
        ],
        cwd=ROOT,
        check=True,
    )
    return out / NAME


if __name__ == "__main__":
    if (
        sys.platform != "win32"
        or sys.version_info[:2] != (3, 12)
        or sys.maxsize < 2**32
    ):
        raise SystemExit("Use 64-bit CPython 3.12 on Windows.")
    payload = bundle()
    print("Prepared", payload, flush=True)
    from installer import AGENT_MSI, CONNECTOR_MSI, package

    package(payload, ROOT / "dist" / CONNECTOR_MSI)
    package(payload, ROOT / "dist" / AGENT_MSI, agent=True)
