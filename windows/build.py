"""Build the x64 connector with CPython 3.12 on Windows, from the repository root."""

import subprocess
import sys
import tempfile
from pathlib import Path

from PIL import Image

ROOT = Path(__file__).resolve().parents[1]
CACHE = ROOT / ".ui_cache"
NAME = "StratumConnector"


def bundle():
    CACHE.mkdir(exist_ok=True)
    out = Path(tempfile.mkdtemp(prefix="site-msi-", dir=CACHE))
    icon = out / "site.ico"
    with Image.open(ROOT / "stratum.png") as logo:
        logo.save(
            icon,
            format="ICO",
            sizes=[(16, 16), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)],
        )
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
            str(icon),
            "--paths",
            str(ROOT),
            "--add-data",
            str(ROOT / "stratum.png") + ";.",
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
    from installer import package

    package(payload, ROOT / "dist" / "Stratum-Site-Connector-x64.msi")
