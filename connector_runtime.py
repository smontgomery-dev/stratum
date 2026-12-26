"""Stable launcher for the site connector, with signed code updates from the hub.

This file ships with the installation (Docker image, Windows MSI or checkout) and
an update never replaces it. It runs either the installed connector code or a
release the central hub offered. A release is accepted only when:

- its manifest carries a valid Ed25519 signature from the pinned release key;
- every file matches the manifest's SHA-256 and is a plain module name;
- it needs this launcher's API, this Python version and exactly the installed
  package versions. Otherwise the site reports that a reinstall is needed.

Launcher API 2 (2026-12-19) also takes the site-side modules that API 1 could
only get from a reinstall: the syslog and SNMP receiver, the remote ChangeGuard
runner and its command builder. A release names its modules in the manifest;
it must include the core set and may not shadow the standard library or the
pinned packages. The hub still builds an API 1 release (the six core modules)
for launchers installed before this, so they keep updating until reinstalled.

A new release first runs on trial. If it crashes, or does not reach the hub and
finish a few exchanges within TRIAL_SECONDS, the previous code comes back and
the release is never tried again. When the previous code cannot reach the hub either,
it was an outage and not the release, which may then be offered again. A confirmed
release that keeps crashing before it reaches the hub also makes way for the one
before it. Only the connector's own module files change.
Certificates, the pairing, the profile and the trust files are untouched.
"""

import asyncio
import base64
import hashlib
import importlib
import importlib.abc
import importlib.util
import json
import logging
import os
import re
import shutil
import sys
import time
import zlib
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

API = 2
FORMAT = 1
TRIAL_SECONDS = 180
CRASHES = 3  # starts in a row of a confirmed release that ended in an error
MAX_FILES = 64  # 32 in launchers from before 2026-12-26
MAX_BYTES = 4 * 1024 * 1024
# The installed connector modules. A release may replace exactly these names.
MODULES = (
    "connector",
    "connector_link",
    "drivers",
    "config_reader",
    "routing",
    "wireless",
)
# Site-side modules an API 2 launcher also takes from a release.
EXTRA = (
    "site_receiver",
    "snmp_trap",
    "site_guard",
    "guard_device",
    "wizard_commands",
    "dhcp_role",
    "site_probe",
    "wan_speed",
    "flow_collector",
    "synthetic_probe",
    "ping_probe",
    "radius_collector",
    "connector_keys",
    "device_capture",
    "packet_probe",
    "lan_watch",
    "sealed",
    "site_box",
    "log_spool",
    "box_health",
    "decoy",
    "dns_watch",
    "site_scan_probe",
    "outer_update",
)
# Never served from a release: the launcher itself and the pinned packages.
RESERVED = frozenset(
    {
        "connector_runtime",
        "asyncssh",
        "cryptography",
        "httpx",
        "websockets",
        "site_service",
        "site_setup",
        "site_tray",
        "events",
        "outer_version",
    }
)
NAME = re.compile(r"^[a-z_]{1,40}\.py$")
VERSION = re.compile(r"^[0-9a-f]{64}$")
HOME = Path(__file__).resolve().parent
LOG = logging.getLogger("connector.runtime")


class Restart(Exception):
    """Raised by the connector when a staged release should start now."""


class Rejected(Exception):
    """An offered release that this site will not run. The text is safe to report."""


def canonical(manifest):
    return json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()


def digest(hashes):
    """One version for a set of files: SHA-256 over sorted name and file hash lines."""
    lines = "".join(f"{name}:{hashes[name]}\n" for name in sorted(hashes))
    return hashlib.sha256(lines.encode()).hexdigest()


def packages():
    import asyncssh
    import cryptography
    import httpx
    import websockets

    return {
        "asyncssh": asyncssh.__version__,
        "cryptography": cryptography.__version__,
        "httpx": httpx.__version__,
        "websockets": websockets.version.version,
    }


def python():
    return f"{sys.version_info.major}.{sys.version_info.minor}"


def modules(api=API):
    """The modules a release for launcher API api carries."""
    return MODULES if api < 2 else MODULES + EXTRA


def allowed(names, api):
    """Whether a manifest's file names fit launcher API api."""
    if api < 2:
        return {f"{m}.py" for m in MODULES} == set(names)
    stems = {n[:-3] for n in names}
    return (
        set(MODULES) <= stems
        and not stems & RESERVED
        and not stems & set(sys.stdlib_module_names)
    )


def installed():
    """Version of the code shipped with this installation, when its sources exist."""
    hashes = {}
    for name in modules():
        path = HOME / f"{name}.py"
        if not path.is_file():
            return None  # A frozen build has no sources. The hub offers its release.
        hashes[path.name] = hashlib.sha256(path.read_bytes()).hexdigest()
    return digest(hashes)


def release_names(folder):
    """Module names a verified release folder serves."""
    try:
        manifest = json.loads((folder / "manifest.json").read_text("utf-8"))
        return {n[:-3] for n in manifest["files"]}
    except (OSError, ValueError, KeyError, TypeError):
        return set(MODULES)


class ReleaseFinder(importlib.abc.MetaPathFinder):
    """Serve the release's modules ahead of the installed (or frozen) ones."""

    def __init__(self, folder, names):
        self.folder = folder
        self.names = names

    def find_spec(self, fullname, path=None, target=None):
        if fullname not in self.names:
            return None
        return importlib.util.spec_from_file_location(
            fullname, self.folder / f"{fullname}.py"
        )


class Runtime:
    Restart = Restart

    def __init__(self, state, *, kind="native", pinned=None):
        self.state = Path(state)
        self.kind = kind
        self.pinned = Path(pinned) if pinned else None
        self.version = None
        self.mode = "installed"
        self.problem = None
        self.healthy_at = None
        self.began = time.monotonic()
        self.finder = None
        self.base = installed()
        self.writable = self.prepare()

    # Local state ---------------------------------------------------------

    def prepare(self):
        try:
            (self.state / "releases").mkdir(parents=True, exist_ok=True)
            probe = self.state / ".write-test"
            probe.write_text("ok", encoding="ascii")
            probe.unlink()
            return True
        except OSError:
            return False

    def read(self, name, default=None):
        try:
            return json.loads((self.state / name).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return default

    def write(self, name, value):
        temporary = self.state / f".{name}.tmp"
        temporary.write_text(json.dumps(value), encoding="utf-8")
        os.replace(temporary, self.state / name)

    def drop(self, name):
        (self.state / name).unlink(missing_ok=True)

    def rejected(self):
        value = self.read("rejected.json", [])
        return [v for v in value if isinstance(v, str) and VERSION.match(v)][-5:]

    def reject(self, version, reason):
        LOG.warning("Stratum Sensor update rejected: %s", reason)
        self.problem = reason
        if version and self.writable:
            self.write("rejected.json", (self.rejected() + [version])[-5:])
            shutil.rmtree(self.state / "releases" / version, ignore_errors=True)

    def key(self):
        """The pinned release key: an operator's release.pub, else the first one seen."""
        for path in (self.pinned, self.state / "release.pub"):
            if path and path.is_file():
                return base64.b64decode(path.read_text(encoding="ascii").strip())
        return None

    def write_key(self, raw):
        temporary = self.state / ".release.pub.tmp"
        temporary.write_text(base64.b64encode(raw).decode(), encoding="ascii")
        os.replace(temporary, self.state / "release.pub")

    # Verification --------------------------------------------------------

    def check(self, manifest, signature, key):
        try:
            Ed25519PublicKey.from_public_bytes(key).verify(
                signature, canonical(manifest)
            )
        except (InvalidSignature, ValueError):
            raise Rejected("The update signature is not valid.") from None
        files = manifest.get("files")
        try:
            api = int(manifest.get("runtime_api", 0))
        except (TypeError, ValueError):
            api = -1
        if api > API:
            raise Rejected(
                "Incompatible: this update needs a newer Stratum Sensor install."
            )
        if (
            manifest.get("format") != FORMAT
            or api < 1
            or not isinstance(files, dict)
            or not 0 < len(files) <= MAX_FILES
            or not all(
                NAME.match(n) and VERSION.match(str(h)) for n, h in files.items()
            )
            or not allowed(files, api)
            or manifest.get("version") != digest(files)
        ):
            raise Rejected("The update manifest is malformed.")
        if manifest.get("python") != python():
            raise Rejected(
                f"Incompatible: this update needs Python {manifest.get('python')}."
            )
        need = manifest.get("requires") or {}
        have = packages()
        wrong = sorted(n for n, v in need.items() if have.get(n) != v)
        if wrong:
            raise Rejected(
                "Incompatible: reinstall the Stratum Sensor to update "
                + ", ".join(f"{n} {need[n]}" for n in wrong)
                + "."
            )
        return manifest["version"]

    def verify_folder(self, version):
        folder = self.state / "releases" / version
        try:
            manifest = json.loads((folder / "manifest.json").read_text("utf-8"))
            signature = base64.b64decode((folder / "signature").read_text("ascii"))
            key = self.key()
            if key is None or self.check(manifest, signature, key) != version:
                return None
            for name, expected in manifest["files"].items():
                if hashlib.sha256((folder / name).read_bytes()).hexdigest() != expected:
                    return None
        except (OSError, ValueError, KeyError, Rejected):
            return None
        return manifest

    # Offers from the hub -------------------------------------------------

    def stage(self, offer):
        """Verify and store an offered release. Returns True when it is ready to run."""
        if not self.writable:
            self.problem = "The update folder is not writable."
            return False
        try:
            manifest = offer["manifest"]
            version = manifest.get("version") if isinstance(manifest, dict) else None
            if not isinstance(version, str) or not VERSION.match(version):
                raise Rejected("The update manifest is malformed.")
            if version == self.version or (version == self.base and not self.version):
                return False
            # A rolled-back release is tried again only when an administrator asks.
            if version in self.rejected() and offer.get("retry") is not True:
                return False
            offered = base64.b64decode(offer["key"])
            pinned = self.key()
            if pinned is not None and pinned != offered:
                raise Rejected(
                    "The hub signs with a different release key. "
                    "Pin the new key or remove the old release.pub."
                )
            self.check(manifest, base64.b64decode(offer["signature"]), offered)
            contents = {}
            total = 0
            for name, expected in manifest["files"].items():
                stream = zlib.decompressobj()
                data = stream.decompress(
                    base64.b64decode(offer["files"][name]), MAX_BYTES - total + 1
                )
                if not stream.eof or stream.unused_data:
                    raise Rejected("The update files do not match the manifest.")
                total += len(data)
                if total > MAX_BYTES or hashlib.sha256(data).hexdigest() != expected:
                    raise Rejected("The update files do not match the manifest.")
                contents[name] = data
            if set(offer["files"]) != set(manifest["files"]):
                raise Rejected("The update files do not match the manifest.")
        except Rejected as error:
            self.reject(None, str(error))
            return False
        except (KeyError, TypeError, ValueError, zlib.error):
            self.reject(None, "The update could not be read.")
            return False
        if pinned is None:
            # Trust on first use, over the mutually authenticated hub connection.
            self.write_key(offered)
        if version in self.rejected():
            self.write("rejected.json", [v for v in self.rejected() if v != version])
        target = self.state / "releases" / version
        temporary = self.state / "releases" / f".{version}.tmp"
        shutil.rmtree(temporary, ignore_errors=True)
        temporary.mkdir()
        for name, data in contents.items():
            (temporary / name).write_bytes(data)
        (temporary / "manifest.json").write_text(json.dumps(manifest), "utf-8")
        (temporary / "signature").write_text(offer["signature"], "ascii")
        shutil.rmtree(target, ignore_errors=True)
        os.replace(temporary, target)
        self.write("trial.json", {"version": version, "tries": 0})
        self.problem = None
        LOG.info("Stratum Sensor update %s staged.", version[:12])
        return True

    def healthy(self):
        """Called by the connector once a release has worked with the hub."""
        if self.writable:
            self.reached()
        if self.mode != "trial" or self.healthy_at or self.version is None:
            return
        self.healthy_at = time.monotonic()
        previous = (self.read("current.json") or {}).get("version")
        self.write("current.json", {"version": self.version, "previous": previous})
        self.drop("trial.json")
        self.mode = "current"
        keep = {self.version, previous}
        for folder in (self.state / "releases").iterdir():
            if folder.name not in keep:
                shutil.rmtree(folder, ignore_errors=True)
        LOG.info("Stratum Sensor update %s confirmed.", self.version[:12])

    def reached(self):
        """The hub answered this code. Settle what an outage left open."""
        if self.read("crashes.json"):
            self.drop("crashes.json")
        doubt = self.read("doubt.json")
        if self.mode == "trial" or not isinstance(doubt, dict):
            return
        self.drop("doubt.json")
        # The code from before the update needed as long to get through: the release
        # was not the reason, so the hub may offer it again.
        waited = time.monotonic() - self.began
        if waited >= TRIAL_SECONDS and doubt.get("version") in self.rejected():
            self.write(
                "rejected.json",
                [v for v in self.rejected() if v != doubt["version"]],
            )
            self.problem = None
            LOG.info("Stratum Sensor update %s may run again.", doubt["version"][:12])

    def crashed(self):
        """A confirmed release ended in an error. True when the one before it takes over."""
        if not self.writable or self.mode != "current" or self.version is None:
            return False
        held = self.read("crashes.json")
        same = isinstance(held, dict) and held.get("version") == self.version
        count = (held.get("count", 0) if same else 0) + 1
        if count < CRASHES:
            self.write("crashes.json", {"version": self.version, "count": count})
            return False
        previous = (self.read("current.json") or {}).get("previous")
        self.drop("crashes.json")
        self.reject(self.version, "The update kept crashing and was rolled back.")
        if isinstance(previous, str) and VERSION.match(previous):
            self.write("current.json", {"version": previous, "previous": None})
        else:
            self.drop("current.json")
        return True

    def describe(self):
        """What the hub needs to decide on updates. No paths, keys or hostnames."""
        return {
            "code": self.version or self.base,
            "mode": self.mode,
            "api": API,
            "kind": self.kind,
            "updates": self.writable,
            "problem": self.problem,
            "rejected": self.rejected(),
        }

    # Choosing and loading code -------------------------------------------

    def choose(self):
        if not self.writable:
            return None, "installed"
        trial = self.read("trial.json")
        if isinstance(trial, dict) and VERSION.match(str(trial.get("version"))):
            version = trial["version"]
            if trial.get("tries", 0) >= 1:
                # The last start on this release never confirmed. Go back.
                self.drop("trial.json")
                self.reject(version, "The update did not start and was rolled back.")
            elif self.verify_folder(version):
                self.write("trial.json", {"version": version, "tries": 1})
                return version, "trial"
            else:
                self.drop("trial.json")
                self.reject(version, "The staged update failed verification.")
        current = (self.read("current.json") or {}).get("version")
        if isinstance(current, str) and VERSION.match(current):
            if current in self.rejected() or not self.verify_folder(current):
                self.drop("current.json")
            else:
                return current, "current"
        return None, "installed"

    def activate(self, version):
        served = set(self.finder.names) if self.finder else set()
        names = set(modules()) | served
        folder = self.state / "releases" / version if version else None
        if folder is not None:
            names |= release_names(folder)
        for name in names:
            sys.modules.pop(name, None)
        if self.finder in sys.meta_path:
            sys.meta_path.remove(self.finder)
        self.finder = None
        if folder is not None:
            self.finder = ReleaseFinder(folder, release_names(folder))
            sys.meta_path.insert(0, self.finder)
        importlib.invalidate_caches()
        return importlib.import_module("connector")

    async def serve(self, host, folder, *, notify=lambda state: None, **options):
        while True:
            version, mode = self.choose()
            self.version, self.mode, self.healthy_at = version, mode, None
            self.began = time.monotonic()
            try:
                module = self.activate(version)
                task = asyncio.ensure_future(
                    module.run(host, folder, notify=notify, runtime=self, **options)
                )
                if mode == "trial":
                    await asyncio.wait({task}, timeout=TRIAL_SECONDS)
                    if not task.done() and not self.healthy_at:
                        task.cancel()
                        await asyncio.gather(task, return_exceptions=True)
                        self.drop("trial.json")
                        self.reject(
                            version,
                            "The update did not reach the hub and was rolled back.",
                        )
                        self.write("doubt.json", {"version": version})
                        continue
                await task
                if self.mode == "trial":
                    self.drop("trial.json")
                    self.reject(
                        version,
                        "The update stopped before confirmation and was rolled back.",
                    )
                    continue
                return
            except Restart:
                continue
            except asyncio.CancelledError:
                if self.mode == "trial":
                    # Stopped from outside, such as a restart of the computer. That
                    # says nothing about the release: its trial starts again.
                    self.write("trial.json", {"version": version, "tries": 0})
                raise
            except Exception:  # a broken release falls back and never logs its text
                if self.mode != "trial":
                    if self.crashed():
                        continue
                    raise
                self.drop("trial.json")
                self.reject(version, "The update failed to start and was rolled back.")


def default_state():
    return Path(os.getenv("CONNECTOR_STATE", "connector-state"))


if __name__ == "__main__":
    try:  # structured logs (events.py ships with installs from 2026-12-16 on)
        import events

        events.setup("connector", database=False)
    except ImportError:
        logging.basicConfig(level=logging.WARNING)
        logging.getLogger("connector").setLevel(logging.INFO)
        LOG.setLevel(logging.INFO)
    folder = Path(os.getenv("CONNECTOR_TLS", "connector-secrets/site"))
    runtime = Runtime(
        default_state(),
        kind=os.getenv("CONNECTOR_KIND", "native"),
        pinned=folder / "release.pub",
    )
    asyncio.run(runtime.serve(os.getenv("CONNECTOR_HOST", ""), folder))
