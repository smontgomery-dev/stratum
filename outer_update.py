"""Updates of the outer install: the Windows app, or the Docker image and Compose file.

connector_runtime.py replaces the agents' own code. This is the other half. An
outer install is accepted only with two signatures:

- the publisher's (ECDSA P-256), over the manifest. The private key is held by
  the owner of Stratum, never by a server. PUBLISHERS lists the public halves.
- the Stratum server's (Ed25519, the key that signs connector releases), over
  the manifest and the time it was offered.

Two parts run at a site, with different rights:

- Courier: inside the connector or the DHCP/DNS agent, without extra rights. It
  downloads the files into its own state folder. Nothing it checks is relied on.
- take(): inside the updater (SYSTEM on Windows, root on Linux). It copies the
  files to a folder the connector cannot write, checks both signatures and every
  hash on that copy, and only then may anything be installed.

Only the standard library and cryptography: the updater runs the installed copy
of this file, never one from a release.
"""

import base64
import hashlib
import json
import os
import re
import shutil
import stat
import sys
import time
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_der_public_key

# Public keys (base64 of the DER) that may sign an outer install: the owner's key
# and the offline spare. Empty: no outer install is offered or accepted.
PUBLISHERS: tuple[str, ...] = (
    "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEITMHChGKHBFDZ3xBbZcl+785klEKFVYFBDFfFceyi/kw47OyVmiGVD8/URrTiXTvNVjWCgW81e0HRjAUmY1dGg==",
    "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEYttJnh9nghNEfFkePLVXj2N7jkKoh7MP5lg6U6+tqK5ahbkqjm91xjVpCc7wtN0oVzxuPzXSaFO4e53BN4yDsw==",
)

FORMAT = 1
# The files of each kind. The manifest must name exactly these.
FILES = {
    "windows": ("connector.msi", "agent.msi"),
    "docker": ("outer.tar.gz",),
}
# What they are called in the repository and on the server.
SOURCES = {
    "connector.msi": "Stratum-Site-Connector-x64.msi",
    "agent.msi": "Stratum-DHCP-DNS-Agent-x64.msi",
    "outer.tar.gz": "stratum-outer-docker.tar.gz",
}
MAX_BYTES = 128 * 1024 * 1024
MAX_OFFER = 64 * 1024
VERSION = re.compile(r"^20\d\d\.\d{1,2}\.\d{1,2}\.\d{1,3}$")
SHA = re.compile(r"^[0-9a-f]{64}$")
FOLDER = "outer"  # in the state folder of the connector or agent
OFFER = "offer.json"
CONTACT = "hub-contact"  # in the state folder: touched while the hub answers
CHUNK = 1024 * 1024
STATUS_FRESH = 3600  # an updater that has not written its status since is not running


class Refused(Exception):
    """An outer install this computer will not take. The text is safe to report."""


def canonical(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def order(version):
    """A version as something that compares, or None when it is not one."""
    if not isinstance(version, str) or not VERSION.match(version):
        return None
    return tuple(int(part) for part in version.split("."))


# Checking ---------------------------------------------------------------


def check_manifest(manifest, signature, kind, publishers=None):
    """The publisher's signature and the shape of the manifest."""
    keys = PUBLISHERS if publishers is None else publishers
    try:
        data, given = canonical(manifest), base64.b64decode(signature, validate=True)
    except (TypeError, ValueError):
        raise Refused("The update could not be read.") from None
    for key in keys:
        try:
            public = load_der_public_key(base64.b64decode(key))
            if not isinstance(public, ec.EllipticCurvePublicKey):
                continue
            public.verify(given, data, ec.ECDSA(hashes.SHA256()))
            break
        except (InvalidSignature, ValueError):
            continue
    else:
        raise Refused("The update is not signed by the Stratum publisher key.")
    files = manifest.get("files") if isinstance(manifest, dict) else None
    if (
        not isinstance(files, dict)
        or manifest.get("format") != FORMAT
        or manifest.get("kind") != kind
        or order(manifest.get("version")) is None
        or set(files) != set(FILES.get(kind, ()))
        or not all(
            isinstance(f, dict)
            and SHA.match(str(f.get("sha256")))
            and type(f.get("size")) is int
            and 0 < f["size"] <= MAX_BYTES
            for f in files.values()
        )
    ):
        raise Refused("The update manifest is malformed.")
    return manifest


def check_offer(
    offer, kind, server_key, *, minimum=None, issued=0, publishers=None
) -> dict:
    """Both signatures. Returns the manifest.

    issued is the newest offer this computer has seen: an older one is a replay.
    minimum is the oldest version the installed one lets in."""
    if not isinstance(offer, dict):
        raise Refused("The update could not be read.")
    manifest = check_manifest(
        offer.get("manifest"), offer.get("signature"), kind, publishers
    )
    at = offer.get("issued")
    if type(at) is not int:
        raise Refused("The update could not be read.")
    try:
        Ed25519PublicKey.from_public_bytes(base64.b64decode(server_key or "")).verify(
            base64.b64decode(offer.get("server") or "", validate=True),
            canonical({"manifest": manifest, "issued": at}),
        )
    except (InvalidSignature, TypeError, ValueError):
        raise Refused(
            "The update is not signed by the Stratum server this computer is paired "
            "with. If the server was reinstalled, run the installer once by hand."
        ) from None
    if at < issued:
        raise Refused("The update is older than one already offered.")
    if minimum and order(manifest["version"]) < order(minimum):
        raise Refused(
            f"Version {manifest['version']} is too old to replace the installed one."
        )
    return manifest


def digest(path) -> str:
    with Path(path).open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def read_small(path, limit=MAX_OFFER):
    """A small JSON file from a folder another account can write, or None."""
    try:
        with _plain(path) as source:
            data = source.read(limit + 1)
        return json.loads(data) if len(data) <= limit else None
    except (OSError, ValueError, RecursionError):
        return None


def _plain(path):
    """Open an ordinary file, never through a link in its last part."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_NONBLOCK", 0)
    if Path(path).is_symlink():
        raise OSError("not an ordinary file")
    handle = os.open(path, flags)
    if not stat.S_ISREG(os.fstat(handle).st_mode):
        os.close(handle)
        raise OSError("not an ordinary file")
    return os.fdopen(handle, "rb")


def take(source, target, kind, name, server_key, **limits):
    """Copy one offered file out of the connector's reach, then check the copy.

    source is the courier's folder, target a folder only the updater can write.
    Returns (manifest, path, issued) or raises Refused."""
    source, target = Path(source), Path(target)
    offer = read_small(source / OFFER)
    if offer is None:
        raise Refused("The update could not be read.")
    manifest = check_offer(offer, kind, server_key, **limits)
    entry = manifest["files"].get(name)
    if entry is None:
        raise Refused("The update has no installer for this computer.")
    final = target / name
    temporary = target / (name + ".part")
    sha, size = hashlib.sha256(), 0
    try:
        with _plain(source / entry["sha256"]) as given, temporary.open("wb") as out:
            while block := given.read(CHUNK):
                size += len(block)
                if size > entry["size"]:
                    break
                sha.update(block)
                out.write(block)
            out.flush()
            os.fsync(out.fileno())
    except OSError:
        temporary.unlink(missing_ok=True)
        raise Refused("The update could not be copied. Check the free space.") from None
    if size != entry["size"] or sha.hexdigest() != entry["sha256"]:
        temporary.unlink(missing_ok=True)
        raise Refused("The update file does not match its signature.")
    os.replace(temporary, final)
    return manifest, final, offer["issued"]


# Download, without extra rights -------------------------------------------


def write_json(path, value):
    path = Path(path)
    temporary = path.with_name(path.name + ".tmp")
    with temporary.open("w", encoding="utf-8") as out:
        json.dump(value, out)
        # A power cut must leave the old journal or the new one, never half of it.
        out.flush()
        os.fsync(out.fileno())
    os.replace(temporary, path)


def outer(kind):
    """The outer version this process runs in, or None before self-updating installs."""
    try:
        import outer_version
    except ImportError:
        return None
    return getattr(outer_version, kind.upper(), None)


def status_path(kind):
    """Where the updater writes its status: readable here, never writable."""
    if kind == "docker":
        return Path(os.getenv("OUTER_STATUS", "/updater/status.json"))
    return Path(sys.executable).parent / "UpdateStatus" / "status.json"


def report(kind, path=None, now=time.time):
    """What the hub needs to decide on an outer update."""
    said = read_small(path or status_path(kind)) or {}
    fresh = said.get("at")
    alive = type(fresh) in (int, float) and abs(now() - fresh) < STATUS_FRESH
    rejected = said.get("rejected")
    wants = said.get("wants")
    problem = said.get("problem")
    return {
        "kind": kind,
        "version": outer(kind),
        "updater": bool(alive),
        "state": str(said.get("state") or "idle")[:20] if alive else None,
        "problem": str(problem)[:200] if problem else None,
        "rejected": [v for v in rejected if order(v)][-5:]
        if isinstance(rejected, list)
        else [],
        "wants": wants if wants in FILES.get(kind, ()) else FILES[kind][0],
    }


class Courier:
    """Brings an offered outer install into the state folder, for the updater."""

    WAIT = 1800  # the updater has this long before the connector takes work again
    LOOK = 120  # until then its status may still be about an earlier offer

    def __init__(self, state, kind, status=None):
        self.folder = Path(state) / FOLDER
        self.contact, self.heard = Path(state) / CONTACT, None
        self.kind = kind
        self.status = status
        self.offer = None
        self.name = None
        self.task = None
        self.ready = False
        self.handed = None
        self.trouble = None

    def report(self):
        said = report(self.kind, self.status)
        if self.trouble:
            said["problem"] = said["problem"] or self.trouble
        if self.offer and not self.handed:
            said["state"] = "ready" if self.ready else "downloading"
        return said

    def answered(self, now=time.monotonic):
        """The hub just answered. The Linux and Docker Desktop updaters look at the
        time of this file to see that a new version works."""
        if self.heard is None or now() - self.heard > 10:
            self.heard = now()
            try:
                self.contact.touch()
            except OSError:
                pass

    def apply(self, offer, name=None):
        """An offer from the hub. True when its file still has to be downloaded."""
        name = name or report(self.kind, self.status)["wants"]
        try:
            files = offer["manifest"]["files"]
            entry = files[name]
            if not SHA.match(entry["sha256"]) or not 0 < entry["size"] <= MAX_BYTES:
                raise ValueError()
        except (KeyError, TypeError, ValueError):
            self.trouble = "The update could not be read."
            return False
        self.offer, self.name = offer, name
        self.ready, self.handed, self.trouble = False, None, None
        return True

    @property
    def entry(self):
        return self.offer["manifest"]["files"][self.name]

    def prepare(self):
        """The partial file and where to go on from. Clears older downloads."""
        self.folder.mkdir(parents=True, exist_ok=True)
        (self.folder / OFFER).unlink(missing_ok=True)
        sha, size = self.entry["sha256"], self.entry["size"]
        for other in self.folder.iterdir():
            if other.name not in (sha, sha + ".part"):
                other.unlink(missing_ok=True)
        if (self.folder / sha).is_file() and digest(self.folder / sha) == sha:
            return None, size
        partial = self.folder / (sha + ".part")
        offset = partial.stat().st_size if partial.is_file() else 0
        if offset > size:
            partial.unlink()
            offset = 0
        if shutil.disk_usage(self.folder).free < 3 * size + 256 * 1024 * 1024:
            raise OSError("Not enough free space for the update.")
        return partial, offset

    def finish(self, partial):
        """The whole file is here: check it once, so a bad download starts again."""
        sha = self.entry["sha256"]
        if partial is not None:
            if digest(partial) != sha:
                partial.unlink()
                raise OSError("The update did not arrive intact. It is tried again.")
            os.replace(partial, self.folder / sha)
        self.ready = True

    def hand_over(self, now=time.monotonic):
        """Everything in hand is done: let the updater take it. It stops us."""
        write_json(self.folder / OFFER, self.offer)
        self.handed = now()

    def holding(self, now=time.monotonic):
        """Whether to take no new work: an install is about to begin."""
        if self.handed is None:
            return self.ready
        waited = now() - self.handed
        if waited < self.LOOK:
            return True
        if waited < self.WAIT:
            return report(self.kind, self.status)["state"] in (
                "idle",
                "checking",
                "installing",
            )
        return False

    def drop(self, trouble=None):
        self.offer = self.name = None
        self.ready, self.handed, self.trouble = False, None, trouble


# The DHCP/DNS agent's Windows app ------------------------------------------

FIRST = "outer-first.json"  # in the agent's folder: its first self-updating install
FIRST_WAIT = 1200
FIRST_TASK = "Stratum first self-updating install"


def can_bootstrap():
    """Whether this is the agent service of a Windows app without an updater. It runs
    as LocalSystem, so it can bring the first self-updating app itself. A connector
    has no such rights: there an administrator runs the installer once."""
    return bool(
        sys.platform == "win32"
        and getattr(sys, "frozen", False)
        and PUBLISHERS
        and outer("windows") is None
        and sys.argv[1:] == ["--agent-service"]
    )


def agent_report(state, now=time.time):
    """report() for the DHCP/DNS agent, with what only it needs to know."""
    said = report("windows")
    # An offer is with the updater: no new one until it is installed or refused.
    given = Path(state) / "updates" / FOLDER / OFFER
    try:
        waited = now() - given.stat().st_mtime
        manifest = (read_small(given) or {}).get("manifest") or {}
        said["handed"] = (
            waited < Courier.WAIT
            and manifest.get("version") != said["version"]
            and not (waited > Courier.LOOK and said["state"] == "refused")
        )
    except (OSError, AttributeError):
        said["handed"] = False
    if said["version"] is None and can_bootstrap():
        said.update(updater=True, wants="agent.msi", state="idle")
        first = read_small(Path(state) / FIRST) or {}
        if first.get("problem"):
            said["problem"] = str(first["problem"])[:200]
        if order(first.get("version")):
            if now() - first.get("at", 0) < FIRST_WAIT:
                said["state"] = "installing"
                said["handed"] = True
            else:
                said["rejected"] = [first["version"]]
                said["problem"] = "The Windows installer did not finish."
    return said


def task_xml(program, arguments, boot):
    def escape(text):
        # By hand: an older app's frozen Python may not carry the xml package.
        return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

    trigger = (
        "<BootTrigger><Enabled>true</Enabled><Delay>PT1M</Delay></BootTrigger>"
        if boot
        else ""
    )
    return f"""<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
<Triggers>{trigger}</Triggers>
<Principals><Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
<Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><AllowStartOnDemand>true</AllowStartOnDemand><Enabled>true</Enabled><ExecutionTimeLimit>PT4H</ExecutionTimeLimit></Settings>
<Actions Context="Author"><Exec><Command>{escape(str(program))}</Command><Arguments>{escape(arguments)}</Arguments></Exec></Actions>
</Task>"""


def system_program(name):
    return Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / name


def start_task(name, program, arguments, folder, boot=False):  # pragma: no cover
    """Run a program as SYSTEM outside this service, which the installer will stop.
    With boot it also runs after a restart, until remove_task()."""
    import subprocess

    definition = Path(folder) / "task.xml"
    definition.write_text(task_xml(program, arguments, boot), encoding="utf-16")
    tool = str(system_program("schtasks.exe"))
    for command in (
        [tool, "/Create", "/TN", name, "/XML", str(definition), "/F"],
        [tool, "/Run", "/TN", name],
    ):
        subprocess.run(command, check=True, capture_output=True, timeout=60)


def remove_task(name):  # pragma: no cover
    import subprocess

    subprocess.run(
        [str(system_program("schtasks.exe")), "/Delete", "/TN", name, "/F"],
        check=False,
        capture_output=True,
        timeout=60,
    )


def bootstrap(state, start=start_task, now=time.time):
    """Install the first app with an updater, from the agent service. Windows Installer
    puts the old one back when the installation fails."""
    if not can_bootstrap():
        return False
    state = Path(state)
    folder = state / "first-install"
    folder.mkdir(exist_ok=True)
    key = next(
        (
            p.read_text(encoding="ascii").strip()
            for p in (state / "release.pub", state / "updates" / "release.pub")
            if p.is_file()
        ),
        None,
    )
    try:
        manifest, installer, _ = take(
            state / "updates" / FOLDER, folder, "windows", "agent.msi", key
        )
    except Refused as problem:
        write_json(state / FIRST, {"problem": str(problem), "at": now()})
        raise
    write_json(state / FIRST, {"version": manifest["version"], "at": now()})
    start(
        FIRST_TASK,
        system_program("msiexec.exe"),
        f'/i "{installer}" /qn /norestart /l*v "{folder / "install.log"}"',
        folder,
    )
    return True


# The Linux updater runs this file from the installed image ------------------


HERE = Path(__file__).resolve().parent


def installed_version(folder, name="DOCKER"):
    """A value from the outer_version.py beside this file, read without importing."""
    text = (Path(folder) / "outer_version.py").read_text(encoding="utf-8")
    found = re.search(rf'^{name} = "([0-9.]+)"$', text, re.MULTILINE)
    return found[1] if found and order(found[1]) else None


def main(argv=None):
    """take SOURCE TARGET --key FILE --issued N: prints KEY=VALUE lines for a script."""
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=("take",))
    parser.add_argument("source")
    parser.add_argument("target")
    parser.add_argument("--key", required=True)
    parser.add_argument("--issued", type=int, default=0)
    options = parser.parse_args(argv)
    try:
        manifest, path, issued = take(
            options.source,
            options.target,
            "docker",
            FILES["docker"][0],
            Path(options.key).read_text(encoding="ascii").strip(),
            minimum=installed_version(HERE, "MINIMUM"),
            issued=options.issued,
        )
    except (Refused, OSError, ValueError) as problem:
        text = (
            str(problem)
            if isinstance(problem, Refused)
            else "The update could not be checked."
        )
        print("problem=" + text)
        return 1
    print("version=" + manifest["version"])
    print("file=" + path.name)
    print(f"issued={issued}")
    print(f"installed={installed_version(HERE) or ''}")
    # Not signed: an administrator's wish to try a rejected version again. The
    # updater also wants a newer offer for that.
    retry = (read_small(Path(options.source) / OFFER) or {}).get("retry") is True
    print(f"retry={int(retry)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
