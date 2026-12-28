"""Build, sign and check the outer installs that update themselves.

The outer install is everything around the agents' own code: the Windows app, or
the Docker image with its Compose file and scripts, or the Linux service with its
Python. It changes rarely, and only the owner of Stratum can sign it. Signing
happens on the owner's Windows computer:

    python outer_build.py keys --spare D:\\stratum-spare.pem   once: both keys
    python outer_build.py build docker                          stratum-outer-docker.tar.gz
    python outer_build.py build native                          stratum-outer-linux.tar.gz
    python windows/build.py                                     both Windows installers
    python outer_build.py sign windows docker                   asks for approval each time
    python outer_build.py check                                 what a release must pass

When a file listed in inputs() changes, raise WINDOWS or DOCKER in outer_version.py,
or VERSION in outer_linux.py, to the Stratum release it will ship in, build and sign
again. test_outer_build.py fails until that is done. This module is never part of an install.
"""

import argparse
import base64
import hashlib
import json
import re
import shutil
import sys
from pathlib import Path

import outer_linux  # adds the kind "native"
import outer_update
import outer_version

ROOT = Path(__file__).resolve().parent
# Modules no connector release replaces, so only a new outer install brings them.
OWN_CODE = (
    "connector_runtime.py",
    "connector_enroll.py",
    "events.py",
    "outer_update.py",
    "outer_version.py",
)
DOCKER = (
    "box_guard.py",
    "box_screen.py",
    "box-setup.sh",
    "Dockerfile.connector",
    "compose.connector.yaml",
    "requirements-connector.lock",
    # The door and the player of the decoys, and DNS, run from the install, not from a
    # release.
    "decoy.py",
    "dns_block.py",
    "site-firewall.sh",
    "site-update.sh",
    "site-update.ps1",
)
LINUX = (
    "outer_linux.py",
    "decoy.py",
    "dns_block.py",
    "requirements-connector.lock",
    "site-firewall.sh",
    "site-service.sh",
)
# A build in an environment that also holds the server's packages is twice the size.
CLEAN_BYTES = 32 * 1024 * 1024
BASE = re.compile(r"^FROM (python:[\w.-]+)@(sha256:[0-9a-f]{64})$", re.MULTILINE)


def inputs(kind):
    """{name: SHA-256} of what makes this outer install. Line endings do not count:
    a Windows checkout may have others."""
    if kind == "docker":
        names = [*DOCKER, *OWN_CODE]
    elif kind == "native":
        names = [*LINUX, *OWN_CODE]
    else:
        names = [
            *(
                "windows/" + p.name
                for p in (ROOT / "windows").iterdir()
                if p.suffix in (".py", ".txt")
                and not p.name.startswith("verify_")
                # Signs on the owner's computer; not part of the app.
                and p.name != "publisher_key.py"
            ),
            "requirements-connector.txt",
            *OWN_CODE,
        ]
    return {
        name: hashlib.sha256(
            (ROOT / name).read_bytes().replace(b"\r\n", b"\n")
        ).hexdigest()
        for name in sorted(names)
    }


def version(kind):
    return (
        outer_linux.VERSION
        if kind == "native"
        else getattr(outer_version, kind.upper())
    )


def manifest(kind):
    files = {}
    for name in outer_update.FILES[kind]:
        path = ROOT / outer_update.SOURCES[name]
        files[name] = {
            "sha256": outer_update.digest(path),
            "size": path.stat().st_size,
        }
    return {
        "format": outer_update.FORMAT,
        "kind": kind,
        "version": version(kind),
        "files": files,
    }


def place(kind):
    return ROOT / f"outer-{kind}.json"


def read(kind):
    try:
        return json.loads(place(kind).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def write(kind, signature):
    body = {
        "manifest": manifest(kind),
        "signature": signature,
        "inputs": inputs(kind),
    }
    place(kind).write_text(
        json.dumps(body, indent=1, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    return body


def problems(kind):
    """Why this checkout must not ship its outer install. Empty when it may."""
    said = read(kind)
    found = []
    try:
        signed = outer_update.check_manifest(
            said.get("manifest"), said.get("signature") or "", kind
        )
    except outer_update.Refused as problem:
        return [f"{kind}: {problem}"]
    if signed["version"] != version(kind):
        found.append(f"{kind}: signed as {signed['version']}, not {version(kind)}.")
    for name, entry in signed["files"].items():
        path = ROOT / outer_update.SOURCES[name]
        if not path.is_file() or outer_update.digest(path) != entry["sha256"]:
            found.append(
                f"{kind}: {outer_update.SOURCES[name]} is not the signed file."
            )
    now, then = inputs(kind), said.get("inputs") or {}
    changed = sorted(n for n in {*now, *then} if now.get(n) != then.get(n))
    if changed:
        found.append(f"{kind}: changed since it was signed: {', '.join(changed)}.")
    return found


def build_package(kind):
    """The Docker or Linux service install: the files a site downloads, in one archive."""
    import site_install

    (name,) = outer_update.FILES[kind]
    (ROOT / outer_update.SOURCES[name]).write_bytes(site_install.bundle())
    write(kind, "")  # not signed yet: never offered


def take_windows():
    """The two installers windows/build.py left in dist."""
    for name in outer_update.FILES["windows"]:
        source = ROOT / "dist" / outer_update.SOURCES[name]
        if source.is_file():
            if source.stat().st_size > CLEAN_BYTES:
                raise SystemExit(
                    f"{source.name} is too large: other packages came along. Build it in "
                    "a new environment with only windows/requirements-build.txt."
                )
            shutil.copyfile(source, ROOT / outer_update.SOURCES[name])
    write("windows", "")


def sign(kind, key):
    before = read(kind).get("manifest") or {}
    made = manifest(kind)
    if read(kind).get("inputs") != inputs(kind) or before != made:
        raise SystemExit(f"Build {kind} again first: its files changed.")
    print(f"\n{kind} {made['version']}")
    for name, entry in made["files"].items():
        print(
            f"  {outer_update.SOURCES[name]}  {entry['size']:,} bytes  {entry['sha256']}"
        )
    signature = base64.b64encode(key(outer_update.canonical(made))).decode()
    # Never write a signature that the sites would refuse.
    outer_update.check_manifest(made, signature, kind)
    write(kind, signature)
    print("  signed")


def spare_signer(path):
    from getpass import getpass

    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    key = serialization.load_pem_private_key(
        Path(path).read_bytes(), getpass("Passphrase of the spare key: ").encode()
    )
    return lambda data: key.sign(data, ec.ECDSA(hashes.SHA256()))


def owner_signer():
    sys.path.insert(0, str(ROOT / "windows"))
    import publisher_key

    return publisher_key.sign


def make_spare(path, passphrase):
    """The offline spare: a passphrase-protected file, for a USB stick in a safe."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    if len(passphrase) < 14:
        raise SystemExit("Use a passphrase of at least 14 characters.")
    key = ec.generate_private_key(ec.SECP256R1())
    with Path(path).open("xb") as out:  # never over an existing key
        out.write(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.BestAvailableEncryption(passphrase.encode()),
            )
        )
    return base64.b64encode(
        key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    ).decode()


def set_publishers(keys):
    path = ROOT / "outer_update.py"
    text = path.read_text(encoding="utf-8")
    listed = "".join(f'    "{key}",\n' for key in keys)
    text, count = re.subn(
        r"^PUBLISHERS: tuple\[str, \.\.\.\] = \([^)]*\)$",
        lambda _: f"PUBLISHERS: tuple[str, ...] = (\n{listed})",
        text,
        flags=re.MULTILINE,
    )
    if count != 1:
        raise SystemExit("PUBLISHERS was not found in outer_update.py")
    path.write_text(text, encoding="utf-8", newline="\n")


def make_keys(spare):
    from getpass import getpass

    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    if outer_update.PUBLISHERS:
        raise SystemExit("The publisher keys exist already.")
    sys.path.insert(0, str(ROOT / "windows"))
    import publisher_key

    if Path(spare).exists():
        raise SystemExit(f"{spare} exists already. Nothing was changed.")
    # Your own key first: when a later step stops, the next run goes on with it.
    print("Windows opens a window of its own, perhaps behind this one: your own key.")
    first = publisher_key.create()
    # Shows that the password works, and that this key belongs to the public half.
    print("Your key is made. Enter its password once more for a test signature.")
    probe = b"stratum publisher key test"
    signature = publisher_key.sign(probe)
    serialization.load_der_public_key(base64.b64decode(first)).verify(
        signature, probe, ec.ECDSA(hashes.SHA256())
    )
    print("Now the spare key. Choose a different passphrase, of 14 characters or more.")
    print("Nothing shows while you type.")
    while True:
        passphrase = getpass("Passphrase: ")
        if len(passphrase) < 14:
            print("That is shorter than 14 characters.")
        elif passphrase != getpass("Again: "):
            print("The two do not match.")
        else:
            break
    second = make_spare(spare, passphrase)
    set_publishers([first, second])
    print("Done. Move the spare key file off this computer:", spare)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("keys").add_argument("--spare", required=True)
    commands.add_parser("build").add_argument("kind", choices=tuple(outer_update.FILES))
    signing = commands.add_parser("sign")
    signing.add_argument("kinds", nargs="+", choices=tuple(outer_update.FILES))
    signing.add_argument("--spare", help="sign with the spare key file instead")
    commands.add_parser("check")
    options = parser.parse_args(argv)
    if options.command == "keys":
        make_keys(options.spare)
    elif options.command == "build":
        take_windows() if options.kind == "windows" else build_package(options.kind)
    elif options.command == "sign":
        signer = spare_signer(options.spare) if options.spare else owner_signer()
        for kind in options.kinds:
            sign(kind, signer)
    else:
        found = [p for kind in outer_update.FILES for p in problems(kind)]
        print("\n".join(found) or "The outer installs are signed and current.")
        return bool(found)
    return 0


if __name__ == "__main__":
    sys.exit(main())
