"""Produce a single Linux installer from the committed tree, never the working directory."""

import base64
import hashlib
import re
import subprocess
from pathlib import Path


def git(*args, data=None):
    return subprocess.run(
        ["git", *args], check=True, input=data, stdout=subprocess.PIPE
    ).stdout


def package(destination):
    commit = git("rev-parse", "HEAD").decode().strip()
    branch = git("branch", "--show-current").decode().strip() or "main"
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._/-]*", branch):
        raise ValueError("Use a simple release branch name")
    # Pack exactly one commit and its tree. No parents, reflog, local Git config,
    # remotes, ignored files, private bundles or CI credentials.
    entries = git("ls-tree", "-rt", "--format=%(objectname)", commit)
    ids = git("rev-parse", commit, commit + "^{tree}") + entries
    pack = git("pack-objects", "--stdout", data=ids)
    digest = hashlib.sha256(pack).hexdigest()
    header = git("show", commit + ":install.sh").decode()
    if "\nBUNDLE_COMMIT=\nBUNDLE_HASH=\n" not in header:
        raise ValueError("Commit the matching installer first")
    header = header.replace("\nBRANCH=main\n", f"\nBRANCH={branch}\n", 1)
    header = header.replace(
        "\nBUNDLE_COMMIT=\nBUNDLE_HASH=\n",
        f"\nBUNDLE_COMMIT={commit}\nBUNDLE_HASH={digest}\n",
        1,
    )
    artifact = (
        header.rstrip().encode()
        + b"\nexit 0\n# STRATUM_PACK\n"
        + base64.encodebytes(pack)
    )
    destination.parent.mkdir(exist_ok=True, parents=True)
    destination.write_bytes(artifact)
    sha = hashlib.sha256(artifact).hexdigest()
    destination.with_suffix(".run.sha256").write_text(
        f"{sha}  {destination.name}\n", encoding="ascii", newline="\n"
    )
    print(f"{destination} {commit[:12]} sha256 {sha}")


if __name__ == "__main__":
    package(Path("dist/stratum.run"))
