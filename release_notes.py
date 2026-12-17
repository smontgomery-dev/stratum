"""Generate a public release from staged changes without publishing the agent log."""

import argparse
import hashlib
import json
import re
import subprocess
from datetime import UTC, datetime
from pathlib import Path

DATA = "releases.js"
LOG = "CHANGELOG.md"
HANDOFF = "CHANGELOG-AGENTS.md"
PREFIX = "const stratumReleases = "


def git(*args):
    return subprocess.check_output(["git", *args]).decode("utf-8").replace("\r\n", "\n")


def read_history(source):
    if not source.startswith(PREFIX):
        raise ValueError("Invalid release history")
    return json.loads(source[len(PREFIX) :].rstrip().removesuffix(";"))


def notes(entry, changed):
    # Only deliberately public lines cross the boundary. Never use diffs, Git
    # messages, operator identities, or private handoff paragraphs as UI text.
    features, fixes = [], []
    for kind, line in re.findall(r"^- (Feature|Fix) — (.+)$", entry, re.MULTILINE):
        (features if kind == "Feature" else fixes).append(line.strip())
    if not (features or fixes):
        labels = []
        for suffixes, label in (
            ((".js", ".css", ".html"), "Console"),
            ((".py", ".sql"), "Service"),
            ((".md",), "Documentation"),
        ):
            if any(name.endswith(suffixes) and name != HANDOFF for name in changed):
                labels.append(label)
        features.append("Maintenance update · " + (", ".join(labels) or "Stratum"))
    return features, fixes


def create(history, entry, changed, day, fingerprint):
    prefix = day.replace("-", ".")
    build = 1 + max(
        (int(r["version"].split(".")[-1]) for r in history if r["date"] == day),
        default=0,
    )
    features, fixes = notes(entry, changed)
    return {
        "version": f"{prefix}.{build}",
        "date": day,
        "id": fingerprint,
        "features": features,
        "fixes": fixes,
    }


def render(history):
    lines = [
        "# Stratum release notes",
        "",
        "Generated from public release entries. Newest first.",
        "",
    ]
    for item in history:
        lines.extend([f"## {item['version']} · {item['date']} · `{item['id']}`", ""])
        for key, heading in (
            ("features", "Features and improvements"),
            ("fixes", "Bug fixes"),
        ):
            if item[key]:
                lines.extend([f"### {heading}", ""])
                lines.extend("- " + line for line in item[key])
                lines.append("")
    return {
        DATA: PREFIX + json.dumps(history, indent=2, ensure_ascii=False) + ";\n",
        LOG: "\n".join(lines).rstrip() + "\n",
    }


def top(doc):
    sections = re.split(r"(?m)^## (?=20\d\d-)", doc, maxsplit=2)
    return sections[1] if len(sections) > 1 else ""


def fingerprint(tree, parent):
    return hashlib.sha256((parent + "\n" + tree).encode()).hexdigest()[:12]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check", action="store_true", help="Verify the committed release"
    )
    check = parser.parse_args().check
    root = Path(git("rev-parse", "--show-toplevel").strip())
    if Path.cwd().resolve() != root.resolve():
        raise SystemExit("Run from the repository root.")
    if check:
        history = read_history(git("show", "HEAD:" + DATA))
        parent = git("show", "-s", "--format=%P", "HEAD").strip().split()[0]
        tree = git("rev-parse", "HEAD^{tree}").strip()
    else:
        parent = git("rev-parse", "HEAD").strip()
        history = read_history(git("show", ":" + DATA))
        tree = git("write-tree").strip()
    # Exclude both generated files so retries and verification use the same identity.
    files = "\n".join(
        row
        for row in git("ls-tree", "-r", tree).splitlines()
        if row.split("\t", 1)[1] not in (DATA, LOG)
    )
    key = fingerprint(files, parent)
    if check:
        if history[0]["id"] != key or any(
            git("show", "HEAD:" + name) != content
            for name, content in render(history).items()
        ):
            raise SystemExit(
                "Missing or stale release. Enable .githooks and regenerate the release."
            )
        print("Verified release", history[0]["version"], key)
        return
    if history and history[0]["id"] == key:
        return
    for name in (LOG, DATA):
        path = Path(name)
        if path.exists() and path.read_text(encoding="utf-8") != git(
            "show", ":" + name
        ):
            raise SystemExit(
                f"Preserving unstaged edits to {name}. Review them before generating."
            )
    changed = git("diff", "--cached", "--name-only", "--").splitlines()
    entry = top(git("show", ":" + HANDOFF))
    if entry == top(git("show", parent + ":" + HANDOFF)):
        entry = ""
    # A failed commit can leave an earlier draft in the index.
    if DATA in changed:
        if git("ls-tree", parent, DATA):
            history = read_history(git("show", parent + ":" + DATA))
        else:
            history = history[-1:]  # One seed release when introducing versioning.
    day = datetime.now(UTC).date().isoformat()
    history.insert(0, create(history, entry, changed, day, key))
    for name, content in render(history).items():
        Path(name).write_text(content, encoding="utf-8", newline="\n")
    git("add", "--", DATA, LOG)
    print("Generated release", history[0]["version"], key)


if __name__ == "__main__":
    main()
