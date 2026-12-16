"""Print the shared changelog digest. Uses local Git refs only, no device or API access."""

import argparse
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
LOG = "CHANGELOG-AGENTS.md"


def git(*args):
    return subprocess.run(
        ["git", *args],
        cwd=ROOT,
        check=True,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
    ).stdout.strip()


def entries(text):
    for part in re.split(r"(?m)^## (?=\d{4}-\d\d-\d\d)", text)[1:]:
        lines = part.strip().splitlines()
        if not lines:
            continue
        fields = []
        numbered = False
        for line in lines[1:]:
            # Earlier Claude entries put numbered actions under a bold heading.
            if re.match(
                r"^(?:\*\*|### )?(?:Recommended )?Next steps for (?:Codex|Claude)\b",
                line,
                re.IGNORECASE,
            ):
                numbered = True
                continue
            if numbered and re.match(r"^\d+\. ", line):
                line = "- Next — " + line
            elif line.strip():
                numbered = False
            line = re.sub(
                r"^- \*\*(Next|Watch|Blockers|Migrations|Checks)(?:[:.]?\*\*)",
                r"- \1 —",
                line,
            )
            if re.match(
                r"^- (?:Next|Watch|Blockers|Follow-up|Migrations|Checks|API and data)\b",
                line,
            ):
                fields.append(line[:250] + ("…" if len(line) > 250 else ""))
        yield lines[0], fields


def refs():
    yield "HEAD"
    seen = {git("rev-parse", "HEAD")}
    for line in git(
        "for-each-ref",
        "--no-merged=HEAD",
        "--format=%(objectname) %(refname:short)",
        "refs/remotes/origin",
        "refs/heads",
    ).splitlines():
        sha, name = line.split(" ", 1)
        if sha in seen or name == "origin/HEAD":
            continue
        seen.add(sha)
        yield name


def migrations(ref):
    result = {}
    for line in git("ls-tree", ref).splitlines():
        hit = re.search(r"blob ([a-f0-9]+)\t([0-9]{3})\.sql$", line)
        if hit:
            result[int(hit[2])] = hit[1]
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--since", help="Your last reviewed commit on the current branch"
    )
    opts = parser.parse_args()
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    since = (
        git("rev-parse", "--verify", "--end-of-options", opts.since + "^{commit}")
        if opts.since
        else None
    )
    claimed: dict[int, dict[str, list[str]]] = {}
    for ref in refs():
        label = git("branch", "--show-current") if ref == "HEAD" else ref
        print(f"\n{label or ref} @ {git('rev-parse', '--short', ref)}")
        for n, oid in migrations(ref).items():
            claimed.setdefault(n, {}).setdefault(oid, []).append(label)
        if LOG not in git("ls-tree", "--name-only", ref, "--", LOG).splitlines():
            print("  Missing shared log")
            continue
        rows = list(entries(git("show", ref + ":" + LOG)))
        if rows:
            title, fields = rows[0]
            print("  " + title)
            for field in fields:
                print("  " + field)
        base = since if ref == "HEAD" else "HEAD"
        if base:
            commits = git("log", "--format=%h %s", base + ".." + ref, "--", LOG)
            print("  Unread log commits")
            print("\n".join("    " + s for s in commits.splitlines()) or "    None")
            files = git("diff", "--name-only", base + "..." + ref).splitlines()
            if files:
                print(
                    "  Changed files  "
                    + ", ".join(files[:20])
                    + (" …" if len(files) > 20 else "")
                )
    for n, variants in sorted(claimed.items()):
        if len(variants) > 1:
            print(f"CONFLICT {n:03}.sql  " + str(list(variants.values())))
    print(
        f"\nNext unused migration across fetched branches  {max(claimed, default=0) + 1:03}.sql"
    )
    print("Save this checkpoint for --since  " + git("rev-parse", "--short", "HEAD"))


if __name__ == "__main__":
    main()
