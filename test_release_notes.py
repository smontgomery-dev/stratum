"""Offline tests of the staged release generator and its public / private boundary."""

import subprocess
import sys

import release_notes as notes


def test_release_generator(tmp_path):
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=tmp_path).decode().strip()

    def generate(*args):
        return subprocess.check_output(
            [sys.executable, notes.__file__, *args], cwd=tmp_path
        )

    def history():
        return notes.read_history((tmp_path / notes.DATA).read_text(encoding="utf-8"))

    git("init", "-q")
    git("config", "user.name", "Fixture")
    git("config", "user.email", "fixture@example.invalid")
    git("config", "commit.gpgsign", "false")
    git("config", "core.hooksPath", ".no-hooks")
    handoff = tmp_path / notes.HANDOFF
    handoff.write_text(
        "# Shared log\n## 2026-01-01 · Fixture\n- Feature — Earlier item\n",
        encoding="utf-8",
    )
    (tmp_path / notes.DATA).write_text(notes.PREFIX + "[];\n", encoding="utf-8")
    git("add", ".")
    git("commit", "-qm", "Fixture")
    handoff.write_text(
        "# Shared log\n## 2026-12-16 · Fixture\n- Feature — Allowed MACs\n"
        "- Fix — Clear expired lockouts\n- Watch — PRIVATE\n\n"
        + handoff.read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    git("add", ".")
    generate()
    generate()
    assert len(history()) == 1
    assert history()[0]["features"] == ["Allowed MACs"]
    assert history()[0]["fixes"] == ["Clear expired lockouts"]
    assert "PRIVATE" not in (tmp_path / notes.LOG).read_text(encoding="utf-8")
    # Retry a commit with an extra staged file and a different fingerprint.
    old = history()[0]["id"]
    (tmp_path / "app.js").write_text("fixture")
    git("add", "app.js")
    generate()
    assert len(history()) == 1 and history()[0]["id"] != old
    git("commit", "-qm", "First update")
    generate("--check")
    first = history()[0]
    (tmp_path / "app.js").write_text("fixture 2")
    git("add", "app.js")
    generate()
    assert len(history()) == 2 and history()[1] == first
    assert history()[0]["version"] != first["version"]
    assert "Maintenance" in history()[0]["features"][0]
    git("commit", "-qm", "Second update")
    generate("--check")
