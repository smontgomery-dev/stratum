from handoff import entries


def test_compact_handoff():
    items = list(
        entries(
            "# History\n## 2026-12-16 · Claude · Work\n- Next — check layouts\n- Watch — 022\n### Other\n## 2026-12-15 · Codex · Previous\nOld"
        )
    )
    assert len(items) == 2 and items[0][1] == [
        "- Next — check layouts",
        "- Watch — 022",
    ]
    assert items[1][0].endswith("Previous")


def test_legacy_claude_handoff():
    title, fields = next(
        entries(
            "## 2026-12-16 · Claude · Merge\n**Recommended next steps for Codex, in order:**\n"
            "1. Merge the stack\n2. Run checks\n\n**History**\n1. Earlier work\n- **Watch:** 025"
        )
    )
    assert title.endswith("Merge")
    assert fields == [
        "- Next — 1. Merge the stack",
        "- Next — 2. Run checks",
        "- Watch — 025",
    ]
