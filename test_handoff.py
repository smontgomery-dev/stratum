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
