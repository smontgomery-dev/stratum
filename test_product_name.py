"""The name of the site connector in what people read (rename_connectors.py)."""

import rename_connectors as names

ONE, MANY = names.NAME


def test_every_text_has_the_name():
    assert not names.changes(), "Run python rename_connectors.py"


def test_texts_change_and_code_does_not():
    assert (
        names.prose("Add a site connector, or two connectors.")
        == f"Add a {ONE}, or two {MANY}."
    )
    assert names.prose("The connector's host") == f"The {ONE}'s host"
    for same in (
        "stratum-site-connector.zip",
        "/connectors/overview",
        "Stratum Site Connector",
        "connector.py",
    ):
        assert names.prose(same) == same
    script = """api('connectors/x', {connector:c}); t = `<b class="connector" title="A connector">${c ? 'No connector' : ''}</b>`"""
    assert names.javascript(script) == script.replace(
        "A connector", f"A {ONE}"
    ).replace("No connector", f"No {ONE}")
    code = (
        '"""A connector."""\naudit(c, "pair connector")\nrun("SELECT 1 FROM connectors WHERE a")\n'
        'raise E(404, f"No connector {connector}")\n'
    )
    assert names.python(code) == code.replace("No connector", f"No {ONE}")


def test_messages_of_scripts_change_and_commands_do_not():
    script = (
        "# The connector's folder\n"
        'connector || fail "The connector did not start. See: docker compose logs connector"\n'
        "cp connector.py x\n"
    )
    assert names.shell(script) == script.replace("The connector did", f"The {ONE} did")
    # Windows finds an install to update by the names inside the MSI.
    assert "installer.py" in names.SKIP


def test_links_to_headings_follow():
    assert names.anchors(
        "## What a connector receives\n",
        names.markdown("## What a connector receives\n"),
    ) == {"what-a-connector-receives": f"what-a-{names.slug(ONE)}-receives"}
