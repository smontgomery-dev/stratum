"""The name people see for the program that watches a site, set in one place.

Code, files, services, images, routes, tables and settings say "connector" and keep
saying it: installed connectors find their updates by those names. What people read
(pages, menus, messages, guides) uses NAME instead. This script writes NAME into those
texts, so new texts may say "connector" and get the name on the next run.

    python rename_connectors.py            # rewrite the texts
    python rename_connectors.py --check    # list texts that still need it, exit 1 if any

To change the name: put the present one in FORMER, set NAME and run it again. After a
merge from a branch that says "connector", run it again. It changes nothing twice.
"""

import argparse
import io
import re
import sys
import tokenize
from pathlib import Path

NAME = ("Stratum Sensor", "Stratum Sensors")
# Names used before, so that a changed NAME replaces them too.
FORMER: tuple[tuple[str, str], ...] = ()

ROOT = Path(__file__).resolve().parent
# Not texts of the console: history, generated files, this script and the demo's lab names.
SKIP = {
    "rename_connectors.py",
    "releases.js",
    "CHANGELOG.md",
    "CHANGELOG-AGENTS.md",
    "AGENTS.md",
    "CLAUDE.md",
    "ARCHITECTURE.md",
    "FEATURE_STATUS.md",
    "REQUIREMENTS.md",
    "ROADMAP.md",
    "platforms.js",
    "switch_models.js",
    "map_data.js",
    "connector_lab.py",
    "connector_pki.py",  # names in certificates
    "outer_build.py",
    "package_connector.py",
    "test_product_name.py",
    # Names inside the MSI: Windows finds an install to update by them.
    "installer.py",
    "verify_install.py",
}
# These stay: the name of the installed Windows app, and plugs.
KEEP = re.compile(
    r"Stratum(?:-| )Site(?:-| )Connector|(?:fib(?:er|re)|optical|cable) connectors?"
    r"|connector type|connector caps?|clean the connectors"
    # A menu of FortiGate.
    r"|Security Fabric › External Connectors"
    # Ubiquiti's own, and the name of a service in a table of log events.
    r"|Ubiquiti's connector|port's connector|\(state, connector,|(?-i:\| connector \|)"
    # The two installers of the on-site box, as Sam named them on 2026-12-28: the
    # physical "Stratum Connector" (with a capital C) and the virtual "Stratum VConnector".
    r"|(?-i:Stratum Connector\b)",
    re.IGNORECASE,
)
ATTRIBUTES = "title|aria-label|placeholder|alt|data-tip|data-help|content"


def _pattern():
    former = "|".join(re.escape(n) for pair in FORMER for n in reversed(pair))
    word = r"(?:(?:site|remote) )?connectors?"
    if former:
        word = f"{former}|{word}"
    return re.compile(
        rf"(?<![\w\-./#$@:])(?:{word})(?![\w\-/=(]|\.\w|: ?[{{\[])", re.IGNORECASE
    )


PATTERN = _pattern()


def prose(text):
    """text with the name in it."""
    # Written small it is the program. The Windows app is called "Stratum Site Connector".
    text = re.sub(
        r"(?<![\w\-])Stratum (?:site )?connector(s?)(?![\w\-/=(])",
        lambda m: NAME[bool(m[1])],
        text,
    )
    kept = [m.span() for m in KEEP.finditer(text)]

    def swap(m):
        if any(a < m.end() and m.start() < b for a, b in kept):
            return m[0]
        return NAME[m[0].lower().endswith("s")]

    return PATTERN.sub(swap, text)


def _tags(text):
    """Spans of HTML tags, without the values of attributes that people read."""
    spans = []
    for m in re.finditer(r"""</?[a-zA-Z](?:[^<>"']|"[^"]*"|'[^']*')*(?:>|$)""", text):
        at = m.start()
        for a in re.finditer(rf"""\b(?:{ATTRIBUTES})=("[^"]*"|'[^']*')""", m[0]):
            spans.append((at, m.start() + a.start(1)))
            at = m.start() + a.end(1)
        spans.append((at, m.end()))
    return spans


def _outside(text, spans, change):
    out, at = [], 0
    for a, b in sorted(spans):
        if a < at:
            continue
        # Changed as a whole, so that the pattern sees what stands around a word.
        out += [change(text[at:a]), text[a:b]]
        at = b
    return "".join([*out, change(text[at:])])


SQL = re.compile(
    r"\b(?:SELECT|INSERT|UPDATE|DELETE|FROM|WHERE|JOIN|ON CONFLICT|TABLE|UNION|EXISTS|AND [a-z_.]+ ?=)\b"
)


def readable(text):
    """Whether a string is a text and not a key, a selector, a query or a command."""
    if re.fullmatch(r"Connectors?", text):
        return True
    if not re.search(r"\s", text) and "<" not in text:
        return False
    return not (
        SQL.search(text) or re.match(r"\s*(?:docker |\./|sudo |[#.\[]\S)", text)
    )


def literal(text):
    return _outside(text, _tags(text), prose) if readable(text) else text


# JavaScript -------------------------------------------------------------


def _js_strings(src):
    """(start, end, holes) of every string; holes are the ${} parts of a template."""
    found = []

    def code(i, stop):
        last = ""  # the last thing that was not a space: tells a regex from a division
        while i < len(src):
            c = src[i]
            if stop and c == "}":
                return i
            if c == "{":
                i = code(i + 1, True) + 1
                last = "}"
            elif src.startswith("//", i):
                i = src.find("\n", i)
                i = len(src) if i < 0 else i
            elif src.startswith("/*", i):
                i = src.index("*/", i) + 2
            elif c in "'\"":
                j = i + 1
                while src[j] != c:
                    j += 2 if src[j] == "\\" else 1
                found.append((i + 1, j, []))
                i, last = j + 1, "x"
            elif c == "`":
                i, last = template(i + 1) + 1, "x"
            elif c == "/" and (
                last in "" or last in "(,=:[!&|?{};+-*%<>~^" or last == "return"
            ):
                j, inside = i + 1, False
                while src[j] != "/" or inside:
                    inside = src[j] == "[" or (inside and src[j] != "]")
                    j += 2 if src[j] == "\\" else 1
                i, last = j + 1, "x"
            elif m := re.compile(r"[\w$]+").match(src, i):
                last = "return" if m[0] in ("return", "typeof", "case") else "x"
                i = m.end()
            else:
                last = last if c.isspace() else c
                i += 1
        return i

    def template(i):
        start, holes = i, []
        while src[i] != "`":
            if src[i] == "\\":
                i += 2
            elif src.startswith("${", i):
                end = code(i + 2, True) + 1
                holes.append((i, end))
                i = end
            else:
                i += 1
        found.append((start, i, holes))
        return i

    code(0, False)
    return found


def javascript(src):
    edits = []
    for a, b, holes in _js_strings(src):
        text = src[a:b]
        for x, y in holes:
            text = text[: x - a] + "\x01" * (y - x) + text[y - a :]
        new = literal(text)
        if new == text:
            continue
        # The holes come back in order, each as long as it was.
        parts, news = re.split("(\x01+)", text), re.split("(\x01+)", new)
        at = a
        for old, fresh in zip(parts, news, strict=True):
            if "\x01" not in old and old != fresh:
                edits.append((at, at + len(old), fresh))
            at += len(old)
    return _apply(src, edits)


def _apply(src, edits):
    for a, b, fresh in sorted(edits, reverse=True):
        src = src[:a] + fresh + src[b:]
    return src


# Python -----------------------------------------------------------------

RECORDS = {"audit", "log", "replace", "startswith", "endswith"}  # stored or compared


def python(src):
    lines = [0]
    for line in src.splitlines(keepends=True):
        lines.append(lines[-1] + len(line))
    quiet = {tokenize.COMMENT, tokenize.NL}
    tokens = [
        t
        for t in tokenize.generate_tokens(io.StringIO(src).readline)
        if t.type not in quiet
    ]
    pieces = {
        tokenize.STRING,
        tokenize.FSTRING_START,
        tokenize.FSTRING_MIDDLE,
        tokenize.FSTRING_END,
    }
    edits, i, stack = [], 0, []
    while i < len(tokens):
        if tokens[i].type not in pieces:
            if tokens[i].string in ("(", "[", "{"):
                stack.append(tokens[i - 1].string if i else "")
            elif tokens[i].string in (")", "]", "}") and stack:
                stack.pop()
            i += 1
            continue
        # Neighbouring strings are one text. depth: inside the braces of an f-string.
        j, depth, texts = i, 0, []
        while j < len(tokens) and (depth or tokens[j].type in pieces):
            t = tokens[j]
            depth += (t.type == tokenize.FSTRING_START) - (
                t.type == tokenize.FSTRING_END
            )
            if t.type in (tokenize.STRING, tokenize.FSTRING_MIDDLE):
                texts.append(t)
            j += 1
        # Actions of the audit log are stored and searched, and keys and patterns are compared.
        after = tokens[j].string if j < len(tokens) else ""
        key = after == ":" and tokens[i - 1].string in "{,"
        raw = re.match(r"[bBfF]?[rR]", tokens[i].string)
        doc = (
            i == 0
            or tokens[i - 1].type
            in (tokenize.NEWLINE, tokenize.INDENT, tokenize.DEDENT)
        ) and (j < len(tokens) and tokens[j].type == tokenize.NEWLINE)
        calls = set(stack)
        whole = " ".join(t.string for t in texts)
        if not (doc or key or raw or calls & RECORDS or SQL.search(whole)):
            for t in texts:
                a, b = (lines[row - 1] + column for row, column in (t.start, t.end))
                if t.type == tokenize.STRING:
                    m = re.match(r"""[a-zA-Z]*("{3}|'{3}|"|')""", t.string)
                    a, b = a + m.end(), b - len(m[1])
                text = src[a:b]
                # A piece of a longer text counts as text even if it is one word.
                new = (
                    literal(text)
                    if len(texts) < 2
                    else _outside(text, _tags(text), prose)
                )
                if new != text:
                    edits.append((a, b, new))
        i = j
    return _apply(src, edits)


# Pages and guides -------------------------------------------------------


def html(src):
    hidden = [
        m.span()
        for m in re.finditer(
            r"(?s)<!--.*?-->|<script.*?</script>|<style.*?</style>|<code.*?</code>|<pre.*?</pre>",
            src,
        )
    ]
    return _outside(src, hidden, lambda part: _outside(part, _tags(part), prose))


# Shell and PowerShell -----------------------------------------------------

# Lines that put a text in front of somebody: messages, prompts and unit descriptions.
SAYS = re.compile(
    r"""^\s*(?:\S.*?(?:\|\||&&|\)|\{|then|else|do|;)\s+)?(?:(?:note|[Ff]ail|say|echo|[Ss]tep"""
    r"""|check|warn|printf|Write-Host|throw)(?=[\s"'])|(?:line ")?Description=)"""
)
# Commands inside those texts: a service and a folder keep their names.
COMMAND = re.compile(
    r"logs(?: -f)?(?: --tail \S+)? connector|^\s*connector \|\||# Stratum site connector"
)


def shell(src):
    lines, usage = [], False
    for line in src.splitlines(keepends=True):
        # A help text (cat <<'USAGE') is one long message.
        if usage or SAYS.match(line):
            line = _outside(line, [m.span() for m in COMMAND.finditer(line)], prose)
        if re.search(r"<<-?'?(?:USAGE|HELP)'?$", line.strip()):
            usage = True
        elif line.strip() in ("USAGE", "HELP"):
            usage = False
        lines.append(line)
    return "".join(lines)


def slug(heading):
    text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", heading).replace("`", "")
    return re.sub(r"[^\w\- ]", "", text.strip().lower()).replace(" ", "-")


CODE = re.compile(
    r"(?ms)^(?P<f>[ \t]*(?:```|~~~)).*?^(?P=f)[^\n]*$|^(?: {4}|\t)(?![-*\d ]).*?$|`[^`\n]+`|\]\([^)\s]*\)|<!--.*?-->|https?://\S+"
)


def markdown(src):
    return _outside(src, [m.span() for m in CODE.finditer(src)], prose)


def anchors(old, new):
    """{former anchor: anchor} of the headings that changed."""
    pairs = zip(
        re.findall(r"(?m)^#+ (.+)$", old),
        re.findall(r"(?m)^#+ (.+)$", new),
        strict=True,
    )
    return {slug(a): slug(b) for a, b in pairs if slug(a) != slug(b)}


# ------------------------------------------------------------------------


def changes():
    """{path: (present text, text with the name)} of the files that need it."""
    out, away = {}, SKIP
    kinds = {
        ".js": javascript,
        ".py": python,
        ".html": html,
        ".md": markdown,
        ".sh": shell,
        ".ps1": shell,
    }
    paths = [p for p in ROOT.iterdir() if p.suffix in kinds]
    paths += (ROOT / "windows").glob("*.py")
    paths += [ROOT / "docs" / p.name for p in (ROOT / "docs").glob("*.md")]
    moved = {}
    for path in sorted(paths):
        if (
            path.name in away
            or path.name.startswith("test_")
            or path.name == "conftest.py"
        ):
            continue
        src = path.read_bytes().decode("utf-8")
        new = kinds[path.suffix](src)
        if path.suffix == ".md":
            moved[path.name] = anchors(src, new)
        out[path] = (src, new)
    # Links to a heading follow it, also from the console and the agents' notes.
    paths = [*out, ROOT / "AGENTS.md", ROOT / "docs" / "agents" / "NEXT.md"]
    for path in paths:
        src, new = out.get(path) or (path.read_text(encoding="utf-8"),) * 2

        def follow(m, here=path.name):
            page = m[1].rsplit("/", 1)[-1] or here
            return f"{m[1]}#{moved.get(page, {}).get(m[2], m[2])}"

        out[path] = (src, re.sub(r"((?:[\w./-]+\.md)|(?<=\]\())#([\w-]+)", follow, new))
    out.update(tests(kinds, out))
    return {p: v for p, v in out.items() if v[0] != v[1]}


def tests(kinds, out):
    """Tests quote the texts. A quote gets the name when the console has it that way."""
    texts = [
        p
        for p in ROOT.iterdir()
        if p.suffix in kinds and not p.name.startswith("test_")
    ]
    console = "\n".join(
        out[p][1] if p in out else p.read_text(encoding="utf-8")
        for p in texts
        if p.name not in SKIP
    )
    # Texts that are cut over several lines in the code are one here.
    console += re.sub(r"""["'`]\s*(?:\+\s*)?f?["'`]""", "", console)
    found = {}
    for path in [
        *ROOT.glob("test_*.py"),
        *(ROOT / "tests").glob("*.cjs"),
        *(ROOT / "tests").glob("*.py"),
    ]:
        if path.name in SKIP:
            continue
        src = path.read_bytes().decode("utf-8")

        def quote(m):
            new = _outside(m[2], _tags(m[2]), prose)
            swap = new != m[2] and new in console and m[2] not in console
            return m[1] + new + m[3] if swap else m[0]

        found[path] = (
            src,
            re.sub(r"""(?<!\\)(["'`])((?:\\.|(?!\1)[^\\\n])*)(\1)""", quote, src),
        )
    return found


def main():
    options = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    options.add_argument(
        "--check", action="store_true", help="change nothing, list what needs it"
    )
    check = options.parse_args().check
    found = changes()
    for path, (_, new) in found.items():
        print(path.relative_to(ROOT).as_posix())
        if not check:
            path.write_bytes(new.encode("utf-8"))
    if check and found:
        sys.exit("Run python rename_connectors.py to write the name into these files.")


if __name__ == "__main__":
    main()
