"""The pages of a weekly report (reports.py), drawn with pdf.py.

Colors carry a meaning only next to a word: a reader without color, or a black and white
print, loses nothing.
"""

from datetime import datetime

import pdf
from reports import HOT, TIGHT, WEEKDAYS, zone

INK, MUTED, FAINT, PALE = "#1d2126", "#5d6671", "#d9dde2", "#f4f5f7"
ACCENT = "#d9621e"
RED, AMBER, GREEN = "#b3261e", "#8a5a00", "#1f7a45"
SEVERITY = {
    "critical": ("Critical", RED),
    "high": ("High", RED),
    "warning": ("Warning", AMBER),
    "medium": ("Medium", AMBER),
    "low": ("Low", MUTED),
}
MARGIN = 46
FOOT = 52


# ------------------------------------------------------------------ words


def percent(value, places=2):
    if value is None:
        return "—"
    text = f"{value:.{places}f}"
    return (text.rstrip("0").rstrip(".") if places else text) + "%"


def count(n, one, many=None):
    return f"{n:,} {one if n == 1 else many or one + 's'}"


def lasted(seconds):
    if seconds < 60:
        return f"{int(seconds)} s"
    minutes = round(seconds / 60)
    if minutes < 60:
        return f"{minutes} min"
    hours, minutes = divmod(minutes, 60)
    if hours < 24:
        return f"{hours} h {minutes} min"
    days, hours = divmod(hours, 24)
    return f"{days} d {hours} h"


def speed(bits):
    for size, unit in ((10**9, "Gbps"), (10**6, "Mbps"), (10**3, "Kbps")):
        if bits >= size:
            return f"{bits / size:g} {unit}"
    return f"{bits} bps"


def changed(value, old, unit="%"):
    """The difference with the week before, in words."""
    if value is None or old is None:
        return "no earlier week to compare"
    by = round(value - old, 2)
    if not by:
        return "same as the week before"
    return f"{abs(by):g}{' points' if unit == '%' else unit} {'up' if by > 0 else 'down'} on the week before"


# ------------------------------------------------------------------ building blocks


class Pages:
    """A document that is filled from the top down and starts new pages by itself."""

    def __init__(self, title, size, created):
        self.doc = pdf.Document(title, size, created=created)
        self.left, self.right = MARGIN, self.doc.wide - MARGIN
        self.room = self.right - self.left
        self.y: float = MARGIN

    def need(self, high):
        """Start a new page unless this much still fits."""
        if self.y + high > self.doc.high - FOOT:
            self.doc.add_page()
            self.y = MARGIN
            return True
        return False

    def heading(self, text, note=""):
        if not self.need(130):
            self.y += 12
        self.y += 16
        self.doc.rect(self.left, self.y - 11, 3, 14, ACCENT)
        self.doc.text(self.left + 10, self.y, text, 14, bold=True)
        self.y += 8
        if note:
            self.paragraph(note, color=MUTED)
        self.y += 4

    def title(self, text, keep=70):
        self.need(keep)
        self.y += 14
        self.doc.text(self.left, self.y, text, 10, bold=True)
        self.y += 6

    def paragraph(self, text, size=9, color=INK, indent=0):
        for line in pdf.wrap(text, size, self.room - indent):
            self.need(size * 1.45)
            self.y += size * 1.45
            self.doc.text(self.left + indent, self.y, line, size, color=color)
        self.y += 3

    def tiles(self, items):
        """[(label, value, note, color)], three in a row."""
        gap, each = 10, 3
        wide = (self.room - gap * (each - 1)) / each
        high = 58
        for at in range(0, len(items), each):
            self.need(high + gap)
            for i, (label, value, note, color) in enumerate(items[at : at + each]):
                x = self.left + i * (wide + gap)
                self.doc.rect(x, self.y, wide, high, PALE)
                self.doc.text(x + 10, self.y + 15, label, 8, color=MUTED)
                self.doc.text(x + 10, self.y + 36, value, 18, bold=True, color=color)
                self.doc.text(
                    x + 10,
                    self.y + 49,
                    pdf.fit(note, 7.5, wide - 20),
                    7.5,
                    color=MUTED,
                )
            self.y += high + gap

    def table(self, columns, rows, more=0):
        """columns: [(title, share of the width, "left" or "right")]. A cell is text,
        (text, color), or {"bar": 0-100, "text": …}. The heading repeats on a new page."""
        whole = sum(c[1] for c in columns)
        places, x = [], self.left
        for title, part, align in columns:
            wide = self.room * part / whole
            places.append((title, x, wide, align))
            x += wide

        def head():
            self.y += 12
            for title, x, wide, align in places:
                self._cell(title, x, wide, align, MUTED, 7.5, True)
            self.y += 5
            self.doc.line(self.left, self.y, self.right, self.y, MUTED, 0.7)

        self.need(46)
        head()
        for row in rows:
            if self.need(16):
                head()
            self.y += 11.5
            for cell, (_, x, wide, align) in zip(row, places, strict=True):
                if isinstance(cell, dict):
                    self._bar(cell, x, wide)
                    continue
                text, color = cell if isinstance(cell, tuple) else (cell, INK)
                self._cell(text, x, wide, align, color)
            self.y += 4.5
            self.doc.line(self.left, self.y, self.right, self.y, FAINT, 0.4)
        if more > 0:
            self.paragraph(f"And {more:,} more.", 8, MUTED)
        self.y += 6

    def _cell(self, text, x, wide, align, color, size=8.5, bold=False):
        text = pdf.fit(text, size, wide - 8, bold)
        self.doc.text(
            x + wide - 8 if align == "right" else x,
            self.y,
            text,
            size,
            bold=bold,
            color=color,
            align=align,
        )

    def _bar(self, cell, x, wide):
        track = wide - 48
        self.doc.rect(x, self.y - 6, track, 6, FAINT)
        self.doc.rect(x, self.y - 6, track * min(100, cell["bar"]) / 100, 6, ACCENT)
        self.doc.text(x + wide - 8, self.y, cell["text"], 8.5, align="right")

    def columns(self, items, high=70):
        """A column chart from zero: [(label, value or None)], each with its value."""
        self.need(high + 40)
        top = max([v for _, v in items if v] or [1])
        wide = self.room / len(items)
        base = self.y + high + 14
        for i, (label, value) in enumerate(items):
            middle = self.left + wide * (i + 0.5)
            tall = high * (value or 0) / top
            if tall:
                self.doc.rect(middle - 14, base - tall, 28, tall, ACCENT)
            self.doc.text(
                middle, base - tall - 4, percent(value), 8, bold=True, align="center"
            )
            self.doc.text(middle, base + 12, label, 8, color=MUTED, align="center")
        self.doc.line(self.left, base, self.right, base, MUTED, 0.7)
        self.y = base + 20


# ------------------------------------------------------------------ the report


def attention(data):
    """What stands out this week, worst first: [(word, color, sentence)]."""
    found = []

    def say(severity, sentence):
        found.append((*SEVERITY[severity], sentence))

    issues = data["issues"]
    if issues["critical"]:
        say("critical", f"{count(issues['critical'], 'critical issue')} still open.")
    cves = data["cves"] or {}
    if cves.get("exploited"):
        say(
            "critical",
            f"{count(cves['exploited'], 'known exploited vulnerability', 'known exploited vulnerabilities')} "
            "in the software your devices run.",
        )
    elif cves.get("urgent"):
        say(
            "high",
            f"{count(cves['urgent'], 'vulnerability', 'vulnerabilities')} to patch now.",
        )
    down = [s for s in data["sites"] if s["down"] and s["internet"] < 99.9]
    if down:
        worst = min(down, key=lambda s: s["internet"])
        say(
            "high",
            f"The internet connection of {worst['name']} was down for {lasted(worst['down'])}"
            + (f", and {count(len(down) - 1, 'other site')} also" if down[1:] else "")
            + (" fell below 99.9%." if down[1:] else "."),
        )
    weak = [d for d in _unanswered(data) if d["share"] < 99]
    if weak:
        say(
            "high" if weak[0]["share"] < 95 else "medium",
            f"{count(len(weak), 'device')} answered less than 99% of polls. "
            f"{weak[0]['name']} answered {percent(weak[0]['share'])}.",
        )
    full = [p for p in data["ports"] if p["p95"] >= HOT]
    if full:
        say(
            "high" if full[0]["p95"] >= 90 else "medium",
            f"{count(len(full), 'port')} over {HOT}% full in the busiest hours. "
            f"{full[0]['port']} on {full[0]['device']} reached {percent(full[0]['p95'], 0)}.",
        )
    counts = data["findings"].get("counts")
    if counts and counts["critical"] + counts["high"]:
        say(
            "critical" if counts["critical"] else "high",
            f"{count(counts['critical'] + counts['high'], 'recommendation')} of critical or high priority.",
        )
    order = list(SEVERITY.values())
    return sorted(found, key=lambda f: order.index(f[:2]))


def _unanswered(data):
    from reports import share

    rows = [
        {**d, "share": share(d["counts"])} for d in data["devices"] if d["counts"][2]
    ]
    return sorted(rows, key=lambda d: (d["share"], d["name"]))


def draw(data):
    """The PDF of what reports.gather() found."""
    title, last = "Weekly network report", data["marks"][-1] - 1
    p, local, day, span = begin(title, data, data["marks"][0], last)
    _overview(p, data)
    _uptime(p, data, local, day)
    _capacity(p, data)
    _risks(p, data, day)
    _method(p)
    return finish(p, data, span, local)


def begin(title, data, first, last):
    """(pages with the head of a report, local time, a day in words, the period in words)"""
    tz = zone(data["timezone"])

    def local(at):
        return datetime.fromtimestamp(at, tz)

    def day(at):
        moment = local(at)
        return f"{moment:%b} {moment.day}"

    span = f"{day(first)} to {day(last)}, {local(last).year}"
    # Paper as the time zone suggests: Letter in the Americas, A4 elsewhere.
    size = pdf.LETTER if data["timezone"].startswith(("America/", "US/")) else pdf.A4
    p = Pages(f"{title} · {data['name']} · {span}", size, data["created"])
    doc = p.doc
    doc.rect(0, 0, doc.wide, 6, ACCENT)
    doc.text(p.left, 40, "STRATUM", 9, bold=True, color=ACCENT)
    doc.text(p.right, 40, title, 9, color=MUTED, align="right")
    doc.text(p.left, 72, pdf.fit(data["name"], 22, p.room, True), 22, bold=True)
    doc.text(p.left, 90, f"{span} · times in {data['timezone']}", 10, color=MUTED)
    p.y = 108
    return p, local, day, span


def finish(p, data, span, local):
    """The line below every page, and the file."""
    doc = p.doc
    pages = len(doc.pages)
    made = local(data["created"])
    for i in range(pages):
        y = doc.high - 28
        doc.text(
            p.left,
            y,
            pdf.fit(
                f"{data['name']} · {span} · made {made:%b} {made.day}, {made:%H:%M}",
                7.5,
                p.room - 70,
            ),
            7.5,
            color=MUTED,
            page=i,
        )
        doc.text(
            p.right,
            y,
            f"Page {i + 1} of {pages}",
            7.5,
            color=MUTED,
            align="right",
            page=i,
        )
    return doc.output()


def _overview(p, data):
    issues, risks, cves = data["issues"], data["findings"], data["cves"] or {}
    busy = sum(x["p95"] >= HOT for x in data["ports"])
    old = data["previous"] or {}
    score = risks.get("score")
    p.tiles(
        [
            (
                "Device polls answered",
                percent(data["answered"]),
                changed(data["answered"], data["answered_before"]),
                INK,
            ),
            (
                "Internet availability",
                percent(data["internet"], 3),
                changed(data["internet"], data["internet_before"])
                if data["internet"] is not None
                else "not measured at any site",
                INK,
            ),
            (
                "Health score",
                "—" if score is None else f"{score} of 100",
                "not available"
                if score is None
                else changed(score, old.get("score"), "")
                if old.get("score") is not None
                else "average of your sites",
                INK,
            ),
            (
                f"Ports over {HOT}% full",
                f"{busy:,}" if data["ports"] else "—",
                f"of {count(len(data['ports']), 'port')} with traffic figures"
                if data["ports"]
                else "no device reports port traffic",
                RED if busy else INK,
            ),
            (
                "Open issues",
                f"{issues['open']:,}",
                f"{issues['critical']} critical, {issues['opened']} new and {issues['closed']} closed this week",
                RED if issues["critical"] else INK,
            ),
            (
                "Vulnerabilities to patch now",
                f"{cves['urgent']:,}" if "urgent" in cves else "—",
                f"of {cves['total']:,} that match your releases"
                if "urgent" in cves
                else "could not be read"
                if cves
                else "releases not checked yet",
                RED if cves.get("urgent") else INK,
            ),
        ]
    )
    p.title("What needs attention", 40)
    found = attention(data)
    if not found:
        nothing = "Nothing stood out in what Stratum could measure this week."
        p.paragraph(nothing)
    for word, color, sentence in found:
        lines = pdf.wrap(sentence, 9.5, p.room - 58)
        p.need(14 * len(lines) + 4)
        for i, line in enumerate(lines):
            p.y += 14
            if not i:
                p.doc.text(p.left, p.y, word, 9, bold=True, color=color)
            p.doc.text(p.left + 58, p.y, line, 9.5)
        p.y += 2


def _uptime(p, data, local, day):
    p.heading("Uptime")
    if data["answered"] is None:
        p.paragraph("No device was polled this week.")
    else:
        p.title("Polls that got no answer, share of all polls per day")
        p.columns(
            [
                (
                    f"{WEEKDAYS[local(at).weekday()][:3]} {day(at)}",
                    None if n is None else round(100 - n, 2),
                )
                for at, n in zip(data["marks"], data["days"], strict=False)
            ]
        )
    if data["sites"]:
        p.title("By site")
        rows = sorted(
            data["sites"],
            key=lambda s: (
                min(
                    101 if s["answered"] is None else s["answered"],
                    101 if s["internet"] is None else s["internet"],
                ),
                s["name"],
            ),
        )
        p.table(
            [
                ("Site", 30, "left"),
                ("Devices", 10, "right"),
                ("Polls answered", 15, "right"),
                ("Week before", 13, "right"),
                ("Internet", 13, "right"),
                ("Internet down", 15, "right"),
            ],
            [
                [
                    s["name"],
                    f"{s['devices']:,}",
                    percent(s["answered"]),
                    (percent(s["before"]), MUTED),
                    percent(s["internet"], 3),
                    "—"
                    if s["down"] is None
                    else f"{lasted(s['down'])}, {s['outages']}x"
                    if s["down"]
                    else "0",
                ]
                for s in rows[:60]
            ],
            len(rows) - 60,
        )
    weak = _unanswered(data)
    if weak:
        p.title("Devices that missed polls")
        p.table(
            [
                ("Device", 34, "left"),
                ("Site", 26, "left"),
                ("Polls answered", 16, "right"),
                ("Missed", 12, "right"),
                ("Polls", 12, "right"),
            ],
            [
                [
                    d["name"],
                    d["site"],
                    percent(d["share"]),
                    f"{d['counts'][2]:,}",
                    f"{sum(d['counts']):,}",
                ]
                for d in weak[:12]
            ],
            len(weak) - 12,
        )
    if data["outages"]:
        p.title("Longest internet outages")
        p.table(
            [
                ("Site", 40, "left"),
                ("Started", 35, "left"),
                ("Lasted", 25, "right"),
            ],
            [
                [
                    o["site"],
                    f"{WEEKDAYS[local(o['started']).weekday()]}, {day(o['started'])}, {local(o['started']):%H:%M}",
                    lasted(o["seconds"]),
                ]
                for o in data["outages"][:8]
            ],
            len(data["outages"]) - 8,
        )


def _capacity(p, data):
    p.heading("Capacity")
    p.title("Fullest ports")
    ports = data["ports"]
    if not ports:
        p.paragraph(
            "No device reported how much its ports carry together with their speed."
        )
    else:
        p.table(
            [
                ("Port", 22, "left"),
                ("Device", 23, "left"),
                ("Goes to", 20, "left"),
                ("Speed", 11, "right"),
                ("Busiest hours", 24, "left"),
                ("Average", 11, "right"),
                ("Peak", 9, "right"),
            ],
            [
                [
                    x["port"],
                    x["device"],
                    (x["to"] or "—", MUTED),
                    speed(x["speed"]),
                    {"bar": x["p95"], "text": percent(x["p95"], 0)},
                    percent(x["average"], 1),
                    percent(x["peak"], 0),
                ]
                for x in ports[:12]
            ],
        )
        p.paragraph(
            "Busiest hours: the port was fuller than this in only 5% of the hours. "
            "Peak: the highest single reading.",
            8,
            MUTED,
        )
    loaded = []
    for d in data["devices"]:
        for key, name in (("cpu", "Processor"), ("memory", "Memory"), ("disk", "Disk")):
            f = d["figures"].get(key)
            if f and f["avg"] >= TIGHT:
                loaded.append((f["avg"], d, name, f))
    loaded.sort(key=lambda x: (-x[0], x[1]["name"]))
    p.title("Devices running hot")
    if not loaded:
        p.paragraph(
            f"No device averaged {TIGHT}% or more of its processor, memory or disk."
            if any(d["figures"] for d in data["devices"])
            else "No device reported its processor, memory or disk use."
        )
        return
    p.table(
        [
            ("Device", 32, "left"),
            ("Site", 26, "left"),
            ("What", 14, "left"),
            ("Average", 14, "right"),
            ("Highest", 14, "right"),
        ],
        [
            [d["name"], d["site"], name, percent(f["avg"], 1), percent(f["max"], 1)]
            for _, d, name, f in loaded[:12]
        ],
        len(loaded) - 12,
    )


def _risks(p, data, day):
    p.heading("Risks", "As they stood when this report was made.")
    risks = data["findings"]
    p.title("Recommendations")
    if risks.get("unavailable"):
        p.paragraph("The recommendations could not be read for this report.")
    else:
        shown = [g for g in risks["groups"] if g["severity"] != "low"]
        if not shown:
            p.paragraph("No recommendation of medium priority or higher.")
        for g in shown[:14]:
            _finding(p, g)
        rest = len(shown) - 14
        low = risks["counts"]["low"]
        note = [
            count(rest, "more kind of finding", "more kinds of findings")
            if rest > 0
            else "",
            count(low, "finding") + " of low priority" if low else "",
        ]
        if any(note):
            p.paragraph(
                "Also in Stratum: " + " and ".join(n for n in note if n) + ".", 8, MUTED
            )
    if data["issues"]["list"]:
        p.title("Open issues")
        p.table(
            [
                ("Severity", 11, "left"),
                ("Issue", 25, "left"),
                ("Where", 24, "left"),
                ("Device", 24, "left"),
                ("Since", 10, "right"),
            ],
            [
                [
                    SEVERITY[i["severity"]],
                    i["title"],
                    i["subject"] or "—",
                    i["device"],
                    day(i["opened"]),
                ]
                for i in data["issues"]["list"]
            ],
            data["issues"]["open"] - len(data["issues"]["list"]),
        )
    cves = data["cves"]
    p.title("Software vulnerabilities")
    if not cves:
        p.paragraph(
            "No running release has been checked against the public CVE lists yet."
        )
    elif cves.get("unavailable"):
        p.paragraph("The CVE matches could not be read for this report.")
    else:
        p.paragraph(
            f"{count(cves['total'], 'published vulnerability', 'published vulnerabilities')} match the releases of "
            f"{cves['scanned']} of {count(cves['devices'], 'device')} that could be checked: {cves['urgent']} to patch now, "
            f"{cves['exploited']} known to be exploited, {cves['overdue']} past the date to patch by. "
            "A match is by release, so a feature you do not use may not affect you."
        )
        if cves["releases"]:
            p.table(
                [
                    ("Release", 38, "left"),
                    ("Devices", 10, "right"),
                    ("Patch now", 12, "right"),
                    ("All", 8, "right"),
                    ("Patch by", 14, "right"),
                    ("Planned release", 18, "right"),
                ],
                [
                    [
                        r["name"],
                        str(r["devices"]),
                        (str(r["urgent"]), RED if r["urgent"] else INK),
                        str(r["total"]),
                        r["deadline"] or "—",
                        r["target"] or "—",
                    ]
                    for r in cves["releases"]
                ],
            )


def _finding(p, g):
    where = ", ".join(g["where"][:4])
    if len(g["where"]) > 4:
        where += f" and {len(g['where']) - 4} more"
    head = g["title"] + (f" ({g['count']})" if g["count"] > 1 else "")
    text = pdf.wrap(
        " ".join(x for x in (where + "." if where else "", g["action"]) if x),
        8.5,
        p.room - 58,
    )
    p.need(15 + 12 * len(text))
    p.y += 13
    word, color = SEVERITY[g["severity"]]
    p.doc.text(p.left, p.y, word, 8.5, bold=True, color=color)
    p.doc.text(p.left + 58, p.y, pdf.fit(head, 9, p.room - 58, True), 9, bold=True)
    for line in text:
        p.y += 11.5
        p.doc.text(p.left + 58, p.y, line, 8.5, color=MUTED)
    p.y += 3


def _method(p):
    p.heading("How this is measured")
    for text in (
        (
            "Polls answered is the share of Stratum's polls that a device replied to. A missed poll can also mean that "
            "the path to the device was down, or that its sign-in failed. Time in which Stratum itself was not running is not counted."
        ),
        (
            "Internet availability comes from pings that run every second at each site where that is turned on. "
            "Time that was not measured is not counted."
        ),
        (
            "Port use is worked out from the rate at each poll, for ports whose device reports both the rate and the speed. "
            "The fuller direction counts."
        ),
        "Each site's health score starts at 100 and loses points for every open recommendation there, more for the serious ones. The report shows the average of the sites.",
    ):
        p.paragraph(text, 8.5, MUTED)
