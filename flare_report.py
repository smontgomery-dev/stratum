"""The monthly report about Stratum Flare for one organization: how many attackers its
firewalls blocked, and which of them the firewalls of other clients had caught first.

reports.py makes, keeps and emails it like the weekly report. On a schedule it covers the
calendar month before, made by hand the last ``DAYS`` full days.

Other clients stay unnamed: the report says that an address was known from elsewhere and
since when, never from whom or from how many. The figures come from ``flare_hits``, whose
days are UTC, and count every blocked connection of a listed address, whichever rule of the
firewall blocked it. A site in its trial blocks nothing through Flare and is marked.
"""

import json
from datetime import date, datetime, timedelta

import db
import flare
import plugins
from db import now, run

DAYS = 30
SHOWN = 25
TITLE = "Monthly Stratum Flare report"


def month(at, tz):
    """The local midnights at which the calendar month before ``at`` began and ended."""
    import reports

    end = datetime.fromtimestamp(at, tz).date().replace(day=1)
    start = (end - timedelta(days=1)).replace(day=1)
    return reports.midnight(start, tz), reports.midnight(end, tz)


def last_days(at, tz):
    import reports

    today = datetime.fromtimestamp(at, tz).date()
    return reports.midnight(today - timedelta(days=DAYS), tz), reports.midnight(today, tz)  # fmt: skip


def next_due(hour, tz, after):
    """The first time after ``after`` that it is this hour on the first of a month."""
    day = datetime.fromtimestamp(after, tz).date().replace(day=1)
    while True:
        at = int(datetime(day.year, day.month, day.day, hour, tzinfo=tz).timestamp())
        if at > after:
            return at
        day = (day + timedelta(days=32)).replace(day=1)


def _utc(at, tz):
    """The start of the UTC day with the same date as this local one."""
    day = datetime.fromtimestamp(at, tz).date()
    return (day - date(1970, 1, 1)).days * flare.DAY


def gather(tenant, start, end, timezone):
    """Everything the pages show."""
    import flare_guard
    import flare_known
    import reports

    tz = reports.zone(timezone)
    with db.engine.connect() as c:
        hits: dict[str, dict] = {}
        by_site: dict[str, dict] = {}
        for r in run(
            c,
            "SELECT * FROM flare_hits WHERE tenant=:t AND day>=:a AND day<:b",
            t=tenant,
            a=_utc(start, tz),
            b=_utc(end, tz),
        ):
            x = hits.setdefault(r.address, {"in": 0, "out": 0, "passed": 0, "first": r.day, "last": 0, "sites": set()})  # fmt: skip
            s = by_site.setdefault(r.site, {"in": 0, "out": 0, "passed": 0, "addresses": set()})  # fmt: skip
            for y in (x, s):
                y[r.way] += r.blocked
                y["passed"] += r.passed
            x["first"], x["last"] = min(x["first"], r.day), max(x["last"], r.last_hit)
            x["sites"].add(r.site)
            if r.blocked:
                s["addresses"].add(r.address)
        blocked = {a: x for a, x in hits.items() if x["in"] or x["out"]}
        mine: dict[str, int] = {}
        others: dict[str, int] = {}
        why: dict[str, set] = {}
        worse = set()
        new = set()
        for r in run(
            c, "SELECT address,tenant,kind,reasons,first_seen FROM flare_known"
        ):
            to = mine if r.tenant == tenant else others
            to[r.address] = min(to.get(r.address, r.first_seen), r.first_seen)
            if r.kind == "attack":
                worse.add(r.address)
            if r.address in blocked:
                why.setdefault(r.address, set()).update(r.reasons.split("\n"))
            if r.tenant == tenant and r.kind != "seen" and start <= r.first_seen < end:
                new.add(r.address)
        grades = {r.address: r.grade for r in run(c, "SELECT address,grade FROM flare_grades")}  # fmt: skip
        settings = {s: v for (_, s), v in flare_known.settings(c, tenant).items()}
        missing = flare_guard.missing(c, tenant)
        name = reports._organization(c, tenant)
        previous = run(
            c,
            """SELECT summary FROM reports WHERE tenant=:t AND ended=:e AND kind='flare'
            AND summary IS NOT NULL ORDER BY created DESC LIMIT 1""",
            t=tenant,
            e=start,
        ).scalar()

    def foreign(a):
        """Known from another client before this one's firewalls noticed it."""
        return a in others and others[a] < mine.get(a, float("inf"))

    first = {a for a in blocked if foreign(a)}
    rows = sorted(blocked.items(), key=lambda kv: (-kv[1]["in"] - kv[1]["out"], kv[0]))
    return {
        "name": name,
        "timezone": timezone,
        "started": start,
        "ended": end,
        "created": now(),
        "previous": json.loads(previous) if previous else None,
        "blocked": len(blocked),
        "attackers": len(worse & blocked.keys()),
        "elsewhere": len(first),
        "in": sum(x["in"] for x in blocked.values()),
        "out": sum(x["out"] for x in blocked.values()),
        "passed": sum(x["passed"] for x in hits.values()),
        "reported": len(new),
        "missing": [{"site": m["site"], "title": m["title"]} for m in missing],
        "rows": [
            {
                "address": a,
                "why": sorted(why.get(a, set()) - {flare_known.ALSO}) or ["Listed before"],
                "level": flare_known.level(grades[a]) if a in grades else None,
                "hits": x["in"] + x["out"],
                "sites": sorted(x["sites"]),
                "elsewhere": others[a] if a in first else None,
            }
            for a, x in rows
        ],
        "sites": [
            {
                "site": s,
                "on": s in settings,
                "trial": s in settings and settings[s][2] > now(),
                "addresses": len(x["addresses"]),
                **{k: x[k] for k in ("in", "out", "passed")},
            }
            for s, x in sorted(
                (
                    {s: {"in": 0, "out": 0, "passed": 0, "addresses": set()} for s in settings}
                    | by_site
                ).items()
            )
        ],
    }  # fmt: skip


def summarize(data):
    return {k: data[k] for k in ("blocked", "attackers", "elsewhere", "in", "out", "passed", "reported")}  # fmt: skip


def _change(n, old):
    if old is None:
        return "no earlier month to compare"
    return "same as the month before" if n == old else f"{abs(n - old):,} {'more' if n > old else 'fewer'} than the month before"  # fmt: skip


def draw(data):
    import report_layout as layout
    from report_layout import INK, MUTED, RED, count

    p, local, day, span = layout.begin(TITLE, data, data["started"], data["ended"] - 1)
    old = data["previous"] or {}
    p.tiles(
        [
            ("Attackers blocked", f"{data['blocked']:,}", _change(data["blocked"], old.get("blocked")), INK),
            ("Caught first at other clients", f"{data['elsewhere']:,}", "before your firewalls saw them", INK),
            ("Connections blocked", f"{data['in'] + data['out']:,}", f"{data['in']:,} from outside, {data['out']:,} from inside", INK),
            ("Tried from inside", f"{data['out']:,}", "your devices to listed addresses" if data["out"] else "no device reached for one", RED if data["out"] else INK),
            ("Got through", f"{data['passed']:,}", "where the firewall does not use the list" if data["passed"] else "nothing", RED if data["passed"] else INK),
            ("Found by your firewalls", f"{data['reported']:,}", "new, and shared with the others", INK),
        ]
    )  # fmt: skip
    p.title("In short", 40)
    if data["blocked"]:
        share = round(100 * data["elsewhere"] / data["blocked"])
        p.paragraph(
            f"Your firewalls blocked {count(data['blocked'], 'internet address', 'internet addresses')} "
            "that scan or attack networks. "
            + (
                f"{data['elsewhere']:,} of them ({share}%) were caught by the firewall of "
                "another client before yours saw them."
                if data["elsewhere"]
                else "Your own firewalls noticed all of them first."
            ),
            9.5,
        )
    else:
        p.paragraph("No connection of a listed address was blocked in this time.", 9.5)
    if data["out"]:
        p.paragraph("Devices inside tried to reach listed addresses. Such a device may be infected: see Incidents in Stratum.", 9.5)  # fmt: skip
    for m in data["missing"]:
        p.paragraph(f"Needs attention at {m['site']}: {m['title']}.", 9.5, RED)

    p.heading("By site")
    if not data["sites"]:
        p.paragraph("Stratum Flare is not on at any site.")
    else:
        p.table(
            [("Site", 32, "left"), ("Attackers", 13, "right"), ("Blocked inbound", 17, "right"),
             ("Blocked outbound", 18, "right"), ("Got through", 14, "right")],
            [
                [
                    s["site"] + (" (trial, blocks nothing yet)" if s["trial"] else "" if s["on"] else " (Flare is off now)"),
                    f"{s['addresses']:,}", f"{s['in']:,}", f"{s['out']:,}",
                    (f"{s['passed']:,}", RED if s["passed"] and not s["trial"] else INK),
                ]
                for s in data["sites"][:60]
            ],
            len(data["sites"]) - 60,
        )  # fmt: skip

    def table(rows, last):
        p.table(
            [("Address", 20, "left"), ("Threat", 10, "left"), ("Why", 34, "left"),
             ("Blocked", 11, "right"), (last, 25, "right")],
            [
                [
                    r["address"], (r["level"] or "—").capitalize(), ", ".join(r["why"]),
                    f"{r['hits']:,}",
                    f"{day(r['elsewhere'])}" if last.startswith("Known") else ", ".join(r["sites"][:2]) + (f" +{len(r['sites']) - 2}" if len(r["sites"]) > 2 else ""),
                ]
                for r in rows[:SHOWN]
            ],
            len(rows) - SHOWN,
        )  # fmt: skip

    if first := [r for r in data["rows"] if r["elsewhere"]]:
        p.heading(
            "Caught first at other clients",
            "Another client's firewall saw these before yours did. Whose it was stays private, as yours does for them.",
        )
        table(first, "Known elsewhere since")
    if own := [r for r in data["rows"] if not r["elsewhere"]]:
        p.heading("Noticed first by your own firewalls")
        table(own, "Your sites")
    p.heading("How this is measured")
    for text in (
        "The figures come from the logs of your firewalls. A firewall that does not log what it denies shows none. Days are UTC.",
        "Blocked counts every blocked connection from or to an address while it was on the list, by the rules for Stratum Flare or by another rule of the firewall.",
        "The threat level is of the day the report was made: high, medium or low, by how many sites saw the address, whether it attacked, and whether other threat lists name it.",
    ):
        p.paragraph(text, 8.5, MUTED)
    return layout.finish(p, data, span, local)


def message(name, span, summary):
    """Subject and text of the email."""
    lines = [
        f"The Stratum Flare report for {name}, {span}, is attached as a PDF.",
        "",
        f"Attackers blocked: {summary['blocked']:,}",
        f"Caught first at other clients: {summary['elsewhere']:,}",
        f"Connections blocked: {summary['in'] + summary['out']:,}",
        "",
        (
            "Sent by Stratum. An administrator of the organization can change who gets this "
            "report under Overview › Reports."
        ),
    ]
    return f"Stratum Flare report · {name} · {span}"[:200], "\n".join(lines)


def available(c, tenant):
    return plugins.on(c, tenant, flare.PLUGIN)
