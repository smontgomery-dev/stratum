"""The pages of a site's documentation (site_documentation.py), drawn with pdf.py."""

import itertools
from collections import Counter, defaultdict
from datetime import datetime

import pdf
from report_layout import ACCENT, FAINT, INK, MARGIN, MUTED, PALE, Pages, count
from reports import zone
from site_documentation import LEFT_OUT, ROLES

# Colors of the kinds of devices. The word is always next to it, in the key or a tile.
KIND = {
    "firewall": "#b3261e",
    "switch": "#2563a8",
    "controller": "#1f7a45",
    "host": "#6b4aa0",
    "ups": "#8a5a00",
}
ONE = {
    "firewall": "firewall",
    "switch": "switch",
    "controller": "wireless controller",
    "host": "virtual host",
    "ups": "UPS",
}
WIRE, OFF = "#7b8591", "#b8bfc7"


def plural(kind, n):
    return count(
        n,
        ONE[kind],
        "switches" if kind == "switch" else None if kind != "ups" else "UPS units",
    )


class Sheet(Pages):
    """Pages whose tables wrap: in a document nothing may be cut off."""

    def grid(self, columns, rows, size=8):
        """columns: [(title, share of the width)]. A cell is text or (text, color)."""
        whole = sum(part for _, part in columns)
        places, x = [], self.left
        for title, part in columns:
            wide = self.room * part / whole
            places.append((title, x, wide))
            x += wide
        step = size * 1.3

        def head():
            self.y += 12
            for title, x, _ in places:
                self.doc.text(x, self.y, title, 7.5, bold=True, color=MUTED)
            self.y += 5
            self.doc.line(self.left, self.y, self.right, self.y, MUTED, 0.7)

        self.need(46)
        head()
        for row in rows:
            cells = []
            for cell, (_, x, wide) in zip(row, places, strict=True):
                text, color = cell if isinstance(cell, tuple) else (cell, INK)
                lines = pdf.wrap(text or "—", size, wide - 8)
                cells.append((x, lines, color if text else MUTED))
            left = 0
            tall = max(len(lines) for _, lines, _ in cells)
            # A cell longer than a page goes on where the next one starts.
            while left < tall:
                if self.need(min(tall - left, 6) * step + 6):
                    head()
                fits = max(1, int((self.doc.high - 52 - self.y - 6) / step))
                take = min(tall - left, fits)
                for x, lines, color in cells:
                    for i, line in enumerate(lines[left : left + take]):
                        self.doc.text(
                            x, self.y + 3 + step * (i + 0.8), line, size, color=color
                        )
                self.y += take * step + 5
                left += take
            self.doc.line(self.left, self.y, self.right, self.y, FAINT, 0.4)
        self.y += 6

    def page(self, size):
        self.doc.add_page(size)
        self.right = self.doc.wide - MARGIN
        self.room = self.right - self.left
        self.y = MARGIN - 14


# ------------------------------------------------------------------ the diagram

TILE, HIGH = 128.0, 34.0  # of a device, before the drawing is fitted to the page
GAP, ROW, PAD = 44.0, 54.0, 9.0
SMALLEST = 0.5  # a drawing made smaller than this cannot be read on paper
GROUPED = 4  # so many devices that hang on the same ones share a frame


class Box:
    """A device, or a frame around devices that are cabled to the same neighbors."""

    def __init__(self, members, title=""):
        self.members, self.title = members, title
        self.x = self.y = 0.0
        self.arrange(1)

    def arrange(self, across):
        n = len(self.members)
        if not self.title:
            self.wide, self.high, self.across = TILE, HIGH, 1
            return
        self.across = min(across, n)
        down = -(-n // self.across)
        self.wide = 2 * PAD + self.across * TILE + (self.across - 1) * 8
        self.high = 2 * PAD + 12 + down * HIGH + (down - 1) * 8

    def spots(self):
        for i, member in enumerate(self.members):
            if not self.title:
                yield member, self.x, self.y
            else:
                yield (
                    member,
                    self.x + PAD + i % self.across * (TILE + 8),
                    self.y + PAD + 12 + i // self.across * (HIGH + 8),
                )


def levels(devices, near):
    """{device: how many cables it is from the top}. The top is the firewalls, and in a
    part of the network without one the device with the most neighbors."""
    kind = {d["id"]: d["group"] for d in devices}
    level: dict = {}

    def walk(start):
        for i in start:
            level[i] = 0
        waiting = list(start)
        for i in waiting:
            for other in sorted(near[i]):
                if other not in level:
                    level[other] = level[i] + 1
                    waiting.append(other)

    walk([i for i in kind if kind[i] == "firewall" and near[i]])
    for i in sorted(near, key=lambda i: (kind[i] != "switch", -len(near[i]), i)):
        if i not in level and near[i]:
            walk([i])
    return level


def _boxes(devices, near, level):
    """The boxes of each level, from the top down."""
    kind = {d["id"]: d["group"] for d in devices}
    alike = defaultdict(list)
    for d in devices:
        i = d["id"]
        if i in level:
            leaf = level[i] and all(level[o] < level[i] for o in near[i])
            alike[level[i], (kind[i], frozenset(near[i])) if leaf else i].append(i)
    rows = defaultdict(list)
    for (at, key), members in alike.items():
        if isinstance(key, tuple) and len(members) >= GROUPED:
            rows[at].append(Box(members, plural(key[0], len(members))))
        else:
            rows[at] += [Box([i]) for i in members]
    out = [rows[at] for at in sorted(rows)]
    loose = [d["id"] for d in devices if d["id"] not in level]
    return out, loose


def _order(rows, near):
    """Boxes stand under what they are cabled to, so that few cables cross."""
    place: dict = {}
    for row in rows:

        def middle(box):
            above = [place[o] for i in box.members for o in near[i] if o in place]
            return sum(above) / len(above) if above else 0.5

        row.sort(key=middle)
        for n, box in enumerate(row):
            for i in box.members:
                place[i] = (n + 0.5) / len(row)


def _stack(rows, widest):
    """Put the boxes below each other, no row wider than asked. Returns the size."""
    lines = []
    for row in rows:
        line: list = []
        for box in row:
            if line and sum(b.wide + GAP for b in line) + box.wide > widest:
                lines.append(line)
                line = []
            line.append(box)
        lines.append(line)
    whole = max(sum(b.wide for b in line) + GAP * (len(line) - 1) for line in lines)
    y = 0.0
    for line in lines:
        x = (whole - sum(b.wide for b in line) - GAP * (len(line) - 1)) / 2
        for box in line:
            box.x, box.y = x, y
            x += box.wide + GAP
        y += max(b.high for b in line) + ROW
    return whole, y - ROW


def arrange(data, wide, high):
    """(boxes, scale, width) of the drawing that fills this much paper best."""
    near: dict = {d["id"]: set() for d in data["devices"]}
    for x in data["cables"]:
        near[x["a"]].add(x["b"])
        near[x["b"]].add(x["a"])
    if data["places"]:
        # As an administrator arranged it on the network diagram page, whose tiles are
        # 206 by 58 units (diagram.js TOPO).
        boxes = []
        for d in data["devices"]:
            box = Box([d["id"]])
            x, y = data["places"][d["id"]]
            box.x, box.y = x * TILE / 206, y * HIGH / 58
            boxes.append(box)
        left, top = min(b.x for b in boxes), min(b.y for b in boxes)
        for box in boxes:
            box.x, box.y = box.x - left, box.y - top
        whole = max(b.x + b.wide for b in boxes)
        scale = min(1, wide / whole, high / max(b.y + b.high for b in boxes))
        if scale >= SMALLEST:
            return boxes, scale, whole
    rows, loose = _boxes(data["devices"], near, levels(data["devices"], near))
    _order(rows, near)
    if loose:
        rows.append([Box(loose, f"No known cable: {count(len(loose), 'device')}")])
    boxes = [box for row in rows for box in row]
    best = (0.0, 1, 0)
    for across in (2, 3, 4, 5, 6, 8, 10, 12):
        for box in boxes:
            box.arrange(across)
        for widest in (400, 600, 800, 1100, 1500, 2000):
            whole, tall = _stack(rows, widest)
            scale = min(1, wide / whole, high / tall)
            if scale > best[0] + 0.001:
                best = scale, across, widest
    scale, across, widest = best
    for box in boxes:
        box.arrange(across)
    whole, _ = _stack(rows, widest)
    return boxes, scale, whole


def _anchor(one, two):
    """Where a straight cable leaves box one on its way to box two."""
    ax, ay = one.x + one.wide / 2, one.y + one.high / 2
    bx = two.x + two.wide / 2
    if two.y >= one.y + one.high:
        return ax, one.y + one.high
    if one.y >= two.y + two.high:
        return ax, one.y
    return (one.x + one.wide if bx > ax else one.x), ay


def _between(one, two, boxes):
    """A box that stands between two boxes of the same row, if there is one."""
    left, right = sorted((one, two), key=lambda b: b.x)
    return any(
        b not in (one, two)
        and left.x < b.x < right.x
        and b.y < one.y + one.high
        and one.y < b.y + b.high
        for b in boxes
    )


def _label(cables):
    speeds = Counter(x["speed"] for x in cables if x["speed"])
    if not speeds:
        return f"{len(cables)} cables" if len(cables) > 1 else ""
    return " + ".join(f"{n} × {s}" if n > 1 else s for s, n in speeds.items())


def _diagram(p, data):
    p.heading("Network diagram")
    devices = {d["id"]: d for d in data["devices"]}
    if not devices:
        p.paragraph("No device of this site is in Stratum yet.")
        return
    top, doc = p.y + 6, p.doc
    wide, high = p.room, doc.high - 52 - 40 - top
    boxes, scale, whole = arrange(data, wide, high)
    tiny = scale < SMALLEST
    if tiny:
        # Too many devices for one sheet: a frame then stands for its devices.
        boxes, scale, whole = _counted(data, wide, high)
    left = p.left + (wide - whole * scale) / 2

    def at(x, y):
        return left + x * scale, top + y * scale

    home = {i: box for box in boxes for i in box.members}
    runs = defaultdict(list)
    for x in data["cables"]:
        a, b = home[x["a"]], home[x["b"]]
        if a is not b:
            runs[tuple(sorted((a, b), key=boxes.index))].append(x)
    labels = []
    for (one, two), cables in runs.items():
        color = OFF if all(x["down"] for x in cables) else WIRE
        weight = 1.6 if len(cables) > 1 and not (one.title or two.title) else 0.9
        a, b = _anchor(one, two), _anchor(two, one)
        level = one.y < two.y + two.high and two.y < one.y + one.high
        if level and _between(one, two, boxes):
            # Around the boxes in between, along the space below their row.
            low = max(one.y + one.high, two.y + two.high) + 12
            ax, bx = one.x + one.wide / 2 + 10, two.x + two.wide / 2 - 10
            points = [
                (ax, one.y + one.high),
                (ax, low),
                (bx, low),
                (bx, two.y + two.high),
            ]
        else:
            points = [a, b]
        for m, n in itertools.pairwise(points):
            doc.line(*at(*m), *at(*n), color, max(0.5, weight * scale))
        if not (one.title or two.title):
            m, n = points[len(points) // 2 - 1], points[len(points) // 2]
            labels.append((_label(cables), (m[0] + n[0]) / 2, (m[1] + n[1]) / 2))
    for box in boxes:
        if box.title:
            x, y = at(box.x, box.y)
            _frame(doc, x, y, box.wide * scale, box.high * scale, PALE, FAINT)
            doc.text(*at(box.x + PAD, box.y + 13), box.title, 8 * scale, color=MUTED)
            if tiny:
                # The members are in the order of their names.
                first, last = (devices[box.members[n]]["name"] for n in (0, -1))
                text = f"{first} to {last}" if len(box.members) > 1 else first
                size = 6.8 * scale
                doc.text(
                    *at(box.x + PAD, box.y + 25),
                    pdf.fit(text, size, (box.wide - 2 * PAD) * scale),
                    size,
                    color=MUTED,
                )
                continue
        for i, x, y in box.spots():
            x, y = at(x, y)
            _tile(doc, x, y, scale, devices[i])
    for text, x, y in labels:
        if text:
            size = max(4.5, 7 * scale)
            room = pdf.width(text, size) + 4
            x, y = at(x, y)
            doc.rect(x - room / 2, y - size * 0.62, room, size * 1.24, "#ffffff")
            doc.text(x, y + size * 0.35, text, size, color=MUTED, align="center")
    kinds = Counter(d["group"] for d in data["devices"])
    x, p.y = p.left, doc.high - 52 - 14
    for kind, _ in ROLES:
        if kinds[kind]:
            text = plural(kind, kinds[kind])
            doc.rect(x, p.y - 6.5, 7, 7, KIND[kind])
            doc.text(x + 11, p.y, text, 8, color=MUTED)
            x += pdf.width(text, 8) + 26
    p.y += 13
    notes = ["Every cable with its ports is listed under Cables."]
    if tiny:
        notes.insert(0, "Devices cabled to the same neighbors are drawn as one frame.")
    if any(x["down"] for x in data["cables"]):
        notes.append("Lighter lines were not up.")
    doc.text(p.left, p.y, " ".join(notes), 8, color=MUTED)


def _counted(data, wide, high):
    """The drawing with frames that only say how many devices they hold."""
    near: dict = {d["id"]: set() for d in data["devices"]}
    for x in data["cables"]:
        near[x["a"]].add(x["b"])
        near[x["b"]].add(x["a"])
    rows, loose = _boxes(data["devices"], near, levels(data["devices"], near))
    _order(rows, near)
    # What is still too many boxes for one level becomes one more frame.
    for n, row in enumerate(rows):
        single = [b.members[0] for b in row if not b.title]
        if len(single) > 12:
            rows[n] = [b for b in row if b.title] + [
                Box(single, count(len(single), "device"))
            ]
    if loose:
        rows.append([Box(loose, f"No known cable: {count(len(loose), 'device')}")])
    for row in rows:
        for box in row:
            if box.title:
                box.wide = max(TILE * 1.3, pdf.width(box.title, 8) + 2 * PAD)
                box.high = HIGH
    best = max(
        (1100, 800, 1500, 2000, 600),
        key=lambda w: min(
            1, *(a / b for a, b in zip((wide, high), _stack(rows, w), strict=True))
        ),
    )
    whole, tall = _stack(rows, best)
    return [b for row in rows for b in row], min(1, wide / whole, high / tall), whole


def _frame(doc, x, y, wide, high, fill, edge):
    doc.rect(x, y, wide, high, fill)
    for x1, y1, x2, y2 in (
        (x, y, x + wide, y),
        (x, y + high, x + wide, y + high),
        (x, y, x, y + high),
        (x + wide, y, x + wide, y + high),
    ):
        doc.line(x1, y1, x2, y2, edge, 0.6)


def _tile(doc, x, y, scale, d):
    wide, high = TILE * scale, HIGH * scale
    _frame(doc, x, y, wide, high, "#ffffff", WIRE)
    doc.rect(x, y, 4 * scale, high, KIND[d["group"]])
    room = wide - 14 * scale
    below = " · ".join(
        t
        for t in (
            d["address"],
            count(d["points"], "AP") if d["points"] else d["model"],
        )
        if t
    )
    size = 8.5 * scale
    doc.text(
        x + 9 * scale,
        y + 14 * scale,
        pdf.fit(d["name"], size, room, True),
        size,
        bold=True,
    )
    size = 6.8 * scale
    doc.text(
        x + 9 * scale, y + 25 * scale, pdf.fit(below, size, room), size, color=MUTED
    )


# ------------------------------------------------------------------ the document


def draw(data):
    tz = zone(data["timezone"])

    def when(at):
        moment = datetime.fromtimestamp(at, tz)
        return f"{moment:%b} {moment.day}, {moment.year}, {moment:%H:%M}"

    # Paper as the time zone suggests, like the weekly report.
    size = pdf.LETTER if data["timezone"].startswith(("America/", "US/")) else pdf.A4
    p = Sheet(f"Site documentation · {data['site']}", size, data["created"])
    doc = p.doc
    doc.rect(0, 0, doc.wide, 6, ACCENT)
    doc.text(p.left, 40, "STRATUM", 9, bold=True, color=ACCENT)
    doc.text(p.right, 40, "Site documentation", 9, color=MUTED, align="right")
    doc.text(p.left, 72, pdf.fit(data["site"], 22, p.room, True), 22, bold=True)
    p.y = 80
    about = [data["organization"], data["location"]]
    p.paragraph(" · ".join(x for x in about if x), 10, MUTED)
    p.paragraph(
        f"As Stratum knew it on {when(data['created'])} ({data['timezone']})", 10, MUTED
    )
    p.y += 8

    p.tiles(
        [
            (title, f"{n:,}", note, INK)
            for title, n, note in (
                ("Devices", len(data["devices"]), ""),
                ("Access points", len(data["points"]), ""),
                ("Cables", len(data["cables"]), "between these devices"),
                ("VLANs", len(data["vlans"]), ""),
                ("IP ranges", len(data["ranges"] or []), ""),
                (
                    "Ports",
                    sum(r["count"] for d in data["ports"] for r in d["rows"]),
                    f"on {count(len(data['ports']), 'device')}",
                ),
            )
        ]
    )
    _about(p, data, when)
    p.page((size[1], size[0]))
    _diagram(p, data)
    p.page(size)
    _devices(p, data, when)
    _cables(p, data)
    _vlans(p, data)
    _ranges(p, data)
    _ports(p, data)

    pages = len(doc.pages)
    for i, (wide, high) in enumerate(doc.sizes):
        doc.text(
            MARGIN,
            high - 28,
            pdf.fit(
                f"{data['organization']} · {data['site']} · {when(data['created'])}",
                7.5,
                wide - 2 * MARGIN - 70,
            ),
            7.5,
            color=MUTED,
            page=i,
        )
        doc.text(
            wide - MARGIN,
            high - 28,
            f"Page {i + 1} of {pages}",
            7.5,
            color=MUTED,
            align="right",
            page=i,
        )
    return doc.output()


def _about(p, data, when):
    p.title("About this document")
    p.paragraph(
        "It holds the network diagram, the devices, the cables between them, the VLANs, "
        "the IP ranges and the ports. It describes the network in detail, so share it "
        "only with people who need it."
    )
    p.paragraph(
        "Passwords, SNMP secrets and keys are not in it. Notes and the names of clients "
        "are left out too."
    )
    if data["left_out"]:
        p.paragraph(
            f"{count(data['left_out'], 'text')} that looked like a password or key "
            f"{'was' if data['left_out'] == 1 else 'were'} replaced by {LEFT_OUT}."
        )
    p.paragraph(
        "It comes from what the devices last reported. Cables come from LLDP and CDP and "
        "from corrections in the network diagram, so a cable to a device that does not "
        "announce itself can be missing."
    )
    if data["backup"]:
        p.paragraph(
            "VLAN names and the VLANs of trunks can come from configuration backups, the "
            f"oldest from {when(data['backup'])}."
        )


def _devices(p, data, when):
    p.heading("Devices")
    if not data["devices"]:
        p.paragraph("No device of this site is in Stratum yet.")
    for kind, title in ROLES:
        rows = [d for d in data["devices"] if d["group"] == kind]
        if not rows:
            continue
        p.title(title)
        p.grid(
            [
                ("Name", 25),
                ("Model", 21),
                ("Address", 16),
                ("Software", 19),
                ("Serial number", 19),
            ],
            [
                [
                    d["name"] + (f" (managed by {d['parent']})" if d["parent"] else ""),
                    d["model"],
                    d["address"],
                    d["software"],
                    d["serial"],
                ]
                for d in rows
            ],
        )
    if data["points"]:
        p.title("Access points")
        p.grid(
            [
                ("Name", 24),
                ("Model", 18),
                ("Address", 15),
                ("Connected to", 25),
                ("Controller", 18),
            ],
            [
                [a["name"], a["model"], a["address"], a["at"], a["controller"]]
                for a in data["points"]
            ],
        )
    quiet = [d for d in data["devices"] if d["offline"]]
    if quiet:
        p.title("Devices that did not answer")
        p.paragraph(
            "What this document says about them is from their last answer.", 8, MUTED
        )
        p.grid(
            [("Name", 50), ("Last answer", 50)],
            [[d["name"], when(d["stamp"]) if d["stamp"] else "Never"] for d in quiet],
        )


def _cables(p, data):
    p.heading("Cables", "Between the devices of this site.")
    if not data["cables"]:
        p.paragraph("No cable is known. LLDP or CDP may be off on the devices.")
        return
    p.grid(
        [("Device", 26), ("Port", 18), ("Device", 26), ("Port", 18), ("Speed", 12)],
        [
            [
                x["names"][0],
                x["ports"][0],
                x["names"][1],
                x["ports"][1],
                ("Not up", MUTED) if x["down"] else x["speed"],
            ]
            for x in data["cables"]
        ],
    )


def _vlans(p, data):
    p.heading("VLANs")
    if not data["vlans"]:
        p.paragraph("No device reported a VLAN.")
        return
    p.grid(
        [
            ("VLAN", 8),
            ("Name", 24),
            ("Subnet", 19),
            ("Gateway", 16),
            ("Access ports", 11),
            ("On", 26),
        ],
        [
            [
                str(v["id"]),
                v["name"] + (f" (also {', '.join(v['also'])})" if v["also"] else ""),
                " ".join(v["subnets"]),
                " ".join(v["gateways"]),
                f"{v['ports']:,}" if v["ports"] else "",
                ", ".join(v["devices"])
                if len(v["devices"]) <= 6
                else count(len(v["devices"]), "device"),
            ]
            for v in data["vlans"]
        ],
    )


def _ranges(p, data):
    p.heading("IP ranges")
    if data["ranges"] is None:
        p.paragraph("The IP ranges could not be read for this document.")
        return
    if not data["ranges"]:
        p.paragraph("No IP range is known. Stratum reads IPv4 ranges only.")
        return
    p.grid(
        [
            ("Range", 18),
            ("Name", 22),
            ("VLAN", 8),
            ("Gateway", 15),
            ("Addresses", 11),
            ("Given out by DHCP", 30),
        ],
        [
            [
                r["prefix"],
                r["name"],
                str(r["vlan"] or ""),
                r["gateway"],
                f"{r['size']:,}",
                "; ".join(f"{x['range']} on {x['server']}" for x in r["dhcp"]),
            ]
            for r in data["ranges"]
        ],
    )


def _ports(p, data):
    p.heading(
        "Ports",
        "Ports next to each other with nothing on them and the same settings share a line.",
    )
    if not data["ports"]:
        p.paragraph("No device reported its ports.")
    for d in data["ports"]:
        p.title(d["name"], 90)
        p.grid(
            [
                ("Port", 22),
                ("Description", 26),
                ("VLAN", 20),
                ("Speed", 9),
                ("Connected to", 25),
            ],
            [
                [
                    r["port"] if r["count"] == 1 else f"{r['port']} to {r['last']}",
                    r["description"],
                    r["vlan"],
                    r["speed"]
                    if r["up"]
                    else (
                        "Not up" if r["count"] == 1 else f"{r['count']} not up",
                        MUTED,
                    ),
                    r["to"],
                ]
                for r in d["rows"]
            ],
            7.5,
        )
