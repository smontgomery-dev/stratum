"""A small PDF writer for reports: text, lines, rectangles and nothing else.

It uses the two Helvetica faces every PDF reader has, so no font and no library comes
with it. Those faces only cover Western European letters (Windows-1252). Other letters
lose their accents where that is possible and become "?" where it is not.

Coordinates are in points from the top left corner of the page.
"""

import unicodedata
import zlib
from datetime import UTC, datetime

A4 = (595.28, 841.89)
LETTER = (612.0, 792.0)


def _widths(text):
    return tuple(map(int, text.split()))


# Advance widths per 1000 units of size for the bytes 32 to 255 of Windows-1252, from
# Adobe's font metrics for the standard PDF fonts.
REGULAR = _widths("""
278 278 355 556 556 889 667 191 333 333 389 584 278 333 278 278 556 556 556 556 556
556 556 556 556 556 278 278 584 584 584 556 1015 667 667 722 722 667 611 778 722 278
500 667 556 833 722 778 667 778 722 667 611 722 667 944 667 667 611 278 278 278 469
556 333 556 556 500 556 556 278 556 556 222 222 500 222 833 556 556 556 556 333 500
278 556 500 722 500 500 500 334 260 334 584 761 556 0 222 556 333 1000 556 556 333
1000 667 333 1000 0 611 0 0 222 222 333 333 350 556 1000 333 1000 500 333 944 0 500
667 278 333 556 556 556 556 260 556 333 737 370 556 584 333 737 333 400 584 333 333
333 556 537 278 333 333 365 556 834 834 834 611 667 667 667 667 667 667 1000 722 667
667 667 667 278 278 278 278 722 722 778 778 778 778 778 584 778 722 722 722 722 667
667 611 556 556 556 556 556 556 889 500 556 556 556 556 278 278 278 278 556 556 556
556 556 556 556 584 611 556 556 556 556 500 556 500
""")
BOLD = _widths("""
278 333 474 556 556 889 722 238 333 333 389 584 278 333 278 278 556 556 556 556 556
556 556 556 556 556 333 333 584 584 584 611 975 722 722 722 722 667 611 778 722 278
556 722 611 833 722 778 667 778 722 667 611 722 667 944 667 667 611 333 278 333 584
556 333 556 611 556 611 556 333 611 611 278 278 556 278 889 611 611 611 611 389 556
333 611 556 778 556 556 500 389 280 389 584 761 556 0 278 556 500 1000 556 556 333
1000 667 333 1000 0 611 0 0 278 278 500 500 350 556 1000 333 1000 556 333 944 0 500
667 278 333 556 556 556 556 280 556 333 737 370 556 584 333 737 333 400 584 333 333
333 611 556 278 333 333 365 556 834 834 834 611 722 722 722 722 722 722 1000 722 667
667 667 667 278 278 278 278 722 722 778 778 778 778 778 584 778 722 722 722 722 667
667 611 556 556 556 556 556 556 889 556 556 556 556 556 278 278 278 278 611 611 611
611 611 611 611 584 611 611 611 611 611 556 611 556
""")


def encode(text):
    """Text as Windows-1252 bytes, without control characters."""
    out = bytearray()
    for char in str(text):
        if unicodedata.category(char)[0] == "C":
            out += b" " if char in "\t\r\n" else b""
            continue
        try:
            out += char.encode("cp1252")
        except UnicodeEncodeError:
            plain = unicodedata.normalize("NFKD", char)
            out += (
                "".join(c for c in plain if not unicodedata.combining(c)).encode(
                    "cp1252", "replace"
                )
                or b"?"
            )
    return bytes(out)


def width(text, size, bold=False):
    table = BOLD if bold else REGULAR
    return sum(table[b - 32] for b in encode(text)) * size / 1000


def fit(text, size, room, bold=False):
    """The text, cut with an ellipsis where it does not fit."""
    text = str(text)
    if width(text, size, bold) <= room:
        return text
    while text and width(text + "…", size, bold) > room:
        text = text[:-1]
    return text.rstrip() + "…"


def wrap(text, size, room, bold=False):
    """Lines that fit. A word longer than a line is broken."""
    lines, line = [], ""
    for word in str(text).split():
        trial = f"{line} {word}" if line else word
        if width(trial, size, bold) <= room:
            line = trial
            continue
        if line:
            lines.append(line)
        while width(word, size, bold) > room and len(word) > 1:
            cut = len(word)
            while cut > 1 and width(word[:cut], size, bold) > room:
                cut -= 1
            lines.append(word[:cut])
            word = word[cut:]
        line = word
    return [*lines, line] if line else lines


def _number(value):
    return f"{value:.2f}".rstrip("0").rstrip(".")


def _color(value):
    value = value.lstrip("#")
    return " ".join(_number(int(value[i : i + 2], 16) / 255) for i in (0, 2, 4))


def _literal(text):
    raw = encode(text)
    for mark in (b"\\", b"(", b")"):
        raw = raw.replace(mark, b"\\" + mark)
    return b"(" + raw + b")"


class Document:
    def __init__(self, title, size=A4, author="Stratum", created=0):
        self.title, self.author, self.created = title, author, created
        self.wide, self.high = size  # of the page that is being drawn
        self.pages: list[list[bytes]] = []
        self.sizes: list[tuple[float, float]] = []
        self.add_page()

    def add_page(self, size=None):
        """A new page, as large as the one before unless a size is given."""
        self.wide, self.high = size or (self.wide, self.high)
        self.pages.append([])
        self.sizes.append((self.wide, self.high))

    def _put(self, *parts, page=None):
        self.pages[-1 if page is None else page].append(
            b" ".join(p if isinstance(p, bytes) else p.encode() for p in parts)
        )

    def text(
        self,
        x,
        y,
        text,
        size=9,
        *,
        bold=False,
        color="#1d2126",
        align="left",
        page=None,
    ):
        """One line. y is its baseline; x its left end, right end or middle."""
        if align != "left":
            wide = width(text, size, bold)
            x -= wide if align == "right" else wide / 2
        high = self.high if page is None else self.sizes[page][1]
        self._put(
            "BT",
            _color(color),
            "rg",
            f"/F{2 if bold else 1} {_number(size)} Tf",
            f"{_number(x)} {_number(high - y)} Td",
            _literal(text),
            "Tj ET",
            page=page,
        )

    def rect(self, x, y, wide, high, color):
        self._put(
            _color(color),
            "rg",
            " ".join(map(_number, (x, self.high - y - high, wide, high))),
            "re f",
        )

    def line(self, x1, y1, x2, y2, color="#d9dde2", weight=0.6):
        self._put(
            _color(color),
            "RG",
            _number(weight),
            "w",
            f"{_number(x1)} {_number(self.high - y1)} m",
            f"{_number(x2)} {_number(self.high - y2)} l S",
        )

    def output(self):
        made = datetime.fromtimestamp(self.created, UTC).strftime("D:%Y%m%d%H%M%SZ")
        first = 6  # 1 catalog, 2 page tree, 3 information, 4 and 5 fonts
        kids = " ".join(f"{first + 2 * i} 0 R" for i in range(len(self.pages)))
        objects = [
            b"<< /Type /Catalog /Pages 2 0 R /Lang (en) >>",
            f"<< /Type /Pages /Kids [{kids}] /Count {len(self.pages)} >>".encode(),
            b"<< /Title "
            + self._information(self.title)
            + b" /Author "
            + self._information(self.author)
            + f" /CreationDate ({made}) >>".encode(),
        ]
        for face in ("Helvetica", "Helvetica-Bold"):
            objects.append(
                f"<< /Type /Font /Subtype /Type1 /BaseFont /{face} "
                "/Encoding /WinAnsiEncoding >>".encode()
            )
        for i, page in enumerate(self.pages):
            wide, high = self.sizes[i]
            objects.append(
                f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {_number(wide)} "
                f"{_number(high)}] /Resources << /Font << /F1 4 0 R /F2 5 0 R >> >> "
                f"/Contents {first + 2 * i + 1} 0 R >>".encode()
            )
            body = zlib.compress(b"\n".join(page), 9)
            objects.append(
                f"<< /Length {len(body)} /Filter /FlateDecode >>\nstream\n".encode()
                + body
                + b"\nendstream"
            )
        out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        places = []
        for number, content in enumerate(objects, 1):
            places.append(len(out))
            out += f"{number} 0 obj\n".encode() + content + b"\nendobj\n"
        start = len(out)
        out += f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode()
        for place in places:
            out += f"{place:010d} 00000 n \n".encode()
        out += (
            f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R /Info 3 0 R >>\n"
            f"startxref\n{start}\n%%EOF\n"
        ).encode()
        return bytes(out)

    @staticmethod
    def _information(text):
        """Document information may hold any letter, as UTF-16."""
        return b"<" + ("\ufeff" + str(text)).encode("utf-16-be").hex().encode() + b">"
