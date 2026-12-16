"""Build the Stratum connector's small-size Windows icon resources."""

from PIL import Image, ImageDraw

SIZES = (16, 20, 24, 28, 32, 40, 48, 64, 96, 128, 256)
BADGES = {
    "brand": None,
    "connected": "#47e39c",
    "standby": "#67bdff",
    "waiting": "#ffcf50",
    "attention": "#ff6369",
    "stopped": "#aab5c2",
}


def symbol(size, badge=None):
    # A 32-unit grid gives the inner diamond and the two lower layers
    # clear separation even at 16 pixels. Keep the badge outside the glyph.
    scale = 32
    im = Image.new("RGBA", (32 * scale, 32 * scale))
    pen = ImageDraw.Draw(im)
    ink = "#191826"

    def polygon(points, fill):
        pen.polygon([(int(x * scale), int(y * scale)) for x, y in points], fill)

    polygon(
        [
            (16, 0),
            (17, 0.2),
            (29.5, 7.4),
            (30.5, 9),
            (30.5, 23),
            (29.5, 24.6),
            (17, 31.8),
            (16, 32),
            (15, 31.8),
            (2.5, 24.6),
            (1.5, 23),
            (1.5, 9),
            (2.5, 7.4),
            (15, 0.2),
        ],
        "#ff740c",
    )
    polygon([(16, 3.6), (27, 10), (27, 12), (16, 18.4), (5, 12), (5, 10)], ink)
    polygon([(16, 7.2), (22.6, 11), (16, 14.8), (9.4, 11)], "#ff740c")
    for y in (16, 21):
        polygon(
            [
                (5, y - 1),
                (7, y - 1.6),
                (16, y + 3.6),
                (25, y - 1.6),
                (27, y - 1),
                (27, y + 1),
                (16, y + 7.3),
                (5, y + 1),
            ],
            ink,
        )
    if badge:
        for r, color in ((6.4, ink), (4.65, badge)):
            pen.ellipse(
                [int(n * scale) for n in (25.6 - r, 25.6 - r, 25.6 + r, 25.6 + r)],
                color,
            )
    return im.resize((size, size), Image.Resampling.LANCZOS)


def build_icons(directory):
    directory.mkdir(exist_ok=True)
    for name, color in BADGES.items():
        images = [symbol(size, color) for size in SIZES]
        images[-1].save(
            directory / (name + ".ico"),
            sizes=[i.size for i in images],
            append_images=images[:-1],
        )
    symbol(48).save(directory / "brand.png")
