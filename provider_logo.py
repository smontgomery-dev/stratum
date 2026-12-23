"""The real logo of an internet provider, from the provider itself.

No open logo set carries internet providers, so nothing is bundled. The worker takes
the logo the provider uploaded to its PeeringDB record and, when there is none, the
one its own website offers: its home screen icon, the logo it states for search engines
or the one in its page header. A logo is stored once
per network number and shown to signed-in users from this server, so browsers never
contact a provider.

Addresses in PeeringDB are written by strangers. ``fetch`` therefore only follows
https to public addresses, connects to the address it checked, and keeps nothing that
is not a small picture. An SVG with anything active in it is refused, and api.py serves
all of them with a policy that runs nothing.
"""

from __future__ import annotations

import base64
import ipaddress
import json
import re
import socket
import time
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit
from urllib.request import getproxies

import httpx

FRESH = 30 * 86400
RETRY = 6 * 3600  # after nothing was found
TIMEOUT = 10  # for one connection or read
PATIENCE = 40  # for one provider, so that a slow website holds nothing up
MAX_IMAGE = 256 * 1024
MAX_PAGE = 2 * 1024 * 1024
SHARP = 32  # pixels; a smaller one is used only when there is nothing better
SMALLEST = 16
AGENT = {
    "User-Agent": "Mozilla/5.0 (compatible; network-console/1.0)",
    "Accept": "text/html,image/png,image/*;q=0.9,*/*;q=0.5",
}
# Networks whose PeeringDB website is missing or is not the brand customers know.
SITES = {
    701: "https://www.verizon.com/",
    6128: "https://www.optimum.com/",
    6167: "https://www.verizon.com/",
    14593: "https://www.starlink.com/",
    19108: "https://www.optimum.com/",
    22394: "https://www.verizon.com/",
}
# The large providers run dozens of regional networks, and many of those have no website
# in PeeringDB or no record at all. The registered name tells whose they are.
BRANDS = (
    (r"\bcomcast\b", "https://corporate.comcast.com/"),
    (r"\bcharter communications\b", "https://www.spectrum.com/"),
    (r"\bat&t\b", "https://www.att.com/"),
    (r"\bverizon\b", "https://www.verizon.com/"),
    (r"\bt-mobile\b", "https://www.t-mobile.com/"),
    (r"\bcox communications\b", "https://www.cox.com/"),
    (r"\b(centurylink|lumen|level 3 parent)\b", "https://www.lumen.com/"),
    (r"\bfrontier communications\b", "https://www.frontier.com/"),
    (r"\b(cablevision systems|suddenlink|optimum)\b", "https://www.optimum.com/"),
    (r"\bmediacom communications\b", "https://mediacomcc.com/"),
    (r"\bspace exploration technologies\b", "https://www.starlink.com/"),
)
# Script, handlers, embedded pages, entities, and anything loaded from elsewhere.
ACTIVE = re.compile(
    rb"<\s*(?:\w+:)?(?:script|foreignObject|iframe|object|embed|handler)|<!ENTITY|\son\w+\s*="
    rb"|javascript:|(?:href|src)\s*=\s*[\"']?\s*(?:https?:|//)|url\(\s*[\"']?\s*(?:https?:|//)|@import",
    re.IGNORECASE,
)


class Refused(ValueError):
    pass


def _public(host):
    """Public addresses of the host. Refused when any of them is not public."""
    try:
        found = [ipaddress.ip_address(host)]
    except ValueError:
        try:
            rows = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
        except (OSError, UnicodeError):
            return []
        found = [ipaddress.ip_address(r[4][0].split("%")[0]) for r in rows]
    for ip in found:
        mapped = getattr(ip, "ipv4_mapped", None) or ip
        if not mapped.is_global or mapped.is_multicast:
            raise Refused("not a public address")
    return sorted({str(ip) for ip in found}, key=lambda a: ":" in a)


def fetch(client, url, limit, hops=4):
    """(final address, body) of a public https page or picture."""
    for _ in range(hops):
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise Refused("not a web address")
        if parts.port not in (None, 80, 443) or parts.username or parts.password:
            raise Refused("unusual address")
        host = parts.hostname.encode("idna").decode()
        url = httpx.URL(url).copy_with(scheme="https", host=host, port=None)
        addresses = _public(host)
        target, extra, headers = url, {}, dict(AGENT)
        if not getproxies().get("https"):
            # Connect to the address that was checked: the name may change by then.
            if not addresses:
                raise Refused("name not found")
            target = url.copy_with(host=addresses[0])
            headers["Host"] = host
            extra = {"sni_hostname": host}
        with client.stream(
            "GET",
            target,
            headers=headers,
            extensions=extra,
            follow_redirects=False,
            timeout=TIMEOUT,
        ) as answer:
            if answer.is_redirect:
                url = urljoin(str(url), answer.headers.get("location", ""))
                continue
            answer.raise_for_status()
            body, until = bytearray(), time.monotonic() + TIMEOUT
            for part in answer.iter_bytes():
                body += part
                if len(body) > limit or time.monotonic() > until:
                    raise Refused("too large or too slow")
            return str(url), bytes(body)
    raise Refused("too many redirects")


def picture(body):
    """(media type, smaller side in pixels or None) of a picture, or None."""
    if body[:8] == b"\x89PNG\r\n\x1a\n" and len(body) > 24:
        size = min(int.from_bytes(body[16:20]), int.from_bytes(body[20:24]))
        return "image/png", size
    if body[:3] == b"\xff\xd8\xff":
        return "image/jpeg", None
    if body[:6] in (b"GIF87a", b"GIF89a") and len(body) > 10:
        size = min(
            int.from_bytes(body[6:8], "little"), int.from_bytes(body[8:10], "little")
        )
        return "image/gif", size
    if body[:4] == b"RIFF" and body[8:12] == b"WEBP":
        return "image/webp", None
    if body[:4] == b"\x00\x00\x01\x00" and len(body) > 22:
        count = min(int.from_bytes(body[4:6], "little"), 32)
        # Width is one byte, where 0 stands for 256.
        sizes = [
            body[6 + 16 * i] or 256 for i in range(count) if 6 + 16 * i < len(body)
        ]
        return ("image/x-icon", max(sizes)) if sizes else None
    if re.match(
        rb"\s*(<\?xml[^>]*>\s*)?(<!--.*?-->\s*)*(<!DOCTYPE svg[^>[]*>\s*)?<svg[\s>]",
        body,
        re.DOTALL,
    ):
        return None if ACTIVE.search(body) else ("image/svg+xml", None)
    return None


class _Page(HTMLParser):
    """The pictures a page offers for itself."""

    def __init__(self):
        super().__init__()
        self.icons, self.images, self.declared, self.base = [], [], [], None
        self._data = None

    def handle_starttag(self, tag, attrs):
        a = {k: v or "" for k, v in attrs}
        if tag == "base" and a.get("href") and self.base is None:
            self.base = a["href"]
        elif tag == "script" and a.get("type", "").lower() == "application/ld+json":
            self._data = []
        elif tag == "img" and a.get("src"):
            self.images.append((a["src"], a.get("alt", ""), a.get("class", "")))
        elif tag == "link" and a.get("href"):
            self._icon(a)

    def handle_data(self, data):
        if self._data is not None:
            self._data.append(data)

    def handle_endtag(self, tag):
        if tag == "script" and self._data is not None:
            try:
                self._declared(json.loads("".join(self._data), strict=False))
            except (ValueError, RecursionError):
                pass
            self._data = None

    def _icon(self, a):
        rel = a.get("rel", "").lower().split()
        touch = any(r.startswith("apple-touch-icon") for r in rel)
        if not touch and "icon" not in rel:
            return
        sizes = [
            int(n) for n in re.findall(r"(\d{1,4})x\d", a.get("sizes", "").lower())
        ]
        size = max(sizes, default=180 if touch else 16)
        if "svg" in a.get("type", "") or _file(a["href"]).endswith(".svg"):
            size = 512  # sharp at every size
        self.icons.append((size, a["href"]))

    def _declared(self, node):
        """The logo a company states for search engines (schema.org Organization)."""
        if isinstance(node, list):
            for one in node:
                self._declared(one)
        elif isinstance(node, dict):
            logo = node.get("logo")
            logo = logo.get("url") if isinstance(logo, dict) else logo
            if isinstance(logo, str):
                self.declared.append(logo)
            for value in node.values():
                if isinstance(value, (dict, list)):
                    self._declared(value)


def _file(url):
    return urlsplit(url).path.rsplit("/", 1)[-1].lower()


def _plain(text):
    return re.sub(r"[^a-z0-9]", "", text.lower())


def candidates(page, url):
    """Addresses that may hold the logo, the best first."""
    parser = _Page()
    parser.feed(page.decode("utf-8", "replace"))
    base = urljoin(url, parser.base or "")
    icons = sorted(parser.icons, key=lambda i: -i[0])
    # The logo in the page's header: named after the company, so that the logo of a
    # partner is not taken for it. One drawn for a dark header would not be visible.
    brand = _plain((urlsplit(url).hostname or "").rsplit(".", 2)[-2])
    header = [
        src
        for src, alt, css in parser.images
        if "logo" in _file(src) + css.lower() + alt.lower()
        and brand in (_plain(alt) + " " + _plain(_file(src)))
        and not re.search(r"white|invert|inverse|reverse|partner", _file(src) + css)
    ]
    ordered = (
        [h for size, h in icons if size >= 96][:3]
        + parser.declared[:2]
        + header[:2]
        + ["/apple-touch-icon.png"]
        + [h for size, h in icons if size < 96][:2]
        + ["/favicon.ico"]
    )
    return list(dict.fromkeys(urljoin(base, h) for h in ordered))


def _take(client, url):
    try:
        _, body = fetch(client, url, MAX_IMAGE)
    except (httpx.HTTPError, httpx.InvalidURL, ValueError):
        return None
    kind = picture(body)
    if not kind or (kind[1] is not None and kind[1] < SMALLEST):
        return None
    return {
        "type": kind[0],
        "data": base64.b64encode(body).decode(),
        "small": kind[1] is not None and kind[1] < SHARP,
    }


def _offers(client, website):
    # A deep page such as /peering may be gone while the front page is there.
    for start in dict.fromkeys((website, urljoin(website, "/"))):
        try:
            url, page = fetch(client, start, MAX_PAGE)
        except (httpx.HTTPError, httpx.InvalidURL, ValueError):
            continue
        yield from candidates(page, url)
    yield urljoin(website, "/apple-touch-icon.png")
    yield urljoin(website, "/favicon.ico")


def websites(asn, website, registered=""):
    """Websites that carry the provider's logo, the best first."""
    brand = next(
        (
            site
            for name, site in BRANDS
            if re.search(name, registered or "", re.IGNORECASE)
        ),
        None,
    )
    return [w for w in dict.fromkeys((SITES.get(asn) or website, brand)) if w]


def find(client, uploaded, sites):
    """{type, data, small} of the provider's logo, or None."""
    small, seen = None, set()
    until = time.monotonic() + PATIENCE
    for source in (uploaded, *(_offers(client, s) for s in sites)):
        for url in source:
            if url in seen:
                continue
            seen.add(url)
            if time.monotonic() > until:
                return small
            logo = _take(client, url)
            if logo and not logo["small"]:
                return logo
            small = small or logo
    return small
