"""Internet-facing safety for the API: client addresses behind a proxy, request
origin checks, response headers, sign-in limits and one-time codes (TOTP).

Settings (all optional):

STRATUM_PUBLIC_URL       https://stratum.example.net. Turns on Secure cookies,
                         HSTS, and is the only browser origin accepted besides
                         the request's own host.
STRATUM_TRUSTED_PROXIES  Comma-separated CIDRs or host names (for example
                         "cloudflared") whose X-Forwarded-For / CF-Connecting-IP
                         headers are believed. Nothing else may set them.
STRATUM_REQUIRE_MFA      all, admins or off. Default all with an https public
                         URL, otherwise off.
STRATUM_SESSION_IDLE     Seconds without a request before a session ends (1800).
STRATUM_ACCESS_TEAM      Cloudflare Access team name (acme, or acme.cloudflareaccess.com)
STRATUM_ACCESS_AUD       and the application's AUD tag. Then every console request that
                         arrives through the tunnel must carry a valid Access token
                         (for example after Duo SSO). /stratum/ (site connectors) and
                         /health are exempt. Built-in two-step sign-in then defaults off.
"""

import base64
import hashlib
import hmac
import ipaddress
import os
import re
import secrets
import socket
import struct
import threading
import time
from collections import deque
from urllib.parse import quote, urlsplit

from db import installation_key, now, run

SESSION_SECONDS = 8 * 3600
LOOPBACK = ("localhost", "127.0.0.1", "::1")
SETUP_SECONDS = 900
# Sign-in limits. Failures are kept in the database so they survive restarts.
WINDOW = 900
LIMITS = {"ip": 20, "account-ip": 5, "account": 50, "device": 10}
ATTEMPTS_PER_MINUTE = 10  # per client address, failed or not
GLOBAL_PER_MINUTE = 120  # bounds scrypt work across all clients
# scrypt here uses 64 MiB per hash. Never run many at once.
hashing = threading.BoundedSemaphore(4)
_recent: dict[str, deque[float]] = {}
_overall: deque[float] = deque()
_guard = threading.Lock()


# ---------------------------------------------------------------- settings


def public_url() -> str:
    return os.getenv("STRATUM_PUBLIC_URL", "").strip().rstrip("/")


def public_origin() -> str:
    url = public_url()
    if not url:
        return ""
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}".lower()


def public_https() -> bool:
    return public_origin().startswith("https://")


def secure_cookies() -> bool:
    """Secure unless explicitly running plain HTTP on loopback without a public URL."""
    return public_https() or os.getenv("LOCAL_HTTP") != "1"


def _host_name(connection) -> str:
    try:
        return urlsplit("//" + connection.headers.get("host", "")).hostname or ""
    except ValueError:
        return ""


def cookie_name(connection, name) -> str:
    """The name a sign-in cookie has in the browser.

    With ``__Host-`` a browser accepts the cookie only from this exact address over
    https. Without it, a page on a neighbouring name of the same domain (a firewall's
    own page, for example) could plant a sign-in of its choice here. Plain names stay
    for plain http and for this computer's own address, the way in when the public
    address does not work."""
    if secure_cookies() and _host_name(connection) not in LOOPBACK:
        return "__Host-" + name
    return name


def cookie(connection, name) -> str:
    return connection.cookies.get(cookie_name(connection, name), "")


def plain_http(request) -> bool:
    """Whether the browser reached Stratum unencrypted from another computer, so that
    passwords can be read on the way. The browser's own Origin counts first."""
    origin = request.headers.get("origin", "")
    if origin and origin != "null":
        scheme = urlsplit(origin).scheme
    elif forwarded_https(request):
        scheme = "https"
    else:
        scheme = request.url.scheme
    return scheme == "http" and _host_name(request) not in LOOPBACK


def mfa_policy() -> str:
    value = os.getenv("STRATUM_REQUIRE_MFA", "").strip().lower()
    if value in ("all", "admins", "off"):
        return value
    if value in ("1", "true", "yes", "on"):
        return "all"
    if value in ("0", "false", "no"):
        return "off"
    # Behind verified SSO (Cloudflare Access with Duo, for example) the identity
    # provider already asks for a second factor.
    if access_settings():
        return "off"
    return "all" if public_https() else "off"


def idle_seconds() -> int:
    try:
        return max(300, int(os.getenv("STRATUM_SESSION_IDLE", "1800")))
    except ValueError:
        return 1800


# ---------------------------------------------------------- client address

RESOLVE_SECONDS = 30
_resolved: dict[str, tuple[float, set]] = {}
_resolving: set[str] = set()


def _proxies():
    networks, names = [], []
    for item in os.getenv("STRATUM_TRUSTED_PROXIES", "").split(","):
        item = item.strip()
        if not item:
            continue
        try:
            networks.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            names.append(item)
    return networks, names


def _lookup(name):
    try:
        found = {
            ipaddress.ip_address(info[4][0]) for info in socket.getaddrinfo(name, None)
        }
    except (OSError, ValueError):
        found = set()
    _resolved[name] = (time.monotonic() + RESOLVE_SECONDS, found)
    return found


def _refresh_proxy(name):
    try:
        _lookup(name)
    finally:
        with _guard:
            _resolving.discard(name)


def _proxy_addresses(name):
    """Addresses of a proxy named in STRATUM_TRUSTED_PROXIES.

    Runs on the event loop for every request, and a name that no DNS server
    answers for takes seconds to fail (4 s through Docker's resolver). Only the
    first lookup waits (api.py does it at startup). Later ones run in the
    background while the last answer, also an empty one, stays in use.
    """
    cached = _resolved.get(name)
    if cached is None:
        return _lookup(name)
    if cached[0] <= time.monotonic():
        with _guard:
            start = name not in _resolving
            _resolving.add(name)
        if start:
            threading.Thread(target=_refresh_proxy, args=(name,), daemon=True).start()
    return cached[1]


def unresolved_proxies() -> list[str]:
    """Names in STRATUM_TRUSTED_PROXIES that resolve to no address here.

    Such a name trusts nobody, so every visitor through that proxy shares the
    proxy's address in sign-in limits and logs (docs/security.md)."""
    return [name for name in _proxies()[1] if not _proxy_addresses(name)]


def _parse(value):
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError:
        return None
    if address.version == 6 and address.ipv4_mapped:
        address = address.ipv4_mapped
    return address


def trusted(address) -> bool:
    if address is None:
        return False
    networks, names = _proxies()
    if any(address in net for net in networks):
        return True
    return any(address in _proxy_addresses(name) for name in names)


def _addresses(host):
    host = (host or "").strip("[]")
    try:
        return [ipaddress.ip_address(host)]
    except ValueError:
        pass
    try:
        return [
            ipaddress.ip_address(row[4][0].split("%")[0])
            for row in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        ]
    except (OSError, ValueError, UnicodeError):
        return []


def internal_target(host, *, loopback=False):
    """Why an outbound address set by an administrator is refused, or None.

    Server-side requests (webhooks, AI connections) must not reach this server's
    own loopback services, cloud metadata (169.254.169.254) or other link-local,
    multicast, unspecified or reserved addresses: that would let an administrator
    use Stratum to probe its own host (SSRF). Private LAN addresses stay allowed.
    A name that does not resolve is left for the connection attempt to refuse.
    """
    for ip in _addresses(host):
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        if ip.is_loopback and not loopback:
            return "loopback"
        if ip.is_link_local or ip.is_multicast or ip.is_unspecified:
            return "link-local, multicast or unspecified"
        if ip.is_reserved or ip in ipaddress.ip_network("100.64.0.0/10"):
            return "reserved"
    return None


# https://www.cloudflare.com/ips/
CLOUDFLARE = [
    ipaddress.ip_network(net)
    for net in [
        "173.245.48.0/20",
        "103.21.244.0/22",
        "103.22.200.0/22",
        "103.31.4.0/22",
        "141.101.64.0/18",
        "108.162.192.0/18",
        "190.93.240.0/20",
        "188.114.96.0/20",
        "197.234.240.0/22",
        "198.41.128.0/17",
        "162.158.0.0/15",
        "104.16.0.0/13",
        "104.24.0.0/14",
        "172.64.0.0/13",
        "131.0.72.0/22",
        "2400:cb00::/32",
        "2606:4700::/32",
        "2803:f800::/32",
        "2405:b500::/32",
        "2405:8100::/32",
        "2a06:98c0::/29",
        "2c0f:f248::/32",
    ]
]


def client_ip(scope_or_request) -> str:
    """The real client address. Proxy headers count only from a trusted proxy."""
    client = getattr(scope_or_request, "client", None)
    peer = _parse(client.host) if client and client.host else None
    if not trusted(peer):
        return str(peer) if peer else "unknown"
    headers = scope_or_request.headers
    cloudflare = _parse(headers.get("cf-connecting-ip", ""))
    # Walk X-Forwarded-For from the right, skipping our own proxies.
    hops = [h for h in headers.get("x-forwarded-for", "").split(",") if h.strip()]
    for hop in reversed(hops):
        address = _parse(hop)
        if address is None:
            break
        if trusted(address):
            continue
        # Cloudflare writes the visitor in both headers. When they differ, another
        # proxy stands between: it names Cloudflare, or a tunnel on the local network.
        # Any other public address is a visitor who made CF-Connecting-IP up, passed
        # on by a proxy that does not know the header.
        if cloudflare and (
            not address.is_global or any(address in net for net in CLOUDFLARE)
        ):
            return str(cloudflare)
        return str(address)
    return str(cloudflare or peer)


def forwarded_https(request) -> bool:
    client = getattr(request, "client", None)
    peer = _parse(client.host) if client and client.host else None
    return trusted(peer) and request.headers.get("x-forwarded-proto") == "https"


# ------------------------------------------------------ browser protections


def allowed_origin(origin: str, host: str) -> bool:
    origin = origin.strip().lower()
    if not origin or origin == "null":
        return False
    expected = public_origin()
    if expected and origin == expected:
        return True
    host = host.strip().lower()
    return bool(host) and origin in ("https://" + host, "http://" + host)


def cross_site(request) -> bool:
    """True for a state-changing request another site's page could have sent."""
    fetch_site = request.headers.get("sec-fetch-site", "")
    if fetch_site and fetch_site not in ("same-origin", "none"):
        return True
    origin = request.headers.get("origin")
    return origin is not None and not allowed_origin(
        origin, request.headers.get("host", "")
    )


CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; "
    "frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
)


PICTURE_CSP = (
    "default-src 'none'; style-src 'unsafe-inline'; sandbox; frame-ancestors 'none'"
)


def headers(request) -> dict:
    values = {
        "Cache-Control": "no-store",
        "Content-Security-Policy": CSP,
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "Cross-Origin-Opener-Policy": "same-origin",
        "Cross-Origin-Resource-Policy": "same-origin",
        "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=(), serial=(), hid=()",
    }
    if public_https() or forwarded_https(request) or request.url.scheme == "https":
        values["Strict-Transport-Security"] = "max-age=31536000"
    return values


# ----------------------------------------------------------- sign-in limits


def _network(ip) -> str:
    """What the limits count as one visitor. A single IPv6 customer has a whole /64,
    18 quintillion addresses, so those count together."""
    address = _parse(ip)
    if address is None or address.version == 4:
        return ip
    return str(ipaddress.ip_network((address, 64), strict=False))


DEVICE_DAYS = 180


def _name(username) -> str:
    return (username or "").strip().lower()[:100]


def _device_mark(username, issued, nonce) -> str:
    text = f"known device|{_name(username)}|{issued}|{nonce}"
    return hmac.new(installation_key(), text.encode(), hashlib.sha256).hexdigest()


def new_device(username) -> str:
    """A mark for a browser that has just signed in to this account. It opens nothing:
    it only gives that browser its own count of failed sign-ins, so strangers who
    guess at the account cannot lock its owner out."""
    issued, nonce = now(), secrets.token_hex(16)
    return f"{issued}.{nonce}.{_device_mark(username, issued, nonce)}"


def known_device(username, value) -> str:
    """The count this browser has for this account, or "" when it is not known."""
    issued, _, rest = (value or "").partition(".")
    nonce, _, mark = rest.partition(".")
    if not (issued.isascii() and issued.isdigit() and len(issued) < 12):
        return ""
    if not hmac.compare_digest(
        _device_mark(username, issued, nonce).encode(), mark.encode()
    ):
        return ""
    if int(issued) < now() - DEVICE_DAYS * 86400:
        return ""
    return "device:" + hashlib.sha256(nonce.encode()).hexdigest()


def _subjects(ip, username, device=""):
    if device:
        return {"device": device}
    name, ip = _name(username), _network(ip)
    return {
        "ip": "ip:" + ip,
        "account-ip": f"account-ip:{name}|{ip}",
        "account": "account:" + name,
    }


def throttle(ip, device="") -> bool:
    """Cheap in-memory pacing before any database or password work. True = refuse.
    A known device has its own pace, also while others use up everyone's."""
    t = time.monotonic()
    ip = device or _network(ip)
    with _guard:
        while _overall and _overall[0] < t - 60:
            _overall.popleft()
        recent = _recent.setdefault(ip, deque())
        while recent and recent[0] < t - 60:
            recent.popleft()
        if len(recent) >= ATTEMPTS_PER_MINUTE or (
            not device and len(_overall) >= GLOBAL_PER_MINUTE
        ):
            return True
        recent.append(t)
        if not device:
            _overall.append(t)
        if len(_recent) > 10000:
            for key in [k for k, v in _recent.items() if not v]:
                del _recent[key]
    return False


def reset_throttle():
    with _guard:
        _recent.clear()
        _overall.clear()


def blocked(c, ip, username, device="") -> bool:
    cut = now() - WINDOW
    run(c, "DELETE FROM auth_failures WHERE stamp<:cut", cut=cut)
    for kind, subject in _subjects(ip, username, device).items():
        count = run(
            c,
            "SELECT COUNT(*) FROM auth_failures WHERE subject=:s AND stamp>=:cut",
            s=subject,
            cut=cut,
        ).scalar_one()
        if count >= LIMITS[kind]:
            return True
    return False


def failed(c, ip, username, device=""):
    for subject in _subjects(ip, username, device).values():
        run(
            c,
            "INSERT INTO auth_failures(subject,stamp) VALUES(:s,:t)",
            s=subject,
            t=now(),
        )


def succeeded(c, ip, username, device=""):
    found = _subjects(ip, username, device)
    run(
        c,
        "DELETE FROM auth_failures WHERE subject=:s",
        s=found.get("device") or found["account-ip"],
    )


# --------------------------------------------------------------- passwords


# What guessing tools try first. Words of the product and of the trade are here because
# people put them into the password of a network console.
COMMON = [
    "password",
    "passwort",
    "passw0rd",
    "administrator",
    "admin",
    "welcome",
    "letmein",
    "changeme",
    "default",
    "secret",
    "master",
    "login",
    "stratum",
    "network",
    "netcore",
    "cisco",
    "switch",
    "router",
    "firewall",
    "summer",
    "winter",
    "spring",
    "autumn",
    "january",
    "february",
    "march",
    "april",
    "june",
    "july",
    "august",
    "september",
    "october",
    "november",
    "december",
    "monday",
    "friday",
    "company",
    "iloveyou",
    "dragon",
    "monkey",
    "football",
    "baseball",
    "sunshine",
    "princess",
]
RUNS = (
    "01234567890",
    "abcdefghijklmnopqrstuvwxyz",
    "qwertyuiopasdfghjklzxcvbnm",
    "1qaz2wsx3edc4rfv5tgb",
)
LOOKALIKE = str.maketrans("@4310$5!7", "aaeiossit")


def guessable(password: str, username: str = "") -> bool:
    """Whether little is left without common words, years, the username, keyboard runs
    and repeats: such a password is long, but among the first that are guessed."""
    text = password.lower()
    for run_ in RUNS:
        for line in (run_, run_[::-1]):
            for size in range(len(line), 3, -1):
                for start in range(len(line) - size + 1):
                    text = text.replace(line[start : start + size], " ")
    text = re.sub(r"(19|20)\d\d", " ", text)
    words = [*COMMON, *re.findall(r"[^\W_]{3,}", username.lower())]
    for word in sorted(words, key=len, reverse=True):
        plain = word.translate(LOOKALIKE)
        while (at := text.translate(LOOKALIKE).find(plain)) >= 0:
            text = text[:at] + " " + text[at + len(plain) :]
    text = re.sub(r"[\W_]", "", text)
    return len(re.sub(r"(.)\1+", r"\1", text)) < 6


def password_problem(password: str, username: str = "") -> str | None:
    if len(password) < 14:
        return "Use at least 14 characters."
    if len(password) > 512:
        return "Use at most 512 characters."
    if username and password.strip().lower() == username.strip().lower():
        return "The password must differ from the username."
    if len(set(password)) < 5:
        return "Use a less repetitive password."
    if guessable(password, username):
        return "This password is easy to guess. Use a few unrelated words."
    return None


# ------------------------------------------------------- one-time passcodes

STEP = 30
DIGITS = 6


def new_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def _code(secret: str, counter: int) -> str:
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    mac = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    value = struct.unpack(">I", mac[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(value % 10**DIGITS).zfill(DIGITS)


def totp(secret: str, at: float | None = None) -> str:
    return _code(secret, int((time.time() if at is None else at) // STEP))


def verify_totp(secret: str, code: str, last_step: int | None, at=None):
    """Return the matched time step, or None. Steps at or before last_step are replays."""
    code = "".join(ch for ch in str(code) if ch.isdigit())
    if len(code) != DIGITS:
        return None
    current = int((time.time() if at is None else at) // STEP)
    for step in (current - 1, current, current + 1):
        if last_step is not None and step <= last_step:
            continue
        if hmac.compare_digest(_code(secret, step), code):
            return step
    return None


def provisioning_uri(secret: str, account: str) -> str:
    issuer = "Stratum"
    host = urlsplit(public_url()).hostname if public_url() else ""
    label = quote(f"{issuer}:{account}" + (f"@{host}" if host else ""))
    return f"otpauth://totp/{label}?secret={secret}&issuer={issuer}&algorithm=SHA1&digits={DIGITS}&period={STEP}"


def qr_svg(uri: str) -> str | None:
    try:
        import segno
    except ImportError:  # the console still shows the key to type in
        return None
    import io

    out = io.BytesIO()
    segno.make(uri, error="m").save(
        out,
        kind="svg",
        scale=4,
        border=2,
        xmldecl=False,
        svgns=True,
        omitsize=True,
        dark="#111",
    )
    return out.getvalue().decode()


def recovery_codes(count=10):
    codes = ["-".join(secrets.token_hex(3) for _ in range(3)) for _ in range(count)]
    hashed = [hashlib.sha256(code.encode()).hexdigest() for code in codes]
    return codes, hashed


def use_recovery(stored: list, code: str):
    """Return the remaining list when code matches one unused recovery code."""
    candidate = code.strip().lower().replace(" ", "")
    if len(candidate) != 20:
        return None
    digest_value = hashlib.sha256(candidate.encode()).hexdigest()
    for item in stored:
        if hmac.compare_digest(item, digest_value):
            return [x for x in stored if x != item]
    return None


# ------------------------------------------------------ Cloudflare Access

ACCESS_EXEMPT = ("/stratum/", "/health")
_jwks: dict[str, tuple[float, dict]] = {}


def access_settings():
    """(issuer URL, audience) when Cloudflare Access verification is on, else None."""
    team = os.getenv("STRATUM_ACCESS_TEAM", "").strip().lower()
    audience = os.getenv("STRATUM_ACCESS_AUD", "").strip()
    if not team or not audience:
        return None
    team = team.removeprefix("https://").rstrip("/")
    if "." not in team:
        team += ".cloudflareaccess.com"
    return "https://" + team, audience


def access_required(request) -> bool:
    """Only requests that came through the tunnel. Local health checks and the
    updater talk to the API directly and are not Access users."""
    if not access_settings() or request.url.path.startswith(ACCESS_EXEMPT):
        return False
    # Read API callers (read_api.py) are applications with their own token.
    if request.url.path.startswith("/api/v1/") and request.headers.get(
        "authorization", ""
    ).lower().startswith("bearer "):
        return False
    client = getattr(request, "client", None)
    return trusted(_parse(client.host) if client and client.host else None)


def _fetch_keys(issuer):
    import json
    import urllib.request

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(issuer + "/cdn-cgi/access/certs", timeout=5) as response:
        return json.loads(response.read(1_000_000))


def _keys(issuer, refresh=False):
    cached = _jwks.get(issuer)
    if cached and cached[0] > time.monotonic() and not refresh:
        return cached[1]
    from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicNumbers

    def number(value):
        return int.from_bytes(base64.urlsafe_b64decode(value + "=" * (-len(value) % 4)))

    keys = {}
    for item in _fetch_keys(issuer).get("keys", []):
        if item.get("kty") == "RSA" and item.get("kid"):
            keys[item["kid"]] = RSAPublicNumbers(
                number(item["e"]), number(item["n"])
            ).public_key()
    _jwks[issuer] = (time.monotonic() + 600, keys)
    return keys


def access_identity(token: str):
    """The verified Access token's claims, or None. RS256 only."""
    import json

    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding

    settings = access_settings()
    if not settings or not token or token.count(".") != 2 or len(token) > 16384:
        return None
    issuer, audience = settings

    def part(value):
        return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))

    try:
        head, body, signature = token.split(".")
        header = json.loads(part(head))
        claims = json.loads(part(body))
        if header.get("alg") != "RS256":
            return None
        keys = _keys(issuer)
        key = keys.get(header.get("kid")) or _keys(issuer, refresh=True).get(
            header.get("kid")
        )
        if key is None:
            return None
        key.verify(
            part(signature),
            f"{head}.{body}".encode(),
            padding.PKCS1v15(),
            hashes.SHA256(),
        )
    except (ValueError, InvalidSignature, OSError, KeyError, TypeError):
        return None
    t = time.time()
    audiences = claims.get("aud")
    audiences = [audiences] if isinstance(audiences, str) else audiences or []
    if (
        audience not in audiences
        or claims.get("iss") != issuer
        or not isinstance(claims.get("exp"), int | float)
        or claims["exp"] < t - 60
        or (isinstance(claims.get("nbf"), int | float) and claims["nbf"] > t + 60)
    ):
        return None
    return claims
