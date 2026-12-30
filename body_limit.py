"""How much a request may send, counted before anything keeps it in memory.

FastAPI reads a whole request body before it looks at who is asking, so without a limit
anyone who can reach the sign-in page could fill this server's memory. The limits:

- sign-in addresses, which answer strangers: SIGN_IN, or SAML for a SAML response
- everything else without a valid session: STRANGER
- with a valid session: MEMBER

Software images are uploaded in chunks that go straight to a file and are counted there
(software_updates.py). They need a valid session like any other large request.
A firewall's own web page (firewall_web.py) has its own address and limit.
"""

import asyncio
import hashlib
import re

from starlette.requests import HTTPConnection, Request
from starlette.responses import JSONResponse

import db
import security

SIGN_IN = 64 * 1024
SAML = 600_000
STRANGER = 1024 * 1024
MEMBER = 16 * 1024 * 1024
TEXT = "The request is too large."
ACS = re.compile(r"/auth/saml/[^/]+/acs")
CHUNKS = re.compile(r"/software/uploads/[0-9a-f]{32}")


def limits(path: str) -> tuple[int, int | None]:
    """(for anyone, with a valid session). None: counted by the route itself."""
    if ACS.fullmatch(path):
        return SAML, SAML
    if path == "/login" or path.startswith("/auth/"):
        return SIGN_IN, SIGN_IN
    return STRANGER, None if CHUNKS.fullmatch(path) else MEMBER


def signed_in(scope) -> bool:
    key = security.cookie(HTTPConnection(scope), "session")
    if not key:
        return False
    with db.engine.connect() as c:
        return bool(
            db.run(
                c,
                """SELECT 1 FROM sessions JOIN users ON owner=name
                WHERE token=:k AND expires>:t AND disabled IS NULL""",
                k=hashlib.sha256(key.encode()).hexdigest(),
                t=db.now(),
            ).scalar()
        )


class TooLarge(Exception):
    """Stops the route that is reading the body."""


class BodyLimit:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        anyone, member = limits(scope["path"])
        allowed: int | None = anyone
        asked = member == anyone  # a session would change nothing
        total = 0
        refused = started = False

        async def fits(size) -> bool:
            nonlocal allowed, asked
            if allowed is not None and size > allowed and not asked:
                asked = True
                if await asyncio.to_thread(signed_in, scope):
                    allowed = member
            return allowed is None or size <= allowed

        async def counted():
            nonlocal total, refused
            message = await receive()
            if message["type"] == "http.request":
                total += len(message.get("body", b""))
                if not await fits(total):
                    refused = True
                    raise TooLarge
            return message

        async def answer(message):
            nonlocal started
            # What the app makes of a body cut short is not the answer.
            if started or not refused:
                started = True
                await send(message)

        if not await fits(declared(scope)):
            return await too_large(scope, receive, send)
        try:
            await self.app(scope, counted, answer)
        except Exception:
            if not refused:
                raise
        if refused and not started:
            await too_large(scope, receive, send)


def declared(scope) -> int:
    """The Content-Length, or 0. A wrong one is caught while counting."""
    for name, value in scope["headers"]:
        if name == b"content-length" and value.isdigit():
            return int(value[:18])
    return 0


async def too_large(scope, receive, send):
    """The rest of the body is not read, so the connection ends here."""
    headers = security.headers(Request(scope)) | {"Connection": "close"}
    answer = JSONResponse({"detail": TEXT}, status_code=413, headers=headers)
    await answer(scope, receive, send)
