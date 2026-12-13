import hashlib
import json
import os
import secrets
import threading
from collections import deque
from contextlib import asynccontextmanager
from ipaddress import IPv4Address

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field, SecretStr
from sqlalchemy.exc import IntegrityError

from db import digest, engine, init, now, run, vault
from drivers import permitted


@asynccontextmanager
async def lifespan(app):
    init()
    yield


app = FastAPI(title="Stratum", lifespan=lifespan, docs_url=None, redoc_url=None)
attempts: deque[int] = deque()
lock = threading.Lock()


@app.middleware("http")
async def protect(request: Request, call_next):
    if request.method != "GET" and request.headers.get("x-stratum") != "1":
        return Response(status_code=403)
    response = await call_next(request)
    response.headers.update(
        {
            "Cache-Control": "no-store",
            "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; base-uri 'none'",
            "X-Content-Type-Options": "nosniff",
        }
    )
    return response


@app.get("/", include_in_schema=False)
def home():
    return FileResponse("index.html")


@app.get("/app.js", include_in_schema=False)
def script():
    return FileResponse("app.js", media_type="application/javascript")


@app.get("/style.css", include_in_schema=False)
def style():
    return FileResponse("style.css", media_type="text/css")


@app.get("/stratum.png", include_in_schema=False)
def logo():
    return FileResponse("stratum.png", media_type="image/png")


@app.get("/health")
def health():
    with engine.connect() as c:
        run(c, "SELECT version FROM migrations")
    return {"ready": True}


def token(s):
    return hashlib.sha256(s.encode()).hexdigest()


def who(request: Request):
    with engine.connect() as c:
        row = (
            run(
                c,
                "SELECT name,role FROM sessions JOIN users ON owner=name WHERE token=:k AND expires>:t",
                k=token(request.cookies.get("session", "")),
                t=now(),
            )
            .mappings()
            .first()
        )
    if not row:
        raise HTTPException(401, "Sign in required")
    return dict(row)


def admin(user=Depends(who)):
    if user["role"] != "admin":
        raise HTTPException(403, "Administrator required")
    return user["name"]


class Credentials(BaseModel):
    username: str = Field(min_length=1, max_length=100)
    password: SecretStr = Field(min_length=1, max_length=512)


class Device(Credentials):
    name: str = Field(pattern=r"^[\w.-]{1,64}$")
    address: IPv4Address
    site: str = Field(min_length=1, max_length=80)


def log(c, actor, action, subject=""):
    run(
        c,
        "INSERT INTO audit VALUES(:t,:a,:b,:s)",
        t=now(),
        a=actor,
        b=action,
        s=subject,
    )


@app.post("/login")
def login(data: Credentials, response: Response):
    with lock:
        while attempts and attempts[0] < now() - 60:
            attempts.popleft()
        if len(attempts) >= 20:
            raise HTTPException(429, "Try again in a minute")
        attempts.append(now())
    with engine.begin() as c:
        stored = (
            run(c, "SELECT digest FROM users WHERE name=:n", n=data.username).scalar()
            or "missing.invalid"
        )
        ok = secrets.compare_digest(
            stored, digest(data.password.get_secret_value(), stored.split(".")[0])
        )
        log(c, data.username, "login" if ok else "login failed")
        if ok:
            key = secrets.token_urlsafe(32)
            run(c, "DELETE FROM sessions WHERE expires<=:t", t=now())
            run(
                c,
                "INSERT INTO sessions VALUES(:k,:n,:e)",
                k=token(key),
                n=data.username,
                e=now() + 28800,
            )
            response.set_cookie(
                "session",
                key,
                httponly=True,
                samesite="strict",
                secure=os.getenv("LOCAL_HTTP") != "1",
                max_age=28800,
            )
    if not ok:
        raise HTTPException(401, "Invalid credentials")
    return True


@app.post("/logout")
def logout(request: Request, response: Response, user=Depends(who)):
    with engine.begin() as c:
        run(
            c,
            "DELETE FROM sessions WHERE token=:k",
            k=token(request.cookies["session"]),
        )
        log(c, user["name"], "logout")
    response.delete_cookie("session")
    return True


@app.get("/inventory")
def inventory(user=Depends(who)):
    with engine.connect() as c:
        rows = run(
            c,
            "SELECT id,name,address,site,latest,due,until_at FROM devices ORDER BY name",
        ).mappings()
        return dict(
            user=user,
            devices=[dict(r, latest=json.loads(r["latest"] or "{}")) for r in rows],
        )


@app.post("/devices", status_code=201)
def enroll(data: Device, actor=Depends(admin)):
    address = str(data.address)
    if not permitted(address):
        raise HTTPException(422, "Address outside MANAGEMENT_CIDRS")
    uid = secrets.token_hex(12)
    secret = (
        vault()
        .encrypt(json.dumps([data.username, data.password.get_secret_value()]).encode())
        .decode()
    )
    try:
        with engine.begin() as c:
            run(
                c,
                "INSERT INTO devices(id,name,address,site,secret) VALUES(:i,:n,:a,:s,:k)",
                i=uid,
                n=data.name,
                a=address,
                s=data.site,
                k=secret,
            )
            log(c, actor, "enroll", uid)
    except IntegrityError:
        raise HTTPException(409, "Name or address already registered") from None
    return {"id": uid}


@app.post("/devices/{uid}/refresh")
def refresh(uid: str, actor=Depends(admin)):
    with engine.begin() as c:
        if not run(
            c, "UPDATE devices SET due=0 WHERE id=:i AND until_at<=:t", i=uid, t=now()
        ).rowcount:
            raise HTTPException(409, "Device missing or already polling")
        log(c, actor, "request poll", uid)
    return True


@app.get("/devices/{uid}/history")
def history(uid: str, user=Depends(who)):
    with engine.connect() as c:
        return [
            json.loads(r[0])
            for r in run(
                c,
                "SELECT payload FROM samples WHERE device=:i ORDER BY stamp DESC LIMIT 100",
                i=uid,
            )
        ]


@app.get("/audit")
def audit(actor=Depends(admin)):
    with engine.connect() as c:
        return [
            dict(r)
            for r in run(
                c, "SELECT * FROM audit ORDER BY stamp DESC LIMIT 200"
            ).mappings()
        ]


@app.exception_handler(RequestValidationError)
async def invalid(request, exc):
    return JSONResponse(
        status_code=422,
        content={"detail": "Invalid field: " + str(exc.errors()[0]["loc"][-1])},
    )
