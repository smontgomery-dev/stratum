import hashlib
import json
import os
import secrets
import threading
from collections import deque
from contextlib import asynccontextmanager
from ipaddress import IPv4Address
from pathlib import Path
from typing import Annotated, Literal

from fastapi import Depends, FastAPI, HTTPException, Request, Response, WebSocket
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field, SecretStr
from sqlalchemy.exc import IntegrityError

import alerts
import backups
import changeguard
import compliance
import connection_checks
import connector_address
import connector_updates
import connectors
import discovery_scans
import firmware
import gateway
import routing
import tenancy as access
import updates
import vpc
import workflows
from db import digest, engine, init, now, run, vault
from tenancy import Member, Organization, Site, audit, log, require_admin, scope


@asynccontextmanager
async def lifespan(app):
    init()
    async with vpc.guard():
        yield


app = FastAPI(title="Stratum", lifespan=lifespan, docs_url=None, redoc_url=None)
ASSETS = Path(__file__).resolve().parent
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
            "Content-Security-Policy": "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'",
            "X-Content-Type-Options": "nosniff",
        }
    )
    return response


@app.get("/", include_in_schema=False)
def home():
    return FileResponse(ASSETS / "index.html")


@app.get("/index.html", include_in_schema=False)
def index():
    return home()


@app.get("/app.js", include_in_schema=False)
def script():
    return FileResponse(ASSETS / "app.js", media_type="application/javascript")


@app.get("/enroll.js", include_in_schema=False)
def enrollment_script():
    return FileResponse(ASSETS / "enroll.js", media_type="application/javascript")


@app.get("/network.js", include_in_schema=False)
def network_script():
    return FileResponse(ASSETS / "network.js", media_type="application/javascript")


@app.get("/monitor.js", include_in_schema=False)
def monitor_script():
    return FileResponse(ASSETS / "monitor.js", media_type="application/javascript")


@app.get("/discovery.js", include_in_schema=False)
def discovery_script():
    return FileResponse(ASSETS / "discovery.js", media_type="application/javascript")


@app.get("/clients.js", include_in_schema=False)
def clients_script():
    return FileResponse(ASSETS / "clients.js", media_type="application/javascript")


@app.get("/operations.js", include_in_schema=False)
def operations_script():
    return FileResponse(ASSETS / "operations.js", media_type="application/javascript")


@app.get("/workflows.js", include_in_schema=False)
def workflow_script():
    return FileResponse(ASSETS / "workflows.js", media_type="application/javascript")


@app.get("/commands.js", include_in_schema=False)
def commands_script():
    return FileResponse(ASSETS / "commands.js", media_type="application/javascript")


@app.get("/workflows.css", include_in_schema=False)
def workflow_styles():
    return FileResponse(ASSETS / "workflows.css", media_type="text/css")


@app.get("/settings.js", include_in_schema=False)
def settings_script():
    return FileResponse(ASSETS / "settings.js", media_type="application/javascript")


@app.get("/switch.js", include_in_schema=False)
def switch_script():
    return FileResponse(ASSETS / "switch.js", media_type="application/javascript")


@app.get("/vendor/{asset}", include_in_schema=False)
def terminal_asset(
    asset: Literal[
        "xterm.js",
        "addon-fit.js",
        "xterm.css",
        "xterm-LICENSE.txt",
        "addon-fit-LICENSE.txt",
    ],
):
    return FileResponse(
        ASSETS / "vendor" / asset,
        media_type="application/javascript" if asset.endswith(".js") else None,
    )


@app.get("/vpc.js", include_in_schema=False)
def vpc_script():
    return FileResponse(ASSETS / "vpc.js", media_type="application/javascript")


@app.get("/ap.js", include_in_schema=False)
def access_point_script():
    return FileResponse(ASSETS / "ap.js", media_type="application/javascript")


@app.get("/visuals.js", include_in_schema=False)
def visuals():
    return FileResponse(ASSETS / "visuals.js", media_type="application/javascript")


@app.get("/style.css", include_in_schema=False)
def style():
    return FileResponse(ASSETS / "style.css", media_type="text/css")


@app.get("/stratum.png", include_in_schema=False)
def logo():
    return FileResponse(ASSETS / "stratum.png", media_type="image/png")


@app.get("/fabric.svg", include_in_schema=False)
def fabric():
    return FileResponse(ASSETS / "fabric.svg", media_type="image/svg+xml")


@app.get("/inter.woff2", include_in_schema=False)
def console_font():
    return FileResponse(ASSETS / "inter.woff2", media_type="font/woff2")


@app.get("/INTER-LICENSE.txt", include_in_schema=False)
def font_license():
    return FileResponse(ASSETS / "INTER-LICENSE.txt", media_type="text/plain")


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


CurrentUser = Annotated[dict, Depends(who)]


def active(request: Request, account: CurrentUser):
    with engine.connect() as c:
        return access.context(c, account, request.headers.get("X-Stratum-Organization"))


ScopedUser = Annotated[dict, Depends(active)]


class Credentials(BaseModel):
    username: str = Field(min_length=1, max_length=100)
    password: SecretStr = Field(min_length=1, max_length=512)


class Device(Credentials):
    name: str = Field(pattern=r"^[\w.-]{1,64}$")
    address: IPv4Address
    site: str = Field(min_length=1, max_length=80)
    platform: Literal[
        "nxos",
        "eos",
        "iosxe",
        "sonic",
        "ios",
        "junos",
        "os10",
        "aoscx",
        "aoss",
        "c9800",
        "unifi",
    ] = "nxos"


@app.exception_handler(IntegrityError)
async def conflict(request, exc):
    return JSONResponse(
        status_code=409,
        content={"detail": "Name already in use or invalid site assignment"},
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
        if ok:
            ok = bool(
                run(
                    c,
                    """SELECT 1 FROM users u WHERE u.name=:n AND
              (u.role='admin' OR EXISTS (SELECT 1 FROM memberships m WHERE m.username=u.name))""",
                    n=data.username,
                ).scalar()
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
def logout(request: Request, response: Response, user: CurrentUser):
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
def inventory(user: ScopedUser):
    with engine.connect() as c:
        sites = (
            run(
                c,
                """SELECT name,location,networks,
              EXISTS(SELECT 1 FROM remote_sites r WHERE r.tenant=sites.tenant AND r.site=sites.name) AS remote,
              (SELECT COUNT(*) FROM site_connectors a WHERE a.tenant=sites.tenant AND a.site=sites.name
                  AND a.session_id IS NOT NULL AND a.revoked IS NULL AND a.last_seen>:cut) AS connected
          FROM sites WHERE tenant=:tenant AND (:scope='' OR name=:scope) ORDER BY name""",
                cut=now() - connectors.OFFLINE_SECONDS,
                **scope(user),
            )
            .mappings()
            .all()
        )
        org_nets = run(
            c, "SELECT networks FROM organizations WHERE id=:t", t=user["tenant"]
        ).scalar_one()
        rows = run(
            c,
            """SELECT id,name,address,site,platform,parent,latest,due,until_at FROM devices
             WHERE tenant=:tenant AND (:scope='' OR site=:scope) ORDER BY name""",
            **scope(user),
        ).mappings()
        return {
            "user": user,
            "sites": [
                dict(s)
                if user["role"] == "admin"
                else {"name": s.name, "location": s.location}
                for s in sites
            ],
            "networks": org_nets
            if user["role"] == "admin" and not user["scope"]
            else "",
            "enrollment_enabled": bool(
                os.getenv("MANAGEMENT_CIDRS", "").strip()
                and (
                    user["platform_admin"]
                    or (org_nets and (not user["scope"] or sites[0].networks))
                )
            ),
            "devices": [dict(r, latest=json.loads(r["latest"] or "{}")) for r in rows],
        }


@app.get("/devices/{uid}/routing")
def route_view(uid: str, user: ScopedUser):
    with engine.connect() as c:
        target = gateway.device(c, user, uid)
        sample = json.loads(target["latest"] or "{}")
        profile = routing.profile(target["platform"], sample.get("release"))
        row = (
            run(c, "SELECT * FROM routing_views WHERE device=:id", id=uid)
            .mappings()
            .first()
        )
        if not row or row["stamp"] != sample.get("stamp") or not profile:
            return {
                "stamp": None,
                "tables": {},
                "previous": {},
                "supported": bool(profile),
            }
        if now() > (target["due"] or row["stamp"] + 120) + 60:
            raise HTTPException(409, "Routing data is stale. Request a fresh poll.")
        return {
            "stamp": row["stamp"],
            "tables": json.loads(row["current_view"]),
            "previous": json.loads(row["previous_view"] or "{}"),
            "previous_stamp": row["previous_stamp"],
            "supported": True,
        }


@app.get("/devices/{uid}/access")
def console_access(uid: str, user: ScopedUser):
    access.require_admin(user)
    with engine.connect() as c:
        entry = gateway.grant(user, gateway.device(c, user, uid))
        return {"access": entry["access"] if entry else None}


class ConsoleAccess(BaseModel):
    purpose: Literal["observe", "configure"]


@app.post("/devices/{uid}/console")
def console_ticket(uid: str, data: ConsoleAccess, user: ScopedUser, request: Request):
    return gateway.issue(user, uid, request.cookies["session"], data.purpose)


@app.websocket("/devices/{uid}/console")
async def ssh_console(uid: str, ws: WebSocket):
    await gateway.terminal(ws, uid)


@app.post("/vpc/preview")
def preview_vpc(data: vpc.Setup, user: ScopedUser):
    with engine.connect() as c:
        return vpc.validate(c, user, data)


@app.post("/vpc/stage")
def stage_vpc(data: vpc.Stage, user: ScopedUser):
    return vpc.stage(user, data)


@app.get("/vpc")
def list_vpc(user: ScopedUser):
    access.require_admin(user)
    with engine.begin() as c:
        vpc.expire(c)
        return [
            vpc.public(r)
            for r in run(
                c,
                """SELECT * FROM vpc_changes
            WHERE tenant=:tenant AND (:scope='' OR site=:scope)
            ORDER BY CASE WHEN status IN ('confirmed','rolled_back','rejected','cancelled') THEN 1 ELSE 0 END,
            created DESC,id DESC LIMIT 50""",
                **scope(user),
            ).mappings()
        ]


@app.get("/vpc/{uid}")
def get_vpc(uid: str, user: ScopedUser):
    access.require_admin(user)
    with engine.begin() as c:
        vpc.expire(c)
        return vpc.public(vpc.lookup(c, user, uid))


@app.post("/vpc/{uid}/{decision}")
def decide_vpc(
    uid: str, decision: Literal["confirm", "rollback", "verify"], user: ScopedUser
):
    return vpc.decide(user, uid, decision)


@app.get("/activity")
def activity(user: ScopedUser, hours: int = 1, site: str = ""):
    """Count poll results in 24 equal intervals, oldest first, including empty intervals."""
    if hours not in (1, 24, 168):
        raise HTTPException(422, "Choose 1, 24 or 168 hours")
    end = now() + 1
    start = end - 3600 * hours
    width = (end - start) // 24
    buckets = [
        {"start": start + i * width, "online": 0, "partial": 0, "error": 0}
        for i in range(24)
    ]
    # Group on the server so the dashboard never downloads historic interface lists.
    result = (
        "CAST(s.payload AS json)->>'status'"
        if engine.dialect.name == "postgresql"
        else "json_extract(s.payload, '$.status')"
    )
    with engine.connect() as c:
        rows = run(
            c,
            f"""SELECT (s.stamp - :start) / :width, {result}, COUNT(*)
                FROM samples s JOIN devices d ON d.id = s.device
                WHERE s.stamp >= :start AND s.stamp < :end
                AND d.tenant=:tenant AND (:scope='' OR d.site=:scope)
                AND (:site = '' OR d.site = :site)
                GROUP BY 1, 2""",
            start=start,
            width=width,
            end=end,
            site=site,
            **scope(user),
        )
        for index, status, count in rows:
            if status in ("online", "partial", "error"):
                buckets[index][status] = count
    return {"buckets": buckets}


class SwitchCheck(Credentials):
    address: IPv4Address
    site: str = Field(min_length=1, max_length=80)
    platform: Literal[
        "nxos",
        "eos",
        "iosxe",
        "sonic",
        "ios",
        "junos",
        "os10",
        "aoscx",
        "aoss",
        "unifi",
    ]


@app.post("/devices/test-connection")
async def check_switch(data: SwitchCheck, user: ScopedUser, request: Request):
    return await connection_checks.run_check(
        user, token(request.cookies["session"]), data, request
    )


@app.post("/devices", status_code=201)
def enroll(data: Device, user: ScopedUser):
    access.require_admin(user)
    address = str(data.address)
    site = data.site.strip()
    if not site:
        raise HTTPException(422, "Site required")
    uid = secrets.token_hex(12)
    secret = (
        vault()
        .encrypt(json.dumps([data.username, data.password.get_secret_value()]).encode())
        .decode()
    )
    try:
        with engine.begin() as c:
            pool = access.enrollment_target(c, user, site, address)
            run(
                c,
                """INSERT INTO devices(id,name,address,site,secret,tenant,platform,collector)
                VALUES(:i,:n,:a,:s,:k,:tenant,:platform,:pool)""",
                i=uid,
                n=data.name,
                a=address,
                s=site,
                tenant=user["tenant"],
                platform=data.platform,
                pool=pool,
                k=secret,
            )
            audit(c, user, "enroll", uid, site)
    except IntegrityError:
        raise HTTPException(409, "Name or address already registered") from None
    return {"id": uid}


@app.post("/devices/{uid}/refresh")
def refresh(uid: str, user: ScopedUser):
    access.require_admin(user)
    with engine.begin() as c:
        site = run(
            c,
            """UPDATE devices SET due=0 WHERE id=:i AND until_at<=:t AND parent IS NULL
          AND tenant=:tenant AND (:scope='' OR site=:scope) RETURNING site""",
            i=uid,
            t=now(),
            **scope(user),
        ).scalar()
        if not site:
            raise HTTPException(409, "Device missing or already polling")
        audit(c, user, "request poll", uid, site)
    return True


@app.get("/devices/{uid}/access-points/{ap_id}")
def access_point(uid: str, ap_id: str, user: ScopedUser):
    """Return a single current AP report in the caller's organization and site."""
    with engine.connect() as c:
        row = (
            run(
                c,
                """SELECT r.encrypted,r.stamp,d.due FROM ap_reports r
            JOIN devices d ON d.id=r.device WHERE d.id=:uid AND r.ap_id=:ap
            AND d.platform IN ('c9800','unifi') AND d.tenant=:tenant AND (:scope='' OR d.site=:scope)""",
                uid=uid,
                ap=ap_id,
                **scope(user),
            )
            .mappings()
            .first()
        )
    report = read_report(row, user)
    for station in report.get("clients") or []:
        station.pop("mobility", None)
    return report


def read_report(row, user):
    if not row:
        raise HTTPException(404, "Wireless report unavailable")
    if (
        now()
        > (row["due"] or row["stamp"] + max(30, int(os.getenv("INTERVAL", "120")))) + 60
    ):
        raise HTTPException(409, "Controller report is stale. Waiting for a new poll.")
    report = json.loads(vault().decrypt(row["encrypted"].encode()))
    if user["role"] != "admin":
        for station in report.get("clients") or []:
            station["mac"] = "••:••:••:" + station["mac"][-8:]
    return {**report, "stamp": row["stamp"]}


@app.get("/devices/{uid}/clients/{client_id}")
def wireless_client(uid: str, client_id: str, user: ScopedUser):
    """Only stations in the latest report of an authorized controller are addressable."""
    with engine.connect() as c:
        row = (
            run(
                c,
                """
            SELECT r.encrypted,r.stamp,r.ap_id,d.due,d.latest,d.name
            FROM client_observations o JOIN devices d ON d.id=o.device
            JOIN ap_reports r ON r.device=o.device AND r.ap_id=o.ap_id AND r.stamp=o.stamp
            WHERE d.id=:uid AND o.station=:station AND d.platform IN ('c9800','unifi')
            AND d.tenant=:tenant AND (:scope='' OR d.site=:scope)""",
                uid=uid,
                station=client_id,
                **scope(user),
            )
            .mappings()
            .first()
        )
        report = read_report(row, user)
        client = next(
            (
                item
                for item in report.get("clients") or []
                if item.get("id") == client_id
            ),
            None,
        )
        if not client:
            raise HTTPException(404, "Client unavailable")
        points = json.loads(row["latest"]).get("access_points") or []
        names = {p["id"]: p.get("name") for p in points}
        samples = run(
            c,
            """
            SELECT o.stamp,o.rssi,o.ap_id FROM client_observations o
            JOIN devices d ON d.id=o.device
            WHERE d.id=:uid AND o.station=:station AND o.stamp BETWEEN :cut AND :end_at
            AND d.tenant=:tenant AND (:scope='' OR d.site=:scope)
            ORDER BY o.stamp""",
            uid=uid,
            station=client_id,
            cut=now() - 86400,
            end_at=row["stamp"],
            **scope(user),
        ).mappings()
        observations = [dict(s, ap_name=names.get(s["ap_id"])) for s in samples]
    return {
        **client,
        "ap_id": row["ap_id"],
        "ap_name": names.get(row["ap_id"]),
        "controller": row["name"],
        "stamp": row["stamp"],
        "interval": max(30, int(os.getenv("INTERVAL", "120"))),
        "observations": observations,
    }


WIRELESS_CLIENT_LIMIT = 5000


@app.get("/wireless/clients")
def wireless_clients(user: ScopedUser, site: str = ""):
    """List associated stations from the latest AP reports of every authorized controller.

    Only current reports are read. Viewers see shortened MACs, and roaming history stays
    behind the per-client endpoint. The station id is the per-controller token from polling.
    """
    interval = max(30, int(os.getenv("INTERVAL", "120")))
    with engine.connect() as c:
        rows = (
            run(
                c,
                """SELECT d.id,d.name,d.site,d.latest,d.due,r.ap_id,r.stamp,r.encrypted
                FROM ap_reports r JOIN devices d ON d.id=r.device
                WHERE d.platform IN ('c9800','unifi') AND d.tenant=:tenant AND (:scope='' OR d.site=:scope)
                AND (:site='' OR d.site=:site) ORDER BY d.name,r.ap_id""",
                site=site,
                **scope(user),
            )
            .mappings()
            .all()
        )
    cipher = vault()
    clients: list[dict] = []
    controllers: dict[str, dict] = {}
    names: dict[str, dict] = {}
    for row in rows:
        current = now() <= (row["due"] or row["stamp"] + interval) + 60
        controllers.setdefault(
            row["id"],
            {
                "id": row["id"],
                "name": row["name"],
                "site": row["site"],
                "stamp": row["stamp"],
                "current": current,
            },
        )
        if not current:
            continue
        if row["id"] not in names:
            points = json.loads(row["latest"] or "{}").get("access_points") or []
            names[row["id"]] = {p.get("id"): p.get("name") for p in points}
        report = json.loads(cipher.decrypt(row["encrypted"].encode()))
        bands = {r.get("slot"): r.get("band") for r in report.get("radios") or []}
        for station in report.get("clients") or []:
            address = station.get("mac") or ""
            clients.append(
                {
                    "id": station.get("id"),
                    "hostname": station.get("hostname"),
                    "ip": station.get("ip"),
                    "mac": address
                    if user["role"] == "admin"
                    else "••:••:••:" + address[-8:],
                    "ssid": station.get("ssid"),
                    "band": bands.get(station.get("slot")),
                    "channel": station.get("channel"),
                    "rssi": station.get("rssi"),
                    "ap_id": row["ap_id"],
                    "ap_name": names[row["id"]].get(row["ap_id"]),
                    "controller": row["id"],
                    "controller_name": row["name"],
                    "site": row["site"],
                    "stamp": row["stamp"],
                }
            )
    return {
        "clients": clients[:WIRELESS_CLIENT_LIMIT],
        "total": len(clients),
        "limit": WIRELESS_CLIENT_LIMIT,
        "controllers": list(controllers.values()),
    }


@app.get("/wired")
def wired(user: ScopedUser, site: str = "", device: str = ""):
    access.require_admin(user)
    with engine.connect() as c:
        rows = run(
            c,
            """SELECT d.id,w.stamp,w.encrypted FROM wired_reports w JOIN devices d ON d.id=w.device
            WHERE d.tenant=:tenant AND (:scope='' OR d.site=:scope)
            AND (:site='' OR d.site=:site) AND (:device='' OR d.id=:device)
            AND w.expires>=:t AND (d.due=0 OR d.due+60>=:t) ORDER BY d.id""",
            **scope(user),
            site=site,
            device=device,
            t=now(),
        )
        cipher = vault()
        return {
            r.id: {
                "stamp": r.stamp,
                "entries": json.loads(cipher.decrypt(r.encrypted.encode())),
            }
            for r in rows
        }


@app.get("/devices/{uid}/history")
def history(uid: str, user: ScopedUser):
    with engine.connect() as c:
        return [
            json.loads(r[0])
            for r in run(
                c,
                """SELECT s.payload FROM samples s JOIN devices d ON d.id=s.device
                 WHERE d.id=:i AND d.tenant=:tenant AND (:scope='' OR d.site=:scope)
                 ORDER BY s.stamp DESC LIMIT 100""",
                i=uid,
                **scope(user),
            )
        ]


@app.get("/audit")
def audit_entries(user: ScopedUser):
    access.require_admin(user)
    with engine.connect() as c:
        return [
            dict(r)
            for r in run(
                c,
                """SELECT stamp,actor,action,subject,site FROM audit
                WHERE (tenant=:tenant AND (:scope='' OR site=:scope))
                 OR (tenant IS NULL AND :platform=1) ORDER BY stamp DESC LIMIT 200""",
                platform=int(user["platform_admin"] and user["tenant"] == "default"),
                **scope(user),
            ).mappings()
        ]


@app.post("/organizations", status_code=201)
def add_organization(data: Organization, user: ScopedUser):
    with engine.begin() as c:
        return access.save_organization(c, user, data)


@app.post("/organizations/current")
def edit_organization(data: Organization, user: ScopedUser):
    with engine.begin() as c:
        return access.save_organization(c, user, data, edit=True)


@app.post("/sites")
def save_site(data: Site, user: ScopedUser, original: str | None = None):
    with engine.begin() as c:
        return access.save_site(c, user, data, original)


@app.get("/connectors")
def list_connectors(site: str, user: ScopedUser):
    return connectors.status(user, site)


@app.post("/connectors")
def new_connector(data: connectors.Pair, user: ScopedUser):
    return connectors.issue(user, data)


@app.post("/connectors/{uid}/revoke")
def revoke_connector(uid: str, user: ScopedUser):
    return connectors.revoke(user, uid)


@app.post("/connectors/{uid}/prefer")
def prefer_connector(uid: str, user: ScopedUser):
    return connectors.prefer(user, uid)


@app.post("/connectors/failover")
def connector_failover(data: connectors.Failover, user: ScopedUser):
    return connectors.failover(user, data)


@app.get("/discovery/scans")
def list_scans(user: ScopedUser, site: str = ""):
    return discovery_scans.listing(user, site)


@app.post("/discovery/scans", status_code=201)
def start_scan(data: discovery_scans.Scan, user: ScopedUser):
    return discovery_scans.create(user, data)


@app.post("/discovery/scans/{uid}/adopt")
def adopt_found(uid: str, data: discovery_scans.Adopt, user: ScopedUser):
    return discovery_scans.adopt(user, uid, data)


@app.post("/discovery/scans/{uid}/discard")
def discard_scan(uid: str, user: ScopedUser):
    return discovery_scans.discard(user, uid)


@app.post("/connectors/updates")
def connector_update_policy(data: connector_updates.Policy, user: ScopedUser):
    return connector_updates.set_policy(user, data)


@app.post("/connectors/patch")
def patch_site_connectors(data: connector_updates.Patch, user: ScopedUser):
    return connector_updates.patch_site(user, data)


@app.post("/connectors/{uid}/update")
def request_connector_update(uid: str, user: ScopedUser):
    return connector_updates.request(user, uid)


@app.post("/connectors/local")
def restore_worker(data: Site, user: ScopedUser):
    return connectors.restore(user, data.name)


@app.post("/sites/remove")
def remove_site(data: Site, user: ScopedUser):
    access.require_admin(user, organization=True)
    with engine.begin() as c:
        if not run(
            c,
            "DELETE FROM sites WHERE tenant=:t AND name=:s",
            t=user["tenant"],
            s=data.name,
        ).rowcount:
            raise HTTPException(404, "Unknown site")
        run(
            c,
            "UPDATE audit SET site=NULL WHERE tenant=:t AND site=:s",
            t=user["tenant"],
            s=data.name,
        )
        audit(c, user, "remove site", data.name)
        return True


@app.post("/devices/{uid}/site")
def relocate(uid: str, data: Site, user: ScopedUser):
    access.require_admin(user, organization=True)
    with engine.begin() as c:
        address = run(
            c,
            "SELECT address FROM devices WHERE tenant=:t AND id=:i AND parent IS NULL",
            t=user["tenant"],
            i=uid,
        ).scalar()
        if address is None:
            raise HTTPException(404, "Unknown device or managed by its UniFi console")
        previous_site = run(
            c, "SELECT site FROM devices WHERE id=:i", i=uid
        ).scalar_one()
        access.enrollment_target(c, user, data.name, address)
        if not run(
            c,
            """UPDATE devices SET site=:s WHERE id=:id AND tenant=:t AND until_at<=:now
               AND NOT EXISTS(SELECT device FROM reserved_devices WHERE device=:id)
               AND NOT EXISTS(SELECT device FROM console_sessions WHERE device=:id AND expires>:now)""",
            now=now(),
            s=data.name,
            id=uid,
            t=user["tenant"],
        ).rowcount:
            raise HTTPException(
                409, "A poll, console or vPC change is active for this device."
            )
        # A schedule approved at the old site must not carry over to another connector.
        if address and previous_site != data.name:
            run(c, "DELETE FROM backup_jobs WHERE device=:id", id=uid)
            run(c, "UPDATE devices SET latest=NULL,due=0 WHERE id=:id", id=uid)
        # A new site must wait for its own observations before showing client addresses.
        run(c, "DELETE FROM wired_reports WHERE device=:id", id=uid)
        audit(c, user, "move device", uid, data.name)
        return True


@app.get("/members")
def members(user: ScopedUser):
    with engine.connect() as c:
        return access.list_members(c, user)


@app.post("/members")
def set_member(data: Member, user: ScopedUser):
    with engine.begin() as c:
        return access.assign(c, user, data)


@app.post("/members/revoke")
def revoke(user: ScopedUser, username: str):
    with engine.begin() as c:
        return access.revoke(c, user, username)


@app.get("/system/update")
def update_status(user: ScopedUser):
    return updates.status(user)


@app.post("/system/update/check")
def update_check(user: ScopedUser):
    return updates.queue(user, "check")


@app.post("/system/update/apply")
def update_apply(data: updates.Apply, user: ScopedUser):
    return updates.queue(user, "apply", data.commit)


@app.post("/system/update/settings")
def update_settings(data: updates.Preferences, user: ScopedUser):
    return updates.save_preferences(user, data)


@app.exception_handler(RequestValidationError)
async def invalid(request, exc):
    return JSONResponse(
        status_code=422,
        content={"detail": "Invalid field: " + str(exc.errors()[0]["loc"][-1])},
    )


@app.post("/change-plans")
def guard_plan(data: workflows.Intent, user: ScopedUser):
    plan = workflows.guard(user, data)
    if not data.approve:
        with engine.connect() as c:
            plan["apply_blocked"] = changeguard.eligibility(c, user, plan)
    return plan


@app.get("/change-plans")
def past_plans(user: ScopedUser):
    return workflows.history(user)


@app.get("/sites/{site}/snmp")
def snmp_credential(site: str, user: ScopedUser):
    # Administrators read the generated SNMPv3 secrets to paste into Switch setup. Each read is audited.
    require_admin(user)
    if user["scope"] and user["scope"] != site:
        raise HTTPException(404, "Site unavailable")
    with engine.begin() as c:
        if not run(
            c,
            "SELECT 1 FROM remote_sites WHERE tenant=:t AND site=:s",
            t=user["tenant"],
            s=site,
        ).first():
            raise HTTPException(404, "Site has no connector")
        cred = connector_address.snmp(c, user["tenant"], site)
        if not cred:
            raise HTTPException(404, "SNMP delivery needs the syslog intake release")
        audit(c, user, "SNMP credential viewed", cred["username"], site)
        return dict(
            cred, connectors=connector_address.collectors(c, user["tenant"], site)
        )


@app.get("/devices/{uid}/backups")
def versions(uid: str, user: ScopedUser):
    return backups.timeline(user, uid)


@app.post("/devices/{uid}/backups")
def schedule_versions(uid: str, data: backups.Schedule, user: ScopedUser):
    return backups.schedule(user, uid, data)


@app.get("/devices/{uid}/backups/{vid}")
def read_version(uid: str, vid: str, user: ScopedUser):
    return {"config": backups.version(user, uid, vid)}


@app.get("/devices/{uid}/comparison")
def compare_versions(uid: str, left: str, right: str, user: ScopedUser):
    return backups.compare(user, uid, left, right)


@app.get("/alerts")
def alert_dashboard(user: ScopedUser):
    return alerts.dashboard(user)


@app.post("/alerts")
def change_alerts(data: alerts.Rule, user: ScopedUser):
    return alerts.save(user, data)


@app.get("/firmware")
def firmware_view(user: ScopedUser):
    return firmware.inventory(user)


@app.post("/firmware")
def firmware_target(data: firmware.Target, user: ScopedUser):
    return firmware.set_target(user, data)


@app.get("/compliance")
def config_compliance(user: ScopedUser):
    return compliance.report(user)


@app.post("/compliance")
def update_compliance(data: compliance.Policy, user: ScopedUser):
    return compliance.save(user, data)


@app.post("/changeguard")
def deploy_plan(data: workflows.Intent, user: ScopedUser):
    return changeguard.enqueue(user, data)


@app.get("/changeguard")
def active_deployments(user: ScopedUser):
    return changeguard.active(user)


@app.get("/changeguard/{uid}")
def deployment(uid: str, user: ScopedUser):
    return changeguard.status(user, uid)


@app.post("/changeguard/{uid}/{action}")
def decide_deployment(
    uid: str, action: Literal["confirm", "rollback", "verify"], user: ScopedUser
):
    return changeguard.status(user, uid, action)
