import asyncio
import gzip
import hashlib
import json
import logging
import os
import re
import secrets
import time
from contextlib import asynccontextmanager, suppress
from functools import lru_cache
from ipaddress import IPv4Address
from pathlib import Path
from typing import Annotated, Literal
from urllib.parse import unquote

from cryptography.fernet import InvalidToken
from fastapi import (
    APIRouter,
    Depends,
    FastAPI,
    HTTPException,
    Query,
    Request,
    Response,
    WebSocket,
    WebSocketDisconnect,
)
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.openapi.utils import get_openapi
from fastapi.responses import FileResponse, JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field, SecretStr, model_validator
from sqlalchemy.exc import DataError, DBAPIError, IntegrityError, OperationalError

import administrators
import ai_review
import alert_channels
import alerts
import approvals
import assets
import audit_log
import auto_quarantine
import automation_catalog
import automations
import backups
import behavior
import body_limit
import box_image
import box_kit
import box_security
import call_quality
import capacity
import cf_access
import changeguard
import client_identity
import client_profile
import compliance
import config_save
import connection_checks
import connector_address
import connector_health
import connector_log
import connector_removal
import connector_rollout
import connector_self
import connector_stock
import connector_updates
import connector_web
import connectors
import console_relay
import credential_rotation
import dbfailover
import decoys
import decrypted
import device_pages
import device_tests
import diagrams
import discovery_scans
import dns_blocking
import dns_lookups
import drivers
import events
import fabric
import firewall_access
import firewall_config
import firewall_feeds
import firewall_logs
import firewall_rules
import firewall_setup
import firewall_web
import firmware
import firmware_rollouts
import flare
import flare_guard
import flare_hits
import flare_known
import flare_link
import flare_setup
import flare_unifi
import flow_analysis
import fortigate_setup
import gateway
import history
import hub_traffic
import impact
import incidents
import intrusion
import ipam
import isp
import issues
import lan_ai
import lan_box
import lan_switches
import lan_threats
import link_health
import listeners
import log_destinations
import lookalikes
import mail
import maintenance
import meraki
import meraki_access
import meraki_networks
import meraki_reporting
import mobile
import netsearch
import notes
import offboard
import offline
import onboarding
import outages
import outer_version
import package_connector
import packet_captures
import pings
import places
import platforms
import plugins
import port_config
import port_mirror
import profile_pictures
import quarantine
import quarantine_network
import radius_auth
import radius_journal
import read_api
import reboots
import receiver_ports
import recommendations
import replacement
import reports
import routing
import security
import security_alerts
import segmentation
import service_accounts
import setup_guide
import signin
import site_documentation
import site_install
import site_scans
import site_trust
import site_vpn
import software_updates
import speedtests
import sso
import suspicious
import switch_config
import synthetics
import syslog_intake
import talkers
import tenancy as access
import threat_feeds
import threat_intel
import timeline
import traffic_forecast
import unifi_actions
import unifi_hosted
import unifi_logs
import unifi_settings
import updates
import virtual
import vpc
import vpn_clients
import vpn_tunnels
import vrfs
import wan
import wan_quality
import watchguard_setup
import wifi_health
import wireless
import wireless_config
import workflows
from db import digest, engine, failover_error, init, now, run, vault
from tenancy import (
    Member,
    NewOrganization,
    Organization,
    OrganizationAdministrator,
    Site,
    audit,
    log,
    require_admin,
    scope,
)


def prepare_tunnel():
    """With CONNECTOR_TUNNEL=1 the API also serves remote sites at the public address."""
    import connector_hub
    import connector_release

    if not connector_hub.tunnel_enabled():
        return
    with suppress(Exception), engine.begin() as c:
        connector_hub.connector_updates.remember(c)  # name releases by Stratum version
    try:
        folder = connector_hub.connector_pki.hub_folder()
        connector_hub.record_certificate(folder)
        if connector_release.enabled():
            connector_release.signing_key()
    except Exception as exc:  # noqa: BLE001 - the console still runs; sites wait
        events.emit(
            "connector.tunnel.unavailable",
            "Stratum Relay tunnel unavailable. Set CONNECTOR_HOST to the public name.",
            error=type(exc).__name__,
        )


@asynccontextmanager
async def lifespan(app):
    # Migrations first: the log pipeline reads log_settings, which a new
    # database does not have yet.
    init()
    service_accounts.started()
    events.setup("api")
    events.emit("system.started", public_url=security.public_url() or None)
    prepare_tunnel()
    # Look up named proxies now, so that no request waits for DNS.
    await asyncio.to_thread(security.unresolved_proxies)
    with suppress(Exception):
        await asyncio.to_thread(firewall_web.load)
    pages = asyncio.create_task(firewall_web.keep())
    try:
        async with vpc.guard():
            yield
    finally:
        pages.cancel()
        await firewall_web.stop()


app = FastAPI(
    title="Stratum",
    lifespan=lifespan,
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)
ASSETS = Path(__file__).resolve().parent
SAFE_METHODS = ("GET", "HEAD")
SAML_ACS = re.compile(r"^/auth/saml/[a-z0-9][a-z0-9-]{1,31}/acs$")
PAUSE_EXEMPT = ("/login", "/logout", "/auth/", "/stratum/", "/settings/database")
PAUSED = {
    "fallback": "The main database is unreachable. Stratum is running on its onboard "
    "copy: monitoring continues, and changes are paused until the database is back.",
    "staging": "Stratum is moving to the external database. Changes are paused for "
    "a moment.",
}


@app.middleware("http")
async def protect(request: Request, call_next):
    # Every state change needs the console's custom header (a cross-site form or
    # fetch cannot send it without a CORS preflight, which is never granted) and
    # must not come from another origin.
    # The one exception is a SAML response (Duo, Microsoft and so on), which the identity provider's
    # page posts from its own origin. It carries a signed assertion bound to a
    # sign-in this browser started (sso.py) and changes nothing by itself.
    if (
        request.method not in SAFE_METHODS
        and not SAML_ACS.match(request.url.path)
        and (request.headers.get("x-stratum") != "1" or security.cross_site(request))
    ):
        return Response(status_code=403)
    # On the onboard fallback, or during the last step of a move to the external
    # database, changes wait: they would be lost when the external database
    # comes back. Signing in, site connectors and the database page still work.
    if (
        request.method not in SAFE_METHODS
        and not request.url.path.startswith(PAUSE_EXEMPT)
        and await asyncio.to_thread(dbfailover.paused)
    ):
        return JSONResponse(
            status_code=503,
            content={
                "detail": PAUSED[dbfailover.mode()],
                "database": dbfailover.mode(),
            },
            headers={**security.headers(request), "Retry-After": "15"},
        )
    # Sign-in through Cloudflare Access (cf_access.py): once switched on, an
    # Access address (and in enforced mode every address) answers only requests
    # that carry a valid token for that address's application. Site connectors
    # (/stratum/), /health and API tokens authenticate themselves.
    request.state.access = (None, None)
    if not cf_access.exempt(request.url.path, request.headers.get("authorization", "")):
        current = await asyncio.to_thread(cf_access.state)
        if current["mode"] != "off":
            try:
                request.state.access = await asyncio.to_thread(
                    cf_access.identify, request, current
                )
            except cf_access.AccessError as exc:
                await asyncio.to_thread(
                    cf_access.record_failure,
                    exc.reason,
                    security.client_ip(request),
                    cf_access.request_host(request),
                    request.url.path,
                )
                return access_refused(request, exc)
            response = await call_next(request)
            secure(request, response)
            return response
    # Off: the earlier tunnel-wide gate (STRATUM_ACCESS_TEAM and _AUD), if set.
    # Site connectors (/stratum/) authenticate themselves and are exempt.
    if security.access_required(request) and not await asyncio.to_thread(
        security.access_identity,
        request.headers.get("cf-access-jwt-assertion", ""),
    ):
        return JSONResponse(
            status_code=403,
            content={"detail": "Sign in through your organization's single sign-on."},
            headers=security.headers(request),
        )
    response = await call_next(request)
    secure(request, response)
    return response


def secure(request, response):
    picture = response.headers.get("x-stratum-picture")
    response.headers.update(security.headers(request))
    if picture:
        # Drawn by someone else: opened on its own it may run and load nothing.
        del response.headers["x-stratum-picture"]
        response.headers["Content-Security-Policy"] = security.PICTURE_CSP
        response.headers["Cache-Control"] = "private, max-age=604800"


def access_refused(request, exc):
    status = 401 if exc.reason in ("missing", "expired") else 403
    if request.method == "GET" and "text/html" in request.headers.get("accept", ""):
        return Response(
            sso.page("Sign-in through Cloudflare Access", str(exc), home="/"),
            status_code=status,
            media_type="text/html",
            headers=security.headers(request),
        )
    return JSONResponse(
        status_code=status,
        content={"detail": str(exc), "access": exc.reason},
        headers=security.headers(request),
    )


SLOW_SECONDS = 2.0


@app.middleware("http")
async def observe(request: Request, call_next):
    """One http.request event per request, with a request id the console shows on errors."""
    rid = events.new_request_id()
    token = events.request_id.set(rid)
    address = events.client.set(security.client_ip(request))
    started = time.perf_counter()
    try:
        response = await call_next(request)
    except Exception:  # noqa: BLE001 - logged with its traceback, answered with the request id
        events.LOG.exception(
            "Unhandled error in %s %s",
            request.method,
            _route(request),
            extra={
                "event": "http.error",
                "fields": {"path": _route(request), "request_id": rid},
            },
        )
        response = JSONResponse(
            status_code=500,
            content={"detail": f"Stratum hit an internal error. Reference {rid}."},
        )
    finally:
        events.request_id.reset(token)
        events.client.reset(address)
    elapsed = time.perf_counter() - started
    status = response.status_code
    fields = {
        "request_id": rid,
        "method": request.method,
        "path": _route(request),
        "status": status,
        "ms": round(elapsed * 1000, 1),
        "ip": security.client_ip(request),
    }
    if status == 403 and not request.scope.get("route"):
        events.emit("http.rejected", **fields)
    if elapsed > SLOW_SECONDS:
        events.emit("http.slow", **fields)
    # Reads at debug, changes and refusals at info, server errors at warning.
    level = (
        logging.WARNING
        if status >= 500
        else logging.INFO
        if status >= 400 or request.method not in SAFE_METHODS
        else logging.DEBUG
    )
    events.emit("http.request", level=level, **fields)
    response.headers["X-Request-ID"] = rid
    return response


# Counts a request's body before anything keeps it in memory.
app.add_middleware(body_limit.BodyLimit)

# Outermost: a request to the address of the firewall pages never gets to the console.
app.add_middleware(firewall_web.Gate)


def _route(request) -> str:
    """The route template (/devices/{uid}), never ids or query strings."""
    route = request.scope.get("route")
    return getattr(route, "path", None) or request.url.path[:80]


@app.get("/", include_in_schema=False)
def home():
    return FileResponse(ASSETS / "index.html")


@app.get("/index.html", include_in_schema=False)
def index():
    return home()


# The phone app (mobile.py). It lives at the root so that its service worker, which
# only shows notifications, covers the console's sign-in page too.
APP_FILES = {
    "mobile.js": "application/javascript",
    "mobile.css": "text/css",
    "mobile.webmanifest": "application/manifest+json",
    "mobile_worker.js": "application/javascript",
    "app-180.png": "image/png",
    "app-192.png": "image/png",
    "app-512.png": "image/png",
    "app-maskable.png": "image/png",
    "app-badge.png": "image/png",
}


@app.get("/app", include_in_schema=False)
def phone_app():
    return FileResponse(ASSETS / "mobile.html", media_type="text/html")


def _app_file(name, kind):
    def serve():
        return FileResponse(ASSETS / name, media_type=kind)

    return serve


for _name, _kind in APP_FILES.items():
    app.get("/" + _name, include_in_schema=False)(_app_file(_name, _kind))


@app.get("/platforms.js", include_in_schema=False)
def platform_registry():
    return FileResponse(ASSETS / "platforms.js", media_type="application/javascript")


@app.get("/releases.js", include_in_schema=False)
def releases_script():
    return FileResponse(ASSETS / "releases.js", media_type="application/javascript")


@app.get("/appearance.js", include_in_schema=False)
def appearance_script():
    return FileResponse(ASSETS / "appearance.js", media_type="application/javascript")


@app.get("/appearance.css", include_in_schema=False)
def appearance_styles():
    return FileResponse(ASSETS / "appearance.css", media_type="text/css")


@app.get("/app.js", include_in_schema=False)
def script():
    return FileResponse(ASSETS / "app.js", media_type="application/javascript")


@app.get("/issues.js", include_in_schema=False)
def issues_script():
    return FileResponse(ASSETS / "issues.js", media_type="application/javascript")


@app.get("/cves.js", include_in_schema=False)
def cves_script():
    return FileResponse(ASSETS / "cves.js", media_type="application/javascript")


@app.get("/app_icons.js", include_in_schema=False)
def app_icons_script():
    return FileResponse(ASSETS / "app_icons.js", media_type="application/javascript")


@app.get("/firewall_vendors.js", include_in_schema=False)
def firewall_vendors_script():
    return FileResponse(
        ASSETS / "firewall_vendors.js", media_type="application/javascript"
    )


@app.get("/vpn.js", include_in_schema=False)
def vpn_script():
    return FileResponse(ASSETS / "vpn.js", media_type="application/javascript")


@app.get("/sitemap.js", include_in_schema=False)
def sitemap_js():
    return FileResponse(ASSETS / "sitemap.js", media_type="application/javascript")


@app.get("/internet.js", include_in_schema=False)
def internet_js():
    return FileResponse(ASSETS / "internet.js", media_type="application/javascript")


@app.get("/outages.js", include_in_schema=False)
def outages_js():
    return FileResponse(ASSETS / "outages.js", media_type="application/javascript")


@app.get("/troubleshooting.js", include_in_schema=False)
def troubleshooting_js():
    return FileResponse(
        ASSETS / "troubleshooting.js", media_type="application/javascript"
    )


@app.get("/wan.js", include_in_schema=False)
def wan_js():
    return FileResponse(ASSETS / "wan.js", media_type="application/javascript")


@app.get("/map_data.js", include_in_schema=False)
def map_data_js(request: Request):
    # The largest console file: about 300 KB compressed instead of 850.
    if not _accepts_gzip(request):
        return FileResponse(ASSETS / "map_data.js", media_type="application/javascript")
    return Response(
        map_data_gzip(),
        media_type="application/javascript",
        headers={"Content-Encoding": "gzip", "Vary": "Accept-Encoding"},
    )


@lru_cache(maxsize=1)
def map_data_gzip():
    return gzip.compress((ASSETS / "map_data.js").read_bytes(), 6, mtime=0)


@app.get("/ups.js", include_in_schema=False)
def ups_script():
    return FileResponse(ASSETS / "ups.js", media_type="application/javascript")


@app.get("/history.js", include_in_schema=False)
def history_script():
    return FileResponse(ASSETS / "history.js", media_type="application/javascript")


@app.get("/virtual.js", include_in_schema=False)
def virtual_script():
    return FileResponse(ASSETS / "virtual.js", media_type="application/javascript")


@app.get("/signin.js", include_in_schema=False)
def signin_script():
    return FileResponse(ASSETS / "signin.js", media_type="application/javascript")


@app.get("/account.js", include_in_schema=False)
def account_script():
    return FileResponse(ASSETS / "account.js", media_type="application/javascript")


@app.get("/reports.js", include_in_schema=False)
def reports_script():
    return FileResponse(ASSETS / "reports.js", media_type="application/javascript")


@app.get("/setup_guide.js", include_in_schema=False)
def setup_guide_script():
    return FileResponse(ASSETS / "setup_guide.js", media_type="application/javascript")


@app.get("/app_logos.js", include_in_schema=False)
def app_logos_script():
    return FileResponse(ASSETS / "app_logos.js", media_type="application/javascript")


@app.get("/wireless_view.js", include_in_schema=False)
def wireless_view_script():
    return FileResponse(
        ASSETS / "wireless_view.js", media_type="application/javascript"
    )


@app.get("/behavior.js", include_in_schema=False)
def behavior_script():
    return FileResponse(ASSETS / "behavior.js", media_type="application/javascript")


@app.get("/suspicious.js", include_in_schema=False)
def suspicious_script():
    return FileResponse(ASSETS / "suspicious.js", media_type="application/javascript")


@app.get("/cves.png", include_in_schema=False)
def cves_icon():
    return FileResponse(ASSETS / "cves.png", media_type="image/png")


@app.get("/automations.js", include_in_schema=False)
def automations_script():
    return FileResponse(ASSETS / "automations.js", media_type="application/javascript")


@app.get("/recommendations.js", include_in_schema=False)
def recommendations_script():
    return FileResponse(
        ASSETS / "recommendations.js", media_type="application/javascript"
    )


@app.get("/enroll.js", include_in_schema=False)
def enrollment_script():
    return FileResponse(ASSETS / "enroll.js", media_type="application/javascript")


@app.get("/service_accounts.js", include_in_schema=False)
def service_accounts_script():
    return FileResponse(
        ASSETS / "service_accounts.js", media_type="application/javascript"
    )


@app.get("/network.js", include_in_schema=False)
def network_script():
    return FileResponse(ASSETS / "network.js", media_type="application/javascript")


@app.get("/monitor.js", include_in_schema=False)
def monitor_script():
    return FileResponse(ASSETS / "monitor.js", media_type="application/javascript")


@app.get("/discovery.js", include_in_schema=False)
def discovery_script():
    return FileResponse(ASSETS / "discovery.js", media_type="application/javascript")


@app.get("/siteclients.js", include_in_schema=False)
def site_clients_script():
    return FileResponse(ASSETS / "siteclients.js", media_type="application/javascript")


@app.get("/impact.js", include_in_schema=False)
def impact_script():
    return FileResponse(ASSETS / "impact.js", media_type="application/javascript")


@app.get("/netsearch.js", include_in_schema=False)
def netsearch_script():
    return FileResponse(ASSETS / "netsearch.js", media_type="application/javascript")


@app.get("/capacity.js", include_in_schema=False)
def capacity_script():
    return FileResponse(ASSETS / "capacity.js", media_type="application/javascript")


@app.get("/ipam.js", include_in_schema=False)
def ip_addresses_script():
    return FileResponse(ASSETS / "ipam.js", media_type="application/javascript")


@app.get("/notes.js", include_in_schema=False)
def notes_script():
    return FileResponse(ASSETS / "notes.js", media_type="application/javascript")


@app.get("/incidents.js", include_in_schema=False)
def incidents_script():
    return FileResponse(ASSETS / "incidents.js", media_type="application/javascript")


@app.get("/timeline.js", include_in_schema=False)
def timeline_script():
    return FileResponse(ASSETS / "timeline.js", media_type="application/javascript")


@app.get("/wifi_health.js", include_in_schema=False)
def wifi_health_script():
    return FileResponse(ASSETS / "wifi_health.js", media_type="application/javascript")


@app.get("/fabric.js", include_in_schema=False)
def fabric_script():
    return FileResponse(ASSETS / "fabric.js", media_type="application/javascript")


@app.get("/cables.js", include_in_schema=False)
def cables_script():
    return FileResponse(ASSETS / "cables.js", media_type="application/javascript")


@app.get("/security_overview.js", include_in_schema=False)
def security_overview_script():
    return FileResponse(
        ASSETS / "security_overview.js", media_type="application/javascript"
    )


@app.get("/lan_threats.js", include_in_schema=False)
def lan_threats_script():
    return FileResponse(ASSETS / "lan_threats.js", media_type="application/javascript")


@app.get("/dns_blocking.js", include_in_schema=False)
def dns_blocking_js():
    return FileResponse(ASSETS / "dns_blocking.js", media_type="application/javascript")


@app.get("/firewall_feeds.js", include_in_schema=False)
def firewall_feeds_js():
    return FileResponse(
        ASSETS / "firewall_feeds.js", media_type="application/javascript"
    )


@app.get("/lookalikes.js", include_in_schema=False)
def lookalikes_js():
    return FileResponse(ASSETS / "lookalikes.js", media_type="application/javascript")


@app.get("/threat_feeds.js", include_in_schema=False)
def threat_feeds_script():
    return FileResponse(ASSETS / "threat_feeds.js", media_type="application/javascript")


@app.get("/assets.js", include_in_schema=False)
def lifecycle_script():
    return FileResponse(ASSETS / "assets.js", media_type="application/javascript")


@app.get("/replacement.js", include_in_schema=False)
def replacement_script():
    return FileResponse(ASSETS / "replacement.js", media_type="application/javascript")


@app.get("/auto_quarantine.js", include_in_schema=False)
def auto_quarantine_script():
    return FileResponse(
        ASSETS / "auto_quarantine.js", media_type="application/javascript"
    )


@app.get("/quarantine_network.js", include_in_schema=False)
def quarantine_network_script():
    return FileResponse(
        ASSETS / "quarantine_network.js", media_type="application/javascript"
    )


@app.get("/quarantine.js", include_in_schema=False)
def quarantine_script():
    return FileResponse(ASSETS / "quarantine.js", media_type="application/javascript")


@app.get("/clientdetail.js", include_in_schema=False)
def client_detail_script():
    return FileResponse(ASSETS / "clientdetail.js", media_type="application/javascript")


@app.get("/rollouts.js", include_in_schema=False)
def rollouts_script():
    return FileResponse(ASSETS / "rollouts.js", media_type="application/javascript")


@app.get("/schedules.js", include_in_schema=False)
def schedules_script():
    return FileResponse(ASSETS / "schedules.js", media_type="application/javascript")


@app.get("/vlans.js", include_in_schema=False)
def site_vlans_script():
    return FileResponse(ASSETS / "vlans.js", media_type="application/javascript")


@app.get("/operations.js", include_in_schema=False)
def operations_script():
    return FileResponse(ASSETS / "operations.js", media_type="application/javascript")


@app.get("/scenes.js", include_in_schema=False)
def scenes_script():
    return FileResponse(ASSETS / "scenes.js", media_type="application/javascript")


@app.get("/diagram3d.js", include_in_schema=False)
def diagram_3d_script():
    return FileResponse(ASSETS / "diagram3d.js", media_type="application/javascript")


@app.get("/race.js", include_in_schema=False)
def race_script():
    return FileResponse(ASSETS / "race.js", media_type="application/javascript")


@app.get("/diagram.js", include_in_schema=False)
def diagram_script():
    return FileResponse(ASSETS / "diagram.js", media_type="application/javascript")


@app.get("/rotation.js", include_in_schema=False)
def rotation_script():
    return FileResponse(ASSETS / "rotation.js", media_type="application/javascript")


@app.get("/approvals.js", include_in_schema=False)
def approvals_script():
    return FileResponse(ASSETS / "approvals.js", media_type="application/javascript")


@app.get("/audit_log.js", include_in_schema=False)
def audit_log_script():
    return FileResponse(ASSETS / "audit_log.js", media_type="application/javascript")


@app.get("/alerts.js", include_in_schema=False)
def alerts_script():
    return FileResponse(ASSETS / "alerts.js", media_type="application/javascript")


@app.get("/config_backups.js", include_in_schema=False)
def config_backups_script():
    return FileResponse(
        ASSETS / "config_backups.js", media_type="application/javascript"
    )


@app.get("/compliance.js", include_in_schema=False)
def compliance_script():
    return FileResponse(ASSETS / "compliance.js", media_type="application/javascript")


@app.get("/workflows.js", include_in_schema=False)
def workflow_script():
    return FileResponse(ASSETS / "workflows.js", media_type="application/javascript")


@app.get("/syslog.js", include_in_schema=False)
def syslog_script():
    return FileResponse(ASSETS / "syslog.js", media_type="application/javascript")


@app.get("/traffic.js", include_in_schema=False)
def traffic_script():
    return FileResponse(ASSETS / "traffic.js", media_type="application/javascript")


@app.get("/connectors.js", include_in_schema=False)
def connectors_script():
    return FileResponse(ASSETS / "connectors.js", media_type="application/javascript")


@app.get("/connector_stock.js", include_in_schema=False)
def connector_stock_script():
    return FileResponse(
        ASSETS / "connector_stock.js", media_type="application/javascript"
    )


@app.get("/connector_features.js", include_in_schema=False)
def connector_features_js():
    return FileResponse(
        ASSETS / "connector_features.js", media_type="application/javascript"
    )


@app.get("/connector_web.js", include_in_schema=False)
def connector_web_js():
    return FileResponse(
        ASSETS / "connector_web.js", media_type="application/javascript"
    )


@app.get("/connector_self.js", include_in_schema=False)
def connector_self_js():
    return FileResponse(
        ASSETS / "connector_self.js", media_type="application/javascript"
    )


@app.get("/sensor.js", include_in_schema=False)
def sensor_script():
    return FileResponse(ASSETS / "sensor.js", media_type="application/javascript")


@app.get("/packet_captures.js", include_in_schema=False)
def packet_captures_js():
    return FileResponse(
        ASSETS / "packet_captures.js", media_type="application/javascript"
    )


@app.get("/watchguard_setup.js", include_in_schema=False)
def watchguard_setup_script():
    return FileResponse(
        ASSETS / "watchguard_setup.js", media_type="application/javascript"
    )


@app.get("/site_vpn.js", include_in_schema=False)
def site_vpn_js():
    return FileResponse(ASSETS / "site_vpn.js", media_type="application/javascript")


@app.get("/add_firewall.js", include_in_schema=False)
def add_firewall_script():
    return FileResponse(ASSETS / "add_firewall.js", media_type="application/javascript")


@app.get("/unifi_hosted.js", include_in_schema=False)
def unifi_hosted_script():
    return FileResponse(ASSETS / "unifi_hosted.js", media_type="application/javascript")


@app.get("/meraki_networks.js", include_in_schema=False)
def meraki_networks_script():
    return FileResponse(
        ASSETS / "meraki_networks.js", media_type="application/javascript"
    )


@app.get("/pings.js", include_in_schema=False)
def pings_script():
    return FileResponse(ASSETS / "pings.js", media_type="application/javascript")


@app.get("/device_tests.js", include_in_schema=False)
def device_tests_js():
    return FileResponse(ASSETS / "device_tests.js", media_type="application/javascript")


@app.get("/dns_lookups.js", include_in_schema=False)
def dns_lookups_js():
    return FileResponse(ASSETS / "dns_lookups.js", media_type="application/javascript")


@app.get("/port_mirror.js", include_in_schema=False)
def port_mirror_js():
    return FileResponse(ASSETS / "port_mirror.js", media_type="application/javascript")


@app.get("/call_quality.js", include_in_schema=False)
def call_quality_js():
    return FileResponse(ASSETS / "call_quality.js", media_type="application/javascript")


@app.get("/plugins.js", include_in_schema=False)
def plugins_js():
    return FileResponse(ASSETS / "plugins.js", media_type="application/javascript")


@app.get("/flare.js", include_in_schema=False)
def flare_js():
    return FileResponse(ASSETS / "flare.js", media_type="application/javascript")


@app.get("/decoys.js", include_in_schema=False)
def decoys_js():
    return FileResponse(ASSETS / "decoys.js", media_type="application/javascript")


@app.get("/intrusion.js", include_in_schema=False)
def intrusion_js():
    return FileResponse(ASSETS / "intrusion.js", media_type="application/javascript")


@app.get("/segmentation.js", include_in_schema=False)
def segmentation_js():
    return FileResponse(ASSETS / "segmentation.js", media_type="application/javascript")


@app.get("/exposure.js", include_in_schema=False)
def exposure_js():
    return FileResponse(ASSETS / "exposure.js", media_type="application/javascript")


@app.get("/decrypted.js", include_in_schema=False)
def decrypted_js():
    return FileResponse(ASSETS / "decrypted.js", media_type="application/javascript")


@app.get("/flows.js", include_in_schema=False)
def flows_script():
    return FileResponse(ASSETS / "flows.js", media_type="application/javascript")


@app.get("/firewall_rules.js", include_in_schema=False)
def firewall_rules_script():
    return FileResponse(
        ASSETS / "firewall_rules.js", media_type="application/javascript"
    )


@app.get("/vpnclients.js", include_in_schema=False)
def vpn_clients_script():
    return FileResponse(ASSETS / "vpnclients.js", media_type="application/javascript")


@app.get("/radius.js", include_in_schema=False)
def radius_script():
    return FileResponse(ASSETS / "radius.js", media_type="application/javascript")


@app.get("/synthetics.js", include_in_schema=False)
def synthetics_script():
    return FileResponse(ASSETS / "synthetics.js", media_type="application/javascript")


@app.get("/firewall.js", include_in_schema=False)
def firewall_script():
    return FileResponse(ASSETS / "firewall.js", media_type="application/javascript")


@app.get("/offboard.js", include_in_schema=False)
def offboard_script():
    return FileResponse(ASSETS / "offboard.js", media_type="application/javascript")


@app.get("/commands.js", include_in_schema=False)
def commands_script():
    return FileResponse(ASSETS / "commands.js", media_type="application/javascript")


@app.get("/automations.css", include_in_schema=False)
def automation_styles():
    return FileResponse(ASSETS / "automations.css", media_type="text/css")


@app.get("/workflows.css", include_in_schema=False)
def workflow_styles():
    return FileResponse(ASSETS / "workflows.css", media_type="text/css")


@app.get("/local_ai.js", include_in_schema=False)
def local_ai_script():
    return FileResponse(ASSETS / "local_ai.js", media_type="application/javascript")


@app.get("/local_ai.css", include_in_schema=False)
def local_ai_style():
    return FileResponse(ASSETS / "local_ai.css", media_type="text/css")


@app.get("/motion.css", include_in_schema=False)
def motion_style():
    return FileResponse(ASSETS / "motion.css", media_type="text/css")


@app.get("/settings.js", include_in_schema=False)
def settings_script():
    return FileResponse(ASSETS / "settings.js", media_type="application/javascript")


@app.get("/signin_setup.js", include_in_schema=False)
def signin_setup_script():
    return FileResponse(ASSETS / "signin_setup.js", media_type="application/javascript")


@app.get("/onboarding.js", include_in_schema=False)
def onboarding_script():
    return FileResponse(ASSETS / "onboarding.js", media_type="application/javascript")


@app.get("/administrators.js", include_in_schema=False)
def administrators_script():
    return FileResponse(
        ASSETS / "administrators.js", media_type="application/javascript"
    )


@app.get("/access_setup.js", include_in_schema=False)
def access_setup_script():
    return FileResponse(ASSETS / "access_setup.js", media_type="application/javascript")


@app.get("/sso.js", include_in_schema=False)
def sso_script():
    return FileResponse(ASSETS / "sso.js")


@app.get("/switch.js", include_in_schema=False)
def switch_script():
    return FileResponse(ASSETS / "switch.js", media_type="application/javascript")


@app.get("/firewallsetup.js", include_in_schema=False)
def firewallsetup_js():
    return FileResponse(
        ASSETS / "firewallsetup.js", media_type="application/javascript"
    )


@app.get("/wirelesssetup.js", include_in_schema=False)
def wirelesssetup_js():
    return FileResponse(
        ASSETS / "wirelesssetup.js", media_type="application/javascript"
    )


@app.get("/unifisetup.js", include_in_schema=False)
def unifisetup_js():
    return FileResponse(ASSETS / "unifisetup.js", media_type="application/javascript")


@app.get("/switchsetup.js", include_in_schema=False)
def switchsetup_js():
    return FileResponse(ASSETS / "switchsetup.js", media_type="application/javascript")


@app.get("/portconfig.js", include_in_schema=False)
def port_config_script():
    return FileResponse(ASSETS / "portconfig.js", media_type="application/javascript")


@app.get("/vendor/{asset}", include_in_schema=False)
def terminal_asset(
    asset: Literal[
        "xterm.js",
        "addon-fit.js",
        "xterm.css",
        "three.js",
        "three-LICENSE.txt",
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


@app.get("/switch_models.js", include_in_schema=False)
def switch_models():
    return FileResponse(
        ASSETS / "switch_models.js", media_type="application/javascript"
    )


@app.get("/style.css", include_in_schema=False)
def style():
    return FileResponse(ASSETS / "style.css", media_type="text/css")


@app.get("/security.png", include_in_schema=False)
def security_art():
    return FileResponse(ASSETS / "security.png", media_type="image/png")


@app.get("/navigation.png", include_in_schema=False)
def navigation_art():
    return FileResponse(ASSETS / "navigation.png", media_type="image/png")


@app.get("/wizards.png", include_in_schema=False)
def wizards_art():
    return FileResponse(ASSETS / "wizards.png", media_type="image/png")


@app.get("/stratum.png", include_in_schema=False)
def logo():
    return FileResponse(ASSETS / "stratum.png", media_type="image/png")


@app.get("/fabric.svg", include_in_schema=False)
def fabric_picture():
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
    t = now()
    key = token(security.cookie(request, "session"))
    with engine.begin() as c:
        row = (
            run(
                c,
                """SELECT name,role,seen,access_ref,access_app,kept,verified,
                created,sso_provider,sso_checked FROM sessions
                JOIN users ON owner=name
                WHERE token=:k AND expires>:t AND disabled IS NULL""",
                k=key,
                t=t,
            )
            .mappings()
            .first()
        )
        app, ident = getattr(request.state, "access", (None, None))
        problem = row and cf_access.session_problem(
            cf_access.state(), app, ident, row["access_ref"], row["access_app"]
        )
        if problem:
            if problem in ("conflict", "signed_out"):
                # Another identity, or Access sign-in switched off: end it.
                run(c, "DELETE FROM sessions WHERE token=:k", k=key)
            row = None
        kept = bool(row and row["kept"])
        locked = kept and signin.locked(row, t)
        if row and (
            signin.over(c, row, t)
            if kept
            else row["seen"] and row["seen"] < t - security.idle_seconds()
        ):
            run(c, "DELETE FROM sessions WHERE token=:k", k=key)
            row = None
        elif row and locked and row["verified"]:
            # Locked from here on, however active it is, until the person confirms.
            run(
                c,
                """UPDATE sessions SET seen=:t,verified=NULL
                WHERE token=:k AND verified=:v AND seen=:s""",
                t=t,
                k=key,
                v=row["verified"],
                s=row["seen"],
            )
        elif row and (not row["seen"] or row["seen"] < t - 60):
            run(c, "UPDATE sessions SET seen=:t WHERE token=:k", t=t, k=key)
    if not row:
        raise HTTPException(401, "Sign in required")
    if (
        locked
        and request.method not in SAFE_METHODS
        and not signin.OPEN.fullmatch(request.url.path)
    ):
        raise signin.Confirm()
    account = {
        "name": row["name"],
        "role": row["role"],
        "access_app": row["access_app"],
    }
    if row["access_app"] and not app["internal"]:
        # A customer's address: that organization only, never platform rights.
        account |= {"role": "viewer", "app_tenant": app["tenant"]}
    return account


CurrentUser = Annotated[dict, Depends(who)]


def active(request: Request, account: CurrentUser):
    with engine.connect() as c:
        return access.context(
            c,
            account,
            request.headers.get("X-Stratum-Organization"),
            unquote(request.headers.get("X-Stratum-Site") or "") or None,
        )


ScopedUser = Annotated[dict, Depends(active)]


@app.get("/openapi.json", include_in_schema=False)
def api_schema(user: CurrentUser):
    return app.openapi()


class Credentials(BaseModel):
    # UniFi consoles add ";pin=<sha256>;port=<n>" after the UniFi site name.
    username: str = Field(min_length=1, max_length=180)
    password: SecretStr = Field(min_length=1, max_length=512)


class Login(Credentials):
    # A 6-digit authenticator code or a recovery code.
    code: str | None = Field(default=None, max_length=32)
    # Stay signed in on this device (signin.py).
    keep: bool = False


def device_address(platform, address, username):
    """A management IPv4 address, or for a Meraki organization its Dashboard API
    host (stored as ``<host>/<organization>``, see meraki.py)."""
    if platform == "meraki":
        return meraki.stored_address(address, username)
    return str(IPv4Address(str(address).strip()))


class Device(Credentials):
    name: str = Field(pattern=r"^[\w.-]{1,64}$")
    # A management IPv4 address; for Meraki, the Dashboard API host.
    address: str = Field(min_length=1, max_length=64)
    # The third line can be a PAN-OS API key, which can be long.
    password: SecretStr = Field(min_length=1, max_length=2100)
    site: str = Field(min_length=1, max_length=80)
    platform: Literal[platforms.ENROLLABLE] = "nxos"  # type: ignore[valid-type]
    # Let Stratum make an account of its own with this login (service_accounts.py).
    own_account: bool = False

    @model_validator(mode="after")
    def managed_address(self):
        self.address = device_address(self.platform, self.address, self.username)
        return self


@app.exception_handler(signin.Confirm)
async def confirm_needed(request, exc):
    """A session that was kept for days asks who is there before it changes anything."""
    return JSONResponse(
        status_code=403, content={"detail": signin.CONFIRM, "confirm": True}
    )


@app.exception_handler(OperationalError)
async def database_unreachable(request, exc):
    # The database is failing over or briefly unreachable. The pool was reset
    # (db.watch_failover); the next request connects through the virtual IP again.
    return JSONResponse(
        status_code=503,
        content={
            "detail": "The database is not answering right now, usually during a "
            "failover. Try again in a few seconds."
        },
        headers={"Retry-After": "5"},
    )


@app.exception_handler(DBAPIError)
async def database_error(request, exc):
    if getattr(exc, "connection_invalidated", False) or failover_error(exc):
        return await database_unreachable(request, exc)
    raise exc


@app.exception_handler(DataError)
@app.exception_handler(OverflowError)
async def unusable_value(request, exc):
    # A number past 64 bits or a NUL character: SQLite's driver raises OverflowError,
    # PostgreSQL's a DataError. Nothing was written.
    return JSONResponse(
        status_code=422,
        content={
            "detail": "A value in this request is too large or has characters that "
            "cannot be stored."
        },
    )


@app.exception_handler(IntegrityError)
async def conflict(request, exc):
    return JSONResponse(
        status_code=409,
        content={"detail": "Name already in use or invalid site assignment"},
    )


def password_matches(c, username, password):
    """Constant work whether or not the account exists. Bounded concurrency."""
    stored = (
        run(c, "SELECT digest FROM users WHERE name=:n", n=username).scalar()
        or "missing.invalid"
    )
    with security.hashing:
        computed = digest(password, stored.split(".")[0])
    return secrets.compare_digest(stored, computed)


def cookie(request, response, name, value, seconds):
    response.set_cookie(
        security.cookie_name(request, name),
        value,
        httponly=True,
        samesite="strict",
        secure=security.secure_cookies(),
        max_age=seconds,
        path="/",
    )


def forget_cookie(request, response, name):
    response.delete_cookie(
        security.cookie_name(request, name),
        path="/",
        secure=security.secure_cookies(),
        httponly=True,
        samesite="strict",
    )


def start_session(
    c, response, username, request, access_ref=None, access_app=None, keep=False
):
    key = secrets.token_urlsafe(32)
    t = now()
    # Cloudflare Access decides how long a sign-in there lasts (cf_access.py).
    seconds = signin.lifetime(c, username) if keep and not access_ref else 0
    kept = seconds > 0
    seconds = seconds or security.SESSION_SECONDS
    run(c, "DELETE FROM sessions WHERE expires<=:t", t=t)
    # Signing in again on a device replaces its session. Its phone stays known.
    old = token(security.cookie(request, "session"))
    run(c, "DELETE FROM sessions WHERE token=:k AND owner=:n", k=old, n=username)
    run(
        c,
        """INSERT INTO sessions(token,owner,expires,created,seen,access_ref,access_app,
        kept,verified,label) VALUES(:k,:n,:e,:t,:t,:r,:a,:kept,:t,:l)""",
        k=token(key),
        n=username,
        e=t + seconds,
        t=t,
        r=access_ref,
        a=access_app,
        kept=int(kept),
        l=signin.device(request.headers.get("user-agent", "")),
    )
    run(
        c,
        "UPDATE push_phones SET session=:k WHERE session=:o AND owner=:n",
        k=token(key),
        o=old,
        n=username,
    )
    run(c, "UPDATE users SET last_login=:t WHERE name=:n", t=t, n=username)
    cookie(request, response, "session", key, seconds)


def mfa_required(c, username):
    policy = security.mfa_policy()
    if policy == "all":
        return True
    if policy == "admins":
        return bool(
            run(
                c,
                """SELECT 1 FROM users u WHERE u.name=:n AND (u.role='admin' OR EXISTS
                (SELECT 1 FROM memberships m WHERE m.username=u.name AND m.role='admin'))""",
                n=username,
            ).first()
        )
    return False


def second_factor(c, username, code):
    """Check a TOTP or recovery code for an enrolled account and consume it."""
    row = (
        run(
            c,
            "SELECT mfa_secret,mfa_step,mfa_recovery FROM users WHERE name=:n",
            n=username,
        )
        .mappings()
        .first()
    )
    secret = vault().decrypt(row["mfa_secret"].encode()).decode()
    step = security.verify_totp(secret, code or "", row["mfa_step"])
    if step is not None:
        # Conditional update: two requests cannot both spend the same step.
        return bool(
            run(
                c,
                """UPDATE users SET mfa_step=:s WHERE name=:n
                AND (mfa_step IS NULL OR mfa_step<:s)""",
                s=step,
                n=username,
            ).rowcount
        )
    remaining = security.use_recovery(
        json.loads(row["mfa_recovery"] or "[]"), code or ""
    )
    if remaining is None:
        return False
    if not run(
        c,
        "UPDATE users SET mfa_recovery=:r WHERE name=:n AND mfa_recovery=:old",
        r=json.dumps(remaining),
        n=username,
        old=row["mfa_recovery"],
    ).rowcount:
        # Another sign-in spent a code at the same moment: never accept one twice.
        return False
    log(c, username, "recovery code used", f"{len(remaining)} left")
    return True


# Marks a browser that signed in before (security.new_device). Not a sign-in.
DEVICE = "stratum_device"


def remember_device(request, response, username):
    cookie(
        request,
        response,
        DEVICE,
        security.new_device(username),
        security.DEVICE_DAYS * 86400,
    )


MFA_PROMPT = "Enter the 6-digit code from your authenticator app, or a recovery code."


@app.post("/login")
def login(data: Login, request: Request, response: Response):
    ip = security.client_ip(request)
    if not cf_access.password_allowed(request):
        raise HTTPException(
            403,
            "Sign in with your organization's Microsoft 365 account on this address.",
        )
    device = security.known_device(data.username, security.cookie(request, DEVICE))
    if security.throttle(ip, device):
        raise HTTPException(429, "Too many sign-in attempts. Try again in a minute.")
    with engine.begin() as c:
        if security.blocked(c, ip, data.username, device):
            log(c, data.username, "login blocked", ip)
            refused = True
        else:
            refused = False
    if refused:
        raise HTTPException(
            429, "Too many failed sign-ins. Wait 15 minutes, then try again."
        )
    with engine.connect() as c:
        ok = password_matches(c, data.username, data.password.get_secret_value())
    outcome = None
    with engine.begin() as c:
        if ok:
            ok = bool(
                run(
                    c,
                    """SELECT 1 FROM users u WHERE u.name=:n AND
              (u.role='admin' OR EXISTS (SELECT 1 FROM memberships m WHERE m.username=u.name))
              AND u.sso_provider IS NULL AND u.disabled IS NULL
              AND (u.role='admin' OR :everyone=1)""",
                    n=data.username,
                    everyone=int(sso.local_policy(c) == "everyone"),
                ).scalar()
            )
        enrolled = ok and bool(
            run(
                c, "SELECT mfa_secret FROM users WHERE name=:n", n=data.username
            ).scalar()
        )
        if ok and enrolled and not data.code:
            outcome = "code needed"
        elif ok and enrolled and not second_factor(c, data.username, data.code):
            ok, outcome = False, "code failed"
        if outcome == "code needed":
            pass
        elif ok:
            security.succeeded(c, ip, data.username, device)
            if not enrolled and mfa_required(c, data.username):
                # Password checked. The account may only set up a second factor.
                key = secrets.token_urlsafe(32)
                run(c, "DELETE FROM setup_sessions WHERE expires<=:t", t=now())
                run(
                    c,
                    "INSERT INTO setup_sessions(token,owner,expires) VALUES(:k,:n,:e)",
                    k=token(key),
                    n=data.username,
                    e=now() + security.SETUP_SECONDS,
                )
                cookie(request, response, "stratum_setup", key, security.SETUP_SECONDS)
                log(c, data.username, "login (setup required)", ip)
                outcome = "setup"
            else:
                log(c, data.username, "login", ip, detail={"method": "Password"})
                start_session(c, response, data.username, request, keep=data.keep)
                if not device:
                    remember_device(request, response, data.username)
        else:
            security.failed(c, ip, data.username, device)
            log(
                c,
                data.username,
                "login failed",
                ip,
                detail={
                    "method": "Password",
                    "reason": "The second-step code did not work"
                    if outcome == "code failed"
                    else "Wrong name or password, or password sign-in is not allowed",
                },
            )
    if outcome == "code needed":
        return JSONResponse(
            status_code=401, content={"detail": MFA_PROMPT, "mfa": True}
        )
    if outcome == "code failed":
        return JSONResponse(
            status_code=401,
            content={"detail": "That code did not work. " + MFA_PROMPT, "mfa": True},
        )
    if not ok:
        raise HTTPException(401, "Invalid credentials")
    if outcome == "setup":
        return {"mfa_setup": True}
    return True


@app.post("/auth/passkey/options")
def passkey_options(request: Request):
    if not cf_access.password_allowed(request):
        raise HTTPException(403, "This address signs in through Cloudflare Access.")
    if security.throttle(security.client_ip(request)):
        raise HTTPException(429, "Too many sign-in attempts. Try again in a minute.")
    with engine.begin() as c:
        return signin.ask(c, request)


@app.post("/auth/passkey")
def passkey_login(data: signin.Passkey, request: Request, response: Response):
    """Sign in with a passkey. The device checked the person, so there is no second
    step. The account must still be allowed to sign in."""
    ip = security.client_ip(request)
    if not cf_access.password_allowed(request):
        raise HTTPException(403, "This address signs in through Cloudflare Access.")
    if security.throttle(ip):
        raise HTTPException(429, "Too many sign-in attempts. Try again in a minute.")
    problem = None
    with engine.begin() as c:
        username = signin.check(c, request, data.credential)
        if not username:
            problem = "This passkey is not known here. Sign in another way."
            log(
                c,
                "unknown",
                "login failed",
                ip,
                detail={"method": "Passkey", "reason": "The passkey is not known"},
            )
        else:
            problem = passkey_refused(c, username)
            if problem:
                log(
                    c,
                    username,
                    "login failed",
                    ip,
                    detail={"method": "Passkey", "reason": problem},
                )
            else:
                log(c, username, "login", ip, detail={"method": "Passkey"})
                start_session(c, response, username, request, keep=data.keep)
    if problem:
        raise HTTPException(401, problem)
    return True


def passkey_refused(c, username) -> str | None:
    """Why this account may not sign in with its passkey now, or None."""
    row = run(
        c,
        """SELECT role,disabled,sso_provider,EXISTS
        (SELECT 1 FROM memberships m WHERE m.username=u.name) AS member
        FROM users u WHERE name=:n""",
        n=username,
    ).first()
    if row.disabled or not (row.role == "admin" or row.member):
        return "This account cannot sign in. Ask your administrator."
    if row.sso_provider:
        if row.sso_provider not in {p["id"] for p in sso.enabled(c)}:
            return "This account's sign-in method is turned off."
        if not signin.confirmed(c, username):
            return (
                "It is time to sign in with your organization's account once. "
                "Your passkey works again after that."
            )
    elif row.role != "admin" and sso.local_policy(c) != "everyone":
        return "Sign in with your organization's account."
    return None


@app.post("/logout")
def logout(request: Request, response: Response, user: CurrentUser):
    with engine.begin() as c:
        run(
            c,
            "DELETE FROM sessions WHERE token=:k",
            k=token(security.cookie(request, "session")),
        )
        log(c, user["name"], "logout")
    forget_cookie(request, response, "session")
    app, _ = request.state.access
    if user.get("access_app") and app:
        # Stay signed out here until the person chooses to sign in again, and
        # end the Cloudflare Access session too.
        cookie(request, response, cf_access.SIGNED_OUT, "1", 86400)
        return {"access_logout": f"https://{app['hostname']}/cdn-cgi/access/logout"}
    return True


# ------------------------------------------------------------ own account


def holder(request: Request):
    """The signed-in account, or one that must finish setting up a second factor."""
    try:
        return {"name": who(request)["name"], "setup": False}
    except HTTPException:
        setup = security.cookie(request, "stratum_setup")
        if not setup:
            raise
    with engine.connect() as c:
        name = run(
            c,
            "SELECT owner FROM setup_sessions WHERE token=:k AND expires>:t",
            k=token(setup),
            t=now(),
        ).scalar()
    if not name:
        raise HTTPException(401, "Sign in required")
    return {"name": name, "setup": True}


AccountHolder = Annotated[dict, Depends(holder)]


@app.get("/account")
def account(holder: AccountHolder, request: Request):
    with engine.connect() as c:
        row = (
            run(
                c,
                """SELECT mfa_secret,mfa_recovery,sso_provider,email,display_name
                FROM users WHERE name=:n""",
                n=holder["name"],
            )
            .mappings()
            .one()
        )
        required = mfa_required(c, holder["name"])
        method = (
            sso.connection(sso.read(c)[0], row["sso_provider"])
            if row["sso_provider"]
            else None
        )
        picture = profile_pictures.revision(c, holder["name"])
        devices = signin.sessions(
            c, holder["name"], token(security.cookie(request, "session"))
        )
        keys = signin.passkeys(c, holder["name"])
        keep_days = signin.days(c)
    return {
        "name": holder["name"],
        "picture": picture,
        "display_name": row["display_name"],
        "email": row["email"],
        "sessions": len(devices),
        "devices": [] if holder["setup"] else devices,
        "passkeys": [] if holder["setup"] else keys,
        # Cloudflare Access signs people in by itself.
        "passkeys_offered": cf_access.password_allowed(request),
        "keep_days": keep_days,
        "mfa": bool(row["mfa_secret"]),
        "mfa_required": required,
        "setup": holder["setup"],
        "recovery_left": len(json.loads(row["mfa_recovery"] or "[]"))
        if row["mfa_secret"]
        else 0,
        "idle_minutes": security.idle_seconds() // 60,
        # Accounts from single sign-on have no Stratum password or authenticator.
        "sso": row["sso_provider"],
        "sso_label": (method or {}).get("label", "single sign-on"),
    }


class Reauth(BaseModel):
    password: SecretStr | None = Field(default=None, max_length=512)


def reauthenticate(request, name, password):
    """Recent proof of the password for sensitive account changes."""
    ip = security.client_ip(request)
    device = security.known_device(name, security.cookie(request, DEVICE))
    if security.throttle(ip, device):
        raise HTTPException(429, "Too many attempts. Try again in a minute.")
    with engine.connect() as c:
        if security.blocked(c, ip, name, device):
            raise HTTPException(429, "Too many failed attempts. Wait 15 minutes.")
        ok = bool(password) and password_matches(c, name, password)
    if not ok:
        with engine.begin() as c:
            security.failed(c, ip, name, device)
            log(c, name, "password check failed", ip)
        raise HTTPException(403, "The current password is not correct.")


@app.post("/account/mfa/start")
def mfa_start(data: Reauth, holder: AccountHolder, request: Request):
    if not holder["setup"]:
        reauthenticate(
            request,
            holder["name"],
            data.password.get_secret_value() if data.password else "",
        )
    secret = security.new_secret()
    with engine.begin() as c:
        if run(
            c, "SELECT mfa_secret FROM users WHERE name=:n", n=holder["name"]
        ).scalar():
            raise HTTPException(409, "Two-step sign-in is already on.")
        run(
            c,
            "UPDATE users SET mfa_pending=:p WHERE name=:n",
            p=vault().encrypt(secret.encode()).decode(),
            n=holder["name"],
        )
    uri = security.provisioning_uri(secret, holder["name"])
    return {"secret": secret, "uri": uri, "qr": security.qr_svg(uri)}


class Code(BaseModel):
    code: str = Field(min_length=6, max_length=32)


@app.post("/account/mfa/confirm")
def mfa_confirm(
    data: Code, holder: AccountHolder, request: Request, response: Response
):
    with engine.begin() as c:
        pending = run(
            c, "SELECT mfa_pending FROM users WHERE name=:n", n=holder["name"]
        ).scalar()
        if not pending:
            raise HTTPException(409, "Start two-step sign-in setup again.")
        secret = vault().decrypt(pending.encode()).decode()
        step = security.verify_totp(secret, data.code, None)
        if step is None:
            outcome = None
        else:
            codes, hashed = security.recovery_codes()
            run(
                c,
                """UPDATE users SET mfa_secret=:s,mfa_pending=NULL,mfa_step=:step,
                mfa_recovery=:r WHERE name=:n""",
                s=pending,
                step=step,
                r=json.dumps(hashed),
                n=holder["name"],
            )
            # Every other session predates the second factor. End them.
            current = token(security.cookie(request, "session"))
            run(
                c,
                "DELETE FROM sessions WHERE owner=:n AND token<>:k",
                n=holder["name"],
                k=current,
            )
            run(c, "DELETE FROM setup_sessions WHERE owner=:n", n=holder["name"])
            access.forget_phones(c, holder["name"])
            log(c, holder["name"], "two-step sign-in on", security.client_ip(request))
            if holder["setup"]:
                start_session(c, response, holder["name"], request)
                remember_device(request, response, holder["name"])
                forget_cookie(request, response, "stratum_setup")
            outcome = codes
    if outcome is None:
        raise HTTPException(
            422, "That code did not match. Check the time on your phone."
        )
    return {"recovery": outcome}


class Disable(BaseModel):
    password: SecretStr = Field(min_length=1, max_length=512)
    code: str = Field(min_length=6, max_length=32)


@app.post("/account/mfa/disable")
def mfa_disable(data: Disable, user: CurrentUser, request: Request):
    reauthenticate(request, user["name"], data.password.get_secret_value())
    with engine.begin() as c:
        if mfa_required(c, user["name"]):
            raise HTTPException(409, "This server requires two-step sign-in.")
        if not run(
            c, "SELECT mfa_secret FROM users WHERE name=:n", n=user["name"]
        ).scalar():
            raise HTTPException(409, "Two-step sign-in is already off.")
        ok = second_factor(c, user["name"], data.code)
        if ok:
            run(
                c,
                """UPDATE users SET mfa_secret=NULL,mfa_pending=NULL,mfa_step=NULL,
                mfa_recovery=NULL WHERE name=:n""",
                n=user["name"],
            )
            log(c, user["name"], "two-step sign-in off", security.client_ip(request))
    if not ok:
        raise HTTPException(403, "That code did not work.")
    return True


class PasswordChange(BaseModel):
    current: SecretStr = Field(min_length=1, max_length=512)
    new: SecretStr = Field(min_length=1, max_length=512)


@app.post("/account/password")
def change_password(data: PasswordChange, user: CurrentUser, request: Request):
    reauthenticate(request, user["name"], data.current.get_secret_value())
    new = data.new.get_secret_value()
    problem = security.password_problem(new, user["name"])
    if problem:
        raise HTTPException(422, problem)
    with security.hashing:
        hashed = digest(new)
    with engine.begin() as c:
        run(c, "UPDATE users SET digest=:d WHERE name=:n", d=hashed, n=user["name"])
        run(
            c,
            "DELETE FROM sessions WHERE owner=:n AND token<>:k",
            n=user["name"],
            k=token(security.cookie(request, "session")),
        )
        access.forget_phones(c, user["name"])
        log(c, user["name"], "change password", security.client_ip(request))
    return True


@app.post("/account/sessions/revoke")
def end_other_sessions(user: CurrentUser, request: Request):
    with engine.begin() as c:
        ended = run(
            c,
            "DELETE FROM sessions WHERE owner=:n AND token<>:k",
            n=user["name"],
            k=token(security.cookie(request, "session")),
        ).rowcount
        phones = access.forget_phones(c, user["name"])
        log(c, user["name"], "sign out other sessions", str(ended))
    return {"ended": ended, "phones": phones}


@app.post("/account/sessions/end")
def end_one_session(data: signin.SessionId, user: CurrentUser, request: Request):
    with engine.begin() as c:
        return signin.end_session(
            c, user["name"], data, token(security.cookie(request, "session"))
        )


@app.post("/account/confirm/options")
def confirm_options(user: CurrentUser, request: Request):
    with engine.begin() as c:
        return signin.ask(c, request, user["name"])


@app.get("/account/confirm")
def confirm_ways(user: CurrentUser, request: Request):
    """How this person can prove who they are at this address."""
    with engine.connect() as c:
        provider = run(
            c, "SELECT sso_provider FROM users WHERE name=:n", n=user["name"]
        ).scalar()
        item = sso.connection(sso.read(c)[0], provider) if provider else None
        host = cf_access.request_host(request)
        return {
            "passkey": any(k["rp"] == host for k in signin.passkeys(c, user["name"])),
            "password": not provider,
            "sso": {"id": provider, "label": item["label"]} if item else None,
        }


@app.post("/account/confirm")
def confirm_person(data: signin.Proof, user: CurrentUser, request: Request):
    """Unlock a kept session, or prove who you are before adding a passkey."""
    name, ip = user["name"], security.client_ip(request)
    if data.credential:
        if security.throttle(ip):
            raise HTTPException(429, "Too many attempts. Try again in a minute.")
        with engine.begin() as c:
            ok = signin.check(c, request, data.credential, name) == name
        if not ok:
            raise HTTPException(403, "This passkey does not belong to your account.")
    else:
        with engine.connect() as c:
            if run(c, "SELECT sso_provider FROM users WHERE name=:n", n=name).scalar():
                raise HTTPException(
                    403, "Sign in again with your organization's account."
                )
        reauthenticate(
            request, name, data.password.get_secret_value() if data.password else ""
        )
    with engine.begin() as c:
        run(
            c,
            "UPDATE sessions SET verified=:t,seen=:t WHERE token=:k",
            t=now(),
            k=token(security.cookie(request, "session")),
        )
        log(
            c,
            name,
            "identity confirmed",
            ip,
            detail={"method": "Passkey" if data.credential else "Password"},
        )
    return True


def just_proved(user, request):
    """Adding a passkey opens a lasting way in: only right after a sign-in or check."""
    if not cf_access.password_allowed(request):
        raise HTTPException(409, "This address signs in through Cloudflare Access.")
    with engine.connect() as c:
        verified = run(
            c,
            "SELECT verified FROM sessions WHERE token=:k",
            k=token(security.cookie(request, "session")),
        ).scalar()
    if not verified or verified < now() - signin.RECENT:
        raise signin.Confirm()


@app.post("/account/passkeys/options")
def new_passkey_options(user: CurrentUser, request: Request):
    just_proved(user, request)
    with engine.begin() as c:
        return signin.begin(c, request, user["name"])


@app.post("/account/passkeys")
def add_passkey(data: signin.NewPasskey, user: CurrentUser, request: Request):
    just_proved(user, request)
    with engine.begin() as c:
        return {"passkeys": signin.add(c, request, user["name"], data)}


@app.post("/account/passkeys/remove")
def remove_passkey(data: signin.PasskeyId, user: CurrentUser):
    with engine.begin() as c:
        return {"passkeys": signin.remove(c, user["name"], data)}


@app.get("/settings/stay-signed-in")
def stay_signed_in(user: ScopedUser):
    with engine.connect() as c:
        return signin.setting(user, c)


@app.post("/settings/stay-signed-in")
def save_stay_signed_in(data: signin.Keep, user: ScopedUser):
    with engine.begin() as c:
        return signin.save_setting(user, c, data)


@app.post("/account/profile")
def set_account_profile(data: administrators.OwnProfile, user: CurrentUser):
    with engine.begin() as c:
        return administrators.own_profile(c, user["name"], data)


@app.get("/account/picture")
def account_picture(user: ScopedUser, username: str = ""):
    with engine.connect() as c:
        return profile_pictures.read(c, user, username or user["name"])


@app.post("/account/picture")
def set_account_picture(data: profile_pictures.Picture, user: CurrentUser):
    with engine.begin() as c:
        return profile_pictures.save(c, user["name"], data)


@app.post("/account/picture/remove")
def remove_account_picture(user: CurrentUser):
    with engine.begin() as c:
        return profile_pictures.remove(c, user["name"])


class ReleaseSeen(BaseModel, extra="forbid"):
    release: str = Field(pattern=r"^[0-9a-f]{12}$")
    previous: str = Field(pattern=r"^(?:[0-9a-f]{12})?$")


@app.post("/account/release-seen")
def release_seen(data: ReleaseSeen, user: CurrentUser):
    # A delayed dismissal in an older tab cannot overwrite a newer acknowledgement.
    with engine.begin() as c:
        run(
            c,
            "UPDATE users SET release_seen=:release WHERE name=:name AND release_seen=:previous",
            name=user["name"],
            release=data.release,
            previous=data.previous,
        )
    return {"ok": True}


def _accepts_gzip(request: Request) -> bool:
    for header in request.headers.getlist("accept-encoding"):
        for value in header.lower().split(","):
            coding, _, weight = value.partition(";")
            if coding.strip() == "gzip":
                if not weight:
                    return True
                try:
                    return (
                        weight.strip().startswith("q=")
                        and 0 < float(weight.strip()[2:]) <= 1
                    )
                except ValueError:
                    return False
    return False


@app.get("/inventory")
def inventory(request: Request, user: ScopedUser):
    with engine.connect() as c:
        sites = (
            run(
                c,
                """SELECT name,location,networks,tags,timezone,latitude,longitude,
              EXISTS(SELECT 1 FROM remote_sites r WHERE r.tenant=sites.tenant AND r.site=sites.name) AS remote,
              (SELECT COUNT(*) FROM site_connectors a WHERE a.tenant=sites.tenant AND a.site=sites.name
                  AND a.session_id IS NOT NULL AND a.revoked IS NULL AND a.last_seen>:cut) AS connected
          FROM sites WHERE tenant=:tenant ORDER BY name""",
                cut=now() - connectors.OFFLINE_SECONDS,
                tenant=user["tenant"],
            )
            .mappings()
            .all()
        )
        # Without organization access, the site list holds only the sites granted.
        if user["sites"] is not None:
            sites = [s for s in sites if s.name in user["sites"]]
        current = [s for s in sites if not user["scope"] or s.name == user["scope"]]
        org_nets, seen, guide_hidden, display_name = run(
            c,
            """SELECT networks, (SELECT release_seen FROM users WHERE name=:owner),
            (SELECT hidden FROM setup_guides g WHERE g.tenant=organizations.id),
            (SELECT display_name FROM users WHERE name=:owner)
            FROM organizations WHERE id=:t""",
            t=user["tenant"],
            owner=user["name"],
        ).one()
        picture = profile_pictures.revision(c, user["name"])
        added = plugins.visible(c, user)
        rows = (
            run(
                c,
                """SELECT id,name,address,site,platform,parent,latest,due,until_at,
             offline_at,offline_by,offline_note FROM devices
             WHERE tenant=:tenant AND (:scope='' OR site=:scope) ORDER BY name""",
                **scope(user),
            )
            .mappings()
            .all()
        )
    # Return the pooled connection before decoding switch snapshots. Keep
    # serialization and compression in the sync worker, off the event loop.
    payload = {
        "user": jsonable_encoder(user),
        "release_seen": seen or "",
        "guide_hidden": bool(guide_hidden),
        # Pages that need a plugin, and where each plugin is on (plugins.py).
        "plugins": added,
        "plugin_pages": plugins.pages(),
        "display_name": display_name or "",
        "picture": picture,
        "sites": [
            (
                {k: v for k, v in s.items() if k not in ("latitude", "longitude")}
                if user["role"] == "admin" and s in current
                else {
                    "name": s.name,
                    "location": s.location,
                    "tags": s.tags,
                    "timezone": s.timezone,
                }
            )
            | {"position": places.of_site(s)}
            for s in sites
        ],
        "networks": org_nets if user["role"] == "admin" and not user["scope"] else "",
        "database_mode": dbfailover.mode(),
        "enrollment_enabled": bool(
            drivers.server_networks()
            and (
                user["platform_admin"]
                or (org_nets and (not user["scope"] or current[0].networks))
            )
            # A subnet entered on a site works through the Stratum Relay there.
            or any(s.remote and s.networks for s in current)
        ),
        "devices": [],
    }

    # Each stored snapshot is already JSON written by the poller. Splice it in
    # rather than decoding and re-encoding about 6 KB per switch on every refresh.
    def render(value):  # Same encoding as JSONResponse.
        return json.dumps(
            value, ensure_ascii=False, allow_nan=False, separators=(",", ":")
        ).encode()

    body = b"".join(
        [
            render(payload)[: -len(b"[]}")],
            b"[",
            b",".join(
                render({k: v for k, v in r.items() if k != "latest"})[:-1]
                + b',"latest":'
                + (r["latest"] or "{}").encode()
                + b"}"
                for r in rows
            ),
            b"]}",
        ]
    )
    response = Response(
        body, media_type="application/json", headers={"Vary": "Accept-Encoding"}
    )
    if len(body) >= 16384 and _accepts_gzip(request):
        return Response(
            gzip.compress(body, compresslevel=1, mtime=0),
            media_type="application/json",
            headers={"Content-Encoding": "gzip", "Vary": "Accept-Encoding"},
        )
    return response


@app.get("/inventory/devices")
def inventory_devices(
    user: ScopedUser,
    limit: int = 100,
    offset: int = 0,
    cursor: str = "",
    q: str = "",
    site: str = "",
    platform: str = "",
    status: str = "",
    sort: str = "name",
):
    """One page of device summaries (no port arrays) with the filtered total.

    Same organization and site scope as /inventory. Pass next_cursor back as
    cursor for the following page, or use offset for numbered pages.
    """
    with engine.connect() as c:
        return device_pages.listing(
            c,
            user,
            limit=limit,
            offset=offset,
            cursor=cursor,
            q=q,
            site=site,
            platform=platform,
            status=status,
            sort=sort,
        )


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
        ssh = routing_ssh(c, uid, sample) if profile else None
        if not row or row["stamp"] != sample.get("stamp") or not profile:
            return {
                "stamp": None,
                "tables": {},
                "previous": {},
                "supported": bool(profile),
                "enabled": routing.enabled(),
                "ssh": ssh,
            }
        if now() > (target["due"] or row["stamp"] + 120) + 60:
            raise HTTPException(409, "Routing data is stale. Request a fresh poll.")
        return {
            "stamp": row["stamp"],
            "tables": json.loads(row["current_view"]),
            "previous": json.loads(row["previous_view"] or "{}"),
            "previous_stamp": row["previous_stamp"],
            "supported": True,
            "enabled": routing.enabled(),
            "ssh": ssh,
        }


def routing_ssh(c, uid, sample):
    """The SSH host key waiting for confirmation before routing reads, or None.

    ``changed`` is true when a different key was confirmed earlier.
    """
    offered = drivers.ssh_key_line(sample.get("ssh_key"))
    if not offered:
        return None
    try:
        fingerprint = drivers.ssh_fingerprint(offered)
    except (ValueError, drivers.asyncssh.KeyImportError):
        return None
    return {
        "fingerprint": fingerprint,
        "algorithm": offered.split()[0],
        "changed": bool(routing.host_key(c, uid)),
    }


class SshKeyTrust(BaseModel):
    fingerprint: str = Field(max_length=120)


@app.post("/devices/{uid}/ssh-key")
def trust_ssh_key(uid: str, data: SshKeyTrust, user: ScopedUser):
    """Trust the SSH host key the latest poll was offered, for routing reads, then poll."""
    access.require_admin(user)
    with engine.begin() as c:
        row = (
            run(
                c,
                """SELECT site,latest FROM devices WHERE id=:i
                AND parent IS NULL AND tenant=:tenant AND (:scope='' OR site=:scope)""",
                i=uid,
                **scope(user),
            )
            .mappings()
            .first()
        )
        if not row:
            raise HTTPException(404, "Device not found")
        offered = drivers.ssh_key_line(json.loads(row["latest"] or "{}").get("ssh_key"))
        if not offered or drivers.ssh_fingerprint(offered) != data.fingerprint:
            raise HTTPException(
                409,
                "The switch now presents a different SSH key. Poll again and compare.",
            )
        run(c, "UPDATE devices SET ssh_key=:k,due=0 WHERE id=:i", k=offered, i=uid)
        audit(c, user, "trust SSH key", uid, row["site"])
    return {"fingerprint": data.fingerprint}


@app.get("/devices/{uid}/access")
def console_access(uid: str, user: ScopedUser, account: CurrentUser):
    access.require_admin(user)
    with engine.connect() as c:
        row = gateway.device(c, user, uid)
        entry = gateway.grant(user, row, c)
        configured = bool(
            run(c, "SELECT 1 FROM console_access WHERE device=:i", i=uid).first()
        )
        stored = (
            run(
                c,
                "SELECT access,secret,expires FROM console_access WHERE device=:i",
                i=uid,
            )
            .mappings()
            .first()
        )
        expires = int(stored["expires"] or 0) if stored else None
        return {
            "access": entry["access"] if entry else None,
            # When saved console access ends; an expired grant needs renewing.
            "expires": entry["expires"] if entry else expires,
            "expired": bool(stored) and (expires or 0) <= now(),
            "max_days": gateway.MAX_GRANT_DAYS,
            # Why the device page cannot set up a console for this device, or None.
            "setup": gateway.unavailable(row),
            "configured": configured,
            # Why saved console access cannot be used now (Device writes), or None.
            "blocked": gateway.blocked(c, stored["access"], bool(stored["secret"]))
            or (
                "Console access expired. Renew it to open the console."
                if expires is not None and expires <= now()
                else None
            )
            if stored and not entry
            else None,
            "configure_allowed": config_save.enabled(c, "console"),
            # Set when configure mode needs a second administrator (approvals.py).
            "approval": approvals.console_view(c, user, uid)
            if user["role"] == "admin"
            else None,
            # Who can turn configure mode on, when this person cannot.
            "configure_help": gateway.configure_help(c, account, user),
            "monitoring_login": True,
        }


async def console_host_key(user, uid):
    """The switch's SSH host key: (row, known_hosts line, fingerprint, algorithm).

    Read directly, or by the site's connector when a connector polls the switch.
    """
    with engine.connect() as c:
        row = gateway.device(c, user, uid)
    reason = gateway.unavailable(row)
    if reason:
        raise HTTPException(409, reason)
    unreadable = "Could not read the switch's SSH key. Check that SSH is enabled."
    if gateway.remote(row):
        with engine.begin() as c:
            rid, _ = console_relay.request(
                c,
                user["tenant"],
                row["site"],
                "key",
                {"address": row["address"], "legacy": drivers.console_legacy()},
            )
        answer = await console_relay.wait_result(rid)
        if not answer:
            raise HTTPException(
                504,
                "The Stratum Relay did not answer. Check that it is connected and up to date.",
            )
        try:
            host, kind, blob = answer["key"].split()
            if host != row["address"]:
                raise ValueError()
            key = gateway.asyncssh.import_public_key(f"{kind} {blob}")
        except (
            KeyError,
            ValueError,
            TypeError,
            AttributeError,
            gateway.asyncssh.KeyImportError,
        ):
            raise HTTPException(502, unreadable) from None
    else:
        try:
            key = await gateway.console_key(row["address"])
        except (OSError, TimeoutError, gateway.asyncssh.Error):
            raise HTTPException(502, unreadable) from None
    return (
        row,
        gateway.known_hosts_line(row["address"], key),
        key.get_fingerprint("sha256"),
        key.get_algorithm(),
    )


@app.post("/devices/{uid}/console-setup/key")
async def console_setup_key(uid: str, user: ScopedUser):
    """Read the device's SSH host key (no login) for the administrator to confirm."""
    # Console logins reach the switch CLI: organization administrators only.
    access.require_admin(user, organization=True)
    _, _, fingerprint, algorithm = await console_host_key(user, uid)
    return {"fingerprint": fingerprint, "algorithm": algorithm}


class ConsoleSetup(BaseModel):
    fingerprint: str = Field(max_length=120)
    access: Literal["observe", "configure"] = "configure"
    # Empty: use the monitoring account for SSH as well.
    username: str = Field(default="", max_length=100)
    password: SecretStr = Field(default=SecretStr(""), max_length=512)
    # How long the console stays available before an administrator renews it.
    days: int = Field(default=gateway.GRANT_DAYS, ge=1, le=gateway.MAX_GRANT_DAYS)


@app.post("/devices/{uid}/console-setup")
async def console_setup(uid: str, data: ConsoleSetup, user: ScopedUser):
    """Trust the confirmed SSH host key and store the console login."""
    # Console logins reach the switch CLI: organization administrators only.
    access.require_admin(user, organization=True)
    row, line, fingerprint, _ = await console_host_key(user, uid)
    if fingerprint != data.fingerprint:
        raise HTTPException(
            409, "The switch now presents a different SSH key. Read it again."
        )
    username, password = data.username.strip(), data.password.get_secret_value()
    if bool(username) != bool(password):
        raise HTTPException(422, "Enter both the SSH username and password.")
    with engine.connect() as c:
        reason = gateway.blocked(c, data.access, bool(username))
    if reason:
        raise HTTPException(409, reason)
    secret = (
        vault().encrypt(json.dumps([username, password]).encode()).decode()
        if username
        else None
    )
    with engine.begin() as c:
        gateway.device(c, user, uid)
        run(c, "DELETE FROM console_access WHERE device=:i", i=uid)
        run(
            c,
            """INSERT INTO console_access(device,host_key,secret,access,actor,stamp,expires)
            VALUES(:i,:k,:s,:a,:actor,:t,:e)""",
            i=uid,
            k=line,
            s=secret,
            a=data.access,
            actor=user["name"],
            t=now(),
            e=now() + data.days * gateway.DAY,
        )
        audit(
            c,
            user,
            f"console access set {data.access} for {data.days} days",
            uid,
            row["site"],
        )
    return {"access": data.access, "expires": now() + data.days * gateway.DAY}


class ConsoleAuto(BaseModel):
    # Applying a reviewed plan needs configure access: switch saved Observe access over.
    configure: bool = False


@app.post("/devices/{uid}/console-setup/auto")
async def console_auto(uid: str, user: ScopedUser, data: ConsoleAuto | None = None):
    """Turn the console on with no questions when an administrator first opens it.

    The key the switch presents now is trusted (first use) and pinned, so a later
    change is still refused, and SSH uses the monitoring login. Set
    STRATUM_CONSOLE_AUTO=off to require the confirmed setup instead.
    """
    access.require_admin(user, organization=True)
    if os.getenv("STRATUM_CONSOLE_AUTO", "on") == "off":
        raise HTTPException(409, "Confirm the switch's SSH key to turn on the console.")
    with engine.connect() as c:
        if not config_save.enabled(c, "console"):
            # The automatic setup uses the monitoring login in configure mode.
            raise HTTPException(409, gateway.CONSOLE_OFF)
    with engine.connect() as c:
        found = gateway.device(c, user, uid)
        existing = run(
            c, "SELECT access FROM console_access WHERE device=:i", i=uid
        ).first()
    if found["platform"] == "unifi-device":
        raise HTTPException(409, gateway.NO_CLI)
    if existing and existing[0] != "configure" and data and data.configure:
        # The pinned key stays; the login becomes the monitoring login in configure mode.
        with engine.begin() as c:
            run(
                c,
                """UPDATE console_access SET access='configure',secret=NULL,actor=:actor,stamp=:t
                WHERE device=:i""",
                i=uid,
                actor=user["name"],
                t=now(),
            )
            audit(c, user, "console access set configure", uid, found["site"])
        return {"access": "configure"}
    if existing:
        return {"access": existing[0]}
    row, line, _, _ = await console_host_key(user, uid)
    with engine.begin() as c:
        gateway.device(c, user, uid)
        run(c, "DELETE FROM console_access WHERE device=:i", i=uid)
        run(
            c,
            """INSERT INTO console_access(device,host_key,secret,access,actor,stamp,expires)
            VALUES(:i,:k,NULL,'configure',:actor,:t,:e)""",
            i=uid,
            k=line,
            actor=user["name"],
            t=now(),
            e=now() + gateway.GRANT_DAYS * gateway.DAY,
        )
        audit(
            c,
            user,
            f"console access set configure for {gateway.GRANT_DAYS} days, "
            "key trusted on first use",
            uid,
            row["site"],
        )
    return {"access": "configure"}


class ConsoleRenew(BaseModel):
    days: int = Field(default=gateway.GRANT_DAYS, ge=1, le=gateway.MAX_GRANT_DAYS)


@app.post("/devices/{uid}/console-setup/renew")
def console_renew(uid: str, data: ConsoleRenew, user: ScopedUser):
    """Approve saved console access again, with the same pinned key and login.

    Open consoles end at their next check, because the grant they were opened
    with changed; the administrator opens a new one."""
    access.require_admin(user, organization=True)
    expires = now() + data.days * gateway.DAY
    with engine.begin() as c:
        row = gateway.device(c, user, uid)
        stored = run(
            c, "SELECT access,secret FROM console_access WHERE device=:i", i=uid
        ).first()
        if not stored:
            raise HTTPException(404, "Console access is not set up for this device.")
        reason = gateway.blocked(c, stored[0], bool(stored[1]))
        if reason:
            raise HTTPException(409, reason)
        run(
            c,
            "UPDATE console_access SET expires=:e,actor=:a,stamp=:t WHERE device=:i",
            e=expires,
            a=user["name"],
            t=now(),
            i=uid,
        )
        audit(
            c,
            user,
            f"console access renewed {stored[0]} for {data.days} days",
            uid,
            row["site"],
        )
    return {"access": stored[0], "expires": expires}


@app.post("/devices/{uid}/console-setup/remove")
def console_remove(uid: str, user: ScopedUser):
    access.require_admin(user, organization=True)
    with engine.begin() as c:
        row = gateway.device(c, user, uid)
        run(c, "DELETE FROM console_access WHERE device=:i", i=uid)
        audit(c, user, "console access removed", uid, row["site"])
    return True


class ConsoleAccess(BaseModel):
    purpose: Literal["observe", "configure"]


@app.post("/devices/{uid}/console")
def console_ticket(uid: str, data: ConsoleAccess, user: ScopedUser, request: Request):
    return gateway.issue(user, uid, security.cookie(request, "session"), data.purpose)


@app.websocket("/devices/{uid}/console")
async def ssh_console(uid: str, ws: WebSocket):
    # The HTTP middleware does not see WebSockets: check Cloudflare Access and
    # the session's binding here before the console opens.
    problem = await asyncio.to_thread(access_websocket, ws)
    if problem:
        await asyncio.to_thread(
            cf_access.record_failure,
            problem,
            security.client_ip(ws),
            cf_access.request_host(ws),
            "/devices/console",
        )
        await ws.close(4401, "Sign in again")
        return
    await gateway.terminal(ws, uid)


def access_websocket(ws) -> str | None:
    current = cf_access.state()
    if current["mode"] == "off":
        # The earlier tunnel-wide gate, if set, counts here as it does for a page.
        if security.access_required(ws) and not security.access_identity(
            ws.headers.get("cf-access-jwt-assertion", "")
        ):
            return "missing"
        return None
    try:
        app, ident = cf_access.identify(ws, current)
    except cf_access.AccessError as exc:
        return exc.reason
    with engine.connect() as c:
        row = run(
            c,
            "SELECT access_ref,access_app FROM sessions WHERE token=:k AND expires>:t",
            k=token(security.cookie(ws, "session")),
            t=now(),
        ).first()
    if row is None:
        return "missing"
    return cf_access.session_problem(
        current, app, ident, row.access_ref, row.access_app
    )


class TunnelLink:
    """websockets-style send/recv/close over a Starlette WebSocket."""

    def __init__(self, ws: WebSocket):
        self.ws = ws

    async def send(self, data):
        import connector_hub

        try:
            if isinstance(data, str):
                await self.ws.send_text(data)
            else:
                await self.ws.send_bytes(bytes(data))
        except WebSocketDisconnect:
            # The site left while it was being answered, not a fault of this server.
            raise connector_hub.Closed() from None

    async def recv(self):
        import connector_hub

        message = await self.ws.receive()
        if message["type"] == "websocket.disconnect":
            raise connector_hub.Closed()
        if message.get("text") is not None:
            return message["text"]
        return message.get("bytes") or b""

    async def close(self, code=1000, reason=""):
        await self.ws.close(code, reason)


# Connector console streams that arrive through the tunnel are relayed in this process.
console_relay.LOCAL = True


@app.websocket("/stratum/console-relay/{rid}")
async def console_relay_from_hub(ws: WebSocket, rid: str):
    """A direct hub forwards a site connector's console stream here (console_relay.py)."""
    token = ws.headers.get("x-stratum-relay", "")
    try:
        with engine.begin() as c:
            console_relay.verify(c, rid, token)
    except PermissionError:
        await ws.close(1008)
        return
    await ws.accept()
    try:
        await console_relay.arrive(rid, TunnelLink(ws))
    except PermissionError:
        await ws.close(1008)


@app.websocket("/stratum/connector/v1")
async def connector_tunnel(ws: WebSocket):
    """Remote sites through Cloudflare Tunnel. Authenticated inside the channel."""
    import connector_hub

    if not connector_hub.tunnel_enabled():
        await ws.close(1008)
        return
    await ws.accept()
    await connector_hub.tunnel(TunnelLink(ws))


@app.get("/stratum/site/{name}", include_in_schema=False)
def site_download(name: str, request: Request):
    import connector_hub

    if not connector_hub.tunnel_enabled():
        raise HTTPException(404, "Not found")
    if name == site_install.WINDOWS and (ASSETS / name).is_file():
        # The Windows app is the same signed file for every site and holds no
        # code, key or site profile, so the site computer may fetch it directly.
        return FileResponse(
            ASSETS / name, filename=name, media_type="application/octet-stream"
        )
    status, body, kind = connector_hub.tunnel_download(
        "/stratum/site/" + name, request.headers
    )
    proof = (
        connector_hub.tunnel_proof("/stratum/site/" + name, request.headers, body)
        if status == 200
        else {}
    )
    return Response(body, status_code=status, media_type=kind, headers=proof)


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


ACTIVITY_HOURS = (1, 24, 168, 720, 2160, 8760)


@app.get("/activity")
def activity(user: ScopedUser, hours: int = 1, site: str = ""):
    """Count poll results in 24 equal intervals, oldest first, including empty intervals."""
    if hours not in ACTIVITY_HOURS:
        raise HTTPException(422, "Choose 1, 24, 168, 720, 2160 or 8760 hours")
    if hours > 168:
        with engine.connect() as c:
            return {"buckets": history.activity(c, user, site, hours)}
    end = now() + 1
    start = end - 3600 * hours
    width = (end - start) // 24
    buckets = [
        {"start": start + i * width, "online": 0, "partial": 0, "error": 0}
        for i in range(24)
    ]
    # Group on the server so the dashboard never downloads historic interface lists.
    # Samples carry a status column (migration 044), read from the covering
    # samples_activity index. Rows written before it are parsed until
    # poll.label_samples has filled them in.
    parsed = (
        "CAST(s.payload AS json)->>'status'"
        if engine.dialect.name == "postgresql"
        else "json_extract(s.payload, '$.status')"
    )
    scoped = """FROM samples s JOIN devices d ON d.id = s.device
                WHERE s.stamp >= :start AND s.stamp < :end
                AND d.tenant=:tenant AND (:scope='' OR d.site=:scope)
                AND (:site = '' OR d.site = :site)"""
    with engine.connect() as c:
        rows = run(
            c,
            f"""SELECT (s.stamp - :start) / :width, s.status, COUNT(*)
                {scoped} AND s.status IS NOT NULL GROUP BY 1, 2
                UNION ALL
                SELECT (s.stamp - :start) / :width, {parsed}, COUNT(*)
                {scoped} AND s.status IS NULL GROUP BY 1, 2""",
            start=start,
            width=width,
            end=end,
            site=site,
            **scope(user),
        )
        for index, status, count in rows:
            if status in ("online", "partial", "error"):
                buckets[index][status] += count
    return {"buckets": buckets}


class SwitchCheck(Credentials):
    address: str = Field(min_length=1, max_length=64)
    site: str = Field(min_length=1, max_length=80)
    platform: Literal[platforms.with_capability(platforms.CHECK)]  # type: ignore[valid-type]

    @model_validator(mode="after")
    def managed_address(self):
        self.address = device_address(self.platform, self.address, self.username)
        return self


@app.post("/devices/test-connection")
async def check_switch(data: SwitchCheck, user: ScopedUser, request: Request):
    if data.platform == "meraki":
        # A cloud API: the hub tests it directly, whatever collector the site uses.
        await asyncio.to_thread(meraki_check_allowed, user, data)
        return await meraki.test_connection(
            data.address, data.username, data.password.get_secret_value()
        )
    return await connection_checks.run_check(
        user, token(security.cookie(request, "session")), data, request
    )


@app.post("/devices/{uid}/check")
async def check_enrolled(uid: str, user: ScopedUser, request: Request):
    """Test the connection to an enrolled device with its stored sign-in."""
    data = await asyncio.to_thread(connection_checks.enrolled, user, uid)
    return await connection_checks.run_check(
        user, token(security.cookie(request, "session")), data, request, uid
    )


@app.get("/fortigate-setup")
def fortigate_about(site: str, user: ScopedUser):
    """What Add device shows before a FortiGate is set up by Stratum."""
    return fortigate_setup.about(user, site)


@app.post("/fortigate-setup/check")
async def fortigate_check(
    data: fortigate_setup.Ask, user: ScopedUser, request: Request
):
    """Read a FortiGate and say what Stratum would change on it."""
    return await fortigate_setup.check(
        user, token(security.cookie(request, "session")), data, request
    )


@app.post("/fortigate-setup")
async def fortigate_start(
    data: fortigate_setup.Start, user: ScopedUser, request: Request
):
    """Set a FortiGate up as reviewed, and add it."""

    def add(username, password):
        return enroll(
            Device(
                name=data.name,
                address=str(data.address),
                site=data.site,
                platform="fortigate",
                username=username,
                password=password,
            ),
            user,
        )["id"]

    return await fortigate_setup.start(
        user, token(security.cookie(request, "session")), data, request, add
    )


@app.post("/devices/{uid}/unifi-logs")
async def unifi_logs_start(uid: str, user: ScopedUser, request: Request):
    """Make a UniFi console at the site send its logs to the site's Stratum Relay."""
    return await unifi_logs.start(
        user, token(security.cookie(request, "session")), uid, request
    )


@app.post("/firewall-setup/check")
async def firewall_check(data: firewall_setup.Ask, user: ScopedUser, request: Request):
    """Read a firewall and say what Stratum would change on it."""
    return await firewall_setup.check(
        user, token(security.cookie(request, "session")), data, request
    )


def firewall_adder(user, data):
    """What puts a firewall in the inventory after Stratum set it up."""

    def add(name, username, password):
        return enroll(
            Device(
                name=name,
                address=str(data.address),
                site=data.site,
                platform=data.make,
                username=username,
                password=password,
            ),
            user,
        )["id"]

    return add


@app.post("/firewall-setup")
async def firewall_start(
    data: firewall_setup.Start, user: ScopedUser, request: Request
):
    """Set a firewall up as reviewed, and add it."""
    return await firewall_setup.start(
        user,
        token(security.cookie(request, "session")),
        data,
        request,
        firewall_adder(user, data),
    )


@app.post("/firewall-setup/finish")
async def firewall_finish(
    data: firewall_setup.Finish, user: ScopedUser, request: Request
):
    """Go on with a setup that waits for a commit or an installation."""
    return await firewall_setup.finish(
        user,
        token(security.cookie(request, "session")),
        data,
        request,
        firewall_adder(user, data),
    )


@app.get("/watchguard-setup")
def watchguard_about(site: str, user: ScopedUser):
    """What Add device shows before a Firebox is set up by Stratum."""
    return watchguard_setup.about(user, site)


@app.post("/watchguard-setup/check")
async def watchguard_check(
    data: watchguard_setup.Ask, user: ScopedUser, request: Request
):
    """Read a Firebox and say what Stratum would change on it."""
    return await watchguard_setup.check(
        user, token(security.cookie(request, "session")), data, request
    )


@app.post("/watchguard-setup")
async def watchguard_start(
    data: watchguard_setup.Start, user: ScopedUser, request: Request
):
    """Set a Firebox up as reviewed, and add it."""

    def add(username, password):
        return enroll(
            Device(
                name=data.name,
                address=str(data.address),
                site=data.site,
                platform="watchguard",
                username=username,
                password=password,
            ),
            user,
        )["id"]

    return await watchguard_setup.start(
        user, token(security.cookie(request, "session")), data, request, add
    )


@app.get("/devices/{uid}/managed-passwords")
def managed_passwords(uid: str, user: ScopedUser):
    """The account Stratum made on a Firebox. Never its password."""
    return watchguard_setup.view(user, uid)


@app.post("/devices/{uid}/managed-passwords")
async def managed_passwords_change(
    uid: str, data: watchguard_setup.Change, user: ScopedUser, request: Request
):
    """New passwords for a Firebox, or finding out which ones it has."""
    return await watchguard_setup.change(
        user, token(security.cookie(request, "session")), uid, data, request
    )


def meraki_check_allowed(user, data):
    access.require_admin(user)
    with engine.begin() as c:
        access.enrollment_target(
            c, user, data.site.strip(), data.address, create_site=False, cloud=True
        )
        if (
            run(
                c,
                """SELECT COUNT(*) FROM audit WHERE action='test connection'
                AND actor=:actor AND stamp>:cut""",
                actor=user["name"],
                cut=now() - 60,
            ).scalar_one()
            >= 12
        ):
            raise HTTPException(
                429, "Too many connection tests. Wait a minute before retrying."
            )
        audit(c, user, "test connection", data.address, data.site.strip())


class HostedSignIn(BaseModel):
    """How Stratum signs in to a hosted UniFi controller (unifi_hosted.py)."""

    mode: Literal["cloud", "key", "login"]
    # The controller's address. Left out for Ubiquiti's cloud.
    address: str = Field(default="", max_length=300)
    username: str = Field(default="", max_length=120)
    password: SecretStr = Field(min_length=1, max_length=512)
    # The certificate fingerprint the administrator confirmed, when it is not
    # publicly trusted.
    pin: str | None = Field(default=None, max_length=100)


class HostedChoice(BaseModel):
    address: str = Field(min_length=3, max_length=240)
    site: str = Field(min_length=1, max_length=80)
    label: str = Field(default="", max_length=80)
    name: str | None = Field(default=None, pattern=r"^[\w.-]{1,64}$")


class HostedSites(HostedSignIn):
    sites: list[HostedChoice] = Field(min_length=1, max_length=50)


def hosted_allowed(user, subject, listing=unifi_hosted.mapped):
    """Who may run a guided setup, how often. Returns what is already read."""
    access.require_admin(user)
    if user["scope"]:
        raise HTTPException(
            403, "Hosted controllers are added by organization administrators"
        )
    with engine.begin() as c:
        if (
            run(
                c,
                """SELECT COUNT(*) FROM audit WHERE action='test connection'
                AND actor=:actor AND stamp>:cut""",
                actor=user["name"],
                cut=now() - 60,
            ).scalar_one()
            >= 12
        ):
            raise HTTPException(
                429, "Too many connection tests. Wait a minute before retrying."
            )
        audit(c, user, "test connection", subject[:120])
        return listing(c, user["tenant"])


@app.post("/unifi/hosted/discover")
async def hosted_discover(data: HostedSignIn, user: ScopedUser):
    """Sign in to a hosted UniFi controller and list its sites. Nothing is saved."""
    subject = "UniFi cloud" if data.mode == "cloud" else data.address.strip()
    have = await asyncio.to_thread(hosted_allowed, user, subject or "UniFi controller")
    found = await unifi_hosted.discover(
        data.mode,
        data.address,
        data.username.strip(),
        data.password.get_secret_value().strip()
        if data.mode != "login"
        else data.password.get_secret_value(),
        data.pin,
    )
    for site in found.get("sites") or []:
        owner = have.get(site["address"])
        site["mapped"] = owner and {"name": owner["name"], "site": owner["site"]}
    return found


@app.post("/unifi/hosted/sites", status_code=201)
def hosted_enroll(data: HostedSites, user: ScopedUser):
    """Start reading the chosen UniFi sites, each at its Stratum site."""
    access.require_admin(user)
    if user["scope"]:
        raise HTTPException(
            403, "Hosted controllers are added by organization administrators"
        )
    secret = data.password.get_secret_value()
    try:
        with engine.begin() as c:
            added = unifi_hosted.enroll(
                c,
                user,
                data.mode,
                data.username,
                secret if data.mode == "login" else secret.strip(),
                data.pin,
                [choice.model_dump() for choice in data.sites],
                access.enrollment_target,
                audit,
            )
    except IntegrityError as exc:
        raise HTTPException(409, "A name or UniFi site is already in use") from exc
    return {"added": added}


@app.post("/unifi/hosted/{uid}/sign-in")
async def hosted_resign(uid: str, data: HostedSignIn, user: ScopedUser):
    """A new API key or password for a hosted controller, for all of its sites here."""
    await asyncio.to_thread(hosted_allowed, user, "UniFi controller sign-in")
    with engine.connect() as c:
        address = run(
            c,
            """SELECT address FROM devices WHERE id=:i AND tenant=:t AND platform='unifi'
            AND address LIKE '%/%'""",
            i=uid,
            t=user["tenant"],
        ).scalar()
    if address is None:
        raise HTTPException(404, "Unknown hosted UniFi site")
    secret = data.password.get_secret_value()
    secret = secret if data.mode == "login" else secret.strip()
    hosted = drivers.UniFiHosted(address)
    checked = await unifi_hosted.discover(
        data.mode,
        "" if hosted.cloud else hosted.label,
        data.username.strip(),
        secret,
        data.pin,
    )
    if checked.get("status") != "online":
        return checked
    if address not in {site["address"] for site in checked["sites"]}:
        return {
            "status": "error",
            "reason": "That sign-in works, but it does not see this UniFi site.",
        }
    with engine.begin() as c:
        count = unifi_hosted.resign(
            c, user, uid, data.mode, data.username, secret, data.pin, audit
        )
    return {"status": "online", "updated": count}


class MerakiKey(BaseModel):
    """A Dashboard API key and the Meraki dashboard it belongs to (meraki_networks.py)."""

    host: Literal[meraki.HOSTS] = meraki.HOSTS[0]  # type: ignore[valid-type]
    password: SecretStr = Field(min_length=1, max_length=512)

    @property
    def key(self):
        return self.password.get_secret_value().strip()


class MerakiAccess(BaseModel):
    """An API key as typed, or the network whose saved key is used again."""

    host: Literal[meraki.HOSTS] = meraki.HOSTS[0]  # type: ignore[valid-type]
    password: SecretStr = Field(default=SecretStr(""), max_length=512)
    saved: str = Field(default="", max_length=40)

    def key(self, c, user):
        """(host, key) for this request."""
        if not self.saved:
            return self.host, self.password.get_secret_value().strip()
        held = meraki_networks.stored_key(c, user["tenant"], self.saved)
        if not held:
            raise HTTPException(404, "That saved API key is no longer in Stratum")
        return held


class MerakiChoice(BaseModel):
    address: str = Field(min_length=3, max_length=120)
    site: str = Field(min_length=1, max_length=80)
    label: str = Field(default="", max_length=120)


class MerakiChoices(MerakiAccess):
    networks: list[MerakiChoice] = Field(min_length=1, max_length=500)


@app.get("/meraki/keys")
def meraki_keys(user: ScopedUser):
    """API keys that can be used again for the next site, without the keys themselves."""
    access.require_admin(user)
    if user["scope"]:
        return {"keys": []}
    with engine.connect() as c:
        return {"keys": meraki_networks.saved_keys(c, user["tenant"])}


@app.get("/meraki/networks/{uid}/reporting")
def meraki_reporting_state(uid: str, user: ScopedUser):
    """Whether syslog and SNMP of this network can be set up now, and why not."""
    with engine.connect() as c:
        return meraki_reporting.state(c, user, uid)


@app.post("/meraki/networks/{uid}/reporting")
async def meraki_reporting_change(
    uid: str, data: meraki_reporting.Change, user: ScopedUser
):
    """Review syslog and SNMP of a Meraki network, or set what was reviewed."""
    return await meraki_reporting.change(user, uid, data)


@app.get("/meraki/networks/{uid}/access")
def meraki_access_state(uid: str, user: ScopedUser):
    """The API key and SNMP login Stratum has for this network, without the secrets."""
    with engine.connect() as c:
        return meraki_access.state(c, user, uid)


@app.post("/meraki/networks/{uid}/access")
async def meraki_access_change(uid: str, data: meraki_access.Renew, user: ScopedUser):
    """Have Stratum make a new API key or SNMP password and use it from then on."""
    return await meraki_access.renew(user, uid, data)


@app.post("/meraki/networks/discover")
async def meraki_discover(data: MerakiAccess, user: ScopedUser):
    """List every organization and network a Dashboard API key reaches. Nothing is saved."""

    def ready():
        with engine.connect() as c:
            host, key = data.key(c, user)
        return hosted_allowed(user, host, meraki_networks.mapped), host, key

    have, host, key = await asyncio.to_thread(ready)
    found = await meraki_networks.discover(host, key)
    return meraki_networks.mark_mapped(found, have)


@app.post("/meraki/networks", status_code=201)
def meraki_enroll(data: MerakiChoices, user: ScopedUser):
    """Start reading the chosen Meraki networks, each at its Stratum site."""
    access.require_admin(user)
    if user["scope"]:
        raise HTTPException(
            403, "Meraki networks are added by organization administrators"
        )
    try:
        with engine.begin() as c:
            host, key = data.key(c, user)
            if not key:
                raise HTTPException(422, "Paste the Dashboard API key")
            added = meraki_networks.enroll(
                c,
                user,
                host,
                key,
                [choice.model_dump() for choice in data.networks],
                access.enrollment_target,
                audit,
            )
    except IntegrityError as exc:
        raise HTTPException(409, "A name or Meraki network is already in use") from exc
    return {"added": added}


@app.post("/meraki/networks/{uid}/key")
async def meraki_new_key(uid: str, data: MerakiKey, user: ScopedUser):
    """A new API key for this network and every other one that used the old key."""
    await asyncio.to_thread(hosted_allowed, user, "Meraki API key")

    def current():
        with engine.connect() as c:
            return meraki_networks.sharing(c, user["tenant"], uid)

    host, rows = await asyncio.to_thread(current)
    if host is None:
        raise HTTPException(404, "Unknown Meraki network")
    found = await meraki_networks.discover(host, data.key)
    if found.get("status") != "online":
        return found
    reached = {n["address"] for n in found["networks"]}
    if rows[uid].address not in reached:
        return {
            "status": "error",
            "reason": "That key works, but it does not see this Meraki network.",
        }

    def save():
        with engine.begin() as c:
            return meraki_networks.rekey(c, user, uid, data.key, reached, audit)

    updated, left = await asyncio.to_thread(save)
    return {"status": "online", "updated": updated, "left": left}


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
            pool = access.enrollment_target(
                c, user, site, address, cloud=data.platform == "meraki"
            )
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
            if data.own_account and service_accounts.possible(data.platform):
                service_accounts.want(c, user, uid)
            if (
                platforms.get(data.platform).role == "firewall"
                and not run(
                    c,
                    "SELECT 1 FROM firewalls WHERE tenant=:t AND site=:s AND address=:a",
                    t=user["tenant"],
                    s=site,
                    a=address,
                ).first()
            ):
                # The same firewall may send syslog: accept its logs without a second step.
                run(
                    c,
                    """INSERT INTO firewalls(id,tenant,site,name,address,vendor,created,actor)
                    VALUES(:i,:t,:s,:n,:a,:v,:made,:u)""",
                    i=secrets.token_hex(8),
                    t=user["tenant"],
                    s=site,
                    n=data.name,
                    a=address,
                    v=firewall_logs.LOG_FORMAT.get(data.platform, "auto"),
                    made=now(),
                    u=user["name"],
                )
    except IntegrityError:
        raise HTTPException(409, "Name or address already registered") from None
    return {"id": uid}


class CertificateTrust(BaseModel):
    fingerprint: str = Field(pattern=r"^[0-9a-f]{64}$")


@app.post("/devices/{uid}/certificate")
def trust_certificate(uid: str, data: CertificateTrust, user: ScopedUser):
    """Pin the self-signed certificate the latest poll reported, then poll again."""
    access.require_admin(user)
    with engine.begin() as c:
        row = (
            run(
                c,
                """SELECT site,platform,secret,latest FROM devices WHERE id=:i
                AND parent IS NULL AND tenant=:tenant AND (:scope='' OR site=:scope)""",
                i=uid,
                **scope(user),
            )
            .mappings()
            .first()
        )
        if not row:
            raise HTTPException(404, "Device not found")
        latest = json.loads(row["latest"] or "{}")
        # A firewall read over SNMP pins the certificate of its REST API (routing).
        rest = row["platform"] in REST_FIREWALLS
        if row["platform"] not in drivers.PINNABLE and not rest:
            raise HTTPException(422, "This platform does not use certificate pins")
        offered = (
            (latest.get("api_read") or {}).get("fingerprint")
            if rest
            else latest.get("fingerprint")
        )
        if offered != data.fingerprint:
            raise HTTPException(
                409,
                "The device now reports a different "
                + ("SSH key" if row["platform"] == "cbs" else "certificate")
                + ". Poll again and compare.",
            )
        username, password = json.loads(vault().decrypt(row["secret"].encode()))
        secret = (
            vault()
            .encrypt(
                json.dumps(
                    [drivers.with_pin(username, data.fingerprint), password]
                ).encode()
            )
            .decode()
        )
        run(c, "UPDATE devices SET secret=:k,due=0 WHERE id=:i", k=secret, i=uid)
        audit(
            c,
            user,
            "trust SSH key" if row["platform"] == "cbs" else "trust certificate",
            uid,
            row["site"],
        )
    return {"fingerprint": data.fingerprint}


@app.post("/devices/{uid}/refresh")
def refresh(uid: str, user: ScopedUser):
    access.require_admin(user)
    with engine.begin() as c:
        if offline.is_offline(c, uid):
            raise HTTPException(409, "This device is marked offline and is not polled")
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
            AND d.platform IN ('c9800','unifi','fortiap','meraki') AND d.tenant=:tenant AND (:scope='' OR d.site=:scope)""",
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
        # Byte counters feed top talkers only.
        station.pop("bytes_rx", None)
        station.pop("bytes_tx", None)
        station.pop("rx_bps", None)
        station.pop("tx_bps", None)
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
    access.require_clients(user)
    """Only stations in the latest report of an authorized controller are addressable."""
    with engine.connect() as c:
        row = (
            run(
                c,
                """
            SELECT r.encrypted,r.stamp,r.ap_id,d.due,d.latest,d.name
            FROM client_observations o JOIN devices d ON d.id=o.device
            JOIN ap_reports r ON r.device=o.device AND r.ap_id=o.ap_id AND r.stamp=o.stamp
            WHERE d.id=:uid AND o.station=:station AND d.platform IN ('c9800','unifi','fortiap','meraki')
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
            cut=now() - history.seconds("signal"),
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
        "kept_days": int(history.days("signal")),
        "observations": observations,
    }


@app.get("/issues")
def issue_list(user: ScopedUser, site: str = "", hours: int = 24):
    """Open issues and those that ended inside the window, from polls and syslog."""
    if hours not in ACTIVITY_HOURS:
        raise HTTPException(422, "Choose 1, 24, 168, 720, 2160 or 8760 hours")
    with engine.begin() as c:
        return issues.listing(c, user, site=site, hours=hours)


@app.get("/issues/{uid}")
def issue_changes(uid: str, user: ScopedUser):
    with engine.connect() as c:
        found = issues.timeline(c, user, uid)
    if found is None:
        raise HTTPException(404, "Issue unavailable")
    return found


@app.get("/talkers")
def top_talkers(user: ScopedUser, site: str = "", hours: int = 1):
    access.require_clients(user)
    """Clients with the most traffic. Viewers see shortened MACs and no addresses."""
    if hours not in talkers.WINDOWS:
        raise HTTPException(422, "Choose 1, 24, 168, 720, 2160 or 8760 hours")
    if hours > 24:
        return history.clients(user, site, hours)
    with engine.connect() as c:
        return talkers.top(c, user, site=site, hours=hours)


# ---------------------------------------------------------------- automations


@app.get("/automations/catalog")
def automation_catalog_view(user: ScopedUser):
    return automation_catalog.public()


@app.get("/automations/overview")
def automation_overview(user: ScopedUser):
    return automations.overview(user)


@app.get("/automations")
def automation_list(user: ScopedUser, archived: bool = False):
    return automations.listing(user, archived)


@app.post("/automations", status_code=201)
def automation_create(data: automations.Body, user: ScopedUser):
    return automations.create(user, data)


@app.post("/automations/summary")
def automation_summary(data: automations.Body, user: ScopedUser):
    return automations.preview(user, data)


@app.post("/automations/templates", status_code=201)
def automation_from_template(data: automations.FromTemplate, user: ScopedUser):
    return automations.from_template(user, data)


@app.get("/automations/runs")
def automation_runs(
    user: ScopedUser, automation: str = "", state: str = "", every: bool = False
):
    return automations.history(user, automation, state, every)


@app.get("/automations/runs/{rid}")
def automation_run(rid: str, user: ScopedUser):
    return automations.run_detail(user, rid)


@app.post("/automations/runs/{rid}/cancel")
def automation_run_cancel(rid: str, user: ScopedUser):
    return automations.cancel(user, rid)


@app.post("/automations/runs/{rid}/retry")
def automation_run_retry(rid: str, user: ScopedUser):
    return automations.retry(user, rid)


@app.get("/automations/scheduled")
def automation_scheduled(user: ScopedUser):
    return automations.scheduled(user)


@app.get("/automations/destinations")
def automation_destinations(user: ScopedUser):
    return automations.destinations(user)


@app.post("/automations/destinations", status_code=201)
def automation_destination_add(data: automations.Destination, user: ScopedUser):
    return automations.save_destination(user, data)


@app.post("/automations/destinations/{uid}/remove")
def automation_destination_remove(uid: str, user: ScopedUser):
    return automations.remove_destination(user, uid)


@app.post("/automations/destinations/{uid}/test")
def automation_destination_test(uid: str, user: ScopedUser):
    return automations.test_destination(user, uid)


@app.get("/automations/deliveries")
def automation_deliveries(user: ScopedUser):
    return automations.outbox(user)


@app.get("/automations/settings")
def automation_settings(user: ScopedUser):
    return automations.settings_view(user)


@app.post("/automations/settings/organization")
def automation_org_settings(data: automations.OrgSettings, user: ScopedUser):
    return automations.save_org_settings(user, data)


@app.post("/automations/settings/platform")
def automation_platform_settings(data: automations.PlatformSettings, user: ScopedUser):
    return automations.save_platform_settings(user, data)


@app.get("/automations/{uid}")
def automation_detail(uid: str, user: ScopedUser):
    return automations.detail(user, uid)


@app.post("/automations/{uid}")
def automation_update(uid: str, data: automations.Body, user: ScopedUser):
    return automations.update(user, uid, data)


@app.post("/automations/{uid}/status")
def automation_status(uid: str, data: automations.Status, user: ScopedUser):
    return automations.set_status(user, uid, data)


@app.post("/automations/{uid}/duplicate", status_code=201)
def automation_duplicate(uid: str, data: automations.Copy, user: ScopedUser):
    return automations.duplicate(user, uid, data)


@app.post("/automations/{uid}/run")
def automation_run_now(uid: str, user: ScopedUser):
    return automations.run_now(user, uid)


@app.post("/automations/{uid}/simulate")
def automation_simulate(uid: str, user: ScopedUser):
    return automations.run_now(user, uid, simulate=True)


@app.get("/recommendations")
def network_recommendations(user: ScopedUser, site: str = ""):
    """Findings from the documented rules, with severity, evidence and a health score."""
    return recommendations.evaluate(user, site)


@app.get("/recommendations/criteria")
def recommendation_criteria(user: ScopedUser):
    return recommendations.criteria()


@app.get("/settings/local-ai")
def local_ai_settings(user: ScopedUser):
    return lan_ai.settings(user)


@app.post("/settings/local-ai/discover")
def local_ai_discover(data: lan_ai.Server, user: ScopedUser):
    return lan_ai.probe(user, data, discover=True)


@app.post("/settings/local-ai/test")
def local_ai_test(data: lan_ai.Server, user: ScopedUser):
    return lan_ai.probe(user, data)


@app.post("/settings/local-ai/save")
def local_ai_save(data: lan_ai.Server, user: ScopedUser):
    return lan_ai.save(user, data)


@app.post("/settings/local-ai/pause")
def local_ai_pause(data: lan_ai.Pause, user: ScopedUser):
    return lan_ai.manage(user, data)


@app.post("/settings/local-ai/remove")
def local_ai_remove(data: lan_ai.Input, user: ScopedUser):
    return lan_ai.manage(user, data)


@app.get("/recommendations/ai")
def ai_settings(user: ScopedUser):
    return ai_review.view(user)


@app.post("/recommendations/ai/connection")
def ai_connection(data: ai_review.Connection, user: ScopedUser):
    return ai_review.save_connection(user, data)


@app.post("/recommendations/ai/connection/remove")
def ai_connection_remove(user: ScopedUser):
    return ai_review.remove_connection(user)


@app.post("/recommendations/ai/connection/test")
def ai_connection_test(user: ScopedUser):
    return ai_review.test_connection(user)


@app.post("/recommendations/ai/sites")
def ai_site(data: ai_review.SiteSettings, user: ScopedUser):
    return ai_review.save_site(user, data)


@app.get("/recommendations/ai/preview")
def ai_preview(site: str, user: ScopedUser, task: ai_review.Task = "review"):
    return ai_review.preview(user, site, task)


@app.post("/recommendations/ai/reviews", status_code=202)
def ai_review_now(data: ai_review.Run, user: ScopedUser):
    return ai_review.start(user, data)


@app.get("/recommendations/ai/reviews")
def ai_review_list(user: ScopedUser, site: str = ""):
    return ai_review.reports(user, site)


@app.get("/recommendations/ai/reviews/{uid}")
def ai_review_read(uid: str, user: ScopedUser):
    return ai_review.report(user, uid)


@app.get("/suspicious")
def suspicious_clients(user: ScopedUser, site: str = ""):
    """Access ports and wired clients that behave oddly (Security › Suspicious clients)."""
    return suspicious.evaluate(user, site)


@app.get("/behavior")
def behavior_overview(user: ScopedUser, site: str = ""):
    """What each site has learned about its devices (behavior.py)."""
    return behavior.overview(user, site)


@app.get("/behavior/chart")
def behavior_chart(user: ScopedUser, finding: str):
    """The hours around one finding, next to what is normal for the device."""
    return behavior.chart(user, finding)


@app.post("/behavior/settings")
def behavior_settings(data: behavior.Setup, user: ScopedUser):
    return behavior.save(user, data)


@app.get("/suspicious/feeds")
def suspicious_feeds(user: ScopedUser):
    """Open threat feeds matched against firewall traffic (threat_feeds.py)."""
    return threat_feeds.status(user)


@app.post("/suspicious/feeds/refresh", status_code=202)
def suspicious_feeds_refresh(user: ScopedUser):
    return threat_feeds.request_refresh(user)


@app.post("/suspicious/feeds/settings")
def suspicious_feeds_settings(data: threat_feeds.Settings, user: ScopedUser):
    return threat_feeds.save_settings(user, data)


# ------------------------------- Security › Threat intelligence (threat_feeds.py)
@app.get("/threat-intel")
def threat_intel_sources(user: ScopedUser):
    """Every list of bad addresses, domains, web addresses and files, and its state."""
    return threat_feeds.status(user)


@app.get("/threat-intel/summary")
def threat_intel_summary(user: ScopedUser):
    return threat_feeds.summary(user)


@app.get("/threat-intel/seen")
def threat_intel_seen(user: ScopedUser, site: str = ""):
    """What in the caller's scope touched a listed address or domain in 7 days."""
    return threat_feeds.seen(user, site)


@app.get("/threat-intel/directory")
def threat_intel_directory(user: ScopedUser):
    """Every known source, in use or not, with the reason (threat_directory.json)."""
    return threat_feeds.directory(user)


@app.get("/threat-intel/lookup")
def threat_intel_lookup(user: ScopedUser, q: str = Query(max_length=600)):
    """Is this address, domain, web address or file hash on a list?"""
    return threat_feeds.find(user, q)


@app.post("/threat-intel/refresh", status_code=202)
def threat_intel_refresh(user: ScopedUser):
    return threat_feeds.request_refresh(user)


@app.post("/threat-intel/settings")
def threat_intel_settings(data: threat_feeds.Settings, user: ScopedUser):
    return threat_feeds.save_settings(user, data)


# DNS on a site's connector without bad names (dns_blocking.py, dns_block.py)
@app.get("/dns-blocking")
def dns_blocking_list(user: ScopedUser, site: str = ""):
    """Which sites block names, how each connector does, and what was blocked."""
    return dns_blocking.listing(user, site)


@app.post("/dns-blocking/settings")
def dns_blocking_settings(data: dns_blocking.Setup, user: ScopedUser):
    return dns_blocking.save(user, data)


@app.post("/dns-blocking/allow")
def dns_blocking_allow(data: dns_blocking.Allow, user: ScopedUser):
    return dns_blocking.allow(user, data)


# Stratum Flare, a plugin (flare.py)


@app.get("/flare")
def flare_list(
    user: ScopedUser, site: str = "", days: Annotated[int, Query(ge=1, le=30)] = 7
):
    return flare.listing(user, site, days)


@app.get("/flare/address")
def flare_address(
    user: ScopedUser,
    address: Annotated[str, Query(min_length=3, max_length=45)],
    site: str = "",
):
    return flare_hits.detail(user, address, site)


@app.get("/flare/known")
def flare_database(
    user: ScopedUser,
    q: Annotated[str, Query(max_length=60)] = "",
    level: Literal["", "low", "medium", "high"] = "",
    show: Literal["listed", "all", "mine"] = "listed",
    page: Annotated[int, Query(ge=0, le=10_000)] = 0,
    site: str = "",
):
    """The address database of all clients."""
    return flare_known.listing(user, q, level, show, page, site)


@app.post("/flare/intended")
def flare_intended(data: flare_guard.Intended, user: ScopedUser):
    """A firewall that stopped using the list on purpose."""
    return flare_guard.intended(user, data)


@app.post("/flare/site")
def flare_site(data: flare_known.Choice, user: ScopedUser):
    """From which threat level one site's firewall blocks, and for how many days."""
    return flare_known.save(user, data)


@app.post("/flare/false")
def flare_false(data: flare_hits.Mistake, user: ScopedUser):
    """Take an address off the list as a false positive, or let it on again."""
    return flare_hits.save(user, data)


@app.post("/flare/link")
def flare_link_save(data: flare_link.Choice, user: ScopedUser):
    """A secret address for the firewall of a site without a Stratum Relay."""
    return flare_link.save(user, data)


@app.post("/flare/firewall")
async def flare_firewall(data: flare_setup.Ask, user: ScopedUser, request: Request):
    """Review Flare's list and rules on a firewall, then make or remove them."""
    return await flare_setup.ask(
        user, token(security.cookie(request, "session")), data, request
    )


@app.api_route(
    "/stratum/flare/{secret}/flare.txt",
    methods=["GET", "HEAD"],
    include_in_schema=False,
)
def flare_file(secret: str, request: Request):
    return flare_link.serve(secret, request)


# Lists for a site's firewalls (firewall_feeds.py, served by feed_serve.py)
@app.get("/firewall-feeds")
def firewall_feed_list(user: ScopedUser, site: str = ""):
    """Which sites offer threat lists to their firewalls, and who reads them."""
    return firewall_feeds.listing(user, site)


@app.post("/firewall-feeds/settings")
def firewall_feed_settings(data: firewall_feeds.Setup, user: ScopedUser):
    return firewall_feeds.save(user, data)


# Names on the internet that imitate a client's domain (lookalikes.py)
@app.get("/lookalikes")
def lookalike_list(user: ScopedUser, site: str = ""):
    """The watched domains, what was found, and how the reading goes."""
    return lookalikes.listing(user, site)


@app.get("/lookalikes/summary")
def lookalike_summary(user: ScopedUser, site: str = ""):
    return lookalikes.summary(user, site)


@app.post("/lookalikes/watch")
def lookalike_watch(data: lookalikes.Add, user: ScopedUser):
    return lookalikes.add(user, data)


@app.post("/lookalikes/remove")
def lookalike_remove(data: lookalikes.Remove, user: ScopedUser):
    return lookalikes.remove(user, data)


@app.post("/lookalikes/decide")
def lookalike_decide(data: lookalikes.Decision, user: ScopedUser):
    return lookalikes.decide(user, data)


@app.post("/suspicious/expected")
def suspicious_expected(data: suspicious.Expected, user: ScopedUser):
    return suspicious.mark_expected(user, data)


@app.post("/suspicious/expected/reset")
def suspicious_watch_again(data: suspicious.Reset, user: ScopedUser):
    return suspicious.reset_expected(user, data)


@app.post("/suspicious/ai", status_code=202)
def suspicious_ai_review(data: ai_review.Run, user: ScopedUser):
    return ai_review.start(user, data, kind="clients")


@app.get("/suspicious/ai")
def suspicious_ai_reviews(user: ScopedUser, site: str = ""):
    view = ai_review.view(user)
    central = view["central"]
    conn = view["connection"] or (
        central if central and central["enabled"] and central["revision"] else None
    )
    return {
        "connected": bool(conn),
        "model": (conn or {}).get("model"),
        "sites": {s["site"]: s["enabled"] for s in view["sites"]},
        "reports": ai_review.reports(user, site, kind="clients")["reports"],
    }


@app.get("/suspicious/ai/preview")
def suspicious_ai_preview(site: str, user: ScopedUser):
    return ai_review.preview(user, site, kind="clients")


@app.get("/wireless/ssids")
def configured_ssids(user: ScopedUser, site: str = "", device: str = ""):
    access.require_clients(user)
    with engine.connect() as c:
        rows = (
            run(
                c,
                """SELECT r.device,r.stamp,r.encrypted
            FROM wlan_reports r JOIN devices d ON d.id=r.device
            WHERE d.tenant=:tenant AND (:scope='' OR d.site=:scope)
            AND (:site='' OR d.site=:site) AND (:uid='' OR d.id=:uid)
            AND r.expires>=:stamp AND d.platform IN ('c9800','unifi','aos8','fortiap','meraki')""",
                **scope(user),
                site=site,
                uid=device,
                stamp=now(),
            )
            .mappings()
            .all()
        )
    cipher = vault()
    return {
        r["device"]: {
            "stamp": r["stamp"],
            "networks": json.loads(cipher.decrypt(r["encrypted"].encode())),
        }
        for r in rows
    }


@app.get("/wireless/insight")
def wireless_insight(user: ScopedUser, site: str = ""):
    """RF health per controller: access points, radios, channel scans, nearby and
    rogue networks, sign-in counters, a day of trend points and a week of events."""
    access.require_clients(user)
    interval = max(30, int(os.getenv("INTERVAL", "120")))
    with engine.connect() as c:
        rows = (
            run(
                c,
                """SELECT d.id,d.name,d.site,d.platform,d.due,d.latest,w.stamp,w.encrypted
            FROM devices d LEFT JOIN wireless_insights w ON w.device=d.id
            WHERE d.tenant=:tenant AND (:scope='' OR d.site=:scope)
            AND (:site='' OR d.site=:site) AND (d.platform IN ('c9800','unifi','aos8','fortiap')
            OR (d.platform='meraki' AND d.address LIKE '%/%/%'))
            ORDER BY d.name""",
                **scope(user),
                site=site,
            )
            .mappings()
            .all()
        )
    cipher = vault()
    found = []
    for row in rows:
        latest = json.loads(row["latest"] or "{}")
        polled = latest.get("stamp")
        item = {
            "id": row["id"],
            "name": row["name"],
            "site": row["site"],
            "platform": row["platform"],
            "status": latest.get("status"),
            # UniFi: "refused" or "timeout" when the detail behind this report was not given.
            "classic": (latest.get("unifi") or {}).get("classic"),
            "release": latest.get("release"),
            "joined_aps": latest.get("joined_aps"),
            "clients": latest.get("clients"),
            "stamp": row["stamp"],
            "current": bool(row["stamp"])
            and now() <= (row["due"] or row["stamp"] + interval) + 60
            # A controller can answer its polls and stop giving this report.
            and (not polled or row["stamp"] >= polled - 2 * interval),
            "report": None,
            "history": [],
            "events": [],
        }
        if row["encrypted"]:
            record = json.loads(cipher.decrypt(row["encrypted"].encode()))
            report = record.get("report") or {}
            if user["role"] != "admin":
                # Viewers see shortened radio addresses of nearby networks.
                for rogue in report.get("rogues") or []:
                    rogue["mac"] = "••:••:••:" + rogue["mac"][-8:]
            item.update(
                report=report,
                history=record.get("history") or [],
                events=record.get("events") or [],
            )
        found.append(item)
    return {"controllers": found, "failure_names": wireless.FAILURES}


# ------------------------------------------- Wireless › Wi-Fi health (wifi_health.py)
@app.get("/wireless/health")
def wireless_health(user: ScopedUser, site: str = ""):
    return wifi_health.listing(user, site)


@app.get("/devices/{uid}/clients/{client_id}/health")
def wireless_client_health(uid: str, client_id: str, user: ScopedUser):
    found = wifi_health.client(user, uid, client_id)
    if found is None:
        raise HTTPException(404, "This client is not in the controller's last report")
    return found


WIRELESS_CLIENT_LIMIT = 5000


@app.get("/wireless/clients")
def wireless_clients(user: ScopedUser, site: str = ""):
    access.require_clients(user)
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
                WHERE d.platform IN ('c9800','unifi','fortiap','meraki') AND d.tenant=:tenant AND (:scope='' OR d.site=:scope)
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
                    # From and to the client since the poll before, when counted.
                    "rx_bps": station.get("rx_bps"),
                    "tx_bps": station.get("tx_bps"),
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
def wired(
    user: ScopedUser, site: str = "", device: str = "", limit: int = 0, after: str = ""
):
    """Current wired client reports by device id. limit (1-1000) and after (the
    last device id returned) page an organization-wide read; 0 returns all."""
    access.require_clients(user)
    access.require_admin(user)
    if not 0 <= limit <= 1000:
        raise HTTPException(422, "Limit 0 to 1000")
    with engine.connect() as c:
        rows = run(
            c,
            f"""SELECT d.id,d.site,w.stamp,w.encrypted FROM wired_reports w JOIN devices d ON d.id=w.device
            WHERE d.tenant=:tenant AND (:scope='' OR d.site=:scope)
            AND (:site='' OR d.site=:site) AND (:device='' OR d.id=:device)
            AND (:after='' OR d.id>:after)
            AND w.expires>=:t AND (d.due=0 OR d.due+60>=:t) ORDER BY d.id
            {"LIMIT :limit" if limit else ""}""",
            **scope(user),
            site=site,
            device=device,
            after=after,
            limit=limit,
            t=now(),
        ).all()
        # A switch that only switches has no ARP entry for its clients. The site's
        # firewall knows them: its DHCP log (firewall_logs.py) fills the gaps.
        leases: dict = {}
        if rows:
            for lease in run(
                c,
                """SELECT site,mac,ip,hostname FROM firewall_leases
                WHERE tenant=:tenant AND state<>'release'""",
                tenant=user["tenant"],
            ):
                leases[lease.site, lease.mac] = lease
        cipher = vault()
        result = {}
        for r in rows:
            report = json.loads(cipher.decrypt(r.encrypted.encode()))
            # Legacy and forwarding-only snapshots store an array.
            if isinstance(report, list):
                report = {"entries": report}
            for entry in report["entries"] if leases else ():
                lease = leases.get((r.site, entry.get("mac")))
                if lease and not entry.get("ip"):
                    entry["ip"] = lease.ip
                    entry["ip_source"] = "dhcp"
                if lease and lease.hostname and not entry.get("name"):
                    entry["name"] = lease.hostname
            row = {"stamp": r.stamp, "entries": report["entries"]}
            if device and "secure" in report:
                row["secure"] = report["secure"]
            result[r.id] = row
        return result


@app.get("/devices/{uid}/history")
def device_polls(uid: str, user: ScopedUser):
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
def audit_entries(user: ScopedUser, limit: int = 200, before: int = 0):
    """Newest entries first. Pass the last stamp as before for older entries."""
    access.require_admin(user)
    if not 1 <= limit <= 1000:
        raise HTTPException(422, "Limit 1 to 1000")
    # A stamp past 64 bits would fail in the database driver, not here.
    if not 0 <= before < 2**62:
        raise HTTPException(422, "Invalid before")
    with engine.connect() as c:
        return [
            dict(r)
            for r in run(
                c,
                """SELECT stamp,actor,action,subject,site FROM audit
                WHERE ((tenant=:tenant AND (:scope='' OR site=:scope))
                 OR (tenant IS NULL AND :platform=1)) AND (:before=0 OR stamp<:before)
                ORDER BY stamp DESC LIMIT :limit""",
                platform=int(user["platform_admin"] and user["tenant"] == "default"),
                before=before,
                limit=limit,
                **scope(user),
            ).mappings()
        ]


AuditFilter = Annotated[str, Query(max_length=200)]


def audit_filters(
    q: AuditFilter = "",
    actor: AuditFilter = "",
    kind: AuditFilter = "",
    site: AuditFilter = "",
    since: int = 0,
    until: int = 0,
):
    return {
        "q": q,
        "actor": actor,
        "kind": kind,
        "site": site,
        "since": since,
        "until": until,
    }


AuditFilters = Annotated[dict, Depends(audit_filters)]


@app.get("/audit/search")
def audit_search(
    user: ScopedUser,
    filters: AuditFilters,
    before: int = 0,
    limit: int = audit_log.PAGE,
):
    return audit_log.search(user, before=before, limit=limit, **filters)


@app.get("/audit/options")
def audit_options(user: ScopedUser):
    return audit_log.options(user)


# A POST, so it needs the console's header: it records the export and hands out
# everything the filters match.
@app.post("/audit/export")
def audit_export(user: ScopedUser, filters: AuditFilters):
    return Response(
        audit_log.export(user, **filters),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="stratum-audit.csv"'},
    )


@app.post("/organizations", status_code=201)
def add_organization(data: NewOrganization, user: ScopedUser):
    with engine.begin() as c:
        return access.save_organization(c, user, data)


@app.post("/organizations/status")
def organization_status(data: access.OrganizationStatus, user: ScopedUser):
    with engine.begin() as c:
        return access.set_status(c, user, data)


class Confirmation(BaseModel):
    confirm: str = Field(default="", max_length=253)


# Getting started guide for an organization's administrators (setup_guide.py).
@app.get("/setup-guide")
def setup_guide_read(user: ScopedUser):
    with engine.connect() as c:
        return setup_guide.read(c, user)


@app.post("/setup-guide")
def setup_guide_change(data: setup_guide.Change, user: ScopedUser):
    with engine.begin() as c:
        return setup_guide.change(c, user, data)


@app.get("/onboarding")
def onboarding_drafts(user: ScopedUser):
    with engine.connect() as c:
        return onboarding.drafts(c, user)


@app.post("/onboarding")
def onboarding_start(data: onboarding.DraftOrganization, user: ScopedUser):
    with engine.begin() as c:
        return onboarding.start(c, user, data)


@app.get("/onboarding/{tenant}")
def onboarding_read(tenant: str, user: ScopedUser):
    with engine.connect() as c:
        return onboarding.read(c, user, tenant)


@app.post("/onboarding/{tenant}/step")
def onboarding_step(tenant: str, data: onboarding.Step, user: ScopedUser):
    with engine.begin() as c:
        return onboarding.advance(c, user, tenant, data)


@app.post("/onboarding/{tenant}/finish")
def onboarding_finish(tenant: str, user: ScopedUser, skip: bool = False):
    with engine.begin() as c:
        return onboarding.finish(c, user, tenant, skip)


@app.post("/onboarding/{tenant}/discard")
def onboarding_discard(tenant: str, data: Confirmation, user: ScopedUser):
    with engine.begin() as c:
        return onboarding.discard(c, user, tenant, data.confirm)


@app.get("/administrators")
def administrators_directory(user: ScopedUser, everyone: bool = False):
    """The Administrators page. ``everyone`` (Global administrators): every account."""
    with engine.connect() as c:
        return administrators.directory(c, user, everyone)


@app.post("/administrators")
def add_administrator(data: administrators.NewAdministrator, user: ScopedUser):
    with engine.begin() as c:
        return administrators.create(c, user, data)


@app.get("/administrators/addresses")
def administrator_addresses(user: ScopedUser):
    with engine.connect() as c:
        return administrators.addresses(c, user)


@app.post("/administrators/copy")
def copy_administrator(data: administrators.Copy, user: ScopedUser):
    with engine.begin() as c:
        return administrators.copy(c, user, data)


@app.post("/administrators/profile")
def administrator_profile(data: administrators.Profile, user: ScopedUser):
    with engine.begin() as c:
        return administrators.profile(c, user, data)


@app.post("/administrators/global")
def global_administrator(data: access.GlobalRole, user: ScopedUser):
    with engine.begin() as c:
        return access.set_global(c, user, data)


@app.post("/administrators/disable")
def disable_account(data: access.AccountState, user: ScopedUser):
    with engine.begin() as c:
        return access.set_disabled(c, user, data)


class SessionEnd(BaseModel):
    username: str = Field(pattern=r"^[\w.@-]{1,100}$")


@app.post("/administrators/sessions/end")
def end_account_sessions(data: SessionEnd, user: ScopedUser):
    with engine.begin() as c:
        return access.end_sessions(c, user, data.username)


@app.post("/organizations/delete")
def delete_organization(data: access.Removal, user: ScopedUser):
    with engine.begin() as c:
        return access.delete_organization(c, user, data)


@app.post("/organizations/administrators")
def add_organization_administrator(data: OrganizationAdministrator, user: ScopedUser):
    with engine.begin() as c:
        return access.add_administrator(c, user, data.organization, data)


@app.get("/organizations/overview")
def organizations_overview(user: ScopedUser):
    with engine.connect() as c:
        return access.overview(c, user, connectors.OFFLINE_SECONDS)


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
    result = connectors.status(user, site)
    return {**result, "setup": connector_setup(user)}


@app.get("/connectors/overview")
def connector_list(user: ScopedUser):
    """The Connectors page: every connector of the caller's organization."""
    listed = connectors.listing(user)
    with engine.connect() as c:
        rollout = connector_rollout.view(c, user)
        lately = connector_log.lately(c, user)
        removed = connector_removal.recent(c, user["tenant"])
        waiting = connector_removal.empty_sites(c, user["tenant"])
    return {
        "connectors": listed,
        "setup": connector_setup(user),
        "rollout": rollout,
        "lately": lately,
        "removed": removed,
        "waiting": waiting,
        "old_after": connector_removal.OLD,
    }


@app.get("/connectors/{uid}/health")
def connector_health_page(uid: str, user: ScopedUser):
    """One connector: its computer, its link and version, and what each job does."""
    return connector_health.view(user, uid)


def connector_hub_heartbeat():
    return 30  # connector_hub.HEARTBEAT_SECONDS, without importing the hub here


def connector_setup(user):
    """What pairing a site still needs, so the console can say how to finish."""
    with engine.connect() as c:
        org = run(
            c, "SELECT networks FROM organizations WHERE id=:t", t=user["tenant"]
        ).scalar_one_or_none()
        beat = run(c, "SELECT updated FROM hub_status WHERE name='hub'").scalar()
    alive = bool(beat) and now() - beat < 3 * connector_hub_heartbeat()
    if site_install.tunnel():
        # Sites reach the API through the tunnel; there is no separate hub.
        hub = "ready" if site_install.enabled() else "starting"
    elif not os.getenv("CONNECTOR_HOST", "").strip():
        hub = "off"
    elif not alive:
        hub = "down"
    elif site_install.enabled():
        hub = "ready"
    else:
        # Running with operator certificates: codes work, one-line installs do not.
        hub = "manual"
    return {
        # Other organizations' ranges are in the server's list.
        "server_networks": drivers.server_networks() if user["platform_admin"] else "",
        "organization_networks": org or "",
        "hub": hub,
    }


# Site-independent artifacts. Never include a pairing code, hub key or site profile.
WINDOWS_CONNECTOR = site_install.WINDOWS
# The same program under the DHCP/DNS Agent name (windows/installer.py Product).
WINDOWS_AGENT = "Stratum-DHCP-DNS-Agent-x64.msi"
# The installer beside this file has the version in outer_version.py. When that
# changes, build and sign it again (outer_build.py): test_connector_downloads looks.
DOCKER_CONNECTOR = "stratum-site-connector.zip"


@lru_cache(maxsize=1)
def connector_zip() -> bytes:
    return package_connector.bundle()


@lru_cache(maxsize=2)
def windows_checksum(name=WINDOWS_CONNECTOR):
    with (ASSETS / name).open("rb") as installer:
        return hashlib.file_digest(installer, "sha256").hexdigest()


@lru_cache(maxsize=1)
def windows_version():
    """The installer's version, only when the file really carries it."""
    data = (ASSETS / WINDOWS_CONNECTOR).read_bytes()
    return outer_version.WINDOWS if outer_version.WINDOWS.encode() in data else None


@app.get("/connectors/downloads")
def connector_downloads(user: ScopedUser):
    access.require_admin(user)
    tunnel = site_install.tunnel()
    installer = ASSETS / WINDOWS_CONNECTOR
    return {
        "tunnel": tunnel,
        "windows": windows_checksum() if installer.is_file() else None,
        "windows_version": windows_version() if installer.is_file() else None,
        "agent": windows_checksum(WINDOWS_AGENT)
        if (ASSETS / WINDOWS_AGENT).is_file()
        else None,
        "docker": hashlib.sha256(connector_zip()).hexdigest(),
        "linux": site_install.line("linux.sh"),
    }


@app.get("/connectors/download/{filename}")
def download_connector(filename: str, user: ScopedUser):
    access.require_admin(user)
    if filename in (WINDOWS_CONNECTOR, WINDOWS_AGENT):
        path = ASSETS / filename
        if path.is_file():
            return FileResponse(
                path, filename=filename, media_type="application/octet-stream"
            )
    if filename == DOCKER_CONNECTOR:
        return Response(
            connector_zip(),
            media_type="application/zip",
            headers={
                "Content-Disposition": f'attachment; filename="{DOCKER_CONNECTOR}"'
            },
        )
    raise HTTPException(404, "Stratum Relay package unavailable.")


@app.post("/connectors")
def new_connector(data: connectors.Pair, user: ScopedUser):
    issued = connectors.issue(user, data)
    if "claim" in issued:
        return issued  # the box is already installed and asks by itself
    return with_install(issued)


def with_install(issued):
    # With the hub's own CA, offer one-line installs that carry the code.
    install = site_install.commands(issued["code"])
    return {**issued, "install": install} if install else issued


@app.get("/connectors/stock")
def connector_stock_list(user: ScopedUser):
    """Boxes that belong to no site yet, those on their way, and blocked ones."""
    return connector_stock.view(user)


@app.post("/connectors/stock")
def add_connector_stock(data: connector_stock.Box, user: ScopedUser):
    return connector_stock.add(user, data)


@app.post("/connectors/stock/remove")
def remove_connector_stock(data: connector_stock.Serial, user: ScopedUser):
    return connector_stock.remove(user, data)


@app.post("/connectors/{uid}/swap")
def swap_connector(uid: str, data: connector_stock.Swap, user: ScopedUser):
    """Another computer takes over from this connector, which is then blocked."""
    made = connector_stock.swap(user, uid, data)
    return with_install(made) if "code" in made else made


@app.get("/connectors/box")
def connector_boxes(site: str, user: ScopedUser):
    """What guards the computers this site's connectors run on (box_security.py)."""
    return box_security.view(user, site)


BoxKind = Literal["physical", "virtual"]


@app.get("/connectors/box-image/check")
async def check_box_image(user: ScopedUser, kind: BoxKind = "physical"):
    access.require_admin(user, organization=True)
    return await box_image.check(kind=kind)


@app.get("/connectors/box-image")
async def connector_box_image(
    request: Request, user: ScopedUser, kind: BoxKind = "physical"
):
    """Ubuntu Server with the box kit in it: for a USB stick (the Stratum Relay,
    a mini PC) or for a virtual machine (the Stratum VRelay). Public values only."""
    access.require_admin(user, organization=True)
    return await box_image.download(request, kind=kind)


@app.get("/connectors/box-kit")
def connector_box_kit(user: ScopedUser):
    """Everything a mini PC needs to install itself, for a USB stick. Public values only."""
    access.require_admin(user, organization=True)
    body = box_kit.build()
    return Response(
        body,
        media_type="application/zip",
        headers={
            "Content-Disposition": f'attachment; filename="{box_kit.NAME}"',
            "Cache-Control": "no-store",
        },
    )


@app.post("/connectors/{uid}/box/acknowledge")
def acknowledge_box(uid: str, user: ScopedUser):
    return box_security.acknowledge(user, uid)


@app.post("/connectors/{uid}/box/recovery")
def box_recovery(uid: str, user: ScopedUser):
    return box_security.recovery(user, uid)


@app.post("/connectors/{uid}/revoke")
def revoke_connector(uid: str, user: ScopedUser):
    return connectors.revoke(user, uid)


@app.get("/connectors/{uid}/removal")
def connector_removal_preview(uid: str, user: ScopedUser):
    """What a site loses when this connector goes."""
    return connector_removal.preview(user, uid)


@app.post("/connectors/{uid}/remove")
def remove_connector(uid: str, data: connector_removal.Removal, user: ScopedUser):
    return connector_removal.remove(user, uid, data)


@app.post("/connectors/{uid}/restart")
def restart_connector(uid: str, data: connector_self.Restart, user: ScopedUser):
    """Start the connector's program again, or the computer it runs on."""
    return connector_self.ask(user, uid, data)


@app.get("/connectors/{uid}/page/sign-in")
def connector_page_asked(uid: str, user: ScopedUser):
    """Which relay a sign-in at a relay's own page is for, before somebody says yes."""
    return connector_web.asked(user, uid)


@app.post("/connectors/{uid}/page/sign-in")
def connector_page_approve(uid: str, data: connector_web.Yes, user: ScopedUser):
    """Say yes to a sign-in at the relay's own page with this Stratum sign-in."""
    return connector_web.approve(user, uid, data)


@app.post("/connectors/{uid}/page/reveal")
def connector_page_reveal(uid: str, user: ScopedUser):
    """The relay's own sign-in for its page, which changes every 12 hours."""
    return connector_web.reveal(user, uid)


@app.post("/connectors/{uid}/page/renew")
def connector_page_renew(uid: str, user: ScopedUser):
    return connector_web.renew(user, uid)


@app.post("/connectors/{uid}/page")
def connector_page_switch(uid: str, data: connector_web.Switch, user: ScopedUser):
    """Turn the relay's own page on or off."""
    return connector_web.switch(user, uid, data)


@app.get("/connectors/{uid}/log")
def connector_own_log(
    uid: str, user: ScopedUser, level: str = "info", search: str = "", before: str = ""
):
    """What the connector says about itself, the newest line first."""
    return connector_self.view(user, uid, level, search, before)


@app.get("/connectors/{uid}/log/file")
def connector_log_file(uid: str, user: ScopedUser):
    name, body = connector_self.text(user, uid)
    safe = re.sub(r"[^A-Za-z0-9._-]+", "-", name)[:60] or "relay"
    return Response(
        body,
        media_type="text/plain; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="{safe}-log.txt"',
            "Cache-Control": "no-store",
        },
    )


@app.post("/connectors/{uid}/uninstall")
def uninstall_connector(uid: str, user: ScopedUser):
    return connectors.uninstall(user, uid)


@app.post("/connectors/{uid}/forget")
def forget_connector(uid: str, user: ScopedUser):
    return connectors.forget(user, uid)


@app.post("/connectors/{uid}/prefer")
def prefer_connector(uid: str, user: ScopedUser):
    return connectors.prefer(user, uid)


@app.get("/connectors/ports")
def connector_ports(user: ScopedUser, site: str = ""):
    """The syslog and trap ports of each connector, requested and in use."""
    return receiver_ports.view(user, site)


@app.get("/connectors/trust")
def connector_trust(site: str, user: ScopedUser):
    """The certificate authorities and SSH host keys trusted at a connector's site."""
    return site_trust.view(user, site)


@app.post("/connectors/trust")
def set_connector_trust(data: site_trust.Trust, user: ScopedUser):
    return site_trust.save(user, data)


@app.get("/connectors/listeners")
def connector_listeners(user: ScopedUser, site: str = "", connector: str = ""):
    """What each connector receives per kind of traffic, from whom, and what it refused."""
    return listeners.view(user, site, connector)


@app.post("/connectors/{uid}/ports")
def set_connector_ports(uid: str, data: receiver_ports.Ports, user: ScopedUser):
    return receiver_ports.save(user, uid, data)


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


@app.post("/connectors/rollout")
def decide_connector_rollout(data: connector_rollout.Decision, user: ScopedUser):
    """Release to every site now, hold back, or let the test group decide again."""
    return connector_rollout.decision(user, data)


@app.post("/connectors/rollout/wait")
def set_connector_rollout_wait(data: connector_rollout.Wait, user: ScopedUser):
    return connector_rollout.set_wait(user, data)


@app.post("/connectors/patch")
def patch_site_connectors(data: connector_updates.Patch, user: ScopedUser):
    return connector_updates.patch_site(user, data)


@app.post("/connectors/{uid}/update")
def request_connector_update(uid: str, user: ScopedUser):
    return connector_updates.request(user, uid)


@app.post("/connectors/{uid}/rotate")
def request_connector_rotation(uid: str, user: ScopedUser):
    """Swap this connector's key and certificate at its next check-in."""
    return connectors.request_rotation(user, uid)


@app.post("/connectors/local")
def restore_worker(data: Site, user: ScopedUser):
    return connectors.restore(user, data.name)


@app.post("/sites/remove")
def remove_site(data: Site, user: ScopedUser):
    access.require_admin(user, organization=True)
    with engine.begin() as c:
        # As before, a site that people have access to is not removed under them.
        if run(
            c,
            "SELECT 1 FROM site_access WHERE tenant=:t AND site=:s",
            t=user["tenant"],
            s=data.name,
        ).first():
            raise HTTPException(
                409, "People have access to this site. Change their access first."
            )
        flare_unifi.leave(c, user["tenant"], data.name)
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
        run(
            c,
            "DELETE FROM mail_settings WHERE tenant=:t AND site=:s",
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
        access.enrollment_target(
            c,
            user,
            data.name,
            address,
            cloud=meraki.is_cloud_address(address)
            or drivers.UniFiHosted.applies(address),
        )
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
            run(
                c,
                "UPDATE devices SET latest=NULL,due=0 WHERE id=:id AND offline_at IS NULL",
                id=uid,
            )
            # Approved writes and console access belong to the old site and its
            # administrators: the new site's connector must not run them.
            reason = "moved to " + data.name
            run(
                c,
                """UPDATE reboot_schedules SET state='cancelled',finished=:t,
                cancelled_by=:a WHERE device=:id AND state='scheduled'""",
                t=now(),
                a=reason,
                id=uid,
            )
            run(
                c,
                f"""UPDATE firmware_jobs SET state='cancelled',finished=:t,
                cancelled_by=:a,lease=NULL WHERE device=:id
                AND state IN {software_updates.CANCELLABLE!r}""",
                t=now(),
                a=reason,
                id=uid,
            )
            run(
                c,
                "DELETE FROM config_saves WHERE device=:id AND state='queued'",
                id=uid,
            )
            run(
                c,
                "DELETE FROM port_jobs WHERE device=:id AND state='queued'",
                id=uid,
            )
            run(c, "DELETE FROM console_access WHERE device=:id", id=uid)
            # The other site's administrators decide for themselves.
            run(c, "DELETE FROM firewall_access WHERE device=:id", id=uid)
            wireless_config.forget(c, uid)
        # A new site must wait for its own observations before showing client addresses.
        run(c, "DELETE FROM wired_reports WHERE device=:id", id=uid)
        run(c, "DELETE FROM wlan_reports WHERE device=:id", id=uid)
        run(c, "DELETE FROM wireless_insights WHERE device=:id", id=uid)
        run(c, "DELETE FROM firewall_tunnels WHERE device=:id", id=uid)
        vpn_clients.forget(c, uid)
        firewall_rules.forget(c, uid)
        audit(c, user, "move device", uid, data.name)
        return True


# Firewalls polled over SNMP that also take a REST or XML API key, and what a key looks
# like. PAN-OS keys are Base64 and grow with an API key certificate.
REST_FIREWALLS = {
    "fortigate": r"[A-Za-z0-9]{16,200}",
    "panos": r"[A-Za-z0-9+/=_-]{16,2000}",
}


class DeviceEdit(BaseModel):
    """Changes to an enrolled device. A field left out or empty keeps its value."""

    name: str | None = Field(default=None, pattern=r"^[\w.-]{1,64}$")
    address: IPv4Address | None = None
    # The login name. Stored options after it (";pin=", ";port=") are kept unless
    # the new value brings its own.
    username: str | None = Field(default=None, max_length=180)
    password: SecretStr | None = Field(default=None, max_length=512)
    # FortiGate and Palo Alto: a FortiOS REST API token or PAN-OS API key, kept as the
    # third line of the stored password, and its HTTPS port. Empty keeps it.
    api_token: SecretStr | None = Field(default=None, max_length=2000)
    api_token_clear: bool = False
    api_port: int | None = Field(default=None, ge=1, le=65535)


def with_api(username, password, token, port):
    """The stored login with a firewall REST API token and port set or cleared.

    ``token`` None keeps the stored one, "" removes it.
    """
    lines = (password or "").split("\n")
    lines = (lines + ["", ""])[:3] if len(lines) < 3 else lines[:3]
    if token is not None:
        lines[2] = token
    if not lines[2]:
        lines = lines[:2] if lines[1] else lines[:1]
    if port is not None:
        pin = drivers.ACCOUNT_PIN.search(username)
        base = username[: pin.start()] if pin else username
        parts = [p for p in base.split(";") if not p.startswith("https=")]
        if port != 443:
            parts.append(f"https={port}")
        username = ";".join(parts) + (pin.group(0) if pin else "")
    return username, "\n".join(lines)


@app.post("/devices/{uid}/edit")
def edit_device(uid: str, data: DeviceEdit, user: ScopedUser):
    access.require_admin(user)
    with engine.begin() as c:
        d = (
            run(
                c,
                """SELECT name,address,site,secret,platform FROM devices WHERE id=:i
                AND parent IS NULL AND tenant=:tenant AND (:scope='' OR site=:scope)""",
                i=uid,
                **scope(user),
            )
            .mappings()
            .first()
        )
        if not d:
            raise HTTPException(404, "Unknown device or managed by its UniFi console")
        name = data.name or d["name"]
        address = str(data.address) if data.address else d["address"]
        username = (data.username or "").strip()
        password = data.password.get_secret_value() if data.password else ""
        # None keeps the stored token, "" removes it.
        token = None
        if data.api_token_clear:
            token = ""
        elif data.api_token and data.api_token.get_secret_value().strip():
            token = data.api_token.get_secret_value().strip()
        rest = d["platform"] in REST_FIREWALLS
        if (token is not None or data.api_port) and not rest:
            raise HTTPException(
                422, "Only FortiGate and Palo Alto firewalls take an API key"
            )
        if token and not re.fullmatch(REST_FIREWALLS[d["platform"]], token):
            raise HTTPException(
                422,
                "Paste the API key the FortiGate showed, letters and digits only"
                if d["platform"] == "fortigate"
                else "Paste only the text between <key> and </key>",
            )
        changed = [
            label
            for label, new in (
                ("name", name != d["name"]),
                ("address", address != d["address"]),
                ("username", bool(username)),
                ("password", bool(password)),
                ("API token", token is not None),
                ("API port", bool(data.api_port)),
            )
            if new
        ]
        if not changed:
            return {"changed": []}
        if address != d["address"]:
            access.enrollment_target(c, user, d["site"], address, create_site=False)
        secret = d["secret"]
        if username or password or token is not None or data.api_port:
            if credential_rotation.open_item(c, uid):
                raise HTTPException(
                    409,
                    "The password of this switch is being changed. See Configuration › "
                    "Device logins.",
                )
            try:
                old_user, old_password = json.loads(vault().decrypt(secret.encode()))
            except (ValueError, TypeError, InvalidToken):
                old_user = old_password = ""
            if username and ";" not in username:
                username += "".join(";" + part for part in old_user.split(";")[1:])
            if not (username or old_user) or not (password or old_password):
                raise HTTPException(
                    422, "The stored sign-in cannot be read. Enter both fields."
                )
            username, password = username or old_user, password or old_password
            if rest:
                # New SNMP passwords keep the stored API token unless it changes too.
                kept = (
                    old_password.split("\n")[2] if old_password.count("\n") >= 2 else ""
                )
                username, password = with_api(
                    username,
                    password,
                    token if token is not None else kept,
                    data.api_port,
                )
            secret = vault().encrypt(json.dumps([username, password]).encode()).decode()
        try:
            if not run(
                c,
                """UPDATE devices SET name=:n,address=:a,secret=:k,due=0 WHERE id=:id
                   AND tenant=:t AND until_at<=:now
                   AND NOT EXISTS(SELECT device FROM reserved_devices WHERE device=:id)
                   AND NOT EXISTS(SELECT device FROM console_sessions WHERE device=:id AND expires>:now)""",
                n=name,
                a=address,
                k=secret,
                id=uid,
                t=user["tenant"],
                now=now(),
            ).rowcount:
                raise HTTPException(
                    409,
                    "A poll, console or vPC change is active for this device. Try again in a moment.",
                )
            if platforms.get(d["platform"]).role == "firewall":
                # Its syslog registration keeps the device's name. The address stays:
                # a firewall often sends logs from another interface than the one polled.
                run(
                    c,
                    """UPDATE firewalls SET name=:n WHERE tenant=:t AND site=:s
                    AND (address=:old OR name=:was)""",
                    n=name,
                    t=user["tenant"],
                    s=d["site"],
                    old=d["address"],
                    was=d["name"],
                )
        except IntegrityError:
            raise HTTPException(409, "Name or address already registered") from None
        new = {"name": name, "address": address}
        old = {key: d[key] for key in new}
        for label in ("username", "password", "API token", "API port"):
            if label in changed:  # that it changed, never its value
                old[label], new[label] = "", "changed"
        audit(
            c,
            user,
            "edit device",
            f"{uid} {' '.join(changed)}",
            d["site"],
            detail=access.changes(old, new),
        )
    return {"changed": changed}


@app.post("/devices/{uid}/offline")
def offline_device(uid: str, data: offline.Mark, user: ScopedUser):
    return offline.mark(user, uid, data)


@app.get("/devices/{uid}/offboard")
def offboard_plan(uid: str, user: ScopedUser, vrf: str = "", api: str = ""):
    return offboard.plan(user, uid, vrf=vrf, api_off=api == "off")


@app.post("/devices/{uid}/offboard")
def offboard_device(uid: str, data: offboard.Offboard, user: ScopedUser):
    return offboard.offboard(user, uid, data)


@app.post("/devices/{uid}/replace")
def replace_device(uid: str, data: offboard.Replace, user: ScopedUser):
    return offboard.replace(user, uid, data)


@app.get("/devices/{uid}/replacement")
def replacement_view(uid: str, user: ScopedUser):
    return replacement.view(user, uid)


@app.get("/devices/{uid}/replacement/rest")
def replacement_rest(uid: str, user: ScopedUser):
    return replacement.rest(user, uid)


@app.post("/devices/{uid}/replacement/start")
def replacement_start(uid: str, data: replacement.Start, user: ScopedUser):
    return replacement.start(user, uid, data)


@app.post("/devices/{uid}/replacement/pause")
def replacement_pause(uid: str, user: ScopedUser):
    return replacement.stop(user, uid)


@app.post("/devices/{uid}/replacement/finish")
def replacement_finish(uid: str, user: ScopedUser):
    return replacement.close(user, uid)


@app.get("/archives")
def device_archives(user: ScopedUser, site: str = ""):
    return offboard.archives(user, site)


@app.get("/archives/{aid}")
def device_archive(aid: str, user: ScopedUser):
    return offboard.archive(user, aid)


@app.get("/archives/{aid}/versions/{vid}")
def archived_version(aid: str, vid: str, user: ScopedUser):
    return {"config": offboard.archived_config(user, aid, vid)}


@app.post("/archives/{aid}/delete")
def delete_device_archive(aid: str, user: ScopedUser):
    return offboard.delete_archive(user, aid)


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


class HAPlan(BaseModel, extra="forbid"):
    nodes: str = Field(max_length=80)
    vip: str = Field(default="", max_length=32)
    host: str = Field(max_length=253)
    networks: str = Field(max_length=1400)
    vrid: int = Field(default=51, ge=1, le=255)


@app.post("/system/ha/plan")
def ha_plan(request: HAPlan, user: ScopedUser):
    """Return only canonical parameters. No outbound checks or secret material."""
    import redundancy

    updates.require_platform(user)
    try:
        return redundancy.plan(**request.model_dump())
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


@app.get("/system/cluster")
def cluster_status(user: ScopedUser):
    import cluster

    return cluster.status(user)


@app.get("/system/posture")
def system_posture(user: ScopedUser, request: Request):
    """Server settings that weaken the deployment, for the Health page.

    Platform administrators only. Fixed text: no addresses, paths or URLs."""
    access.require_admin(user, platform=True)
    found = []
    unresolved = security.unresolved_proxies()
    if unresolved:
        found.append(
            {
                "id": "proxy-trust",
                "tone": "stale",
                "text": "STRATUM_TRUSTED_PROXIES names a proxy that does not resolve "
                "on this server, so no proxy is trusted and visitors share the "
                "proxy's address in sign-in limits and logs. Set it to the address "
                "of the host that runs cloudflared or your reverse proxy.",
            }
        )
    if security.plain_http(request):
        found.append(
            {
                "id": "plain-http",
                "tone": "stale",
                "text": "You opened Stratum without encryption (http), so passwords can "
                "be read on the way. Use its https address, or publish it with "
                "./stratumctl set-tunnel or a TLS reverse proxy.",
            }
        )
    if (
        security.mfa_policy() == "off"
        and cf_access.state()["mode"] == "off"
        and not security.access_settings()
    ):
        found.append(
            {
                "id": "two-step-off",
                "tone": "info",
                "text": "Accounts with a Stratum password may sign in without a "
                "second step. Require it with ./stratumctl set-mfa all. Each person "
                "sets it up at the next sign-in.",
            }
        )
    if updates.read_status().get("enabled"):
        found.append(
            {
                "id": "updater",
                "tone": "stale",
                "text": "The in-app updater is running. It controls Docker, which is "
                "root on the server. On an internet-facing server, turn it off with "
                "./stratumctl updates off and upgrade with sudo ./stratumctl upgrade.",
            }
        )
    found += updates.backup_findings()
    with engine.connect() as c:
        logging_state = log_destinations.public(c)
    # TLS syslog forwarding (STRATUM_LOG_FORWARD) or the PostgreSQL event table.
    shipped = logging_state["forward"] or logging_state["settings"]["postgres"].get(
        "enabled"
    )
    if not shipped:
        found.append(
            {
                "id": "logs-local",
                "tone": "info",
                "text": "Security events stay on this server. Send them to a SIEM or "
                "log server under Settings, Logging so a lost or tampered server "
                "still leaves a record.",
            }
        )
    return {"findings": found}


@app.get("/system/update")
def update_status(user: ScopedUser):
    return updates.status(user)


@app.post("/system/update/check")
def update_check(user: ScopedUser):
    return updates.queue(user, "check")


@app.post("/system/update/apply")
def update_apply(data: updates.Apply, user: ScopedUser):
    return updates.queue(user, "apply", data.commit)


@app.post("/system/update/rollback")
def update_rollback(data: updates.Rollback, user: ScopedUser):
    return updates.queue(user, "rollback", data.commit, data.restore)


@app.post("/system/update/settings")
def update_settings(data: updates.Preferences, user: ScopedUser):
    return updates.save_preferences(user, data)


def invalid_text(error):
    """What was wrong with a request, in the validator's own words when it has
    them (they are written in this repository), else the field's name."""
    said = str(error.get("msg", ""))
    if error.get("type") == "value_error" and said.startswith("Value error, "):
        return said.removeprefix("Value error, ")[:200]
    return "Invalid field: " + str(error["loc"][-1])


@app.exception_handler(RequestValidationError)
async def invalid(request, exc):
    return JSONResponse(
        status_code=422,
        content={"detail": invalid_text(exc.errors()[0])},
    )


@app.post("/change-plans")
def guard_plan(data: workflows.Intent, user: ScopedUser):
    plan = workflows.guard(user, data)
    if not data.approve:
        with engine.connect() as c:
            plan["apply_blocked"] = changeguard.eligibility(c, user, plan)
        unifi_run = unifi_actions.eligibility(user, plan)
        if unifi_run is not None:
            plan["unifi_run"] = unifi_run
    return plan


@app.post("/change-plans/{plan_id}/unifi")
def run_unifi_plan(plan_id: str, user: ScopedUser):
    """Send an approved UniFi restart or PoE power-cycle through the console's API."""
    return unifi_actions.start(user, plan_id)


@app.get("/change-plans/{plan_id}/unifi")
def unifi_plan_status(plan_id: str, user: ScopedUser):
    return unifi_actions.status(user, plan_id)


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
            raise HTTPException(404, "Site has no Stratum Relay")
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


@app.get("/backups")
def backup_overview(user: ScopedUser):
    return backups.overview(user)


@app.post("/backups/policy")
def backup_policy(data: backups.Policy, user: ScopedUser):
    return backups.policy(user, data)


@app.post("/backups/devices")
def backup_devices(data: backups.Bulk, user: ScopedUser):
    return backups.bulk(user, data)


@app.get("/devices/{uid}/save-config")
def save_config_status(uid: str, user: ScopedUser):
    return config_save.status(user, uid)


@app.post("/devices/{uid}/save-config")
def save_config(uid: str, user: ScopedUser):
    return config_save.request(user, uid)


@app.post("/devices/{uid}/port-bounce")
def port_bounce(uid: str, data: port_config.Bounce, user: ScopedUser):
    return port_config.bounce(user, uid, data)


@app.get("/devices/{uid}/port-config")
def port_config_status(uid: str, port: str, user: ScopedUser):
    return port_config.status(user, uid, port)


@app.post("/devices/{uid}/port-config/read")
def port_config_read(uid: str, data: port_config.Read, user: ScopedUser):
    return port_config.read(user, uid, data)


@app.post("/devices/{uid}/port-config")
def port_config_change(uid: str, data: port_config.Change, user: ScopedUser):
    return port_config.change(user, uid, data)


@app.post("/port-changes")
def port_changes_ask(data: port_config.Bulk, user: ScopedUser):
    return port_config.bulk(user, data)


# ---------------------------------------------------------------- switch passwords


@app.get("/credentials")
def credentials_page(user: ScopedUser):
    return credential_rotation.listing(user)


@app.post("/credentials/logins")
def credentials_logins(data: credential_rotation.Logins, user: ScopedUser):
    return credential_rotation.rotate_logins(user, data)


@app.post("/credentials/snmp")
def credentials_snmp(data: credential_rotation.Snmp, user: ScopedUser):
    return credential_rotation.rotate_snmp(user, data)


@app.post("/credentials/{rid}/step")
def credentials_step(rid: str, data: credential_rotation.Step, user: ScopedUser):
    return credential_rotation.step(user, rid, data)


@app.post("/credentials/{rid}/show")
def credentials_show(rid: str, data: credential_rotation.Reveal, user: ScopedUser):
    return credential_rotation.reveal(user, rid, data)


@app.get("/service-accounts")
def service_accounts_page(user: ScopedUser):
    return service_accounts.listing(user)


@app.post("/service-accounts")
def service_accounts_ask(data: service_accounts.Ask, user: ScopedUser):
    return service_accounts.ask(user, data)


@app.post("/service-accounts/interval")
def service_accounts_interval(data: service_accounts.Rule, user: ScopedUser):
    return service_accounts.rule(user, data)


# ---------------------------------------------------------------- what a change disconnects (impact.py)
@app.post("/impact")
def change_impact(data: impact.Question, user: ScopedUser):
    """Reads the inventory only. POST carries the list of ports."""
    return impact.check(user, data)


# ---------------------------------------------------------------- change approvals


@app.get("/approvals")
def approval_list(user: ScopedUser):
    return approvals.listing(user)


@app.get("/approvals/summary")
def approval_summary(user: ScopedUser):
    return approvals.summary(user)


@app.post("/approvals/policy")
def approval_policy(data: approvals.Policy, user: ScopedUser):
    return approvals.save_policy(user, data)


@app.post("/approvals/batch")
def approval_batch(data: approvals.Batch, user: ScopedUser):
    return approvals.decide_batch(user, data)


@app.post("/approvals/{rid}/approve")
def approval_approve(rid: str, data: approvals.Decision, user: ScopedUser):
    return approvals.decide(user, rid, True, data)


@app.post("/approvals/{rid}/reject")
def approval_reject(rid: str, data: approvals.Decision, user: ScopedUser):
    return approvals.decide(user, rid, False, data)


@app.post("/approvals/{rid}/cancel")
def approval_cancel(rid: str, user: ScopedUser):
    return approvals.cancel(user, rid)


@app.post("/approvals/{rid}/start")
def approval_start(rid: str, user: ScopedUser):
    return approvals.start(user, rid)


@app.post("/devices/{uid}/console-approval")
def approval_console(uid: str, data: approvals.Console, user: ScopedUser):
    return approvals.ask_console(user, uid, data)


@app.get("/devices/{uid}/switch-vlans")
def switch_vlans(uid: str, user: ScopedUser):
    return port_config.vlans(user, uid)


@app.post("/devices/{uid}/switch-vlans")
def switch_vlan_add(uid: str, data: port_config.NewVlan, user: ScopedUser):
    return port_config.add_vlan(user, uid, data)


@app.get("/devices/{uid}/vrfs")
def switch_vrfs(uid: str, user: ScopedUser):
    return vrfs.view(user, uid)


@app.post("/devices/{uid}/vrfs/read")
def switch_vrfs_read(uid: str, user: ScopedUser):
    return vrfs.read(user, uid)


@app.post("/devices/{uid}/vrfs")
def switch_vrf_add(uid: str, data: vrfs.NewVrf, user: ScopedUser):
    return vrfs.add(user, uid, data)


@app.get("/devices/{uid}/switch-config")
def switch_config_view(uid: str, user: ScopedUser):
    return switch_config.view(user, uid)


@app.post("/devices/{uid}/switch-config/read")
def switch_config_read(uid: str, user: ScopedUser):
    return switch_config.read(user, uid)


@app.post("/devices/{uid}/switch-config/trust")
def switch_config_trust(uid: str, data: switch_config.Trust, user: ScopedUser):
    return switch_config.trust(user, uid, data)


@app.post("/devices/{uid}/switch-config")
def switch_config_change(uid: str, data: switch_config.Change, user: ScopedUser):
    return switch_config.change(user, uid, data)


@app.get("/devices/{uid}/firewall-access")
def firewall_access_view(uid: str, user: ScopedUser):
    return firewall_access.view(user, uid)


@app.post("/devices/{uid}/firewall-access")
def firewall_access_change(uid: str, data: firewall_access.Access, user: ScopedUser):
    return firewall_access.change(user, uid, data)


@app.get("/devices/{uid}/firewall-config")
def firewall_config_view(uid: str, user: ScopedUser):
    return firewall_config.view(user, uid)


@app.post("/devices/{uid}/firewall-config/read")
def firewall_config_read(uid: str, user: ScopedUser):
    return firewall_config.read(user, uid)


@app.post("/devices/{uid}/firewall-config")
def firewall_config_change(uid: str, data: firewall_config.Change, user: ScopedUser):
    return firewall_config.change(user, uid, data)


@app.get("/devices/{uid}/unifi-config")
def unifi_config_view(uid: str, user: ScopedUser):
    return unifi_settings.view(user, uid)


@app.post("/devices/{uid}/unifi-config/read")
def unifi_config_read(uid: str, user: ScopedUser):
    return unifi_settings.read(user, uid)


@app.post("/devices/{uid}/unifi-config/access")
def unifi_config_access(uid: str, data: unifi_settings.Access, user: ScopedUser):
    return unifi_settings.allow(user, uid, data)


@app.post("/devices/{uid}/unifi-config")
def unifi_config_change(uid: str, data: unifi_settings.Change, user: ScopedUser):
    return unifi_settings.change(user, uid, data)


@app.post("/devices/{uid}/firewall-web")
async def firewall_web_open(
    uid: str, data: firewall_web.Open, user: ScopedUser, request: Request
):
    return await firewall_web.open_page(
        user, uid, security.cookie(request, "session"), data
    )


@app.post("/settings/firewall-web")
def firewall_web_address(
    data: firewall_web.Address, user: ScopedUser, request: Request
):
    return firewall_web.set_address(user, security._host_name(request), data)


@app.post("/settings/firewall-web/check")
async def firewall_web_check(user: ScopedUser):
    return await firewall_web.check_address(user)


@app.get("/devices/{uid}/wireless-config")
def wireless_config_view(uid: str, user: ScopedUser):
    return wireless_config.view(user, uid)


@app.post("/devices/{uid}/wireless-config/read")
def wireless_config_read(uid: str, user: ScopedUser):
    return wireless_config.read(user, uid)


@app.post("/devices/{uid}/wireless-config/access")
def wireless_config_access(uid: str, data: wireless_config.Access, user: ScopedUser):
    return wireless_config.allow(user, uid, data)


@app.post("/devices/{uid}/wireless-config")
def wireless_config_change(uid: str, data: wireless_config.Change, user: ScopedUser):
    return wireless_config.change(user, uid, data)


@app.get("/devices/{uid}/backups/{vid}/acls")
def backup_acls(uid: str, vid: str, user: ScopedUser):
    return backups.access_lists(user, uid, vid)


@app.get("/devices/{uid}/backups/{vid}")
def read_version(uid: str, vid: str, user: ScopedUser):
    return {"config": backups.version(user, uid, vid)}


@app.get("/devices/{uid}/backups/{vid}/restore")
def restore_plan(uid: str, vid: str, user: ScopedUser):
    return backups.restore(user, uid, vid)


@app.post("/devices/{uid}/backups/{vid}/note")
def annotate_version(uid: str, vid: str, data: backups.Note, user: ScopedUser):
    return backups.annotate(user, uid, vid, data)


@app.get("/devices/{uid}/comparison")
def compare_versions(
    uid: str,
    left: str,
    right: str,
    user: ScopedUser,
    context: Annotated[int | None, Query(ge=0, le=50)] = None,
):
    return backups.compare(user, uid, left, right, context)


@app.get("/alerts")
def alert_dashboard(user: ScopedUser):
    return alerts.dashboard(user)


@app.post("/alerts")
def change_alerts(data: alerts.Rule, user: ScopedUser):
    return alerts.save(user, data)


@app.post("/alerts/channels")
def save_alert_channel(data: alert_channels.Channel, user: ScopedUser):
    return alert_channels.save(user, data)


@app.post("/alerts/channels/{uid}/test")
def test_alert_channel(uid: str, user: ScopedUser):
    return alert_channels.test(user, uid)


@app.post("/alerts/channels/{uid}/remove")
def remove_alert_channel(uid: str, user: ScopedUser):
    return alert_channels.remove(user, uid)


@app.post("/alerts/maintenance")
def save_maintenance(data: maintenance.Window, user: ScopedUser):
    return maintenance.save(user, data)


@app.post("/alerts/maintenance/{uid}/end")
def end_maintenance(uid: str, user: ScopedUser):
    return maintenance.end(user, uid)


@app.post("/alerts/maintenance/{uid}/remove")
def remove_maintenance(uid: str, user: ScopedUser):
    return maintenance.remove(user, uid)


# The phone app: push notifications, acknowledging alerts and a device at a glance.
@app.get("/mobile/home")
def mobile_home(user: ScopedUser):
    return mobile.home(user)


@app.get("/mobile/devices/{uid}")
def mobile_device(uid: str, user: ScopedUser):
    return mobile.device(user, uid)


@app.get("/mobile/link")
def mobile_link(user: CurrentUser):
    return mobile.link()


@app.get("/mobile/phones")
def mobile_phones(
    user: ScopedUser, account: CurrentUser, request: Request, phone: str = ""
):
    with engine.begin() as c:
        signin.seen_with(
            c, account["name"], phone[:64], token(security.cookie(request, "session"))
        )
    return mobile.phones(user, account)


@app.post("/mobile/phones")
def mobile_add_phone(
    data: mobile.Phone, user: ScopedUser, account: CurrentUser, request: Request
):
    saved = mobile.add_phone(user, account, data)
    with engine.begin() as c:
        signin.seen_with(
            c, account["name"], saved["id"], token(security.cookie(request, "session"))
        )
    return saved


@app.post("/mobile/phones/test")
def mobile_test_phone(data: mobile.PhoneId, user: ScopedUser, account: CurrentUser):
    return mobile.test_phone(user, account, data.id)


@app.post("/mobile/phones/remove")
def mobile_remove_phone(data: mobile.PhoneId, user: ScopedUser, account: CurrentUser):
    return mobile.remove_phone(user, account, data.id)


@app.post("/mobile/rules")
def mobile_rules(data: mobile.Rules, user: ScopedUser):
    return mobile.turn_on_rules(user, data)


@app.post("/mobile/acknowledge")
def mobile_acknowledge(data: mobile.Acknowledge, user: ScopedUser):
    return mobile.acknowledge(user, data)


@app.post("/mobile/acknowledge/notification")
def mobile_acknowledge_notification(data: mobile.Token):
    # No session: the one-time code from the notification is the proof.
    return mobile.acknowledge_token(data)


# Alert email over Google Workspace or Microsoft 365 OAuth (mail.py).
@app.get("/mail")
def mail_settings(request: Request, user: ScopedUser):
    return mail.view(user, request)


@app.post("/mail/sender")
def mail_sender(data: mail.Sender, user: ScopedUser):
    return mail.save_sender(user, data)


@app.post("/mail/recipients")
def mail_recipients(data: mail.Recipients, user: ScopedUser):
    return mail.save_recipients(user, data)


@app.post("/mail/test")
def mail_test(data: mail.Test, user: ScopedUser):
    return mail.test(user, data)


@app.post("/mail/connect")
def mail_connect(data: mail.Connect, request: Request, user: ScopedUser):
    return mail.start(user, data, request)


@app.post("/mail/signin")
def mail_signin(data: mail.SignIn, request: Request, user: ScopedUser):
    return mail.signin(user, data, request)


@app.get("/mail/apps")
def mail_apps(request: Request, user: ScopedUser):
    return mail.apps_view(user, request)


@app.post("/mail/apps")
def save_mail_apps(data: mail.Apps, request: Request, user: ScopedUser):
    return mail.save_apps(user, data, request)


@app.post("/mail/apps/microsoft/setup")
def mail_app_setup(request: Request, user: ScopedUser):
    return mail.setup_start(user, request)


@app.post("/mail/apps/microsoft/setup/check")
def mail_app_setup_check(data: mail.Setup, request: Request, user: ScopedUser):
    return mail.setup_poll(user, data, request)


@app.get("/mail/oauth/callback", include_in_schema=False)
def mail_callback(request: Request):
    # The sign-in is bound to the one-time state the administrator's session
    # created (mail.start), so this page needs no session cookie of its own.
    ok, message = mail.callback(dict(request.query_params))
    return Response(
        sso.page(
            "Mailbox connected" if ok else "Mailbox not connected", message, home="/"
        ),
        status_code=200 if ok else 400,
        media_type="text/html",
        headers=security.headers(request),
    )


@app.get("/timezones")
def timezones(user: ScopedUser):
    return reboots.zone_list()


@app.post("/sites/{site}/timezone")
def site_timezone(site: str, data: reboots.TimeZone, user: ScopedUser):
    return reboots.set_zone(user, site, data)


@app.get("/wan")
def wan_links(
    user: ScopedUser,
    site: str = "",
    hours: Annotated[int, Query(ge=1, le=43920)] = 24,
):
    """Internet links reported by firewalls, with their stability over the period."""
    return wan.report(user, site, hours)


# ---------------------------------------------------------------- weekly reports


@app.get("/reports")
def weekly_reports(user: ScopedUser):
    return reports.view(user)


@app.post("/reports", status_code=202)
def make_report(data: reports.Create, user: ScopedUser):
    return reports.create(user, data)


@app.post("/reports/schedule")
def schedule_reports(data: reports.Schedule, user: ScopedUser):
    return reports.save(user, data)


@app.get("/reports/{report}/pdf")
def report_pdf(report: str, user: ScopedUser):
    name, content = reports.download(user, report)
    return Response(
        content,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{name}"'},
    )


@app.post("/reports/{report}/email", status_code=202)
def email_report(report: str, user: ScopedUser):
    return reports.email(user, report)


# ---------------------------------------------------------------- long history

Period = Annotated[int, Query(ge=1, le=history.SPANS)]
Until = Annotated[int, Query(ge=0, le=2**40)]  # 0: now


@app.get("/history/devices")
def history_devices(
    user: ScopedUser, site: str = "", hours: Period = 168, end: Until = 0
):
    """How every device did over the period: answered polls, processor, memory, clients."""
    return history.overview(user, site, hours, end)


@app.get("/history/interfaces")
def history_interfaces(
    user: ScopedUser,
    site: str = "",
    hours: Period = 168,
    end: Until = 0,
    sort: Literal["traffic", "average", "peak"] = "traffic",
    limit: Annotated[int, Query(ge=1, le=500)] = 50,
):
    """The busiest ports over the period, with the change from the one before."""
    return history.interfaces(user, site, hours, end, sort, limit)


@app.get("/history/clients")
def history_clients(
    user: ScopedUser,
    site: str = "",
    hours: Period = 168,
    end: Until = 0,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
):
    access.require_clients(user)
    return history.clients(user, site, hours, end, limit)


@app.get("/history/client")
def history_client(
    user: ScopedUser,
    client: Annotated[str, Query(pattern=r"^[0-9a-f]{32}$")],
    site: str = "",
    hours: Period = 168,
    end: Until = 0,
):
    access.require_clients(user)
    return history.client(user, client, site, hours, end)


@app.get("/devices/{uid}/long-history")
def device_history_long(uid: str, user: ScopedUser, hours: Period = 24, end: Until = 0):
    """Every figure a device reported over the period, and its busiest ports."""
    return history.device(user, uid, hours, end)


@app.get("/devices/{uid}/long-history/port")
def port_history_long(
    uid: str,
    user: ScopedUser,
    port: Annotated[str, Query(min_length=1, max_length=80)],
    hours: Period = 24,
    end: Until = 0,
):
    return history.port(user, uid, port, hours, end)


@app.get("/settings/history")
def history_settings(user: ScopedUser):
    return history.public(user)


@app.post("/settings/history")
def save_history_settings(data: history.Settings, user: ScopedUser):
    return history.save(user, data)


@app.get("/virtual")
def virtual_hosts(user: ScopedUser, site: str = "", device: str = ""):
    """Virtualization hosts with their virtual switches, port groups and virtual machines."""
    access.require_clients(user)
    return virtual.report(user, site, device)


@app.get("/virtual/traffic")
def virtual_traffic(
    user: ScopedUser,
    device: Annotated[str, Query(min_length=1, max_length=64)],
    vm: Annotated[str, Query(pattern=r"^[\w.-]{1,64}$")],
    hours: Annotated[int, Query(ge=1, le=43920)] = 24,
):
    """Traffic of one virtual machine's adapters, or of the uplinks (vm=host)."""
    access.require_clients(user)
    return virtual.traffic(user, device, vm, hours)


@app.get("/internet")
def internet_quality(
    user: ScopedUser,
    site: Annotated[str, Query(min_length=1, max_length=120)],
    minutes: Annotated[int, Query(ge=5, le=2635200)] = 60,
):
    """The site's internet connection as measured every second, and its provider."""
    return wan_quality.report(user, site, minutes)


@app.get("/providers/{asn}/logo", include_in_schema=False)
def provider_logo_image(asn: int, user: ScopedUser):
    found = isp.logo(user, asn)
    if not found:
        raise HTTPException(404, "Logo unavailable")
    return Response(
        found[1],
        media_type=found[0],
        headers={"X-Stratum-Picture": "1"},
    )


@app.post("/sites/{site}/internet")
def internet_settings(site: str, data: wan_quality.Settings, user: ScopedUser):
    return wan_quality.save(user, site, data)


@app.get("/outages")
def area_outages(user: ScopedUser, site: str = ""):
    """Power, weather and internet outages around the sites' positions."""
    return outages.report(user, site)


@app.get("/segmentation")
def segmentation_report(user: ScopedUser, site: str = ""):
    """Whether guest, camera and phone networks can reach servers, per site."""
    return segmentation.report(user, site)


@app.get("/segmentation/summary")
def segmentation_summary(user: ScopedUser, site: str = ""):
    return segmentation.summary(user, site)


@app.get("/segmentation/plan")
def segmentation_plan(
    user: ScopedUser, site: str, source: str, target: str, keep: str | None = None
):
    """The rules that close one gap, as lines for the device. Nothing is sent to it."""
    return segmentation.plan(user, site, source, target, keep)


@app.post("/segmentation/role")
def segmentation_role(data: segmentation.Purpose, user: ScopedUser):
    """Say what a network is for."""
    return segmentation.set_role(user, data)


@app.post("/segmentation/accept")
def segmentation_accept(data: segmentation.Accept, user: ScopedUser):
    """Mark an open way between two networks as meant to be so, or take that back."""
    return segmentation.accept(user, data)


@app.get("/site-scans")
def site_scan_report(user: ScopedUser, site: str):
    """What can be scanned at a site, the schedule and the last scans."""
    return site_scans.report(user, site)


@app.get("/site-scans/results")
def site_scan_results(user: ScopedUser, site: str):
    """Devices, open ports and findings, from the newest scan of each address."""
    return site_scans.results(user, site)


@app.get("/site-scans/summary")
def site_scan_summary(user: ScopedUser, site: str = ""):
    return site_scans.summary(user, site)


@app.post("/site-scans", status_code=201)
def site_scan_start(data: site_scans.Start, user: ScopedUser):
    return site_scans.create(user, data)


@app.post("/site-scans/plan")
def site_scan_plan(data: site_scans.Plan, user: ScopedUser):
    """Repeat a scan every day, week or month, or stop repeating it."""
    return site_scans.save_plan(user, data)


@app.post("/site-scans/accept")
def site_scan_accept(data: site_scans.Accept, user: ScopedUser):
    """Mark a finding as meant to be so, or take that back."""
    return site_scans.accept_finding(user, data)


@app.post("/site-scans/devices")
def site_scan_devices(data: site_scans.Known, user: ScopedUser):
    """Confirm that new devices belong to the site."""
    return site_scans.confirm(user, data)


@app.post("/site-scans/{uid}/stop")
def site_scan_stop(uid: str, user: ScopedUser):
    return site_scans.stop(user, uid)


@app.get("/speedtests")
def speed_tests(user: ScopedUser, site: str = ""):
    """Internet speed tests of a site, newest first, with a running one's progress."""
    return speedtests.report(user, site)


@app.post("/speedtests", status_code=201)
def start_speed_test(data: speedtests.Start, user: ScopedUser):
    return speedtests.create(user, data)


@app.get("/pings")
def ping_tests(user: ScopedUser, site: str = ""):
    """Ping tests of a site, newest first, with the answers of a running one."""
    return pings.report(user, site)


@app.post("/pings", status_code=201)
def start_ping_test(data: pings.Start, user: ScopedUser):
    return pings.create(user, data)


# ----------------------------------------- packet capture (packet_captures.py)


@app.get("/packet-captures")
def packet_capture_list(user: ScopedUser, site: str = ""):
    return packet_captures.listing(user, site)


@app.post("/packet-captures", status_code=201)
def packet_capture_start(data: packet_captures.Start, user: ScopedUser):
    return packet_captures.start(user, data)


@app.get("/packet-captures/{uid}")
def packet_capture_details(uid: str, user: ScopedUser):
    return packet_captures.details(user, uid)


@app.get("/packet-captures/{uid}/file")
def packet_capture_file(uid: str, user: ScopedUser):
    name, content = packet_captures.download(user, uid)
    return Response(
        content,
        media_type="application/vnd.tcpdump.pcap",
        headers={
            "Content-Disposition": f'attachment; filename="{name}"',
            "Cache-Control": "no-store",
        },
    )


@app.post("/packet-captures/{uid}/remove")
def packet_capture_remove(uid: str, user: ScopedUser):
    return packet_captures.remove(user, uid)


@app.get("/places")
def find_places(
    q: Annotated[str, Query(max_length=160)], user: ScopedUser, exact: bool = False
):
    """Towns for placing a site on the map, from the list shipped with Stratum.

    exact answers only where a site with this address would be, or nothing."""
    if exact:
        found = places.resolve(q)
        return [found] if found else []
    return places.suggest(q)


@app.post("/sites/{site}/position")
def site_position(site: str, data: places.Position, user: ScopedUser):
    with engine.begin() as c:
        return places.place(c, user, site, data)


@app.get("/devices/{uid}/restart")
def restart_status(uid: str, user: ScopedUser):
    return reboots.status(user, uid)


@app.post("/devices/{uid}/restart")
def restart_schedule(uid: str, data: reboots.Schedule, user: ScopedUser):
    return reboots.schedule(user, uid, data)


@app.post("/devices/{uid}/clock")
def clock_check(uid: str, user: ScopedUser):
    return reboots.request_clock(user, uid)


@app.post("/restarts/{sid}/cancel")
def restart_cancel(sid: str, user: ScopedUser):
    return reboots.cancel(user, sid)


@app.get("/restarts")
def restart_list(user: ScopedUser, site: str = ""):
    return reboots.site_view(user, site)


@app.get("/software/images")
def software_images(user: ScopedUser):
    return software_updates.images(user)


@app.post("/software/uploads")
def software_upload(data: software_updates.Upload, user: ScopedUser):
    return software_updates.begin_upload(user, data)


@app.put("/software/uploads/{uid}")
async def software_chunk(uid: str, offset: int, request: Request, user: ScopedUser):
    return await software_updates.receive_chunk(user, uid, offset, request)


@app.post("/software/uploads/{uid}/finish")
async def software_finish(uid: str, data: software_updates.Finish, user: ScopedUser):
    # Hashing a large image takes seconds; keep it off the event loop.
    return await asyncio.to_thread(software_updates.finish_upload, user, uid, data)


@app.post("/software/images/{iid}/delete")
def software_delete(iid: str, user: ScopedUser):
    return software_updates.delete_image(user, iid)


@app.get("/devices/{uid}/software")
def software_status(uid: str, user: ScopedUser):
    return software_updates.status(user, uid)


@app.post("/devices/{uid}/software")
def software_schedule(uid: str, data: software_updates.Plan, user: ScopedUser):
    return software_updates.schedule(user, uid, data)


@app.post("/software/jobs/{jid}/cancel")
def software_cancel(jid: str, user: ScopedUser):
    return software_updates.cancel(user, jid)


@app.get("/software/jobs")
def software_jobs(user: ScopedUser, site: str = ""):
    return software_updates.site_view(user, site)


@app.get("/software/rollouts")
def rollout_list(user: ScopedUser, site: str = ""):
    return firmware_rollouts.listing(user, site)


@app.post("/software/rollouts/review")
def rollout_review(data: firmware_rollouts.Review, user: ScopedUser):
    return firmware_rollouts.review(user, data)


@app.post("/software/rollouts")
def rollout_create(data: firmware_rollouts.Create, user: ScopedUser):
    return firmware_rollouts.create(user, data)


@app.post("/software/rollouts/{rid}/pause")
def rollout_pause(rid: str, user: ScopedUser):
    return firmware_rollouts.pause(user, rid)


@app.post("/software/rollouts/{rid}/resume")
def rollout_resume(rid: str, data: firmware_rollouts.Resume, user: ScopedUser):
    return firmware_rollouts.resume(user, rid, data)


@app.post("/software/rollouts/{rid}/retry")
def rollout_retry(rid: str, data: firmware_rollouts.Switch, user: ScopedUser):
    return firmware_rollouts.retry(user, rid, data)


@app.post("/software/rollouts/{rid}/skip")
def rollout_skip(rid: str, data: firmware_rollouts.Switch, user: ScopedUser):
    return firmware_rollouts.skip(user, rid, data)


@app.post("/software/rollouts/{rid}/cancel")
def rollout_cancel(rid: str, user: ScopedUser):
    return firmware_rollouts.cancel(user, rid)


@app.post("/software/rollouts/{rid}/rollback")
def rollout_rollback(rid: str, user: ScopedUser):
    return firmware_rollouts.rollback(user, rid)


@app.get("/tasks/devices")
def task_targets(user: ScopedUser, site: str = ""):
    return software_updates.targets(user, site)


@app.get("/firmware")
def firmware_view(user: ScopedUser):
    return firmware.inventory(user)


@app.post("/firmware")
def firmware_target(data: firmware.Target, user: ScopedUser):
    return firmware.set_target(user, data)


@app.get("/cves")
def cve_exposure(user: ScopedUser, site: str = ""):
    """Switch releases matched against NVD, CISA KEV and EPSS, with patching plans."""
    data = threat_intel.report(user, site)
    data["upgrading"] = firmware_rollouts.upgrading(user, site)
    return data


@app.post("/cves/refresh")
def cve_refresh(user: ScopedUser):
    return threat_intel.request_refresh(user)


@app.post("/cves/settings")
def cve_settings(data: threat_intel.Settings, user: ScopedUser):
    return threat_intel.save_settings(user, data)


@app.get("/compliance")
def config_compliance(user: ScopedUser):
    return compliance.report(user)


@app.post("/compliance/baselines")
def save_baseline(data: compliance.Baseline, user: ScopedUser):
    return compliance.save(user, data)


@app.post("/compliance/baselines/{bid}/remove")
def delete_baseline(bid: str, user: ScopedUser):
    return compliance.remove(user, bid)


@app.get("/devices/{uid}/compliance")
def device_compliance(uid: str, user: ScopedUser):
    return compliance.detail(user, uid)


@app.get("/devices/{uid}/compliance/suggestion")
def suggest_baseline(uid: str, user: ScopedUser):
    return compliance.suggestion(user, uid)


@app.post("/devices/{uid}/compliance/exceptions")
def accept_exception(uid: str, data: compliance.Exception_, user: ScopedUser):
    return compliance.accept(user, uid, data)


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


# ------------------------------------------------------------ syslog, traps and events


@app.get("/syslog/messages")
def syslog_messages(
    user: ScopedUser,
    site: str = "",
    device: str = "",
    severity: int = 7,
    kind: str = "",
    q: str = "",
    hours: int = 24,
    before: int = 0,
    limit: int = 200,
):
    return syslog_intake.messages(
        user,
        site=site,
        device=device,
        severity=severity,
        kind=kind,
        search=q,
        hours=hours,
        before=before,
        limit=limit,
    )


@app.get("/syslog/summary")
def syslog_summary(user: ScopedUser, site: str = "", hours: int = 24):
    return syslog_intake.summary(user, site=site, hours=hours)


@app.get("/syslog/status")
def syslog_status(user: ScopedUser):
    return syslog_intake.status(user)


# ------------------------------------------------------------ firewall syslog


@app.get("/firewalls")
def firewall_list(user: ScopedUser, site: str = ""):
    return firewall_logs.listing(user, site)


@app.post("/firewalls")
def firewall_add(data: firewall_logs.Firewall, user: ScopedUser):
    return firewall_logs.add(user, data)


@app.post("/firewalls/{uid}/remove")
def firewall_remove(uid: str, user: ScopedUser):
    return firewall_logs.remove(user, uid)


@app.get("/traffic/connectors")
def connector_traffic(user: ScopedUser, site: str = "", hours: int = 24):
    """Sites and site connectors ranked by what they send the hub (hub_traffic.py).

    Global administrators only, like the page."""
    access.require_admin(user, platform=True)
    return hub_traffic.summary(user, site=site, hours=hours)


@app.get("/traffic/projection")
def connector_projection(user: ScopedUser, everyone: bool = False):
    """What each site's connector traffic will grow to (traffic_forecast.py)."""
    access.require_admin(user, platform=True)
    return traffic_forecast.overview(user, everyone=everyone)


@app.get("/traffic/projection/site")
def connector_projection_site(user: ScopedUser, site: str, organization: str = ""):
    access.require_admin(user, platform=True)
    return traffic_forecast.detail(user, site, organization)


@app.get("/firewalls/summary")
def firewall_summary(
    user: ScopedUser, site: str = "", hours: int = 24, firewall: str = ""
):
    return firewall_logs.summary(user, site=site, hours=hours, firewall=firewall)


@app.get("/firewalls/traffic")
def firewall_traffic(
    user: ScopedUser,
    site: str = "",
    hours: int = 24,
    firewall: str = "",
    action: Literal["", "allow", "block"] = "",
    q: Annotated[str, Query(max_length=120)] = "",
    offset: Annotated[int, Query(ge=0, le=10_000)] = 0,
    until: Annotated[int, Query(ge=0, le=2**40)] = 0,
):
    return firewall_logs.traffic(user, site, hours, firewall, action, q, offset, until)


@app.get("/firewalls/events/{group}")
def firewall_events(
    group: Literal["security", "vpn", "admin"],
    user: ScopedUser,
    site: str = "",
    hours: int = 24,
    firewall: str = "",
    type: Annotated[str, Query(max_length=20)] = "",
    severity: Literal["", "critical", "high", "medium", "low", "info"] = "",
    action: Literal["", "allow", "block", "ok", "failed"] = "",
    q: Annotated[str, Query(max_length=120)] = "",
    offset: Annotated[int, Query(ge=0, le=10_000)] = 0,
    until: Annotated[int, Query(ge=0, le=2**40)] = 0,
):
    return firewall_logs.events(
        user, group, site, hours, firewall, type, severity, action, q, offset, until
    )


# ------------------------------------------- real device tests (device_tests.py)


@app.get("/device-tests")
def device_test_list(user: ScopedUser):
    """Real device tests, lab checklist results and what applies to each platform."""
    return device_tests.listing(user)


@app.post("/devices/{uid}/test")
def device_test_start(uid: str, user: ScopedUser):
    """Read a device as a poll does and keep what it sent, without private data."""
    return device_tests.start(user, uid)


@app.get("/device-tests/{uid}")
def device_test_details(uid: str, user: ScopedUser):
    return device_tests.details(user, uid)


@app.get("/device-tests/{uid}/exchanges/{number}")
def device_test_exchange(uid: str, number: int, user: ScopedUser):
    return device_tests.exchange(user, uid, number)


@app.get("/device-tests/{uid}/capture")
def device_test_capture(uid: str, user: ScopedUser):
    name, content = device_tests.capture(user, uid)
    return Response(
        content,
        media_type="application/json",
        headers={
            "Content-Disposition": f'attachment; filename="{name}"',
            "Cache-Control": "no-store",
        },
    )


@app.post("/device-tests/{uid}/verdict")
def device_test_verdict(uid: str, data: device_tests.Verdict, user: ScopedUser):
    return device_tests.judge(user, uid, data)


@app.post("/device-tests/{uid}/remove")
def device_test_remove(uid: str, user: ScopedUser):
    return device_tests.remove(user, uid)


@app.post("/lab-results")
def lab_result_add(data: device_tests.LabResult, user: ScopedUser):
    return device_tests.record(user, data)


@app.post("/lab-results/{uid}/remove")
def lab_result_remove(uid: str, user: ScopedUser):
    return device_tests.forget(user, uid)


# ------------------------------------------- NetFlow and sFlow (flow_analysis.py)


@app.get("/flows")
def flow_list(user: ScopedUser, site: str = ""):
    """Sites with flow analysis and the devices that send flow records."""
    return flow_analysis.listing(user, site)


@app.get("/flows/summary")
def flow_summary(
    user: ScopedUser,
    exporter: str,
    interface: int = 0,
    hours: int = 1,
    host: str = "",
    app: str = "",
):
    """Top talkers, applications and conversations of a device or one interface."""
    return flow_analysis.summary(user, exporter, interface, hours, host, app)


@app.post("/flows/settings")
def flow_settings(data: flow_analysis.FlowSite, user: ScopedUser):
    return flow_analysis.save(user, data)


@app.post("/flows/exporters/{uid}/remove")
def flow_remove(uid: str, user: ScopedUser):
    return flow_analysis.remove(user, uid)


# ------------------------------------------- decrypted traffic (decrypted.py)


@app.get("/decrypted")
def decrypted_list(user: ScopedUser, site: str = ""):
    """Where a firewall's decrypted copy of traffic is read, and whether it arrives."""
    return decrypted.listing(user, site)


@app.get("/decrypted/summary")
def decrypted_summary(
    user: ScopedUser,
    site: str,
    hours: Annotated[int, Query(ge=1, le=720)] = 24,
    client: Annotated[str, Query(max_length=45)] = "",
    host: Annotated[str, Query(max_length=253)] = "",
):
    """Sites, clients and findings in the decrypted traffic of one site."""
    return decrypted.summary(user, site, hours, client, host)


@app.post("/decrypted/settings")
def decrypted_settings(data: decrypted.Setup, user: ScopedUser):
    return decrypted.save(user, data)


@app.post("/decrypted/clear")
def decrypted_clear(data: decrypted.Clear, user: ScopedUser):
    return decrypted.clear(user, data)


# --------------------------------------------- Security › DNS lookups (dns_lookups.py)


@app.get("/dns-lookups")
def dns_lookup_overview(user: ScopedUser, site: str = "", hours: int = 24):
    """Who asks for what, and which names are on a threat list."""
    return dns_lookups.overview(user, site, hours)


@app.get("/dns-lookups/summary")
def dns_lookup_summary(user: ScopedUser, site: str = ""):
    return dns_lookups.summary(user, site)


@app.post("/dns-lookups/log")
def dns_lookup_log(data: dns_lookups.Query, user: ScopedUser):
    """Every lookup. POST keeps names and addresses out of URLs and logs."""
    return dns_lookups.log(user, data)


@app.post("/dns-lookups/threats/{uid}")
def dns_lookup_expect(uid: str, data: dns_lookups.Expected, user: ScopedUser):
    return dns_lookups.expect(user, uid, data)


@app.post("/dns-lookups/servers/{uid}")
def dns_lookup_switch(uid: str, data: dns_lookups.Reading, user: ScopedUser):
    return dns_lookups.switch(user, uid, data)


@app.post("/dns-lookups/servers/{uid}/clear")
def dns_lookup_clear(uid: str, user: ScopedUser):
    return dns_lookups.clear(user, uid)


# ------------------------------------------------ call quality (call_quality.py)


@app.get("/calls")
def call_list(
    user: ScopedUser,
    site: str = "",
    hours: int = 24,
    show: str = "",
    client: str = "",
    part: str = "",
):
    """Voice and video calls, how good they were, and what caused the bad ones."""
    return call_quality.listing(user, site, hours, show, client, part)


@app.get("/calls/{uid}")
def call_detail(uid: str, user: ScopedUser):
    return call_quality.detail(user, uid)


@app.post("/calls/settings")
def call_settings(data: call_quality.Setup, user: ScopedUser):
    return call_quality.save(user, data)


@app.post("/calls/clear")
def call_clear(data: call_quality.Clear, user: ScopedUser):
    return call_quality.clear(user, data)


# ------------------------------------------------------------ plugins (plugins.py)


@app.get("/plugins")
def plugin_list(user: ScopedUser):
    """What an organization can add to its connectors, and how each does there."""
    return plugins.listing(user)


@app.post("/plugins")
def plugin_choice(data: plugins.Choice, user: ScopedUser):
    return plugins.save(user, data)


# --------------------------- alerts of the Security section (security_alerts.py)


@app.get("/security-alerts/dismissed")
def security_alerts_dismissed(user: ScopedUser, site: str = ""):
    """Alerts an administrator dismissed, so that their marks stay away."""
    return security_alerts.dismissed(user, site)


@app.post("/security-alerts/dismiss")
def security_alerts_dismiss(data: security_alerts.Alerts, user: ScopedUser):
    return security_alerts.dismiss(user, data)


@app.post("/security-alerts/restore")
def security_alerts_restore(data: security_alerts.Alerts, user: ScopedUser):
    return security_alerts.restore(user, data)


# ------------------------------------------------------------ decoys (decoys.py)


@app.get("/decoys")
def decoy_list(user: ScopedUser, site: str = ""):
    """Fake services per site, who touched them, and the approved scanners."""
    return decoys.listing(user, site)


@app.get("/decoys/visitor")
def decoy_visitor(user: ScopedUser, site: str, source: IPv4Address):
    """Everything known about one address that touched a decoy."""
    return decoys.visitor(user, site, str(source))


@app.get("/decoys/summary")
def decoy_summary(user: ScopedUser, site: str = ""):
    return decoys.summary(user, site)


@app.post("/decoys/settings")
def decoy_settings(data: decoys.Setup, user: ScopedUser):
    return decoys.save(user, data)


@app.post("/decoys/handled")
def decoy_handled(data: decoys.Handled, user: ScopedUser):
    return decoys.handle(user, data)


@app.post("/decoys/scanners")
def decoy_scanner(data: decoys.Scanner, user: ScopedUser):
    return decoys.approve(user, data)


@app.post("/decoys/scanners/{uid}/delete")
def decoy_scanner_delete(uid: str, user: ScopedUser):
    return decoys.withdraw(user, uid)


# ------------------------------------------- intrusion detection (intrusion.py)


@app.get("/intrusion")
def intrusion_list(user: ScopedUser, site: str = ""):
    """Sites with their detection engine, the rules, and what is ignored."""
    return intrusion.listing(user, site)


@app.get("/port-mirrors")
def port_mirror_overview(user: ScopedUser, site: str):
    """The switches of a site, for a copy of the firewall's port (port_mirror.py)."""
    return port_mirror.overview(user, site)


@app.get("/intrusion/matches")
def intrusion_matches(
    user: ScopedUser,
    site: str = "",
    hours: Annotated[int, Query(ge=1, le=720)] = 24,
    view: str = "",
):
    return intrusion.matches(user, site, hours, view)


@app.post("/intrusion/handled")
def intrusion_handled(data: intrusion.Handled, user: ScopedUser):
    return intrusion.handle(user, data)


@app.post("/intrusion/settings")
def intrusion_settings(data: intrusion.Setup, user: ScopedUser):
    return intrusion.save(user, data)


@app.post("/intrusion/rules")
def intrusion_rule(data: intrusion.Rule, user: ScopedUser):
    """Add a detection rule of your own, or change one."""
    return intrusion.save_rule(user, data)


@app.post("/intrusion/rules/{sid}/delete")
def intrusion_rule_delete(sid: int, user: ScopedUser):
    return intrusion.delete_rule(user, sid)


@app.post("/intrusion/ignored")
def intrusion_ignore(data: intrusion.Ignore, user: ScopedUser):
    return intrusion.ignore(user, data)


@app.post("/intrusion/ignored/{uid}/delete")
def intrusion_unignore(uid: str, user: ScopedUser):
    return intrusion.unignore(user, uid)


# ------------------------------------------- synthetic monitoring (synthetics.py)


@app.get("/synthetics")
def synthetic_list(user: ScopedUser, site: str = ""):
    """Every check with its state at each site."""
    return synthetics.listing(user, site)


@app.post("/synthetics", status_code=201)
def synthetic_save(data: synthetics.Check, user: ScopedUser):
    return synthetics.save(user, data)


@app.get("/synthetics/{uid}")
def synthetic_report(uid: str, user: ScopedUser, site: str, hours: int = 24):
    """One check at one site over time."""
    return synthetics.report(user, uid, site, hours)


@app.post("/synthetics/{uid}/run")
def synthetic_run(uid: str, user: ScopedUser):
    return synthetics.ask(user, uid)


@app.post("/synthetics/{uid}/remove")
def synthetic_remove(uid: str, user: ScopedUser):
    return synthetics.remove(user, uid)


# --------------------------------------- Authentication (radius_auth.py)


@app.get("/authentication/overview")
def authentication_overview(user: ScopedUser, site: str = "", hours: int = 24):
    """Sessions now, sign-ins that passed and failed, why they failed, what needs attention."""
    return radius_auth.overview(user, site, hours)


@app.get("/authentication/sessions")
def authentication_sessions(
    user: ScopedUser,
    site: str = "",
    state: str = "active",
    q: str = "",
    limit: int = 200,
):
    """Who is on which switch port or wireless network, with address, VLAN, time and data."""
    return radius_auth.sessions(user, site, state, q, limit)


@app.get("/authentication/signins")
def authentication_signins(
    user: ScopedUser,
    site: str = "",
    hours: int = 24,
    outcome: str = "",
    reason: str = "",
    q: str = "",
    limit: int = 200,
):
    """Sign-ins that passed and failed, each failure with its reason in plain words."""
    return radius_auth.signins(user, site, hours, outcome, reason, q, limit)


@app.get("/authentication/log")
def authentication_log(
    user: ScopedUser,
    site: str = "",
    hours: int = 24,
    kind: str = "",
    q: str = "",
    limit: int = 200,
):
    """Sign-ins, sessions and server trouble as one list of plain sentences."""
    return radius_journal.log(user, site, hours, kind, q, limit)


# A POST, as /audit/export: it is recorded and hands out every line that fits.
@app.post("/authentication/log/export")
def authentication_log_export(
    user: ScopedUser, site: str = "", hours: int = 24, kind: str = "", q: str = ""
):
    return Response(
        radius_journal.export(user, site, hours, kind, q),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="stratum-radius.csv"'},
    )


@app.get("/authentication/identities")
def authentication_identities(
    user: ScopedUser, site: str = "", q: str = "", at: int = 0
):
    """Users and devices, or the timeline of one user, device or address."""
    return radius_auth.identities(user, site, q, at)


@app.get("/authentication/servers")
def authentication_servers(user: ScopedUser, site: str = ""):
    """RADIUS servers, their checks and certificates, and each site's settings."""
    return radius_auth.servers(user, site)


@app.post("/authentication/settings")
def authentication_settings(data: radius_auth.SiteSettings, user: ScopedUser):
    return radius_auth.save_site(user, data)


@app.post("/authentication/secret")
def authentication_secret(data: radius_auth.SiteName, user: ScopedUser):
    """The site's shared secret, for administrators. Every look is in the audit log."""
    return radius_auth.reveal(user, data)


@app.post("/authentication/servers", status_code=201)
def authentication_server_save(data: radius_auth.Server, user: ScopedUser):
    return radius_auth.save_server(user, data)


@app.post("/authentication/servers/{uid}/remove")
def authentication_server_remove(uid: str, user: ScopedUser):
    return radius_auth.remove_server(user, uid)


@app.get("/vpn/tunnels")
def vpn_tunnel_list(user: ScopedUser, site: str = ""):
    return vpn_tunnels.listing(user, site)


@app.get("/quarantine-network")
def quarantine_network_status(user: ScopedUser, site: str):
    """The quarantine network of a site, and how far its switches are."""
    return quarantine_network.status(user, site)


@app.post("/quarantine-network/plan")
async def quarantine_network_plan(
    data: quarantine_network.Ask, user: ScopedUser, request: Request
):
    """What Stratum would add to the firewall. Writes nothing."""
    return await quarantine_network.plan(
        user, token(security.cookie(request, "session")), request, data
    )


@app.post("/quarantine-network")
async def quarantine_network_create(
    data: quarantine_network.Ask, user: ScopedUser, request: Request
):
    """Add the quarantine network that was reviewed to the firewall."""
    return await quarantine_network.create(
        user, token(security.cookie(request, "session")), request, data
    )


@app.post("/quarantine-network/check")
async def quarantine_network_check(
    data: quarantine_network.Site, user: ScopedUser, request: Request
):
    return await quarantine_network.check(
        user, token(security.cookie(request, "session")), request, data
    )


@app.post("/quarantine-network/remove")
async def quarantine_network_remove(
    data: quarantine_network.Site, user: ScopedUser, request: Request
):
    return await quarantine_network.remove(
        user, token(security.cookie(request, "session")), request, data
    )


@app.post("/quarantine-network/switches")
def quarantine_network_switches(data: quarantine_network.Switches, user: ScopedUser):
    """Start carrying the VLAN to switches, or go on with it."""
    return quarantine_network.switches(user, data)


@app.get("/site-vpn")
def site_vpn_list(user: ScopedUser):
    """The tunnels Stratum built between firewalls, and what can get one."""
    return site_vpn.listing(user)


@app.post("/site-vpn/read")
async def site_vpn_read(data: site_vpn.Read, user: ScopedUser, request: Request):
    """The internet addresses and networks of one firewall."""
    return await site_vpn.read(
        user, token(security.cookie(request, "session")), request, data
    )


@app.post("/site-vpn/plan")
async def site_vpn_plan(data: site_vpn.Plan, user: ScopedUser, request: Request):
    """What Stratum would add to each firewall."""
    return await site_vpn.plan(
        user, token(security.cookie(request, "session")), request, data
    )


@app.post("/site-vpn")
def site_vpn_create(data: site_vpn.Plan, user: ScopedUser):
    """Start the tunnel that was reviewed."""
    return site_vpn.create(user, data)


@app.post("/site-vpn/{uid}/step")
async def site_vpn_step(
    uid: str, data: site_vpn.Step, user: ScopedUser, request: Request
):
    """The next part of building a tunnel, or of taking it away."""
    return await site_vpn.step(
        user, token(security.cookie(request, "session")), request, uid, data
    )


@app.post("/site-vpn/{uid}/remove")
def site_vpn_remove(uid: str, user: ScopedUser):
    return site_vpn.remove(user, uid)


@app.post("/site-vpn/{uid}/test")
async def site_vpn_test(
    uid: str,
    user: ScopedUser,
    request: Request,
    data: site_vpn.Test | None = None,
):
    """Whether the tunnel is up, asked at both firewalls."""
    return await site_vpn.test(
        user, token(security.cookie(request, "session")), request, uid, data
    )


@app.get("/vpn/clients")
def vpn_client_list(
    user: ScopedUser,
    site: str = "",
    state: str = "active",
    q: str = "",
    firewall: str = "",
    limit: int = 100,
):
    return vpn_clients.listing(user, site, state, q, firewall, limit)


@app.get("/vpn/clients/overview")
def vpn_client_overview(user: ScopedUser, site: str = "", hours: int = 24):
    return vpn_clients.overview(user, site, hours)


@app.get("/firewall-rules")
def firewall_rule_overview(user: ScopedUser, site: str = "", days: int = 90):
    return firewall_rules.overview(user, site, days)


@app.get("/firewall-rules/{uid}")
def firewall_rule_list(uid: str, user: ScopedUser, days: int = 90):
    return firewall_rules.listing(user, uid, days)


@app.post("/firewall-rules/{uid}/keep")
def firewall_rule_keep(uid: str, data: firewall_rules.Keep, user: ScopedUser):
    return firewall_rules.keep(user, uid, data)


@app.get("/firewalls/leases")
def firewall_leases(user: ScopedUser, site: str = ""):
    return firewall_logs.leases(user, site)


# ------------------------------------- DHCP/DNS agents (client_identity.py, dhcp_role.py)
# Agents are the DHCP/DNS role of the Windows connector MSI. They pair and report
# through the site connector, never to the hub directly (syslog_intake.accept_from_site).
@app.get("/dhcp-servers")
def dhcp_server_list(user: ScopedUser, site: str = ""):
    return client_identity.listing(user, site)


@app.post("/dhcp-servers")
def dhcp_server_add(data: client_identity.Server, user: ScopedUser):
    return client_identity.add(user, data)


@app.post("/dhcp-servers/{uid}/code")
def dhcp_server_code(uid: str, user: ScopedUser):
    return client_identity.new_code(user, uid)


@app.post("/dhcp-servers/{uid}/remove")
def dhcp_server_remove(uid: str, user: ScopedUser):
    return client_identity.remove(user, uid)


# ------------------------------------- Administration › Lifecycle (assets.py)
@app.get("/lifecycle")
def lifecycle_overview(user: ScopedUser, site: str = ""):
    return assets.overview(user, site)


@app.get("/lifecycle/devices/{uid}")
def lifecycle_device(uid: str, user: ScopedUser):
    return assets.one(user, uid)


@app.post("/lifecycle/devices/{uid}")
def lifecycle_device_save(uid: str, data: assets.Asset, user: ScopedUser):
    return assets.save_device(user, uid, data)


@app.post("/lifecycle/models")
def lifecycle_model_save(data: assets.ModelDates, user: ScopedUser):
    return assets.save_model(user, data)


@app.post("/lifecycle/contracts")
def lifecycle_contract_save(data: assets.Contract, user: ScopedUser):
    return assets.save_contract(user, data)


@app.post("/lifecycle/contracts/{uid}/remove")
def lifecycle_contract_remove(uid: str, user: ScopedUser):
    return assets.remove_contract(user, uid)


@app.post("/lifecycle/import")
def lifecycle_import(data: assets.Import, user: ScopedUser):
    return assets.load(user, data)


# ------------------------------------- Network › Search (netsearch.py)
@app.post("/search")
def network_search(data: netsearch.Query, user: ScopedUser):
    """Where a MAC, IP address, host name or VLAN is and was. POST keeps what was
    typed out of URLs and logs."""
    return netsearch.search(user, data)


# ------------------------------------- Operations › Notes and notes everywhere (notes.py)
@app.get("/notes/marks")
def note_marks(user: ScopedUser):
    return notes.marks(user)


@app.post("/notes/about")
def notes_about(data: notes.About, user: ScopedUser):
    """The notes on one thing. POST keeps a client's MAC out of URLs and logs."""
    return notes.about(user, data)


@app.post("/notes/search")
def notes_search(data: notes.Search, user: ScopedUser):
    return notes.search(user, data)


@app.post("/notes")
def note_add(data: notes.Note, user: ScopedUser):
    return notes.add(user, data)


@app.post("/notes/{uid}")
def note_change(uid: str, data: notes.Change, user: ScopedUser):
    return notes.change(user, uid, data)


@app.post("/notes/{uid}/remove")
def note_remove(uid: str, user: ScopedUser):
    return notes.remove(user, uid)


# ------------------------------------- Overview › Capacity (capacity.py)
@app.get("/capacity")
def capacity_overview(user: ScopedUser, site: str = ""):
    return capacity.overview(user, site)


@app.get("/capacity/days")
def capacity_days(user: ScopedUser, source: str, kind: str, subject: str):
    return capacity.series(user, source, kind, subject)


# ------------------------------------- Network › IP addresses (ipam.py)
@app.get("/ipam")
def ip_overview(user: ScopedUser, site: str = ""):
    return ipam.overview(user, site)


@app.get("/ipam/usage")
def ip_scope_usage(server: str, scope: str, user: ScopedUser, days: int = 30):
    return ipam.usage(user, server, scope, days)


@app.get("/ipam/subnets/{uid}")
def ip_subnet(uid: str, user: ScopedUser):
    return ipam.subnet(user, uid)


@app.post("/ipam/subnets")
def ip_subnet_save(data: ipam.Subnet, user: ScopedUser):
    return ipam.save_subnet(user, data)


@app.post("/ipam/subnets/{uid}/remove")
def ip_subnet_remove(uid: str, user: ScopedUser):
    return ipam.remove_subnet(user, uid)


@app.post("/ipam/addresses")
def ip_address_save(data: ipam.Address, user: ScopedUser):
    return ipam.save_address(user, data)


@app.post("/ipam/conflicts")
def ip_conflict_ignore(data: ipam.Ignore, user: ScopedUser):
    return ipam.ignore(user, data)


# ------------------------------------------- Overview › Timeline (timeline.py)
@app.get("/timeline")
def network_timeline(
    user: ScopedUser,
    site: Annotated[str, Query(max_length=120)] = "",
    device: Annotated[str, Query(max_length=64)] = "",
    kinds: Annotated[str, Query(max_length=80)] = "",
    hours: int = 24,
    until: int = 0,
    before: int = 0,
):
    """What changed, restarted, went down and raised an alert, newest first."""
    return timeline.view(
        user,
        site=site,
        device=device,
        kinds=kinds,
        hours=hours,
        until=until,
        before=before,
    )


# ------------------------------------------- Overview › Incidents (incidents.py)
@app.get("/incidents")
def incident_list(
    user: ScopedUser,
    site: Annotated[str, Query(max_length=120)] = "",
    status: Annotated[str, Query(max_length=20)] = "",
    hours: int = 168,
):
    """Alarms that belong together, as one incident per site."""
    return incidents.listing(user, site, status, hours)


@app.get("/incidents/summary")
def incident_summary(
    user: ScopedUser, site: Annotated[str, Query(max_length=120)] = ""
):
    return incidents.summary(user, site)


@app.get("/incidents/{uid}")
def incident_detail(uid: str, user: ScopedUser):
    return incidents.detail(user, uid)


@app.post("/incidents/{uid}/status")
def incident_status(uid: str, data: incidents.Status, user: ScopedUser):
    return incidents.decide(user, uid, data)


@app.post("/incidents/{uid}/notes")
def incident_note(uid: str, data: incidents.Note, user: ScopedUser):
    return incidents.note(user, uid, data)


@app.post("/incidents/{uid}/separate")
def incident_separate(uid: str, data: incidents.Separate, user: ScopedUser):
    """Take an event out that has nothing to do with the rest."""
    return incidents.separate(user, uid, data)


# ------------------------- Network › VXLAN fabric (fabric.py)
@app.get("/fabric")
def fabric_view(user: ScopedUser, site: str = ""):
    return fabric.overview(user, site)


@app.get("/fabric/status")
def fabric_status(user: ScopedUser, devices: Annotated[str, Query(max_length=6000)]):
    return fabric.status(user, devices)


@app.post("/fabric/read")
def fabric_read(data: fabric.Read, user: ScopedUser):
    return fabric.read(user, data)


@app.post("/fabric/change")
def fabric_change(data: fabric.Change, user: ScopedUser):
    return fabric.change(user, data)


# ------------------------- Troubleshooting › Cables and optics (link_health.py)
@app.get("/links")
def link_overview(user: ScopedUser, site: str = ""):
    return link_health.overview(user, site)


@app.get("/devices/{uid}/links")
def link_port(uid: str, user: ScopedUser, port: str = Query(max_length=80)):
    return link_health.port_history(user, uid, port)


@app.post("/devices/{uid}/links/fixed")
def link_fixed(uid: str, data: link_health.Fixed, user: ScopedUser):
    return link_health.fixed(user, uid, data)


# ------------------------------------- Security › DHCP and ARP (lan_threats.py)
@app.get("/lan-threats")
def lan_threat_overview(user: ScopedUser, site: str = ""):
    return lan_threats.overview(user, site)


@app.post("/lan-threats/servers")
def dhcp_server_trust_new(data: lan_threats.Trusted, user: ScopedUser):
    return lan_threats.trust_new(user, data)


@app.post("/lan-threats/servers/{uid}")
def dhcp_server_trust(uid: str, data: lan_threats.Decision, user: ScopedUser):
    return lan_threats.trust(user, uid, data)


@app.post("/lan-threats/arp/{uid}")
def arp_finding_decide(uid: str, data: lan_threats.ArpDecision, user: ScopedUser):
    return lan_threats.decide(user, uid, data)


@app.post("/lan-threats/switches/{uid}")
def lan_switch_decide(uid: str, data: lan_switches.Decision, user: ScopedUser):
    return lan_switches.decide(user, uid, data)


@app.post("/lan-threats/box")
def lan_box_settings(data: lan_box.Settings, user: ScopedUser):
    return lan_box.save(user, data)


@app.get("/clients/identities")
def client_identities(user: ScopedUser, site: str = ""):
    return client_identity.identities(user, site)


class ClientQuery(BaseModel):
    site: str = Field(min_length=1, max_length=80)
    mac: str | None = Field(default=None, max_length=64)
    ip: str | None = Field(default=None, max_length=45)


@app.post("/clients/detail")
def client_detail(data: ClientQuery, user: ScopedUser):
    """One client's drill-down. POST keeps MAC and IP addresses out of URLs and logs."""
    return client_identity.detail(user, data.site, data.mac, data.ip)


@app.post("/clients/profile")
def client_profile_read(data: ClientQuery, user: ScopedUser):
    """Everything about one client: its addresses, users, places, sign-ins and traffic."""
    return client_profile.profile(user, data.site, data.mac, data.ip)


@app.post("/clients/facts")
def client_facts(data: client_profile.Facts, user: ScopedUser):
    """Vendor names and signed-in users for the Clients list. POST keeps MACs out of URLs."""
    return client_profile.facts(user, data)


@app.post("/clients/quarantine/about")
def client_quarantine_about(data: quarantine.Client, user: ScopedUser):
    """Where a client is, how it can be held there, and its quarantines so far."""
    return quarantine.client(user, data)


@app.post("/clients/quarantine")
def client_quarantine(data: quarantine.Start, user: ScopedUser):
    """The plan for a quarantine, or the quarantine once its plan is approved."""
    return quarantine.start(user, data)


@app.get("/quarantine")
def quarantine_list(user: ScopedUser, site: str = ""):
    return quarantine.listing(user, site)


@app.post("/quarantine/settings")
def quarantine_settings(data: quarantine.Settings, user: ScopedUser):
    return quarantine.save_settings(user, data)


@app.get("/quarantine/advice")
def quarantine_advice(user: ScopedUser, site: str = ""):
    """Clients that Stratum recommends to quarantine."""
    return auto_quarantine.listing(user, site)


@app.get("/quarantine/advice/{aid}")
def quarantine_advice_why(aid: str, user: ScopedUser):
    return auto_quarantine.explain(user, aid)


@app.post("/quarantine/advice/{aid}/dismiss")
def quarantine_advice_dismiss(
    aid: str, data: auto_quarantine.Dismiss, user: ScopedUser
):
    return auto_quarantine.dismiss(user, aid, data)


@app.post("/quarantine/advice/{aid}/watch")
def quarantine_advice_watch(aid: str, user: ScopedUser):
    return auto_quarantine.watch(user, aid)


@app.post("/quarantine/auto")
def quarantine_auto(data: auto_quarantine.Auto, user: ScopedUser):
    """Let Stratum quarantine clear cases at a site by itself, or stop it."""
    return auto_quarantine.save_settings(user, data)


@app.post("/quarantine/{qid}/release")
def quarantine_release(qid: str, data: quarantine.Release, user: ScopedUser):
    return quarantine.release(user, qid, data)


@app.post("/quarantine/{qid}/timer")
def quarantine_timer(qid: str, data: quarantine.Extend, user: ScopedUser):
    return quarantine.extend(user, qid, data)


@app.post("/quarantine/{qid}/close")
def quarantine_close(qid: str, user: ScopedUser):
    return quarantine.close(user, qid)


# --------------------------------------------- site documentation (site_documentation.py)


@app.get("/documentation")
def site_document(site: str, user: ScopedUser, timezone: str = ""):
    """The site's documentation as a PDF, made now. Administrators of the site only."""
    name, content = site_documentation.make(user, site, timezone)
    return Response(
        content,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{name}"'},
    )


@app.post("/clients/nickname")
def client_nickname(data: client_identity.Nickname, user: ScopedUser):
    """Name a client (an empty name clears it). POST keeps the MAC out of URLs and logs."""
    return client_identity.set_nickname(user, data)


# ------------------------------------------- network diagram corrections (diagrams.py)
@app.get("/diagrams")
def diagram_layout(site: str, user: ScopedUser):
    return diagrams.read(user, site)


@app.post("/diagrams")
def diagram_save(data: diagrams.Change, user: ScopedUser):
    """Positions, added links and hidden links for one site. Nothing reaches a device."""
    return diagrams.save(user, data)


@app.post("/syslog/snmp")
def syslog_snmp(data: syslog_intake.SnmpSettings, user: ScopedUser):
    return syslog_intake.save_snmp(user, data)


@app.get("/events")
def application_events(
    user: ScopedUser,
    level: str = "",
    category: str = "",
    q: str = "",
    hours: int = 24,
):
    """Stratum's own log (System log page). Platform administrators only."""
    access.require_admin(user, platform=True)
    since = (time.time() - max(1, min(hours, 24 * 400)) * 3600) * 1000
    q = q.strip()
    if q.isdigit() and not re.fullmatch(r"[0-9]{1,9}", q):
        q = "number " + q  # too long for an event id, which the query would read it as
    with engine.connect() as c:
        return events.query(
            c, user, level=level, category=category, search=q, since_ms=since
        )


@app.get("/settings/database")
def database_settings(user: ScopedUser):
    access.require_admin(user, platform=True)
    return dbfailover.public()


@app.post("/settings/database/test")
def test_database(data: dbfailover.Connection, user: ScopedUser):
    return dbfailover.test(user, data)


@app.post("/settings/database/connect")
def connect_database(data: dbfailover.Connection, user: ScopedUser):
    return dbfailover.connect(user, data)


@app.post("/settings/database/mirror")
def mirror_database(user: ScopedUser):
    return dbfailover.mirror_now(user)


@app.get("/settings/logging")
def logging_settings(user: ScopedUser):
    access.require_admin(user, platform=True)
    with engine.connect() as c:
        return log_destinations.public(c)


@app.post("/settings/logging")
def save_logging_settings(data: log_destinations.Settings, user: ScopedUser):
    return log_destinations.save(user, data)


@app.post("/settings/logging/test")
def test_logging_settings(data: log_destinations.Settings, user: ScopedUser):
    return log_destinations.test(user, data)


# ------------------------------------------------------------ single sign-on


# Network and parsing errors while talking to an identity provider.
HTTPX_ERRORS = (sso.httpx.HTTPError, ValueError)


@app.get("/auth/providers")
def sign_in_options(request: Request):
    """What the sign-in page offers. Public: names and labels only, and on a
    Cloudflare Access address the email Cloudflare verified for this visitor."""
    with engine.begin() as c:
        access_state = cf_access.sign_in_state(
            c, request, bool(security.cookie(request, cf_access.SIGNED_OUT))
        )
        providers = sso.enabled(c) if access_state["password"] else []
        return {
            "providers": providers,
            "local": sso.local_policy(c),
            "access": access_state,
            "passkeys": access_state["password"] and signin.offered(c),
            "keep_days": signin.days(c),
            # Where to go when this page was opened without encryption.
            "secure_url": security.public_url() if security.public_https() else "",
        }


@app.post("/auth/access/session")
def access_session(request: Request, response: Response):
    """Start a session for the identity Cloudflare Access verified on this
    request, bound to that identity and this address's application."""
    ip = security.client_ip(request)
    if security.throttle(ip):
        raise HTTPException(429, "Too many attempts. Try again in a minute.")
    app, ident = request.state.access
    if app is None or ident is None:
        raise HTTPException(
            409, "This address does not sign in through Cloudflare Access."
        )
    problem = None
    with engine.begin() as c:
        try:
            username = cf_access.resolve(c, app, ident, ip)
        except cf_access.AccessError as exc:
            problem = exc
        else:
            cf_access.signed_in(c, app, ident, username, ip)
            start_session(c, response, username, request, ident.ref, app["id"])
    if problem:
        return JSONResponse(
            status_code=403, content={"detail": str(problem), "access": problem.reason}
        )
    forget_cookie(request, response, cf_access.SIGNED_OUT)
    return True


def _sso_page(request, title, message, status=400, next_url=""):
    return Response(
        sso.page(title, message, next_url=next_url, home=sso.base_url(request) + "/"),
        status_code=status,
        media_type="text/html",
    )


def _sso_failed(request, provider, exc, record=True):
    if record:
        events.emit(
            "auth.sso.failed",
            provider=provider,
            reason=str(exc)[:200],
            ip=security.client_ip(request),
        )
    return _sso_page(request, "Sign-in did not finish", str(exc))


def _continue(request, handle):
    """Answer the identity provider's redirect with a page that continues from
    this origin, so the browser sends the Strict cookie bound to the sign-in."""
    finish = sso.base_url(request) + "/auth/sso/finish?flow=" + handle
    return _sso_page(
        request, "Signing you in", "One moment…", status=200, next_url=finish
    )


# Carries "stay signed in" across the visit to the identity provider.
KEEP = "stratum_keep"


@app.get("/auth/sso/{provider}/start", include_in_schema=False)
def sso_start(provider: str, request: Request, keep: bool = False):
    if not cf_access.password_allowed(request):
        return _sso_page(
            request,
            "Sign in with Cloudflare Access",
            "This address signs in through Cloudflare Access.",
            403,
        )
    if security.throttle(security.client_ip(request)):
        return _sso_page(
            request, "Too many attempts", "Wait a minute, then try again.", 429
        )
    try:
        with engine.begin() as c:
            if provider not in {p["id"] for p in sso.enabled(c)}:
                raise sso.SignInError("This sign-in option is turned off.")
            target, browser = sso.start(c, request, provider)
    except (sso.SignInError, *HTTPX_ERRORS) as exc:
        return _sso_failed(request, provider[:32], _reason(exc))
    response = Response(status_code=302, headers={"Location": target})
    cookie(request, response, sso.COOKIE, browser, sso.FLOW_SECONDS)
    cookie(request, response, KEEP, str(int(keep)), sso.FLOW_SECONDS)
    return response


@app.get("/auth/oidc/{provider}/callback", include_in_schema=False)
def oidc_callback(provider: str, request: Request):
    params = dict(request.query_params)
    try:
        with engine.begin() as c:
            handle = sso.oidc_callback(c, request, provider, params)
    except (sso.SignInError, *HTTPX_ERRORS) as exc:
        return _sso_failed(request, provider[:32], _reason(exc))
    return _continue(request, handle)


@app.post("/auth/saml/{provider}/acs", include_in_schema=False)
async def saml_acs(provider: str, request: Request):
    from urllib.parse import parse_qs

    try:
        body = await request.body()
    except Exception:  # noqa: BLE001 - the browser left, or body_limit stopped it
        raise HTTPException(400, "The SAML response did not arrive whole.") from None
    try:
        form = {
            k: v[0]
            for k, v in parse_qs(
                body.decode("utf-8", "replace"), max_num_fields=20
            ).items()
        }
    except ValueError:
        form = {}

    def check():
        with engine.begin() as c:
            return sso.saml_callback(c, request, provider, form)

    try:
        handle = await asyncio.to_thread(check)
    except sso.SignInError as exc:
        return _sso_failed(request, provider[:32], exc)
    return _continue(request, handle)


@app.get("/auth/saml/{provider}/metadata", include_in_schema=False)
def saml_metadata(provider: str, request: Request):
    with engine.connect() as c:
        item = sso.connection(sso.read(c)[0], provider)
    if not item or item["protocol"] != "saml":
        raise HTTPException(404)
    return Response(
        sso.sp_metadata(request, provider),
        media_type="application/samlmetadata+xml",
    )


@app.get("/auth/sso/finish", include_in_schema=False)
def sso_finish(request: Request, flow: str = ""):
    ip = security.client_ip(request)
    try:
        # Spent in its own transaction, so a refused sign-in cannot be replayed.
        with engine.begin() as c:
            provider, identity = sso.finish_flow(
                c, flow, security.cookie(request, sso.COOKIE)
            )
        with engine.begin() as c:
            username = sso.provision(c, provider, identity, ip)
            item = sso.connection(sso.read(c)[0], provider)
            method = item["label"] if item else provider
    except sso.Denied as exc:
        with engine.begin() as c:
            sso.denied(c, exc, ip)
        return _sso_failed(request, provider, exc, record=False)
    except sso.SignInError as exc:
        return _sso_failed(request, "finish", exc)
    response = Response(
        status_code=303, headers={"Location": sso.base_url(request) + "/"}
    )
    with engine.begin() as c:
        log(c, username, "login", ip, detail={"method": method})
        run(c, "UPDATE users SET sso_checked=:t WHERE name=:n", t=now(), n=username)
        keep = security.cookie(request, KEEP) == "1"
        start_session(c, response, username, request, keep=keep)
    forget_cookie(request, response, KEEP)
    forget_cookie(request, response, sso.COOKIE)
    return response


@app.get("/settings/device-writes")
def device_writes(user: ScopedUser):
    return config_save.setting(user)


@app.post("/settings/device-writes")
def save_device_writes(data: config_save.Setting, user: ScopedUser):
    return config_save.save_setting(user, data)


@app.get("/settings/authentication")
def sso_settings(user: ScopedUser, request: Request):
    require_admin(user, platform=True)
    with engine.connect() as c:
        return sso.public(c, request)


@app.post("/settings/authentication")
def save_sso_settings(data: sso.Settings, user: ScopedUser, request: Request):
    with engine.begin() as c:
        return sso.save(c, user, data, request)


class SignInCertificate(BaseModel):
    # False: create one (the next one when a certificate is in use).
    activate: bool = False


@app.post("/settings/authentication/{provider}/certificate")
def sso_certificate(
    provider: str, data: SignInCertificate, user: ScopedUser, request: Request
):
    """Microsoft 365 certificate credential: Stratum keeps the private key and
    shows only the certificate to upload in the app registration."""
    require_admin(user, platform=True)
    with engine.begin() as c:
        if data.activate:
            sso.activate_certificate(c, provider, user["name"])
        else:
            sso.new_certificate(c, provider, user["name"])
        return sso.public(c, request)


@app.post("/settings/authentication/test/{provider}")
def test_sso(provider: str, user: ScopedUser, request: Request):
    """Check what can be checked without a person signing in. A SAML method with
    a metadata URL reads it again and keeps the certificate current."""
    require_admin(user, platform=True)
    with engine.begin() as c:
        return sso.check(c, provider, user["name"])


# --------------------------------------- Cloudflare Access addresses (cf_access.py)


@app.get("/settings/authentication/access")
def access_settings(account: CurrentUser, user: ScopedUser, request: Request):
    """Global administrators see every address; an organization administrator
    sees their organization's address and its people."""
    require_admin(user, organization=True)
    with engine.begin() as c:
        out = cf_access.public(c, request, account.get("access_app"))
    if not user["platform_admin"]:
        out = {
            "mode": out["mode"],
            "host": out["host"],
            "apps": [a for a in out["apps"] if a["tenant"] == user["tenant"]],
            "limited": True,
        }
    return out


@app.post("/settings/authentication/access/apps")
def save_access_app(data: cf_access.App, user: ScopedUser):
    with engine.begin() as c:
        return cf_access.save_app(c, user, data)


@app.post("/settings/authentication/access/apps/{app_id}/status")
def access_app_status(app_id: str, data: cf_access.AppStatus, user: ScopedUser):
    with engine.begin() as c:
        return cf_access.set_app_status(c, user, app_id, data)


@app.post("/settings/authentication/access/apps/{app_id}/delete")
def delete_access_app(app_id: str, data: Confirmation, user: ScopedUser):
    with engine.begin() as c:
        return cf_access.delete_app(c, user, app_id, data.confirm)


@app.post("/settings/authentication/access/apps/{app_id}/test")
def test_access_app(app_id: str, user: ScopedUser, request: Request):
    with engine.begin() as c:
        return cf_access.test_app(c, user, app_id, request)


@app.post("/settings/authentication/access/invite")
def access_invite(data: cf_access.Invite, user: ScopedUser):
    with engine.begin() as c:
        return cf_access.invite(c, user, data)


@app.post("/settings/authentication/access/approve")
def access_approve(data: cf_access.Approval, user: ScopedUser):
    with engine.begin() as c:
        return cf_access.approve(c, user, data)


@app.post("/settings/authentication/access/unlink")
def access_unlink(data: cf_access.Approval, user: ScopedUser):
    with engine.begin() as c:
        return cf_access.unlink(c, user, data)


@app.post("/settings/authentication/access/mode")
def access_mode(
    data: cf_access.Mode, account: CurrentUser, user: ScopedUser, request: Request
):
    """Off, access or enforced. Enforced needs an operational internal address,
    a bound Global administrator and this session to have come through it."""
    with engine.begin() as c:
        return cf_access.set_mode(c, user, data, request, account.get("access_app"))


def _reason(exc):
    if isinstance(exc, sso.SignInError):
        return exc
    return sso.SignInError(
        "Stratum could not reach the identity provider. Check outbound HTTPS from the "
        "server, then try again."
    )


# ------------------------------------------------- read-only API v1 (read_api.py)
# Other applications read Stratum here with Authorization: Bearer <token>. Only
# GET routes live under /api/v1, and the protect middleware refuses every other
# method without the console's header, so a token can never change anything.
bearer = HTTPBearer(
    auto_error=False, description="API token from Settings › API access"
)
v1 = APIRouter(prefix="/api/v1", tags=["v1"])


def reader(
    request: Request,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
):
    if credentials is None:
        if request.headers.get("authorization", "").lower().startswith("bearer"):
            # A malformed or empty bearer header skips the Cloudflare Access check
            # (security.access_required), so it must never fall back to a cookie.
            raise HTTPException(
                401, "API token missing", headers={"WWW-Authenticate": "Bearer"}
            )
        # The console's own session works too, in the selected organization.
        return active(request, who(request))
    user = read_api.authenticate(credentials.credentials.strip())
    if user:
        return user
    ip = security.client_ip(request)
    events.emit("auth.token.rejected", ip=ip)
    if security.throttle(ip):
        raise HTTPException(429, "Too many attempts", headers={"Retry-After": "60"})
    raise HTTPException(
        401,
        "API token invalid, expired or revoked",
        headers={"WWW-Authenticate": "Bearer"},
    )


Reader = Annotated[dict, Depends(reader)]


def _site_filter(user, site):
    if site and user["scope"] and site != user["scope"]:
        raise HTTPException(404, "Site unavailable")
    if site and user.get("sites") is not None and site not in user["sites"]:
        raise HTTPException(404, "Site unavailable")
    return site or ""


@v1.get("/summary", response_model=read_api.Summary)
def v1_summary(user: Reader, site: str | None = None):
    """Every device in the token's scope, with status and stale computed by Stratum."""
    site = _site_filter(user, site)
    with engine.connect() as c:
        t, items = read_api.devices(c, user["tenant"], user["scope"], site)
    return {
        "generated": t,
        "organization": user["tenant"],
        "site": site or user["scope"] or None,
        "stale_after_seconds": read_api.STALE_GRACE,
        "totals": read_api.totals(items),
        "devices": items,
    }


@v1.get("/sites", response_model=read_api.Sites)
def v1_sites(user: Reader):
    with engine.connect() as c:
        rows = (
            run(
                c,
                """SELECT name,location,tags FROM sites
                WHERE tenant=:tenant AND (:scope='' OR name=:scope) ORDER BY name""",
                **scope(user),
            )
            .mappings()
            .all()
        )
        _, items = read_api.devices(c, user["tenant"], user["scope"])
    if user.get("sites") is not None:
        rows = [r for r in rows if r["name"] in user["sites"]]
    return {
        "organization": user["tenant"],
        "sites": [
            dict(
                r,
                location=r["location"] or None,
                tags=r["tags"] or None,
                totals=read_api.totals([d for d in items if d["site"] == r["name"]]),
            )
            for r in rows
        ],
    }


@v1.get("/devices/{uid}", response_model=read_api.DeviceDetail)
def v1_device(uid: str, user: Reader):
    with engine.connect() as c:
        row = (
            run(
                c,
                """SELECT id,name,site,platform,due,latest FROM devices
                WHERE id=:i AND tenant=:tenant AND (:scope='' OR site=:scope)""",
                i=uid,
                **scope(user),
            )
            .mappings()
            .first()
        )
    if not row or (user.get("sites") is not None and row["site"] not in user["sites"]):
        raise HTTPException(404, "Device unavailable")
    latest = read_api._latest(row["latest"])

    def text(value):
        return None if value in (None, "") else str(value)

    interfaces = [
        {
            "port": str(p["port"]),
            "state": str(p.get("state") or ""),
            "speed": text(p.get("speed")),
            "description": text(p.get("description")),
            "vlan": p.get("vlan")
            if isinstance(p.get("vlan"), int)
            else text(p.get("vlan")),
        }
        for p in latest.get("ports") or []
        if isinstance(p, dict) and p.get("port")
    ]
    return read_api.describe_device(row, now()) | {"interfaces": interfaces}


@v1.get("/token", response_model=read_api.Caller)
def v1_caller(user: Reader):
    """Who is calling and what it can read."""
    return {
        "kind": "token" if user.get("token") else "session",
        "name": user.get("token_name") or user["name"],
        "organization": user["tenant"],
        "site": user["scope"] or None,
        "expires": user.get("expires"),
    }


@lru_cache(maxsize=1)
def v1_schema():
    return get_openapi(
        title="Stratum read API",
        version="1.0.0",
        summary="Read-only monitoring data for other applications.",
        description=(
            "Send `Authorization: Bearer <token>`. Tokens are created in Settings › "
            "API access and are limited to one organization or site. Fields may be "
            "added within v1; none are renamed or removed without /api/v2."
        ),
        routes=v1.routes,
    )


@v1.get("/openapi.json", include_in_schema=False)
def v1_openapi(user: Reader):
    return v1_schema()


app.include_router(v1)


@app.get("/settings/api-access")
def api_access(user: ScopedUser):
    require_admin(user, platform=True)
    with engine.connect() as c:
        return read_api.listing(c)


@app.post("/settings/api-tokens")
def create_api_token(data: read_api.NewToken, user: ScopedUser):
    require_admin(user, platform=True)
    with engine.begin() as c:
        return read_api.create_token(c, user, data)


@app.post("/settings/api-tokens/{token_id}/revoke")
def revoke_api_token(token_id: str, user: ScopedUser):
    require_admin(user, platform=True)
    with engine.begin() as c:
        read_api.revoke_token(c, user, token_id)
        return read_api.listing(c)


@app.post("/settings/api-webhooks")
def create_api_webhook(data: read_api.NewWebhook, user: ScopedUser):
    require_admin(user, platform=True)
    with engine.begin() as c:
        return read_api.create_webhook(c, user, data)


@app.post("/settings/api-webhooks/{hook_id}/delete")
def delete_api_webhook(hook_id: str, user: ScopedUser):
    require_admin(user, platform=True)
    with engine.begin() as c:
        read_api.delete_webhook(c, user, hook_id)
        return read_api.listing(c)


@app.post("/settings/api-webhooks/{hook_id}/test")
def test_api_webhook(hook_id: str, user: ScopedUser):
    require_admin(user, platform=True)
    with engine.begin() as c:
        read_api.test_webhook(c, user, hook_id)
        return read_api.listing(c)
