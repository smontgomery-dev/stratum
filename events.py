"""Structured application logging with a fixed catalog of event types.

Every Stratum process (api, worker, hub, syslog, site connector) calls
``events.setup(service)`` once. After that:

- ``events.emit("auth.login.failed", actor=name, ip=ip)`` writes one structured
  record. The event name must be in ``CATALOG``; it decides the category, the
  default level and whether the record is kept in the database for the console.
- Ordinary ``logging.getLogger(...).warning(...)`` calls keep working and are
  formatted the same way (event ``app.log``).

Output goes to stderr as JSON lines (``STRATUM_LOG_FORMAT=json``, the default in
containers) or readable text (``text``). ``STRATUM_LOG_LEVEL`` sets the level.
Warnings, errors and catalogued events marked ``store`` are also written to the
``app_events`` table (System log page), and ``STRATUM_LOG_FORWARD`` can ship
every record to a SIEM as RFC 5424 syslog over TLS (RFC 5425).

Redaction happens before any handler sees a record: keys that look like
secrets are replaced, values are truncated and control characters removed. Do
not pass device output, configurations or request bodies as fields.
"""

from __future__ import annotations

import contextvars
import json
import logging
import os
import queue
import re
import secrets
import socket
import ssl
import sys
import threading
import time
import traceback
from dataclasses import dataclass
from datetime import UTC, datetime
from urllib.parse import urlsplit

LEVELS = {
    "debug": logging.DEBUG,
    "info": logging.INFO,
    "warning": logging.WARNING,
    "error": logging.ERROR,
    "critical": logging.CRITICAL,
}


@dataclass(frozen=True)
class Event:
    id: int
    category: str
    level: int
    summary: str
    store: bool = True


I, W, E, C, D = (
    logging.INFO,
    logging.WARNING,
    logging.ERROR,
    logging.CRITICAL,
    logging.DEBUG,
)

# The defined event types. Each has a permanent numeric event ID (like Windows
# event IDs): never reuse or renumber one, only add. Ranges by area:
#   1000 system   1100 console API   1200 sign-in and accounts   1300 audit
#   1400 polling  1500 alerts        1600 site connectors        1700 syslog/traps
#   1800 Stratum's own log delivery  1900 cluster health   9000 uncatalogued log lines
# Names are <category>.<subject>[.<outcome>]. Keep summaries short: the console
# shows them as the event title.
CATALOG: dict[str, Event] = {
    # Process lifecycle and configuration
    "system.started": Event(1000, "system", I, "Service started"),
    "system.stopped": Event(1001, "system", I, "Service stopped"),
    "system.config.warning": Event(1002, "system", W, "Configuration needs attention"),
    "system.insecure_transport": Event(
        1003, "security", W, "Unencrypted transport enabled"
    ),
    "system.task.failed": Event(1004, "system", E, "Background task failed"),
    "system.database.unavailable": Event(1005, "system", E, "Database unavailable"),
    # Console API
    "http.request": Event(1100, "api", I, "Request served", store=False),
    "http.slow": Event(1101, "api", W, "Slow request"),
    "http.error": Event(1102, "api", E, "Request failed with an internal error"),
    "http.rejected": Event(
        1103, "security", W, "Request rejected by origin or SSO check"
    ),
    # Sign-in and accounts (mirrored from the audit trail)
    "auth.login.succeeded": Event(1200, "auth", I, "Signed in"),
    "auth.login.failed": Event(1201, "auth", W, "Sign-in failed"),
    "auth.login.blocked": Event(
        1202, "auth", W, "Sign-in blocked after repeated failures"
    ),
    "auth.login.setup": Event(1203, "auth", I, "Signed in, two-step setup required"),
    "auth.logout": Event(1204, "auth", I, "Signed out"),
    "auth.mfa.changed": Event(1205, "auth", I, "Two-step sign-in changed"),
    "auth.password.changed": Event(1206, "auth", I, "Password changed"),
    "auth.sessions.revoked": Event(1207, "auth", I, "Sessions revoked"),
    "auth.sso.failed": Event(1208, "auth", W, "Single sign-on refused"),
    "auth.token.rejected": Event(1209, "security", W, "API token refused"),
    "auth.permission.denied": Event(1210, "security", W, "Permission denied"),
    "auth.access.failed": Event(1211, "security", W, "Cloudflare Access token refused"),
    "auth.access.denied": Event(
        1212, "auth", W, "Cloudflare Access identity has no Stratum access"
    ),
    "audit.change": Event(1300, "audit", I, "Configuration change in Stratum"),
    # Monitoring
    "poll.failed": Event(1400, "poll", W, "Device poll failed"),
    "poll.recovered": Event(1401, "poll", I, "Device poll recovered"),
    "poll.worker.failed": Event(1402, "poll", E, "Polling worker error"),
    "check.failed": Event(1403, "poll", W, "Connection test worker error"),
    "poll.restarted": Event(1404, "poll", W, "Device restarted"),
    "alert.delivered": Event(1500, "alert", I, "Alert delivered"),
    "alert.failed": Event(1501, "alert", W, "Alert delivery failed"),
    "alert.evaluation.failed": Event(1502, "alert", E, "Alert evaluation failed"),
    "alert.webhook.delivered": Event(1503, "alert", I, "Status webhook delivered"),
    "alert.webhook.failed": Event(1504, "alert", W, "Status webhook delivery failed"),
    "alert.webhook.unavailable": Event(
        1505, "alert", E, "Status webhook evaluation failed"
    ),
    "alert.compliance.failed": Event(
        1506, "alert", W, "Configuration not compared with its baseline"
    ),
    "alert.report.created": Event(1520, "alert", I, "Weekly report created"),
    "alert.report.sent": Event(1521, "alert", I, "Weekly report emailed"),
    "alert.report.failed": Event(1522, "alert", W, "Weekly report failed"),
    "alert.report.incomplete": Event(
        1523, "alert", W, "Weekly report is missing a part"
    ),
    "alert.automation.finished": Event(1510, "alert", I, "Automation run finished"),
    "alert.automation.step.failed": Event(1511, "alert", W, "Automation step failed"),
    "alert.automation.delivery.failed": Event(
        1512, "alert", W, "Automation notification failed"
    ),
    "alert.automation.worker.failed": Event(
        1513, "alert", E, "Automation engine turn failed"
    ),
    # Site connectors (hub side and site side)
    "connector.connected": Event(1600, "connector", I, "Stratum Sensor connected"),
    "connector.disconnected": Event(
        1601, "connector", I, "Stratum Sensor disconnected"
    ),
    "connector.rejected": Event(1602, "security", W, "Stratum Sensor rejected"),
    "connector.enrolled": Event(1603, "connector", I, "Stratum Sensor paired"),
    "connector.exchange.failed": Event(
        1604, "connector", E, "Stratum Sensor exchange failed"
    ),
    "connector.link.down": Event(1605, "connector", W, "Hub link unavailable"),
    "connector.link.certificate": Event(
        1606, "security", E, "Hub certificate rejected"
    ),
    "connector.update.staged": Event(
        1607, "connector", I, "Stratum Sensor update staged"
    ),
    "connector.update.confirmed": Event(
        1608, "connector", I, "Stratum Sensor update confirmed"
    ),
    "connector.update.rejected": Event(
        1609, "connector", W, "Stratum Sensor update rejected"
    ),
    "connector.update.incomplete": Event(
        1624, "connector", W, "Stratum Sensor update does not receive everything"
    ),
    "connector.tunnel.unavailable": Event(
        1610, "connector", W, "Stratum Sensor tunnel unavailable"
    ),
    "connector.uninstall": Event(
        1611, "connector", I, "Stratum Sensor uninstall requested"
    ),
    "connector.uninstalled": Event(1612, "connector", W, "Stratum Sensor uninstalled"),
    "connector.certificate.rotated": Event(
        1613, "security", I, "Stratum Sensor certificate rotated"
    ),
    "connector.certificate.reverted": Event(
        1614, "security", W, "Rotated Stratum Sensor certificate refused"
    ),
    "connector.certificate.retired_used": Event(
        1622, "security", W, "Retired Stratum Sensor certificate presented and refused"
    ),
    "connector.key.protected": Event(
        1623, "security", I, "Stratum Sensor key moved to protected storage"
    ),
    "connector.link.blocked": Event(
        1615, "connector", E, "Proxy in front of the hub blocked the Stratum Sensor"
    ),
    "connector.hub.renewed": Event(1616, "security", I, "Hub certificate renewed"),
    "connector.hub.renewal_failed": Event(
        1617, "security", E, "Hub certificate renewal failed"
    ),
    "connector.config.applied": Event(
        1618, "connector", I, "Stratum Sensor settings from Stratum applied"
    ),
    "connector.result.rejected": Event(
        1619, "connector", W, "Site poll result did not match this Stratum version"
    ),
    "console.refused": Event(
        1620, "connector", W, "Remote console session could not be opened"
    ),
    "console.legacy": Event(
        1621, "security", W, "Remote console used older SSH algorithms"
    ),
    # Syslog and SNMP trap intake
    "syslog.listener.started": Event(1700, "syslog", I, "Syslog listener started"),
    "syslog.listener.failed": Event(
        1701, "syslog", E, "Syslog listener could not start"
    ),
    "syslog.tls.failed": Event(1702, "security", W, "Syslog TLS handshake failed"),
    "syslog.sender.unknown": Event(1703, "syslog", W, "Syslog from an unknown sender"),
    "syslog.rate_limited": Event(1704, "syslog", W, "Syslog sender rate limited"),
    "syslog.dropped": Event(1705, "syslog", W, "Syslog messages dropped"),
    "syslog.store.failed": Event(
        1706, "syslog", E, "Syslog messages could not be stored"
    ),
    "syslog.forwarded": Event(1707, "syslog", D, "Syslog batch received", store=False),
    # NetFlow and sFlow at a site connector (flow_collector.py)
    "flows.listener.started": Event(
        1750, "connector", I, "Flow record listener started"
    ),
    "flows.listener.failed": Event(
        1751, "connector", E, "Flow record listener could not start"
    ),
    # RADIUS accounting at a site connector (radius_collector.py)
    "radius.listener.started": Event(
        2100, "connector", I, "RADIUS accounting listener started"
    ),
    "radius.listener.failed": Event(
        2101, "connector", E, "RADIUS accounting listener could not start"
    ),
    # Delivery of Stratum's own logs
    "log.forward.failed": Event(1800, "logging", W, "Log forwarding unavailable"),
    "log.destination.changed": Event(1801, "logging", I, "Log destinations changed"),
    "log.destination.failed": Event(1802, "logging", W, "Log destination unavailable"),
    "log.destination.recovered": Event(1803, "logging", I, "Log destination recovered"),
    "log.destination.test": Event(1804, "logging", I, "Log destination test"),
    # Cluster health: failover, replication and degraded service (cluster.py, ha.py)
    "cluster.failover": Event(1900, "cluster", W, "Active node changed"),
    "cluster.demoted": Event(1901, "cluster", W, "Node gave up the active role"),
    "cluster.standby.unavailable": Event(
        1902, "cluster", E, "Standby node unavailable"
    ),
    "cluster.standby.recovered": Event(1903, "cluster", I, "Standby node ready again"),
    "cluster.degraded": Event(1904, "cluster", E, "Service degraded"),
    "cluster.recovered": Event(1905, "cluster", I, "Service recovered"),
    # External database, failover and the onboard fallback (dbfailover.py)
    "database.failover": Event(2000, "database", W, "Database moved to another server"),
    "database.unavailable": Event(2001, "database", E, "External database unreachable"),
    "database.recovered": Event(
        2002, "database", I, "External database reachable again"
    ),
    "database.fallback": Event(
        2003, "database", E, "Running on the onboard fallback database"
    ),
    "database.restored": Event(
        2004, "database", I, "Back on the external database, outage history copied"
    ),
    "database.read_only": Event(
        2005, "database", E, "Database server is a read-only standby"
    ),
    "database.staging": Event(2006, "database", I, "Preparing the external database"),
    "database.connected": Event(
        2007, "database", I, "Switched to the external database"
    ),
    "database.staging.failed": Event(
        2008, "database", E, "Preparing the external database failed"
    ),
    "database.test": Event(2009, "database", I, "Database connection test"),
    "database.mirror.failed": Event(
        2010, "database", W, "Onboard fallback copy failed"
    ),
    # Records from plain logging calls
    "app.log": Event(9000, "system", I, "Application message"),
}
BY_ID = {event.id: name for name, event in CATALOG.items()}
assert len(BY_ID) == len(CATALOG), "event IDs must be unique"

CATEGORIES = sorted({e.category for e in CATALOG.values()})

# Fields and audit actions that must never carry values.
_SECRET = re.compile(
    r"pass(word|phrase)?|secret|token|cookie|authori[sz]ation|api[_-]?key|private|"
    r"credential|csr|^code$|^otp$|^key$",
    re.IGNORECASE,
)
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
MAX_FIELD = 512
MAX_FIELDS = 24

request_id: contextvars.ContextVar[str] = contextvars.ContextVar(
    "request_id", default=""
)
# The address of the browser or API client being served, for the audit log.
client: contextvars.ContextVar[str] = contextvars.ContextVar("client", default="")
actor: contextvars.ContextVar[str] = contextvars.ContextVar("actor", default="")
tenant: contextvars.ContextVar[str] = contextvars.ContextVar("tenant", default="")

_service = os.getenv("STRATUM_SERVICE", "stratum")
_configured = False
_lock = threading.Lock()
LOG = logging.getLogger("stratum.event")


def new_request_id() -> str:
    return secrets.token_hex(8)


def clean(value, limit=MAX_FIELD):
    """A JSON-safe, bounded, single-line value."""
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, (list, tuple, set)):
        return [clean(v, 128) for v in list(value)[:20]]
    if isinstance(value, dict):
        return redact(value)
    text = _CONTROL.sub(" ", str(value))
    return text if len(text) <= limit else text[: limit - 1] + "…"


def redact(fields: dict) -> dict:
    out = {}
    for key, value in list(fields.items())[:MAX_FIELDS]:
        key = str(key)[:40]
        out[key] = "[redacted]" if _SECRET.search(key) else clean(value)
    return out


def emit(name: str, message: str | None = None, *, level: int | None = None, **fields):
    """Write one catalogued event. Unknown names are a programming error."""
    event = CATALOG[name]
    LOG.log(
        event.level if level is None else level,
        message or event.summary,
        extra={"event": name, "fields": redact(fields)},
    )


def describe(record: logging.LogRecord) -> dict:
    """One record as a flat, redacted dictionary (shared by every handler)."""
    name = getattr(record, "event", None) or "app.log"
    event = CATALOG.get(name, CATALOG["app.log"])
    fields = dict(getattr(record, "fields", None) or {})
    data = {
        "ts": datetime.fromtimestamp(record.created, UTC)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z"),
        "level": record.levelname.lower(),
        "service": _service,
        "event_id": event.id,
        "event": name,
        "category": event.category,
        "message": clean(record.getMessage(), 1024),
        "logger": record.name,
    }
    for key, var in (("request_id", request_id), ("actor", actor), ("tenant", tenant)):
        value = fields.pop(key, None) or var.get()
        if value:
            data[key] = clean(value, 120)
    if fields:
        data["fields"] = fields
    if record.exc_info and record.exc_info[0] is not None:
        # Type, location and the message of our own exceptions. Database drivers
        # hide parameters (db.py), so the text carries no stored values.
        data["error"] = clean(
            "".join(traceback.format_exception(*record.exc_info, limit=12)), 4000
        )
    return data


class JsonFormatter(logging.Formatter):
    def format(self, record):
        return json.dumps(describe(record), separators=(",", ":"), default=str)


class TextFormatter(logging.Formatter):
    def format(self, record):
        d = describe(record)
        extra = " ".join(
            f"{k}={json.dumps(v) if isinstance(v, str) and ' ' in v else v}"
            for k, v in (d.get("fields") or {}).items()
        )
        ids = " ".join(f"{k}={d[k]}" for k in ("request_id", "actor") if d.get(k))
        line = (
            f"{d['ts']} {d['level'].upper():<7} {d['service']:<9} {d['event_id']} "
            f"{d['event']:<28} {d['message']}"
        )
        line += (" " + extra if extra else "") + (" " + ids if ids else "")
        return line + ("\n" + d["error"] if d.get("error") else "")


class Redactor(logging.Filter):
    """Makes every record (including third-party ones) safe before formatting."""

    def filter(self, record):
        if getattr(record, "fields", None):
            record.fields = redact(record.fields)
        return True


# ---------------------------------------------------------------- database sink


class DatabaseSink(logging.Handler):
    """Keeps warnings, errors and stored events for the console's System log.

    Writes happen on a background thread so a log call never waits on (or
    deadlocks with) the caller's own transaction. When the queue is full the
    record is dropped and counted.
    """

    def __init__(self, keep_days=None):
        super().__init__(logging.INFO)
        self.queue: queue.Queue = queue.Queue(maxsize=2000)
        self.dropped = 0
        self.keep_days = keep_days  # None: Settings > History
        self.pruned = 0.0
        self.thread = threading.Thread(target=self._run, daemon=True, name="events")
        self.thread.start()

    def emit(self, record):
        name = getattr(record, "event", None)
        event = CATALOG.get(name or "", None)
        if record.levelno < logging.WARNING and not (event and event.store and name):
            return
        if record.name.startswith(("sqlalchemy", "uvicorn.access")):
            return
        try:
            self.queue.put_nowait(describe(record))
        except queue.Full:
            self.dropped += 1

    def _run(self):
        while True:
            batch = [self.queue.get()]
            while len(batch) < 200:
                try:
                    batch.append(self.queue.get_nowait())
                except queue.Empty:
                    break
            try:
                self._write([b for b in batch if b is not None])
            except Exception:  # noqa: BLE001 - logging must never break the service
                self.dropped += len(batch)
            for _ in batch:
                self.queue.task_done()

    def _write(self, batch):
        if not batch:
            return
        import db

        rows = []
        for d in batch:
            stamp = datetime.fromisoformat(d["ts"]).timestamp()
            rows.append(
                {
                    "id": secrets.token_hex(10),
                    "stamp": int(stamp * 1000),
                    "service": d["service"][:40],
                    "level": d["level"],
                    "event": d["event"][:80],
                    "event_id": d["event_id"],
                    "category": d["category"],
                    "message": d["message"][:1024],
                    "detail": json.dumps(
                        {k: d[k] for k in ("fields", "error", "logger") if k in d}
                    )[:8000],
                    "request_id": d.get("request_id"),
                    "actor": d.get("actor"),
                    "tenant": d.get("tenant"),
                }
            )
        from sqlalchemy import text

        with db.engine.begin() as c:
            c.execute(
                text(
                    """INSERT INTO app_events(id,stamp,service,level,event,event_id,category,message,
                    detail,request_id,actor,tenant) VALUES(:id,:stamp,:service,:level,:event,:event_id,
                    :category,:message,:detail,:request_id,:actor,:tenant)"""
                ),
                rows,
            )
            if time.time() - self.pruned > 600:
                import history

                self.pruned = time.time()
                days = self.keep_days or history.days("events")
                c.execute(
                    text("DELETE FROM app_events WHERE stamp<:cut"),
                    {"cut": int((time.time() - days * 86400) * 1000)},
                )

    def flush(self):
        self.queue.join()


# ---------------------------------------------------------------- forwarding


def frame_5424(data: dict, hostname: str, app: str) -> bytes:
    """An RFC 5424 message carrying the JSON record as its MSG."""
    severity = {
        "debug": 7,
        "info": 6,
        "warning": 4,
        "error": 3,
        "critical": 2,
    }.get(data["level"], 6)
    pri = 16 * 8 + severity  # facility local0
    msgid = re.sub(r"[^\x21-\x7e]", "", data["event"])[:32] or "-"
    body = json.dumps(data, separators=(",", ":"), default=str)
    return (
        f"<{pri}>1 {data['ts']} {hostname[:255] or '-'} {app[:48]} {os.getpid()} "
        f"{msgid} - ﻿{body}"
    ).encode()


class Forwarder(logging.Handler):
    """Ships records to a central syslog server.

    ``tls://host:6514`` (RFC 5425, octet-counted framing, certificate and host
    name verified against the system store or ``STRATUM_LOG_FORWARD_CA``; an
    optional client certificate via ``STRATUM_LOG_FORWARD_CERT``/``_KEY``),
    ``tcp://host:514`` (RFC 6587 octet counting) or ``udp://host:514``.
    """

    def __init__(self, target: str, level=logging.INFO):
        super().__init__(level)
        parts = urlsplit(target)
        if parts.scheme not in ("tls", "tcp", "udp") or not parts.hostname:
            raise ValueError(
                "STRATUM_LOG_FORWARD must be tls://, tcp:// or udp://host:port"
            )
        self.scheme = parts.scheme
        self.host = parts.hostname
        self.port = parts.port or (6514 if parts.scheme == "tls" else 514)
        self.queue: queue.Queue = queue.Queue(maxsize=5000)
        self.dropped = 0
        self.sock: socket.socket | None = None
        self.hostname = socket.gethostname()
        threading.Thread(target=self._run, daemon=True, name="log-forward").start()

    def context(self):
        context = ssl.create_default_context(
            cafile=os.getenv("STRATUM_LOG_FORWARD_CA") or None
        )
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        cert = os.getenv("STRATUM_LOG_FORWARD_CERT")
        if cert:
            context.load_cert_chain(cert, os.getenv("STRATUM_LOG_FORWARD_KEY") or None)
        return context

    def emit(self, record):
        if record.name.startswith("stratum.forward"):
            return
        try:
            self.queue.put_nowait(describe(record))
        except queue.Full:
            self.dropped += 1

    def _connect(self):
        if self.scheme == "udp":
            return socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        raw = socket.create_connection((self.host, self.port), 10)
        if self.scheme == "tls":
            return self.context().wrap_socket(raw, server_hostname=self.host)
        return raw

    def _run(self):
        delay = 1
        while True:
            data = self.queue.get()
            payload = frame_5424(data, self.hostname, "stratum-" + data["service"])
            try:
                if self.sock is None:
                    self.sock = self._connect()
                assert self.sock is not None
                if self.scheme == "udp":
                    self.sock.sendto(payload[:2048], (self.host, self.port))
                else:
                    self.sock.sendall(str(len(payload)).encode() + b" " + payload)
                delay = 1
            except (OSError, ssl.SSLError) as exc:
                self.dropped += 1
                if self.sock is not None:
                    try:
                        self.sock.close()
                    except OSError:
                        pass
                self.sock = None
                logging.getLogger("stratum.forward").warning(
                    "Log forwarding to %s:%s unavailable (%s). Retrying.",
                    self.host,
                    self.port,
                    type(exc).__name__,
                    extra={"event": "log.forward.failed"},
                )
                time.sleep(delay)
                delay = min(60, delay * 2)


# ---------------------------------------------------------------- setup

sink: DatabaseSink | None = None
forwarder: Forwarder | None = None


def setup(service: str, *, database: bool = True, level: str | None = None):
    """Configure logging for this process. Safe to call more than once."""
    global _configured, _service, sink, forwarder
    with _lock:
        _service = service
        if _configured:
            return
        _configured = True
        root = logging.getLogger()
        for handler in list(root.handlers):
            root.removeHandler(handler)
        chosen = (level or os.getenv("STRATUM_LOG_LEVEL") or "info").strip().lower()
        root.setLevel(LEVELS.get(chosen, logging.INFO))
        style = os.getenv("STRATUM_LOG_FORMAT", "json").strip().lower()
        console = logging.StreamHandler(sys.stderr)
        console.setFormatter(TextFormatter() if style == "text" else JsonFormatter())
        console.addFilter(Redactor())
        root.addHandler(console)
        # Third-party loggers stay quiet unless asked for.
        for noisy in ("asyncssh", "httpx", "httpcore", "websockets", "sqlalchemy"):
            logging.getLogger(noisy).setLevel(max(logging.WARNING, root.level))
        # The API writes its own http.request event with the route and request id.
        logging.getLogger("uvicorn.access").disabled = True
        for name in ("uvicorn", "uvicorn.error"):
            logging.getLogger(name).handlers.clear()
            logging.getLogger(name).propagate = True
        if database and os.getenv("STRATUM_EVENT_STORE", "1") != "0":
            sink = DatabaseSink()
            sink.addFilter(Redactor())
            root.addHandler(sink)
        if database:
            # Journal directory and external PostgreSQL, chosen in Settings.
            import log_destinations

            log_destinations.start(root)
        target = os.getenv("STRATUM_LOG_FORWARD", "").strip()
        if target:
            try:
                forwarder = Forwarder(target)
            except ValueError as exc:
                emit("system.config.warning", str(exc), setting="STRATUM_LOG_FORWARD")
            else:
                forwarder.addFilter(Redactor())
                root.addHandler(forwarder)
                if forwarder.scheme != "tls":
                    emit(
                        "system.insecure_transport",
                        "Log forwarding without TLS. Use tls://host:6514 where the receiver supports it.",
                        setting="STRATUM_LOG_FORWARD",
                        scheme=forwarder.scheme,
                    )


def flush():
    if sink is not None:
        sink.flush()


def reset():
    """Tests only: allow setup() again."""
    global _configured, sink, forwarder
    _configured = False
    for handler in (sink, forwarder):
        if handler is not None:
            logging.getLogger().removeHandler(handler)
    sink = forwarder = None
    import log_destinations

    log_destinations.stop()


# ---------------------------------------------------------------- reading


def query(c, user, *, level="", category="", search="", since_ms=0, limit=300):
    """Recent stored events for platform administrators (System log page)."""
    from db import run

    order = ["debug", "info", "warning", "error", "critical"]
    floor = order[order.index(level) :] if level in order else order
    rows = run(
        c,
        f"""SELECT id,stamp,service,level,event,event_id,category,message,detail,request_id,actor,tenant
        FROM app_events WHERE stamp>=:since AND level IN ({",".join(f"'{x}'" for x in floor)})
        AND (:category='' OR category=:category)
        AND (:search='' OR LOWER(message) LIKE :like OR LOWER(event) LIKE :like
             OR request_id=:search OR LOWER(COALESCE(actor,'')) LIKE :like
             OR event_id=:number)
        ORDER BY stamp DESC LIMIT :limit""",
        since=int(since_ms),
        number=int(search.strip()) if search.strip().isdigit() else -1,
        category=category,
        search=search.strip().lower()[:120],
        like="%" + search.strip().lower()[:120].replace("%", "").replace("_", "") + "%",
        limit=max(1, min(int(limit), 1000)),
    ).mappings()
    out = []
    for r in rows:
        item = dict(r)
        try:
            item["detail"] = json.loads(item["detail"] or "{}")
        except ValueError:
            item["detail"] = {}
        out.append(item)
    counts = {
        lvl: n
        for lvl, n in run(
            c,
            "SELECT level,COUNT(*) FROM app_events WHERE stamp>=:since GROUP BY level",
            since=int(time.time() - 86400) * 1000,
        )
    }
    return {
        "events": out,
        "last_day": counts,
        "catalog": {
            k: {
                "id": v.id,
                "category": v.category,
                "level": logging.getLevelName(v.level).lower(),
                "summary": v.summary,
            }
            for k, v in CATALOG.items()
        },
        "categories": CATEGORIES,
    }


# Audit actions written by tenancy.log, mapped to their event types.
AUDIT_EVENTS = {
    "login": "auth.login.succeeded",
    "login failed": "auth.login.failed",
    "login blocked": "auth.login.blocked",
    "login (setup required)": "auth.login.setup",
    "logout": "auth.logout",
    "reset two-step sign-in": "auth.mfa.changed",
    "sso sign-in failed": "auth.sso.failed",
    "login (cloudflare access)": "auth.login.succeeded",
    "access sign-in failed": "auth.access.failed",
    "access permission denied": "auth.access.denied",
}


def audited(actor_name, action, subject, tenant_id=None, site=None):
    lowered = action.lower()
    name = AUDIT_EVENTS.get(lowered)
    if not name:
        if "two-step" in lowered or "mfa" in lowered:
            name = "auth.mfa.changed"
        elif "password" in lowered:
            name = "auth.password.changed"
        elif "sessions" in lowered and "revoke" in lowered:
            name = "auth.sessions.revoked"
        else:
            name = "audit.change"
    fields = {"actor": actor_name, "action": action, "site": site, "tenant": tenant_id}
    # The subject of a sign-in is the client address; elsewhere it names the object.
    fields["ip" if name.startswith("auth.login") else "subject"] = subject
    emit(name, **{k: v for k, v in fields.items() if v})
