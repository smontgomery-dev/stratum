"""DHCP/DNS role of the Stratum site connector (Windows MSI).

One installer, two roles, on separate computers or on the same one (each role is a
Windows service of its own). A *site connector* polls devices and talks to the hub.
A *DHCP/DNS agent* runs on a Windows DHCP or DNS server, reads leases, the vendor
and user class each client sent, and DNS A records, and pushes them to the site
connector on the same network. It never talks to the hub itself: the on-site
connector relays its pairing, its reports and its software updates.

    DHCP/DNS server ──TLS 6516──> site connector ──existing hub channel──> hub
      (role "dhcp")    agent link     (Listener)       message["dhcp"]     client_identity.exchange

This module holds both ends of the agent link plus the collector, so it ships in
every connector release (``connector_runtime.EXTRA``) and updates with the hub.

Agent link protocol: TLS 1.2+, one JSON object per line, at most ``MAX_LINE``
bytes. The agent pins the connector's certificate from the setup code (or on
first use) and authenticates with the secret it received when it paired.

    agent -> {"t": "pair", "code": "...", "host": "DC01", "agent": VERSION}
          <- {"t": "paired", "id": "...", "secret": "...", "name": "..."} | {"t": "error", "message": "..."}
    agent -> {"t": "hello", "id": "...", "secret": "...", "agent": VERSION, "release": "<code>"}
          <- {"t": "ok", "release": "<connector release code or null>",
              "connectors": {"a": [addresses], "p": [certificate fingerprints]}} | {"t": "error", ...}
    agent -> {"t": "report", "scopes": [...], "details": [...], "leases": [...], "names": [...],
              "problem": ..., "lookups": [...], "answers": {...}, "batch": "...", "watch": {...}}
          <- {"t": "ack"}
    agent -> {"t": "release"}
          <- {"t": "release", "bundle": {...}} | {"t": "error", ...}

The connector checks agent secrets against SHA-256 hashes the hub sends
(``agents``), never stores a secret, and forwards reports in its next exchange.
It keeps that list of hashes on disk, so agents keep reporting when the connector
restarts while Stratum is out of reach. ``connectors`` is where the hub says the
site's connectors are now: the agent follows it, so a connector that moved to
another address or a second connector needs no new setup code. ``connectors.q`` lists
the agents that should also read DNS lookups (dns_watch.py).
Errors are plain sentences an operator can act on, with a ``code`` for the tray:
``unknown`` (removed or given a new code), ``outside`` (the agent's address is not
in the site's networks), ``starting`` (no agent list from Stratum yet), ``busy``.
"""

from __future__ import annotations

import asyncio
import base64
import collections
import contextlib
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
import secrets
import socket
import ssl
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

try:
    import dns_watch
except ImportError:  # installed code from before 2026-12-26: its first update brings it
    dns_watch = None  # type: ignore[assignment]

VERSION = "2.3.0"
PORT = 6516
LOOPBACK = "127.0.0.1"
MAX_LINE = 4_500_000
LEASES_PER_REPORT = 2000
NAMES_PER_REPORT = 5000
SCOPES_PER_REPORT = 200
ADDRESSES_PER_SCOPE = 2000  # reservations, declined or nameless leases of one scope
EVERY = 120  # seconds between agent runs
FULL_EVERY = 3600  # all leases, not only changed ones
NAMES_EVERY = 3600
PAIR_WAIT = 90  # seconds the agent waits for the hub to answer a pairing
QUEUE = 400  # reports a connector holds for the hub, at most
REPORTS_PER_EXCHANGE = 200  # what the hub takes from one exchange
CONNECTIONS = 64  # agent links a connector serves at once
PAIRINGS = 20  # pairings a connector holds for the hub at once
NAMES_RETRY = 600  # after DNS could not be read
CLASSES = 100_000  # clients whose DHCP classes an agent remembers
AGENTS_FILE = "dhcp-agents.json"  # the connector's copy of the hub's agent list
LOG = logging.getLogger("connector.dhcp")


def note(message, level=logging.INFO, **fields):
    LOG.log(level, message, extra={"event": "connector.dhcp", "fields": fields})


# ------------------------------------------------------------------ setup code


def setup_code(
    code: str,
    addresses: list[str],
    fingerprint: str | None,
    site: str,
    release_key: str | None = None,
    fingerprints: list[str] | None = None,
) -> str:
    """What an administrator pastes into the agent's setup: where the site's
    connector is, its certificate fingerprint, the one-time pairing code and the
    public key that signs releases, so the agent never has to trust the first
    update a connector hands it."""
    data = {"v": 1, "c": code, "a": addresses[:4], "f": fingerprint, "s": site}
    if release_key:
        data["k"] = release_key
    if fingerprints and not fingerprint:
        # Connectors with different certificates: the agent accepts each of them
        # (agents before 2.2.0 pin the one they reach first).
        data["p"] = sorted(set(fingerprints))[:8]
    raw = json.dumps(data, separators=(",", ":")).encode()
    return "stratum-dhcp:" + base64.urlsafe_b64encode(raw).decode().rstrip("=")


def read_setup_code(text: str) -> dict:
    text = (text or "").strip()
    if not text.startswith("stratum-dhcp:"):
        raise ValueError(
            "This is not a DHCP/DNS agent setup code. Copy it from Stratum: "
            "Sites › Stratum Sensors › Add DHCP/DNS agent."
        )
    body = text.split(":", 1)[1]
    try:
        data = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    except ValueError:
        raise ValueError("The setup code is incomplete. Copy all of it.") from None
    if data.get("v") != 1 or not isinstance(data.get("c"), str) or not data.get("a"):
        raise ValueError(
            "The setup code has no Stratum Sensor address. Make sure the site's "
            "Stratum Sensor is online, then create a new code."
        )
    return data


# ------------------------------------------------------------------ collect (agent)

LEASES_PS = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$out = @{ scopes = @(); details = @(); leases = @(); problem = $null; audit = $null; dhcp = $false; role = $false; stopped = $false }
# The role is the Windows service. The module alone is only the remote
# administration tools, which many servers have without being a DHCP server.
$service = Get-Service -Name DHCPServer -ErrorAction SilentlyContinue
if ($service) { $out.role = $true }
if ($service -and -not (Get-Module -ListAvailable -Name DhcpServer)) {
  $out.stopped = $true
  $out.problem = 'The DHCP Server role has no PowerShell module. Run: Install-WindowsFeature RSAT-DHCP'
} elseif ($service -and $service.Status -ne 'Running') {
  $out.stopped = $true
  $out.problem = 'The DHCP Server service is not running on this computer.'
} elseif ($service) {
  Import-Module DhcpServer
  $out.dhcp = $true
  try { $out.audit = (Get-DhcpServerAuditLog).Path } catch { }
  $list = New-Object System.Collections.ArrayList
  try { $scopes = @(Get-DhcpServerv4Scope) } catch { $scopes = @(); $out.stopped = $true; $out.problem = "Could not read DHCP scopes: $($_.Exception.Message)" }
  $stats = @{}; $closed = @{}; $partners = @{}; $bad = @{}; $details = New-Object System.Collections.ArrayList
  try { foreach ($t in @(Get-DhcpServerv4ScopeStatistics)) { $stats["$($t.ScopeId)"] = $t } } catch { }
  try { foreach ($x in @(Get-DhcpServerv4ExclusionRange)) { $closed["$($x.ScopeId)"] += @(,@("$($x.StartRange)", "$($x.EndRange)")) } } catch { }
  try { foreach ($f in @(Get-DhcpServerv4Failover)) { foreach ($i in @($f.ScopeId)) { $partners["$i"] = "$($f.PartnerServer)" } } } catch { }
  try { foreach ($b in @(Get-DhcpServerv4Lease -BadLeases)) { $bad["$($b.ScopeId)"] += @("$($b.IPAddress)") } } catch { }
  foreach ($s in $scopes) {
    $id = "$($s.ScopeId)"
    $out.scopes += $id
    $d = @{ scope = $id; name = "$($s.Name)"; mask = "$($s.SubnetMask)"; first = "$($s.StartRange)"; last = "$($s.EndRange)";
      state = "$($s.State)"; superscope = "$($s.SuperscopeName)"; partner = $partners[$id]; excluded = @($closed[$id] | Where-Object { $_ }); declined = @($bad[$id] | Where-Object { $_ }) }
    try { $d.lease = [int64]([TimeSpan]$s.LeaseDuration).TotalSeconds } catch { }
    $t = $stats[$id]
    if ($t) {
      # The cmdlet shows short names for the properties of the class behind it.
      $d.free = if ($null -ne $t.Free) { $t.Free } else { $t.AddressesFree }
      $d.used = if ($null -ne $t.InUse) { $t.InUse } else { $t.AddressesInUse }
      $d.reserved = if ($null -ne $t.Reserved) { $t.Reserved } else { $t.ReservedAddress }
      $d.pending = if ($null -ne $t.Pending) { $t.Pending } else { $t.PendingOffers }
    }
    if ($deep) {
      try { $d.reservations = @(Get-DhcpServerv4Reservation -ScopeId $id | ForEach-Object { @{ ip = "$($_.IPAddress)"; mac = "$($_.ClientId)"; name = "$($_.Name)" } }) } catch { }
      # Option 3, the router. Reading an option that is not set is an error.
      try { $d.gateway = "$(@((Get-DhcpServerv4OptionValue -ScopeId $id -OptionId 3).Value)[0])" } catch { $d.gateway = "" }
    }
    [void]$details.Add($d)
    try {
      foreach ($l in @(Get-DhcpServerv4Lease -ScopeId $s.ScopeId)) {
        $e = $null
        if ($l.LeaseExpiryTime) { $e = [int64]([DateTimeOffset]$l.LeaseExpiryTime).ToUnixTimeSeconds() }
        [void]$list.Add(@{ ip = $l.IPAddress.IPAddressToString; mac = [string]$l.ClientId; hostname = $l.HostName;
          state = [string]$l.AddressState; expires = $e; scope = $s.ScopeId.IPAddressToString })
      }
    } catch { $out.problem = "Could not read leases in scope $($s.ScopeId): $($_.Exception.Message)" }
  }
  $out.leases = $list
  $out.details = $details
}
ConvertTo-Json $out -Compress -Depth 6
"""

NAMES_PS = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$out = @{ names = @(); dns = $false; role = $false; problem = $null }
$service = Get-Service -Name DNS -ErrorAction SilentlyContinue
if ($service) { $out.role = $true }
if ($service -and -not (Get-Module -ListAvailable -Name DnsServer)) {
  $out.problem = 'The DNS Server role has no PowerShell module. Run: Install-WindowsFeature RSAT-DNS-Server'
} elseif ($service -and $service.Status -ne 'Running') {
  $out.problem = 'The DNS Server service is not running on this computer.'
} elseif ($service) {
  Import-Module DnsServer
  $list = New-Object System.Collections.ArrayList
  try {
    $zones = @(Get-DnsServerZone | Where-Object { -not $_.IsReverseLookupZone -and -not $_.IsAutoCreated -and
      $_.ZoneType -eq 'Primary' -and $_.ZoneName -notmatch '^(_msdcs\.|TrustAnchors$)' })
    $out.dns = $true
  } catch { $zones = @(); $out.problem = "Could not read DNS zones: $($_.Exception.Message)" }
  foreach ($z in $zones) {
    try {
      foreach ($r in @(Get-DnsServerResourceRecord -ZoneName $z.ZoneName -RRType A)) {
        $n = if ($r.HostName -eq '@') { $z.ZoneName } else { "$($r.HostName).$($z.ZoneName)" }
        [void]$list.Add(@{ name = $n; ip = $r.RecordData.IPv4Address.IPAddressToString })
        if ($list.Count -ge 50000) { break }
      }
    } catch { $out.problem = "Could not read DNS zone $($z.ZoneName): $($_.Exception.Message)" }
  }
  $out.names = $list
}
ConvertTo-Json $out -Compress -Depth 4
"""


class Stopped(Exception):
    """The service is stopping: give up the read at once."""


def powershell(script: str, timeout: int = 300, stop=None) -> dict:
    """Run a fixed, read-only script in Windows PowerShell and parse its JSON.

    ``stop`` is a threading.Event: once it is set the script is ended, so stopping
    the service (an upgrade, a shutdown) never waits for a long read."""
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    exe = os.path.join(
        os.environ.get("SystemRoot", r"C:\Windows"),
        r"System32\WindowsPowerShell\v1.0\powershell.exe",
    )
    try:
        process = subprocess.Popen(
            [
                exe,
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                "-",
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            creationflags=flags,
        )
    except OSError:
        raise RuntimeError(
            "Windows PowerShell is not available on this computer."
        ) from None
    # Reading from standard input, PowerShell runs a block only after an
    # empty line follows it. Without one it answers nothing at all.
    feed = (script.rstrip() + "\n\n\n").encode("utf-8")
    until = time.monotonic() + timeout
    while True:
        try:
            out, err = process.communicate(feed, timeout=0.5)
            break
        except subprocess.TimeoutExpired:
            feed = None  # already on its way; communicate() keeps what it read
            late = time.monotonic() >= until
            if not late and not (stop is not None and stop.is_set()):
                continue
            process.kill()
            with contextlib.suppress(subprocess.TimeoutExpired, OSError):
                process.communicate(timeout=10)
            if not late:
                raise Stopped() from None
            raise RuntimeError(
                f"Reading DHCP or DNS took longer than {timeout} seconds."
            ) from None
    text = out.decode("utf-8", "replace").strip()
    if process.returncode != 0 or not text:
        reason = err.decode("utf-8", "replace").strip().splitlines()[-1:] or [
            "no output"
        ]
        raise RuntimeError("PowerShell could not read DHCP or DNS: " + reason[0][:200])
    try:
        answer = json.loads(text.splitlines()[-1])
    except ValueError:
        answer = None
    if not isinstance(answer, dict):
        raise RuntimeError(  # noqa: TRY004 - callers take RuntimeError
            "PowerShell gave an answer that could not be read."
        )
    return answer


_MAC = re.compile(r"[^0-9a-f]")


def flat_mac(value) -> str | None:
    mac = _MAC.sub("", str(value or "").lower())
    return mac if len(mac) == 12 else None


def _address(value) -> str | None:
    try:
        return str(ipaddress.IPv4Address(str(value or "").strip()))
    except ValueError:
        return None


def _count(value) -> int:
    try:
        return max(0, int(value))
    except (TypeError, ValueError):
        return 0


def scope_details(raw, others: dict[str, list[str]], deep: dict) -> dict | None:
    """One scope as the hub takes it: range, exclusions, reservations and usage.

    Reservations and the router are read once an hour; ``deep`` holds them between
    two of those reads. ``others`` are leases of clients without a MAC address."""
    scope, mask = _address(raw.get("scope")), _address(raw.get("mask"))
    first, last = _address(raw.get("first")), _address(raw.get("last"))
    if not (scope and mask and first and last):
        return None
    held = deep.setdefault(scope, {"reservations": [], "gateway": None})
    if isinstance(raw.get("reservations"), list):
        held["reservations"] = [
            {
                "ip": _address(r.get("ip")),
                "mac": flat_mac(r.get("mac")),
                "name": str(r.get("name") or "")[:120] or None,
            }
            for r in raw["reservations"][:ADDRESSES_PER_SCOPE]
            if isinstance(r, dict) and _address(r.get("ip"))
        ]
    if raw.get("gateway") is not None:
        held["gateway"] = _address(raw["gateway"])
    return {
        "scope": scope,
        "mask": mask,
        "first": first,
        "last": last,
        "name": str(raw.get("name") or "")[:120] or None,
        "active": str(raw.get("state") or "Active").lower() == "active",
        "superscope": str(raw.get("superscope") or "")[:120] or None,
        "partner": str(raw.get("partner") or "")[:120] or None,
        "lease": _count(raw.get("lease")) or None,
        "measured": raw.get("free") is not None and raw.get("used") is not None,
        **{k: _count(raw.get(k)) for k in ("free", "used", "reserved", "pending")},
        "excluded": [
            [_address(pair[0]), _address(pair[1])]
            for pair in (raw.get("excluded") or [])[:500]
            if isinstance(pair, list)
            and len(pair) == 2
            and _address(pair[0])
            and _address(pair[1])
        ],
        "declined": [
            ip
            for ip in map(_address, (raw.get("declined") or [])[:ADDRESSES_PER_SCOPE])
            if ip
        ],
        "others": sorted(others.get(scope) or [])[:ADDRESSES_PER_SCOPE],
        **held,
    }


class AuditLog:
    """Vendor and user class (options 60 and 77) by MAC from today's and yesterday's
    DHCP audit log (event 10 new lease, 11 renewal). Columns since Server 2012:
    ID,Date,Time,Description,IP,Host,MAC,User,TransactionID,QResult,Probationtime,
    CorrelationID,Dhcid,VendorClass(Hex),VendorClass(ASCII),UserClass(Hex),UserClass(ASCII),...

    A busy server writes tens of megabytes a day. Each call reads only the lines
    added since the last one, never a whole file into memory."""

    def __init__(self, limit: int = CLASSES):
        self.limit = limit
        self.found: dict[str, dict] = {}
        self.read: dict[str, tuple[str, int]] = {}  # file -> (its date, bytes read)

    def __call__(self, folder: str | None, now: float | None = None) -> dict[str, dict]:
        if not folder:
            folder = os.path.join(
                os.environ.get("SystemRoot", r"C:\Windows"), "System32", "dhcp"
            )
        moment = now or time.time()
        for at in (moment - 86400, moment):
            day = time.localtime(at)
            path = Path(folder) / f"DhcpSrvLog-{time.strftime('%a', day)}.log"
            date, offset = self.read.get(str(path), ("", 0))
            try:
                # The name comes back every week: another date or a shorter file
                # is a new log. The DHCP service keeps the file open; Python
                # opens it with shared read and write.
                if (
                    date != time.strftime("%Y-%m-%d", day)
                    or path.stat().st_size < offset
                ):
                    offset = 0
                with path.open("rb") as stream:
                    stream.seek(offset)
                    for raw in stream:
                        if not raw.endswith(b"\n"):
                            break  # still being written: next time
                        offset += len(raw)
                        self.line(raw.decode("utf-8", "replace"))
            except OSError:
                continue
            self.read[str(path)] = (time.strftime("%Y-%m-%d", day), offset)
        return self.found

    def line(self, line: str):
        f = line.split(",")
        if len(f) < 17 or f[0] not in ("10", "11"):
            return
        mac = flat_mac(f[6])
        vendor, user = f[14].strip()[:120], f[16].strip()[:120]
        if not mac or not (vendor or user):
            return
        if mac not in self.found and len(self.found) >= self.limit:
            for old in list(self.found)[: self.limit // 4]:  # the oldest first
                del self.found[old]
        self.found[mac] = {"vendor_class": vendor or None, "user_class": user or None}


def audit_classes(folder: str | None, now: float | None = None) -> dict[str, dict]:
    """One read of today's and yesterday's audit log (see AuditLog)."""
    return AuditLog()(folder, now)


class Collector:
    """Reads this server and decides what to send. Leases that changed go every run,
    all leases every hour, DNS names every hour. Progress survives a restart."""

    def __init__(self, state: Path, run=None, clock=time.time, classes=None, stop=None):
        self.state = Path(state)
        self.file = self.state / "dhcp-agent-state.json"
        self.stop = stop
        self.run = run or (lambda script: powershell(script, stop=stop))
        self.clock = clock
        self.classes = classes or AuditLog()
        self.saved = self._load()
        self.staged: dict | None = None
        # Which client asks for which name, from Windows event tracing (dns_watch.py).
        # Off until Stratum asks for it.
        self.tally = dns_watch.Tally(clock) if dns_watch else None
        self.session = dns_watch.Session(self.tally, stop) if dns_watch else None
        self.watch: dict = {"state": "off"}

    def _load(self) -> dict:
        try:
            data = json.loads(self.file.read_text())
            if isinstance(data, dict):
                return data
        except (OSError, ValueError):
            pass
        return {"full": 0, "names": 0, "hashes": {}}

    def follow_lookups(self, wanted: bool):
        """Start or stop reading DNS lookups, as Stratum asks. A server without the DNS
        role has none."""
        if self.session is None:
            return
        if not wanted or not self.saved.get("dns_role"):
            self.session.close()
            self.watch = {"state": "off"}
            return
        problem = self.session.start()
        self.watch = (
            {"state": "failed", "text": problem} if problem else {"state": "on"}
        )

    def lookups(self) -> list[dict]:
        """What clients asked the DNS server since the last report that arrived."""
        if self.tally is None:
            return []
        rows, answers, _ = self.tally.take()
        size, out = dns_watch.ROWS_PER_REPORT, []
        for i in range(0, len(rows), size):
            part = rows[i : i + size]
            names = {row[2] for row in part}
            out.append(
                {
                    "agent": VERSION,
                    "lookups": part,
                    "answers": {n: a for n, a in answers.items() if n in names},
                    # The hub takes each batch once, also when a connector has to
                    # send it again.
                    "batch": secrets.token_hex(6),
                }
            )
        return out

    def reports(self) -> list[dict]:
        """The reports to send now, in order. Call commit() once all were accepted."""
        t = self.clock()
        problems = []
        full = t - float(self.saved.get("full") or 0) >= FULL_EVERY
        # A read that failed says nothing about the server: what was sent before
        # stays as it is, and nothing is reported as gone.
        failed = False
        try:
            got = self.run(f"$deep = ${str(full).lower()}\n" + LEASES_PS)
            if not isinstance(got, dict):
                raise ValueError(  # noqa: TRY004
                    "PowerShell gave an answer that could not be read."
                )
            failed = bool(got.get("stopped"))
        except (RuntimeError, ValueError) as exc:
            got = {"scopes": [], "leases": [], "dhcp": False}
            failed = True
            problems.append(str(exc))
        if got.get("problem"):
            problems.append(str(got["problem"]))
        if not isinstance(got.get("leases") or [], list):
            got["leases"] = []
        classes = self.classes(got.get("audit"), t) if got.get("dhcp") else {}
        old = self.saved.get("hashes") or {}
        hashes, leases = {}, []
        others: dict[str, list[str]] = {}
        for lease in got.get("leases") or []:
            if not isinstance(lease, dict):
                continue
            mac = flat_mac(lease.get("mac"))
            if not mac and _address(lease.get("ip")):
                # A client that sends another identifier than its MAC (RFC 4361).
                others.setdefault(str(lease.get("scope")), []).append(lease["ip"])
            if not mac or not lease.get("ip"):
                continue
            item = {
                "ip": str(lease["ip"])[:45],
                "mac": mac,
                "hostname": (
                    str(lease["hostname"])[:255] if lease.get("hostname") else None
                ),
                "state": str(lease.get("state") or "")[:32] or None,
                "expires": lease.get("expires")
                if isinstance(lease.get("expires"), int)
                else None,
                "scope": str(lease.get("scope") or "")[:45] or None,
                **{
                    key: str(lease[key])[:255]
                    for key in ("vendor_class", "user_class", "prl")
                    if lease.get(key)
                },
                **classes.get(mac, {}),
            }
            digest = hashlib.sha256(
                json.dumps(
                    {k: v for k, v in item.items() if k != "expires"}, sort_keys=True
                ).encode()
            ).hexdigest()[:16]
            hashes[mac] = digest
            if full or old.get(mac) != digest:
                leases.append(item)
        deep = {
            k: dict(v)
            for k, v in (self.saved.get("deep") or {}).items()
            if k in (got.get("scopes") or [])
        }
        details = [
            d
            for d in (
                scope_details(raw, others, deep)
                for raw in got.get("details") or []
                if isinstance(raw, dict)
            )
            if d
        ]
        digest = hashlib.sha256(
            json.dumps([got.get("scopes"), details], sort_keys=True).encode()
        ).hexdigest()[:16]
        if not full and digest == self.saved.get("details"):
            details = []
        names_due = t - float(self.saved.get("names") or 0) >= NAMES_EVERY
        names = []
        # DNS is read once an hour. What was wrong with it stays in every report
        # until the next read, or it would show for two minutes of each hour.
        trouble = list(self.saved.get("dns_problems") or [])
        dns_role = self.saved.get("dns_role")
        names_at = self.saved.get("names", 0)
        if names_due:
            trouble = []
            try:
                dns = self.run(NAMES_PS)
                if not isinstance(dns, dict):
                    raise ValueError(  # noqa: TRY004
                        "PowerShell gave an answer that could not be read."
                    )
                names = [
                    {"name": str(n["name"])[:255], "ip": str(n["ip"])[:45]}
                    for n in dns.get("names") or []
                    if isinstance(n, dict) and n.get("name") and n.get("ip")
                ]
                if isinstance(dns.get("role"), bool):
                    dns_role = dns["role"]
                if dns.get("problem"):
                    trouble.append(str(dns["problem"]))
                if not (
                    got.get("role", got.get("dhcp")) or dns.get("role", dns.get("dns"))
                ):
                    trouble.append(
                        "Neither the DHCP Server nor the DNS Server role is installed on this computer."
                    )
                # A computer without the DNS role is asked again in an hour too.
                names_at = (
                    t if not dns.get("problem") else t - NAMES_EVERY + NAMES_RETRY
                )
            except (RuntimeError, ValueError) as exc:
                trouble.append(str(exc))
                names_at = t - NAMES_EVERY + NAMES_RETRY
        problems.extend(trouble)
        if self.stop is not None and self.stop.is_set():
            raise Stopped()
        if failed:
            hashes, leases = dict(old), []
            deep = {k: dict(v) for k, v in (self.saved.get("deep") or {}).items()}
            details, digest = [], self.saved.get("details")
        head: dict = {
            "agent": VERSION,
            "scopes": [str(s)[:45] for s in got.get("scopes") or []][:4096],
            "problem": "; ".join(problems)[:300] or None,
            "leases": [],
            "names": [],
        }
        # What Windows says is installed here. A role that could not be checked is left out.
        roles = {"dhcp": got.get("role"), "dns": dns_role}
        head["roles"] = {k: v for k, v in roles.items() if isinstance(v, bool)}
        if got.get("dhcp") and not got.get("problem") and not failed:
            head["complete"] = True  # every scope of this server is in "scopes"
        out: list[dict] = [head]
        for i in range(0, len(details), SCOPES_PER_REPORT):
            out.append(
                {"agent": VERSION, "details": details[i : i + SCOPES_PER_REPORT]}
            )
        for i in range(0, len(leases), LEASES_PER_REPORT):
            out.append({"agent": VERSION, "leases": leases[i : i + LEASES_PER_REPORT]})
        for i in range(0, len(names), NAMES_PER_REPORT):
            out.append({"agent": VERSION, "names": names[i : i + NAMES_PER_REPORT]})
        if self.session is not None:
            if self.watch["state"] == "on" and not self.session.running:
                self.watch = {
                    "state": "failed",
                    "text": "Windows ended the reading of DNS lookups. The agent starts it again.",
                }
            head["watch"] = {**self.watch, "lost": self.session.lost()}
            out.extend(self.lookups())
        self.staged = {
            "full": t if full and not failed else self.saved.get("full", 0),
            "names": names_at,
            "dns_problems": trouble,
            "dns_role": dns_role,
            "hashes": hashes,
            "details": digest,
            "deep": deep,
        }
        return out

    def commit(self):
        if self.staged is None:
            return
        if self.tally is not None:
            self.tally.done()
        self.saved = self.staged
        self.staged = None
        # Kept in memory when the disk refuses: after a restart everything is
        # sent once more, which is only more work.
        with contextlib.suppress(OSError):
            self.state.mkdir(parents=True, exist_ok=True)
            temp = self.file.with_suffix(".tmp")
            temp.write_text(json.dumps(self.saved))
            os.replace(temp, self.file)


# ------------------------------------------------------------------ secrets at rest (agent)


def protect(data: bytes) -> bytes:
    """DPAPI, machine scope, on Windows. Elsewhere (tests, Linux labs) unchanged."""
    if sys.platform != "win32":
        return data
    return _dpapi(data, protect=True)


def unprotect(data: bytes) -> bytes:
    if sys.platform != "win32":
        return data
    return _dpapi(data, protect=False)


def _dpapi(data: bytes, protect: bool) -> bytes:  # pragma: no cover - Windows only
    import ctypes
    from ctypes import wintypes

    class Blob(ctypes.Structure):
        _fields_ = [
            ("cbData", wintypes.DWORD),
            ("pbData", ctypes.POINTER(ctypes.c_char)),
        ]

    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    buffer = ctypes.create_string_buffer(data, len(data))
    source = Blob(len(data), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_char)))
    result = Blob()
    local_machine, no_ui = 0x4, 0x1
    call = crypt32.CryptProtectData if protect else crypt32.CryptUnprotectData
    args = (
        (
            ctypes.byref(source),
            "stratum",
            None,
            None,
            None,
            local_machine | no_ui,
            ctypes.byref(result),
        )
        if protect
        else (ctypes.byref(source), None, None, None, None, no_ui, ctypes.byref(result))
    )
    if not call(*args):
        raise OSError("Windows could not protect the agent secret.")
    try:
        return ctypes.string_at(result.pbData, result.cbData)
    finally:
        kernel32.LocalFree(result.pbData)


def save_config(state: Path, config: dict):
    """The agent's pairing: connector addresses, pinned fingerprint, id and secret."""
    state = Path(state)
    state.mkdir(parents=True, exist_ok=True)
    data = dict(config)
    data["secret"] = base64.b64encode(protect(config["secret"].encode())).decode()
    temp = state / "dhcp-agent.tmp"
    temp.write_text(json.dumps(data))
    os.replace(temp, state / "dhcp-agent.json")


def load_config(state: Path) -> dict | None:
    try:
        data = json.loads((Path(state) / "dhcp-agent.json").read_text())
        data["secret"] = unprotect(base64.b64decode(data["secret"])).decode()
        if not (isinstance(data.get("addresses"), list) and data.get("id")):
            return None
        return data
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return None


# ------------------------------------------------------------------ agent link (agent side)


class AgentError(Exception):
    """A failure with a sentence an operator can act on.

    ``kind`` is what the tray shows: "unreachable", "certificate", "rejected"
    (Stratum removed the agent or gave it a new code), "refused" (this server's
    address is not in the site's networks) or "starting" (the connector has no
    agent list from Stratum yet)."""

    def __init__(self, message, kind="unreachable"):
        super().__init__(message)
        self.kind = kind


# What a connector's error code means for the agent. Connectors before 2.2.0
# send only the sentence.
KINDS = {
    "unknown": "rejected",
    "code": "rejected",
    "outside": "refused",
    "starting": "starting",
    "busy": "unreachable",
}
_PIN = re.compile(r"^[0-9a-f]{64}$")


def fingerprint(der: bytes) -> str:
    return hashlib.sha256(der).hexdigest()


def pins(config: dict) -> list[str]:
    """The connector certificates this agent accepts."""
    found = config.get("fingerprints") or [config.get("fingerprint")]
    return [p.lower() for p in found if isinstance(p, str) and _PIN.match(p.lower())]


class Link:
    """One TLS connection from the agent to the site connector."""

    def __init__(
        self,
        address: str,
        pin=None,
        port: int | None = None,
        timeout: float = 15,
    ):
        if isinstance(pin, str):
            pin = [pin]
        self.address, self.pins, self.port, self.timeout = (
            address,
            {p.lower() for p in pin or [] if p},
            port or PORT,
            timeout,
        )
        self.sock = None
        self.file = None
        self.seen: str | None = None

    def __enter__(self):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        # The connector's certificate is self-signed: trust is the pinned fingerprint.
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        try:
            raw = socket.create_connection(
                (self.address, self.port), timeout=self.timeout
            )
        except (OSError, ValueError) as exc:
            raise AgentError(
                f"Could not reach the Stratum Sensor at {self.address}:{self.port} "
                f"({getattr(exc, 'strerror', None) or exc}). "
                "Check that the Stratum Sensor is running and that TCP 6516 is open between this server and it."
            ) from None
        try:
            self.sock = context.wrap_socket(raw)
        except (ssl.SSLError, OSError) as exc:
            raw.close()
            raise AgentError(
                f"The TLS handshake with the Stratum Sensor failed ({exc})."
            ) from None
        self.seen = fingerprint(self.sock.getpeercert(binary_form=True) or b"")
        if self.pins and not any(
            hmac.compare_digest(self.seen, pin) for pin in self.pins
        ):
            self.close()
            raise AgentError(
                "The Stratum Sensor's certificate is not the one Stratum expects "
                f"(got {self.seen[:16]}…). If the Stratum Sensor was reinstalled, create a new "
                "setup code in Stratum and run the agent setup again.",
                "certificate",
            )
        self.file = self.sock.makefile("rwb")
        return self

    def __exit__(self, *_):
        self.close()

    def close(self):
        with contextlib.suppress(OSError):
            if self.file:
                self.file.close()
        with contextlib.suppress(OSError):
            if self.sock:
                self.sock.close()

    def send(self, message: dict):
        try:
            self.file.write(json.dumps(message, separators=(",", ":")).encode() + b"\n")
            self.file.flush()
        except (OSError, ValueError):
            raise AgentError(
                "The connection to the Stratum Sensor was lost while sending."
            ) from None

    def receive(self, timeout: float | None = None) -> dict:
        try:
            self.sock.settimeout(timeout or self.timeout)
            line = self.file.readline(MAX_LINE + 1)
        except (TimeoutError, OSError, ValueError):
            raise AgentError("The Stratum Sensor did not answer in time.") from None
        if not line or len(line) > MAX_LINE:
            raise AgentError("The Stratum Sensor closed the connection.")
        try:
            answer = json.loads(line)
        except ValueError:
            answer = None
        if not isinstance(answer, dict):
            raise AgentError(
                "The Stratum Sensor gave an answer that could not be read. "
                "Another program may be listening on TCP 6516 there."
            )
        if answer.get("t") == "error":
            text = str(
                answer.get("message") or "The Stratum Sensor refused the request."
            )[:400]
            kind = KINDS.get(str(answer.get("code")))
            if kind is None:  # a connector before 2.2.0
                kind = (
                    "rejected" if "does not know this agent" in text else "unreachable"
                )
            raise AgentError(text, kind)
        return answer


def save_release_key(state: Path, key):
    """Pin the key that signs releases (connector_runtime reads release.pub)."""
    try:
        if len(base64.b64decode(key, validate=True)) != 32:
            return
    except (ValueError, TypeError):
        return
    (Path(state) / "release.pub").write_text(key, encoding="ascii")


def pair(
    code_text: str,
    host: str | None = None,
    state: Path | None = None,
    beside_connector: bool = False,
) -> dict:
    """Pair this server with Stratum through its site connector. Returns the saved config.

    ``beside_connector``: a site connector runs on this computer too. The agent then
    also tries it on loopback, so a changed LAN address does not cut them apart."""
    setup = read_setup_code(code_text)
    host = (host or socket.gethostname())[:64]
    addresses = [str(a) for a in setup["a"] if isinstance(a, str)][:8]
    if beside_connector and LOOPBACK not in addresses:
        addresses.append(LOOPBACK)
    accepted = pins({"fingerprints": [setup.get("f"), *(setup.get("p") or [])]})
    last = None
    for address in addresses:
        try:
            with Link(address, accepted) as link:
                link.send(
                    {"t": "pair", "code": setup["c"], "host": host, "agent": VERSION}
                )
                answer = link.receive(PAIR_WAIT)
                if (
                    answer.get("t") != "paired"
                    or not isinstance(answer.get("id"), str)
                    or not isinstance(answer.get("secret"), str)
                ):
                    raise AgentError(
                        "The Stratum Sensor gave an unexpected answer. Update the Stratum Sensor."
                    )
                config = {
                    "addresses": addresses,
                    "fingerprint": link.seen,
                    "fingerprints": sorted({*accepted, link.seen}),
                    "id": answer["id"],
                    "secret": answer["secret"],
                    "name": answer.get("name"),
                    "site": setup.get("s"),
                }
                if state is not None:
                    try:
                        save_config(state, config)
                    except OSError:
                        raise AgentError(
                            "Paired, but Windows did not let the agent save its pairing. "
                            "Run setup as an administrator, with a new setup code.",
                            "rejected",
                        ) from None
                    with contextlib.suppress(OSError):
                        save_release_key(state, setup.get("k"))
                note("Paired with Stratum through the Stratum Sensor.", address=address)
                return config
        except AgentError as exc:
            if address != LOOPBACK or last is None:
                last = exc  # the connector's own address says more than loopback
            if exc.kind in ("rejected", "refused"):
                break  # the answer is the same at every address
    raise last or AgentError("No Stratum Sensor address in the setup code.")


def follow(config: dict, hello: dict, address: str, state: Path | None) -> bool:
    """Take over where the hub says the site's connectors are now (``connectors`` in
    the hello answer), so a connector on a new address, or a second one, needs no
    new setup code. Only a connector whose certificate was already accepted is
    listened to. Returns whether the pairing changed."""
    told = hello.get("connectors")
    if not isinstance(told, dict):
        return False
    places = []
    for value in (told.get("a") or [])[:8] if isinstance(told.get("a"), list) else []:
        ip = _address(value)
        if ip and ip not in places and not ipaddress.IPv4Address(ip).is_loopback:
            places.append(ip)
    if not places:
        return False
    # The address that works now stays first; loopback stays where it was used.
    addresses = [address, *(p for p in places if p != address)]
    if LOOPBACK in config["addresses"] and LOOPBACK not in addresses:
        addresses.append(LOOPBACK)
    accepted = sorted(
        {
            *pins(config),
            *pins(
                {
                    "fingerprints": told.get("p")
                    if isinstance(told.get("p"), list)
                    else []
                }
            ),
        }
    )[:16]
    if addresses == config["addresses"] and accepted == sorted(pins(config)):
        return False
    config["addresses"], config["fingerprints"] = addresses, accepted
    if state is not None:
        with contextlib.suppress(OSError):
            save_config(state, config)
    note(
        "The site's Stratum Sensors changed. Following them.", addresses=len(addresses)
    )
    return True


OUTER_BLOCK = 2 * 1024 * 1024


def read_at(path, start: int) -> bytes:
    with Path(path).open("rb") as source:
        source.seek(start)
        return source.read(OUTER_BLOCK)


def outer_state(state: Path | None) -> dict | None:
    """What this server says about the Windows app around the agent."""
    try:
        import outer_update

        return outer_update.agent_report(state)
    except Exception:  # noqa: BLE001 - never a reason not to report leases
        return None


def fetch_outer(link: Link, state: Path) -> None:
    """Bring the outer install the connector holds for this agent, and hand it to the
    updater, which checks both signatures itself."""
    import outer_update

    link.send({"t": "outer"})
    answer = link.receive(60)
    courier = outer_update.Courier(Path(state) / "updates", "windows")
    if not courier.apply(answer.get("offer"), answer.get("name")):
        return
    try:
        partial, offset = courier.prepare()
        if partial is not None:
            with partial.open("ab") as out:
                while offset < courier.entry["size"]:
                    link.send({"t": "outer-file", "offset": offset})
                    block = base64.b64decode(link.receive(60).get("data") or "")
                    if not block:
                        raise OSError("The update did not arrive.")
                    out.write(block)
                    offset += len(block)
        courier.finish(partial)
        courier.hand_over()
    except (OSError, ValueError) as problem:
        note(f"The Windows app update was not taken: {problem}", logging.WARNING)
        return
    try:
        outer_update.bootstrap(state)
    except (outer_update.Refused, OSError, subprocess.SubprocessError) as problem:
        note(f"The Windows app update was not installed: {problem}", logging.WARNING)


def greet(link: Link, config: dict, release: str | None, outer=None) -> dict:
    link.send(
        {
            "t": "hello",
            "id": config["id"],
            "secret": config["secret"],
            "agent": VERSION,
            "release": release,
            **({"outer": outer} if outer else {}),
        }
    )
    return link.receive()


def reach(config: dict, release: str | None) -> str:
    """The first connector address that takes this agent's hello."""
    last = None
    for address in list(config["addresses"]):
        try:
            with Link(address, pins(config)) as link:
                greet(link, config, release)
                return address
        except AgentError as exc:
            if address != LOOPBACK or last is None:
                last = exc
            if exc.kind == "rejected":
                break
    raise last or AgentError(
        "The pairing names no Stratum Sensor. Run the agent setup again."
    )


def run_once(
    config: dict, collector: Collector, release: str | None = None, install=None
) -> dict:
    """Send what changed. Returns a status dict for the tray and the log.

    ``state`` in it is "ok", "problem" (delivered, but this server could not be
    read in full) or the kind of an AgentError. Never raises for something that
    passes by itself: the next run tries again."""
    try:
        # The connector first: reading a large server takes minutes, and is of
        # no use while nobody takes the report.
        address = reach(config, release)
        reports = collector.reports()
        with Link(address, pins(config)) as link:
            around = outer_state(collector.state)
            hello = greet(link, config, release, around)
            for item in reports:
                link.send({"t": "report", **item})
                link.receive()
            collector.commit()
            follow(config, hello, address, collector.state)
            told = hello.get("connectors")
            wanted = told.get("q") if isinstance(told, dict) else None
            collector.follow_lookups(
                isinstance(wanted, list) and config["id"] in wanted
            )
            offered = hello.get("release")
            if install and offered and release and offered != release:
                # The connector runs a newer release: take it from there (signed by the hub).
                link.send({"t": "release"})
                bundle = link.receive(60).get("bundle")
                if bundle:
                    install(bundle)
            elif (
                around
                and around["updater"]
                and hello.get("outer")
                and hello["outer"] != around["version"]
                and (
                    hello.get("outer_retry") or hello["outer"] not in around["rejected"]
                )
                and not around["handed"]
            ):
                fetch_outer(link, collector.state)
        problem = reports[0].get("problem")
        return {
            "ok": True,
            "state": "problem" if problem else "ok",
            "address": address,
            "leases": sum(len(r.get("leases") or []) for r in reports),
            "names": sum(len(r.get("names") or []) for r in reports),
            "problem": problem,
            "at": int(time.time()),
        }
    except AgentError as exc:
        return {
            "ok": False,
            "state": exc.kind,
            "problem": str(exc),
            "at": int(time.time()),
        }
    except Stopped:
        return {
            "ok": False,
            "state": "stopped",
            "problem": "The agent is stopping.",
            "at": int(time.time()),
        }


def run_agent(
    state: Path, stop=None, release=None, install=None, every: int = EVERY
):  # pragma: no cover - service loop
    """The agent's service loop (role "dhcp"). ``stop`` is a threading.Event."""
    collector = Collector(state, stop=stop)
    status_file = Path(state) / "dhcp-agent-status.json"
    while stop is None or not stop.is_set():
        config = load_config(state)
        if config is None:
            status = {
                "ok": False,
                "state": "unpaired",
                "problem": "Not paired. Run the agent setup with a setup code from Stratum.",
                "at": int(time.time()),
            }
        else:
            status = run_once(
                config, collector, release() if release else None, install
            )
        with contextlib.suppress(OSError):
            status_file.write_text(json.dumps(status))
        if not status["ok"]:
            note(status["problem"], level=logging.WARNING)
        if stop is None:
            time.sleep(every)
        elif stop.wait(every):
            break


# ------------------------------------------------------------------ listener (connector side)


class Listener:
    """Agent link at the site connector. The connector calls outgoing() when it builds
    an exchange, delivered() after the hub answered, and apply() with jobs["dhcp"]."""

    def __init__(
        self,
        ssl_context: ssl.SSLContext,
        accept=lambda address: True,
        release=None,
        state: Path | None = None,
    ):
        self.context = ssl_context
        self.accept = accept
        self.release = release  # () -> (code, bundle) | None, from connector_runtime
        self.agents: dict[str, str] = {}  # id -> sha256(secret)
        self.digest: str | None = None
        self.link: dict | None = None  # where the site's connectors are, from the hub
        # The hub's agent list, kept on disk (hashes, never a secret): a connector
        # that restarts while the hub is out of reach still knows its agents.
        self.file = Path(state) / AGENTS_FILE if state else None
        self.known = self.load()
        # Stratum's signed release, from the hub, for a connector that runs the
        # code it was installed with and so has no release of its own to hand on.
        self.held: tuple | None = None
        self.open = 0
        self.flight: list = []
        self.retry = None
        self.reports: collections.deque = collections.deque()
        self.pairs: dict[str, dict] = {}
        self.waiting: dict[str, asyncio.Future] = {}
        self.sent_pairs: set[str] = set()
        self.server = None
        self.port: int | None = None
        self.counts: collections.Counter[str] = collections.Counter()
        self.seen: dict[str, dict] = {}
        # The outer install (Windows app) for one agent at a time, chosen by the hub:
        # {"agent", "name", "offer"}, and what downloads it (outer_update.Courier).
        self.outer: dict = {}
        self.courier = None
        # Threat lists for the site's firewalls (feed_serve.Server), on the same port.
        self.web: Any = None

    def outer_for(self, agent):
        """The courier when its download is complete and meant for this agent."""
        ready = self.courier is not None and self.courier.ready
        return self.courier if ready and self.outer.get("agent") == agent else None

    async def start(self, host: str = "0.0.0.0", port: int = PORT):
        self.server = await asyncio.start_server(
            self.handle,
            host,
            port,
            ssl=self.context,
            ssl_handshake_timeout=10,
            limit=MAX_LINE + 2,
        )
        self.port = self.server.sockets[0].getsockname()[1]
        note("Listening for DHCP/DNS agents.", port=self.port)
        return self

    def close(self):
        if self.retry:
            self.retry.cancel()
        if self.server:
            self.server.close()

    def offer(self):
        """(release code, signed bundle) for agents, or None."""
        return (self.release() if self.release else None) or self.held

    def load(self) -> bool:
        try:
            saved = json.loads(self.file.read_text(encoding="utf-8"))
            agents = {
                str(k): str(v) for k, v in saved["agents"].items() if _PIN.match(str(v))
            }
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            return False
        self.agents = agents
        self.digest = (
            saved.get("digest") if isinstance(saved.get("digest"), str) else None
        )
        self.link = saved.get("link") if isinstance(saved.get("link"), dict) else None
        return True

    def save(self):
        if self.file is None:
            return
        try:
            self.file.parent.mkdir(parents=True, exist_ok=True)
            temporary = self.file.with_suffix(".tmp")
            temporary.write_text(
                json.dumps(
                    {"digest": self.digest, "agents": self.agents, "link": self.link}
                ),
                encoding="utf-8",
            )
            os.replace(temporary, self.file)
        except OSError:
            pass  # the hub sends the list again after the next start

    async def handle(self, reader, writer):
        self.open += 1
        try:
            await self.serve(reader, writer)
        finally:
            self.open -= 1

    async def serve(self, reader, writer):
        peer = (writer.get_extra_info("peername") or ("", 0))[0]
        # An agent on the connector's own computer reaches it from the address it
        # connects to (loopback or the LAN address), which need not be one of the
        # site's management networks.
        own = (writer.get_extra_info("sockname") or ("", 0))[0]
        agent = None

        async def say(message):
            writer.write(json.dumps(message, separators=(",", ":")).encode() + b"\n")
            await asyncio.wait_for(writer.drain(), 30)

        async def refuse(count, code, message):
            # One sentence, then the end: an agent that is only cut off cannot
            # tell its administrator what to change.
            self.counts[count] += 1
            with contextlib.suppress(Exception):
                await say({"t": "error", "code": code, "message": message})
            writer.close()

        first: bytes | None = None

        async def web_request(allowed):
            """True when this was a firewall that asked for a list. The first line of
            anything else is kept in ``first``."""
            nonlocal first
            line = await asyncio.wait_for(reader.readline(), 120 if allowed else 5)
            first = line
            if self.web is None or not line.startswith((b"GET ", b"HEAD ")):
                return False
            await self.web.answer(line, reader, writer, peer, allowed)
            return True

        if peer != own and not self.accept(peer):
            if self.web is not None and self.open <= CONNECTIONS:
                with contextlib.suppress(Exception):
                    if await web_request(False):
                        return
            return await refuse(
                "refused",
                "outside",
                f"This server's address ({peer}) is not in the site's management "
                "networks. Add its network to the site in Stratum (Sites › the site › "
                "Networks), wait a minute and try again.",
            )
        if self.open > CONNECTIONS:
            return await refuse(
                "busy", "busy", "The Stratum Sensor is busy. The agent tries again."
            )
        try:
            if await web_request(True):
                return
            while True:
                if first is not None:
                    line, first = first, None
                else:
                    line = await asyncio.wait_for(reader.readline(), 120)
                if not line:
                    return
                message = json.loads(line)
                kind = message.get("t") if isinstance(message, dict) else None
                if kind == "pair":
                    await say(await self.pair(message, peer))
                    return
                if kind == "hello":
                    agent = self.check(message)
                    if agent is None and not self.known:
                        # Just started, and the hub has not sent the agent list
                        # yet: nobody can be told apart from a removed agent.
                        await say(
                            {
                                "t": "error",
                                "code": "starting",
                                "message": "The Stratum Sensor has not reached Stratum since it started, so it cannot check this agent yet. The agent tries again by itself.",
                            }
                        )
                        return
                    if agent is None:
                        self.counts["unknown"] += 1
                        await say(
                            {
                                "t": "error",
                                "code": "unknown",
                                "message": "Stratum does not know this agent any more. Create a new setup code under Sites › Stratum Sensors and run the agent setup again.",
                            }
                        )
                        return
                    self.seen[agent] = {
                        "address": peer,
                        "agent": str(message.get("agent"))[:32],
                        # What it runs: a release, or the installer's own code.
                        "release": str(message.get("release") or "")[:64],
                        "at": int(time.time()),
                    }
                    said = message.get("outer")
                    if isinstance(said, dict) and len(json.dumps(said)) < 2000:
                        self.seen[agent]["outer"] = said
                    offer = self.offer()
                    outer = self.outer_for(agent)
                    await say(
                        {
                            "t": "ok",
                            "release": offer[0] if offer else None,
                            "connectors": self.link,
                            "outer": outer.offer["manifest"].get("version")
                            if outer
                            else None,
                            "outer_retry": bool(outer and outer.offer.get("retry")),
                        }
                    )
                elif kind == "outer" and agent:
                    outer = self.outer_for(agent)
                    await say(
                        {
                            "t": "outer",
                            "offer": outer.offer if outer else None,
                            "name": outer.name if outer else None,
                        }
                    )
                elif kind == "outer-file" and agent:
                    outer = self.outer_for(agent)
                    start = message.get("offset")
                    if outer is None or type(start) is not int or start < 0:
                        await say({"t": "error", "message": "No such update."})
                        return
                    block = await asyncio.to_thread(
                        read_at, outer.folder / outer.entry["sha256"], start
                    )
                    await say(
                        {"t": "outer-file", "data": base64.b64encode(block).decode()}
                    )
                elif kind == "report" and agent:
                    if len(self.reports) >= QUEUE:
                        self.reports.popleft()
                        self.counts["dropped"] += 1
                    message.pop("t", None)
                    self.reports.append({"id": agent, "address": peer, **message})
                    self.counts["reports"] += 1
                    await say({"t": "ack"})
                elif kind == "release" and agent:
                    offer = self.offer()
                    await say({"t": "release", "bundle": offer[1] if offer else None})
                else:
                    await say({"t": "error", "message": "Say hello first."})
                    return
        except (
            TimeoutError,
            ConnectionError,
            ssl.SSLError,
            ValueError,
            asyncio.IncompleteReadError,
            asyncio.LimitOverrunError,
            OSError,
            AttributeError,
            TypeError,
        ):
            self.counts["broken"] += 1
        finally:
            writer.close()

    def check(self, message) -> str | None:
        agent, secret = str(message.get("id") or ""), str(message.get("secret") or "")
        expected = self.agents.get(agent)
        if not expected or not secret:
            return None
        actual = hashlib.sha256(secret.encode()).hexdigest()
        return agent if hmac.compare_digest(actual, expected) else None

    async def pair(self, message, peer) -> dict:
        code = str(message.get("code") or "")[:64]
        if not code:
            return {"t": "error", "message": "The setup code has no pairing code."}
        if len(self.pairs) >= PAIRINGS:
            return {
                "t": "error",
                "code": "busy",
                "message": "The Stratum Sensor is busy with other pairings. Try again in a minute.",
            }
        nonce = secrets.token_hex(8)
        future = asyncio.get_running_loop().create_future()
        self.waiting[nonce] = future
        self.pairs[nonce] = {
            "nonce": nonce,
            "code": code,
            "host": str(message.get("host") or "")[:64],
            "address": peer,
            "agent": str(message.get("agent") or "")[:32],
        }
        try:
            return await asyncio.wait_for(future, PAIR_WAIT - 5)
        except TimeoutError:
            return {
                "t": "error",
                "message": "Stratum did not answer through the Stratum Sensor. Check that the Stratum Sensor is connected to Stratum, then try again.",
            }
        finally:
            self.waiting.pop(nonce, None)
            self.pairs.pop(nonce, None)
            self.sent_pairs.discard(nonce)

    # ---------------------------------------------------------- hub exchange

    def outgoing(self, budget: int = 1_500_000) -> dict:
        """message["dhcp"] for the next exchange: queued reports, pairings, agent list digest."""
        out: dict = {"digest": self.digest}
        batch, size = [], 0
        for item in self.reports:
            cost = len(json.dumps(item))
            # The hub takes so many from one exchange; the rest goes in the next.
            if batch and (size + cost > budget or len(batch) >= REPORTS_PER_EXCHANGE):
                break
            batch.append(item)
            size += cost
        if batch:
            out["reports"] = batch
        self.flight = batch
        # A pairing goes again when its exchange was lost (see delivered()).
        fresh = [p for n, p in self.pairs.items() if n not in self.sent_pairs][:10]
        if fresh:
            out["pair"] = fresh
        out["agents_seen"] = self.seen
        if self.agents:
            # None asks the hub for its release, to hand on to the agents.
            offer = self.offer()
            out["release"] = offer[0] if offer else None
        return out

    def delivered(self, sent: dict):
        """The hub has what outgoing() returned. Only those reports leave the queue:
        while the exchange ran, a full queue may have dropped its oldest ones."""
        for item in sent.get("reports") or []:
            if self.reports and self.reports[0] is item:
                self.reports.popleft()
            else:
                with contextlib.suppress(ValueError):
                    self.reports.remove(item)
        self.flight = []
        self.sent_pairs.update(p["nonce"] for p in sent.get("pair") or [])

    def apply(self, reply):
        """jobs["dhcp"] from the hub: the agent list, and answers to pairings."""
        if not isinstance(reply, dict):
            return
        agents = reply.get("agents")
        if isinstance(agents, dict) and isinstance(agents.get("list"), list):
            self.agents = {
                str(a["id"]): str(a["hash"])
                for a in agents["list"]
                if isinstance(a, dict) and a.get("id") and a.get("hash")
            }
            self.digest = agents.get("digest")
            link = agents.get("link")
            self.link = link if isinstance(link, dict) else None
            self.known = True
            self.save()
        bundle = reply.get("release")
        if isinstance(bundle, dict) and isinstance(bundle.get("manifest"), dict):
            # Only handed on: each agent checks the hub's signature itself.
            self.held = (str(bundle["manifest"].get("version")), bundle)
        outer = reply.get("outer")
        if isinstance(outer, dict) and outer.get("agent"):
            self.outer = {
                "agent": str(outer["agent"]),
                "name": str(outer.get("name") or "agent.msi"),
                "offer": outer.get("offer"),
                "fresh": True,  # connector.py starts the download
            }
        for answer in reply.get("paired") or []:
            if not isinstance(answer, dict):
                continue
            future = self.waiting.get(str(answer.get("nonce")))
            if future and not future.done():
                if answer.get("error") or not (
                    isinstance(answer.get("id"), str)
                    and isinstance(answer.get("secret"), str)
                ):
                    future.set_result(
                        {
                            "t": "error",
                            "code": "code",
                            "message": str(
                                answer.get("error")
                                or "Stratum gave an unexpected answer. Update Stratum."
                            )[:300],
                        }
                    )
                else:
                    self.agents[answer["id"]] = hashlib.sha256(
                        answer["secret"].encode()
                    ).hexdigest()
                    future.set_result(
                        {
                            "t": "paired",
                            "id": answer["id"],
                            "secret": answer["secret"],
                            "name": answer.get("name"),
                        }
                    )

    def status(self) -> dict:
        return {
            "port": self.port,
            "listening": self.server is not None,
            "agents": len(self.agents),
            "queued": len(self.reports),
            "counts": dict(self.counts),
        }
