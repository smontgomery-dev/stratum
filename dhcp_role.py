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
          <- {"t": "ok", "release": "<connector release code or null>"} | {"t": "error", ...}
    agent -> {"t": "report", "scopes": [...], "details": [...], "leases": [...], "names": [...],
              "problem": ...}
          <- {"t": "ack"}
    agent -> {"t": "release"}
          <- {"t": "release", "bundle": {...}} | {"t": "error", ...}

The connector checks agent secrets against SHA-256 hashes the hub sends
(``agents``), never stores a secret, and forwards reports in its next exchange.
Errors are plain sentences an operator can act on.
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

VERSION = "2.1.0"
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
) -> str:
    """What an administrator pastes into the agent's setup: where the site's
    connector is, its certificate fingerprint, the one-time pairing code and the
    public key that signs releases, so the agent never has to trust the first
    update a connector hands it."""
    data = {"v": 1, "c": code, "a": addresses[:4], "f": fingerprint, "s": site}
    if release_key:
        data["k"] = release_key
    raw = json.dumps(data, separators=(",", ":")).encode()
    return "stratum-dhcp:" + base64.urlsafe_b64encode(raw).decode().rstrip("=")


def read_setup_code(text: str) -> dict:
    text = (text or "").strip()
    if not text.startswith("stratum-dhcp:"):
        raise ValueError(
            "This is not a DHCP/DNS agent setup code. Copy it from Stratum: "
            "Sites › Connectors › Add DHCP/DNS agent."
        )
    body = text.split(":", 1)[1]
    try:
        data = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    except ValueError:
        raise ValueError("The setup code is incomplete. Copy all of it.") from None
    if data.get("v") != 1 or not isinstance(data.get("c"), str) or not data.get("a"):
        raise ValueError(
            "The setup code has no site connector address. Make sure the site's "
            "connector is online, then create a new code."
        )
    return data


# ------------------------------------------------------------------ collect (agent)

LEASES_PS = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$out = @{ scopes = @(); details = @(); leases = @(); problem = $null; audit = $null; dhcp = $false }
if (Get-Module -ListAvailable -Name DhcpServer) {
  Import-Module DhcpServer
  $out.dhcp = $true
  try { $out.audit = (Get-DhcpServerAuditLog).Path } catch { }
  $list = New-Object System.Collections.ArrayList
  try { $scopes = @(Get-DhcpServerv4Scope) } catch { $scopes = @(); $out.problem = "Could not read DHCP scopes: $($_.Exception.Message)" }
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
$out = @{ names = @(); dns = $false; problem = $null }
if (Get-Module -ListAvailable -Name DnsServer) {
  Import-Module DnsServer
  $out.dns = $true
  $list = New-Object System.Collections.ArrayList
  $zones = @(Get-DnsServerZone | Where-Object { -not $_.IsReverseLookupZone -and -not $_.IsAutoCreated -and
    $_.ZoneType -eq 'Primary' -and $_.ZoneName -notmatch '^(_msdcs\.|TrustAnchors$)' })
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


def powershell(script: str, timeout: int = 300) -> dict:
    """Run a fixed, read-only script in Windows PowerShell and parse its JSON."""
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    exe = os.path.join(
        os.environ.get("SystemRoot", r"C:\Windows"),
        r"System32\WindowsPowerShell\v1.0\powershell.exe",
    )
    try:
        done = subprocess.run(
            [
                exe,
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                "-",
            ],
            # Reading from standard input, PowerShell runs a block only after an
            # empty line follows it. Without one it answers nothing at all.
            input=(script.rstrip() + "\n\n\n").encode("utf-8"),
            capture_output=True,
            timeout=timeout,
            creationflags=flags,
            check=False,
        )
    except FileNotFoundError:
        raise RuntimeError(
            "Windows PowerShell is not available on this computer."
        ) from None
    except subprocess.TimeoutExpired:
        raise RuntimeError(
            f"Reading DHCP or DNS took longer than {timeout} seconds."
        ) from None
    text = done.stdout.decode("utf-8", "replace").strip()
    if done.returncode != 0 or not text:
        reason = done.stderr.decode("utf-8", "replace").strip().splitlines()[-1:] or [
            "no output"
        ]
        raise RuntimeError("PowerShell could not read DHCP or DNS: " + reason[0][:200])
    return json.loads(text.splitlines()[-1])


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


def audit_classes(folder: str | None, now: float | None = None) -> dict[str, dict]:
    """Vendor and user class (options 60 and 77) by MAC from today's and yesterday's
    DHCP audit log (event 10 new lease, 11 renewal). Columns since Server 2012:
    ID,Date,Time,Description,IP,Host,MAC,User,TransactionID,QResult,Probationtime,
    CorrelationID,Dhcid,VendorClass(Hex),VendorClass(ASCII),UserClass(Hex),UserClass(ASCII),..."""
    if not folder:
        folder = os.path.join(
            os.environ.get("SystemRoot", r"C:\Windows"), "System32", "dhcp"
        )
    moment = now or time.time()
    days = [
        time.strftime("%a", time.localtime(moment - 86400)),
        time.strftime("%a", time.localtime(moment)),
    ]
    found: dict[str, dict] = {}
    for day in days:
        path = Path(folder) / f"DhcpSrvLog-{day}.log"
        try:
            # The DHCP service keeps the file open; Python opens with shared read/write.
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for line in lines:
            f = line.split(",")
            if len(f) < 17 or f[0] not in ("10", "11"):
                continue
            mac = flat_mac(f[6])
            vendor, user = f[14].strip()[:120], f[16].strip()[:120]
            if mac and (vendor or user):
                found[mac] = {
                    "vendor_class": vendor or None,
                    "user_class": user or None,
                }
    return found


class Collector:
    """Reads this server and decides what to send. Leases that changed go every run,
    all leases every hour, DNS names every hour. Progress survives a restart."""

    def __init__(
        self, state: Path, run=powershell, clock=time.time, classes=audit_classes
    ):
        self.state = Path(state)
        self.file = self.state / "dhcp-agent-state.json"
        self.run = run
        self.clock = clock
        self.classes = classes
        self.saved = self._load()
        self.staged: dict | None = None

    def _load(self) -> dict:
        try:
            data = json.loads(self.file.read_text())
            if isinstance(data, dict):
                return data
        except (OSError, ValueError):
            pass
        return {"full": 0, "names": 0, "hashes": {}}

    def reports(self) -> list[dict]:
        """The reports to send now, in order. Call commit() once all were accepted."""
        t = self.clock()
        problems = []
        full = t - float(self.saved.get("full") or 0) >= FULL_EVERY
        try:
            got = self.run(f"$deep = ${str(full).lower()}\n" + LEASES_PS)
        except (RuntimeError, ValueError) as exc:
            got = {"scopes": [], "leases": [], "dhcp": False}
            problems.append(str(exc))
        if got.get("problem"):
            problems.append(str(got["problem"]))
        classes = self.classes(got.get("audit"), t) if got.get("dhcp") else {}
        old = self.saved.get("hashes") or {}
        hashes, leases = {}, []
        others: dict[str, list[str]] = {}
        for lease in got.get("leases") or []:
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
        if names_due:
            try:
                dns = self.run(NAMES_PS)
                names = [
                    {"name": str(n["name"])[:255], "ip": str(n["ip"])[:45]}
                    for n in dns.get("names") or []
                    if n.get("name") and n.get("ip")
                ]
                if dns.get("problem"):
                    problems.append(str(dns["problem"]))
                if not got.get("dhcp") and not dns.get("dns"):
                    problems.append(
                        "Neither the DHCP Server nor the DNS Server role is installed on this computer."
                    )
            except (RuntimeError, ValueError) as exc:
                problems.append(str(exc))
        head: dict = {
            "agent": VERSION,
            "scopes": [str(s)[:45] for s in got.get("scopes") or []][:4096],
            "problem": "; ".join(problems)[:300] or None,
            "leases": [],
            "names": [],
        }
        if got.get("dhcp") and not got.get("problem"):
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
        self.staged = {
            "full": t if full else self.saved.get("full", 0),
            "names": t if names_due and names else self.saved.get("names", 0),
            "hashes": hashes,
            "details": digest,
            "deep": deep,
        }
        return out

    def commit(self):
        if self.staged is None:
            return
        self.saved = self.staged
        self.staged = None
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
        return data
    except (OSError, ValueError, KeyError):
        return None


# ------------------------------------------------------------------ agent link (agent side)


class AgentError(Exception):
    """A failure with a sentence an operator can act on."""


def fingerprint(der: bytes) -> str:
    return hashlib.sha256(der).hexdigest()


class Link:
    """One TLS connection from the agent to the site connector."""

    def __init__(
        self,
        address: str,
        pin: str | None,
        port: int | None = None,
        timeout: float = 15,
    ):
        self.address, self.pin, self.port, self.timeout = (
            address,
            (pin or "").lower() or None,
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
        except OSError as exc:
            raise AgentError(
                f"Could not reach the site connector at {self.address}:{self.port} ({exc.strerror or exc}). "
                "Check that the connector is running and that TCP 6516 is open between this server and it."
            ) from None
        try:
            self.sock = context.wrap_socket(raw)
        except (ssl.SSLError, OSError) as exc:
            raw.close()
            raise AgentError(
                f"The TLS handshake with the site connector failed ({exc})."
            ) from None
        self.seen = fingerprint(self.sock.getpeercert(binary_form=True) or b"")
        if self.pin and not hmac.compare_digest(self.seen, self.pin):
            self.close()
            raise AgentError(
                "The site connector's certificate is not the one Stratum expects "
                f"(got {self.seen[:16]}…). If the connector was reinstalled, create a new "
                "setup code in Stratum and run the agent setup again."
            )
        self.file = self.sock.makefile("rwb")
        return self

    def __exit__(self, *_):
        self.close()

    def close(self):
        with contextlib.suppress(OSError):
            if self.file:
                self.file.close()
            if self.sock:
                self.sock.close()

    def send(self, message: dict):
        self.file.write(json.dumps(message, separators=(",", ":")).encode() + b"\n")
        self.file.flush()

    def receive(self, timeout: float | None = None) -> dict:
        self.sock.settimeout(timeout or self.timeout)
        try:
            line = self.file.readline(MAX_LINE + 1)
        except (TimeoutError, OSError):
            raise AgentError("The site connector did not answer in time.") from None
        if not line or len(line) > MAX_LINE:
            raise AgentError("The site connector closed the connection.")
        answer = json.loads(line)
        if answer.get("t") == "error":
            raise AgentError(
                str(answer.get("message") or "The site connector refused the request.")
            )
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
    addresses = list(setup["a"])
    if beside_connector and LOOPBACK not in addresses:
        addresses.append(LOOPBACK)
    last = None
    for address in addresses:
        try:
            with Link(address, setup.get("f")) as link:
                link.send(
                    {"t": "pair", "code": setup["c"], "host": host, "agent": VERSION}
                )
                answer = link.receive(PAIR_WAIT)
                if answer.get("t") != "paired":
                    raise AgentError(
                        "The site connector gave an unexpected answer. Update the connector."
                    )
                config = {
                    "addresses": addresses,
                    "fingerprint": link.seen,
                    "id": answer["id"],
                    "secret": answer["secret"],
                    "name": answer.get("name"),
                    "site": setup.get("s"),
                }
                if state is not None:
                    save_config(state, config)
                    save_release_key(state, setup.get("k"))
                note("Paired with Stratum through the site connector.", address=address)
                return config
        except AgentError as exc:
            if address != LOOPBACK or last is None:
                last = exc  # the connector's own address says more than loopback
    raise last or AgentError("No site connector address in the setup code.")


def run_once(
    config: dict, collector: Collector, release: str | None = None, install=None
) -> dict:
    """Send what changed. Returns a status dict for the tray and the log."""
    reports = collector.reports()
    last = None
    for address in config["addresses"]:
        try:
            with Link(address, config["fingerprint"]) as link:
                link.send(
                    {
                        "t": "hello",
                        "id": config["id"],
                        "secret": config["secret"],
                        "agent": VERSION,
                        "release": release,
                    }
                )
                hello = link.receive()
                for item in reports:
                    link.send({"t": "report", **item})
                    link.receive()
                collector.commit()
                offered = hello.get("release")
                if install and offered and release and offered != release:
                    # The connector runs a newer release: take it from there (signed by the hub).
                    link.send({"t": "release"})
                    bundle = link.receive(60).get("bundle")
                    if bundle:
                        install(bundle)
                return {
                    "ok": True,
                    "address": address,
                    "leases": sum(len(r.get("leases") or []) for r in reports),
                    "names": sum(len(r.get("names") or []) for r in reports),
                    "problem": reports[0].get("problem"),
                    "at": int(time.time()),
                }
        except AgentError as exc:
            if address != LOOPBACK or last is None:
                last = exc
    return {"ok": False, "problem": str(last), "at": int(time.time())}


def run_agent(
    state: Path, stop=None, release=None, install=None, every: int = EVERY
):  # pragma: no cover - service loop
    """The agent's service loop (role "dhcp"). ``stop`` is a threading.Event."""
    collector = Collector(state)
    status_file = Path(state) / "dhcp-agent-status.json"
    while stop is None or not stop.is_set():
        config = load_config(state)
        if config is None:
            status = {
                "ok": False,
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
        self, ssl_context: ssl.SSLContext, accept=lambda address: True, release=None
    ):
        self.context = ssl_context
        self.accept = accept
        self.release = release  # () -> (code, bundle) | None, from connector_runtime
        self.agents: dict[str, str] = {}  # id -> sha256(secret)
        self.digest: str | None = None
        self.reports: collections.deque = collections.deque()
        self.pairs: dict[str, dict] = {}
        self.waiting: dict[str, asyncio.Future] = {}
        self.sent_pairs: set[str] = set()
        self.server = None
        self.port: int | None = None
        self.counts: collections.Counter[str] = collections.Counter()
        self.seen: dict[str, dict] = {}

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
        if self.server:
            self.server.close()

    async def handle(self, reader, writer):
        peer = (writer.get_extra_info("peername") or ("", 0))[0]
        # An agent on the connector's own computer reaches it from the address it
        # connects to (loopback or the LAN address), which need not be one of the
        # site's management networks.
        own = (writer.get_extra_info("sockname") or ("", 0))[0]
        if peer != own and not self.accept(peer):
            self.counts["refused"] += 1
            writer.close()
            return
        agent = None

        async def say(message):
            writer.write(json.dumps(message, separators=(",", ":")).encode() + b"\n")
            await writer.drain()

        try:
            while True:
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
                    if agent is None:
                        await say(
                            {
                                "t": "error",
                                "message": "Stratum does not know this agent any more. Create a new setup code under Sites › Connectors and run the agent setup again.",
                            }
                        )
                        return
                    self.seen[agent] = {
                        "address": peer,
                        "agent": str(message.get("agent"))[:32],
                        "at": int(time.time()),
                    }
                    offer = self.release() if self.release else None
                    await say({"t": "ok", "release": offer[0] if offer else None})
                elif kind == "report" and agent:
                    if len(self.reports) >= QUEUE:
                        self.reports.popleft()
                        self.counts["dropped"] += 1
                    message.pop("t", None)
                    self.reports.append({"id": agent, "address": peer, **message})
                    self.counts["reports"] += 1
                    await say({"t": "ack"})
                elif kind == "release" and agent:
                    offer = self.release() if self.release else None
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
                "message": "Stratum did not answer through the site connector. Check that the connector is connected to Stratum, then try again.",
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
            if batch and size + cost > budget:
                break
            batch.append(item)
            size += cost
        if batch:
            out["reports"] = batch
        fresh = [p for n, p in self.pairs.items() if n not in self.sent_pairs]
        if fresh:
            out["pair"] = fresh
            self.sent_pairs.update(p["nonce"] for p in fresh)
        out["agents_seen"] = self.seen
        return out

    def delivered(self, sent: dict):
        for _ in range(len(sent.get("reports") or [])):
            if self.reports:
                self.reports.popleft()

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
        for answer in reply.get("paired") or []:
            future = self.waiting.get(str(answer.get("nonce")))
            if future and not future.done():
                if answer.get("error"):
                    future.set_result(
                        {"t": "error", "message": str(answer["error"])[:300]}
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
            "agents": len(self.agents),
            "queued": len(self.reports),
            "counts": dict(self.counts),
        }
