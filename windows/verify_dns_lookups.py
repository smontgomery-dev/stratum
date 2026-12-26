"""Read DNS lookups from a real Windows DNS server (dns_watch.py), on a disposable host.

Needs Windows Server with the DNS Server role and an administrator:
    Install-WindowsFeature DNS -IncludeManagementTools
    python windows/verify_dns_lookups.py

It adds two zones, asks the server a few hundred questions over loopback and the
computer's own address, and checks what dns_watch and dhcp_role.Collector make of them."""

import contextlib
import ipaddress
import os
import secrets
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import dhcp_role
import dns_watch

ZONE, OTHER = "stratum-test.example", "listed-test.example"


def powershell(script):
    done = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
        capture_output=True,
        text=True,
        check=False,
    )
    if done.returncode:
        raise SystemExit(done.stderr)
    return done.stdout.strip()


def own_address():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.connect(("192.0.2.1", 9))
        return s.getsockname()[0]


def ask(server, name, kind=1, tcp=False):
    """One question; returns the answer's code, or None without an answer."""
    question = struct.pack(">6H", secrets.randbelow(65536), 0x0100, 1, 0, 0, 0)
    question += b"".join(bytes([len(p)]) + p.encode() for p in name.split("."))
    question += b"\0" + struct.pack(">2H", kind, 1)
    with contextlib.suppress(OSError):
        if tcp:
            with socket.create_connection((server, 53), timeout=5) as s:
                s.sendall(struct.pack(">H", len(question)) + question)
                return s.recv(4096)[5] & 15
        family = socket.AF_INET6 if ":" in server else socket.AF_INET
        with socket.socket(family, socket.SOCK_DGRAM) as s:
            s.settimeout(5)
            s.sendto(question, (server, 53))
            return s.recv(4096)[3] & 15
    return None


def sessions():
    done = subprocess.run(
        ["logman", "query", "-ets"], capture_output=True, text=True, check=False
    )
    return dns_watch.SESSION in done.stdout


def main():
    if sys.platform != "win32" or os.environ.get("STRATUM_RUNNER") != "github-hosted":
        raise SystemExit("Run this only on a disposable Windows host.")
    print(powershell("(Get-CimInstance Win32_OperatingSystem).Caption"))
    print(powershell("""
        Get-Service DNS | Out-String
        Get-ChildItem $env:windir\\System32\\dns -Recurse | Out-String
        Get-Item HKLM:\\SYSTEM\\CurrentControlSet\\Services\\DNS\\Parameters | Out-String
        dnscmd /zoneadd a1.example /primary /file a1.example.dns
        dnscmd /zoneadd b1.test /primary /file b1.dns
        dnscmd /zoneadd c1-c.test /primary
        try { Add-DnsServerPrimaryZone -Name d1.test -ZoneFile d1.test.dns -ErrorAction Stop; 'd ok' } catch { $_ | Out-String }
        $e = 'e1.test' + '.dns'
        try { Add-DnsServerPrimaryZone -Name e1.test -ZoneFile $e -ErrorAction Stop; 'e ok' } catch { $_ | Out-String }
        foreach ($z in 'f1.test') { try { Add-DnsServerPrimaryZone -Name $z -ZoneFile ([string]$e.Replace('e1','f1')) -ErrorAction Stop; 'f ok' } catch { $_ | Out-String } }
        Get-DnsServerZone | Out-String
        Get-WinEvent 'DNS Server' -MaxEvents 8 | Format-List Id,Message | Out-String
        exit 0"""), flush=True)
    powershell(
        f"""$ErrorActionPreference='Stop'
        Restart-Service DNS; Start-Sleep 3
        foreach ($z in '{ZONE}','{OTHER}') {{ Add-DnsServerPrimaryZone -Name $z -ZoneFile ($z + '.dns') }}
        Add-DnsServerResourceRecordA -ZoneName {ZONE} -Name www -IPv4Address 198.51.100.7
        Add-DnsServerResourceRecordAAAA -ZoneName {ZONE} -Name www -IPv6Address 2001:4860:4860::8888
        Add-DnsServerResourceRecordA -ZoneName {OTHER} -Name cdn -IPv4Address 8.8.4.4"""
    )
    before = powershell("Get-DnsServerDiagnostics | ConvertTo-Json -Compress")
    address = own_address()

    raw, seen = [], dns_watch.event

    def note(number, data):
        found = seen(number, data)
        raw.append((number, data, found))
        return found

    dns_watch.event = note
    stop = threading.Event()
    state = Path(tempfile.mkdtemp())
    collector = dhcp_role.Collector(state, stop=stop)
    head = collector.reports()[0]
    print("first report:", head)
    assert head["roles"]["dns"] is True, "the DNS role was not seen"
    collector.commit()
    collector.follow_lookups(True)
    assert collector.watch == {"state": "on"}, collector.watch
    assert sessions(), "the tracing session is not there"
    time.sleep(2)

    assert ask(address, f"www.{ZONE}") == 0
    assert ask(address, f"www.{ZONE}", 28) == 0
    assert ask(address, f"WWW.{ZONE}", tcp=True) == 0
    assert ask(address, f"missing.{ZONE}") == 3
    assert ask("127.0.0.1", f"cdn.{OTHER}") == 0
    outside = ask(address, "www.microsoft.com")
    again = ask(address, "www.microsoft.com")  # now from the server's cache
    gone = ask(address, "does-not-exist-stratum.com")
    print("outside answers:", outside, again, gone)
    many = 3000
    start = time.monotonic()
    for i in range(many):
        ask(address, f"n{i % 300}.{ZONE}")
    print(f"{many} questions in {time.monotonic() - start:.1f} s")
    time.sleep(4)

    for number, data, found in raw[:8]:
        print(
            number,
            len(data),
            found and {k: v for k, v in found.items() if k != "packet"},
        )
    unread = [(n, d.hex()) for n, d, f in raw if f is None]
    assert not unread, unread[:3]
    head, *rest = collector.reports()
    print("watch:", head["watch"])
    assert head["watch"] == {"state": "on", "lost": 0}
    rows = {(r[1], r[2]): r for part in rest for r in part.get("lookups", [])}
    answers = {k: v for part in rest for k, v in part.get("answers", {}).items()}
    for key in list(rows)[:12]:
        print(rows[key])
    www = rows[(address, f"www.{ZONE}")]
    assert www[3:7] == [3, 0, "A,AAAA", 1], www
    assert rows[(address, f"missing.{ZONE}")][3:7] == [1, 1, "A", 1]
    assert rows[("self", f"cdn.{OTHER}")][3] == 1
    assert abs(www[8] - time.time()) < 300, "the clock of the events is off"
    counted = sum(rows[(address, f"n{i}.{ZONE}")][3] for i in range(300))
    assert counted == many, f"{counted} of {many} lookups were counted"
    if outside == 0:
        found = rows[(address, "www.microsoft.com")]
        assert found[3] >= 2 and found[6] == 0, found
        assert answers["www.microsoft.com"], answers
        assert all(
            ipaddress.ip_address(a).is_global for a in answers["www.microsoft.com"]
        )
    if gone == 3:
        found = rows[(address, "does-not-exist-stratum.com")]
        assert found[4] >= 1 and found[6] == 0, found
    collector.commit()

    # Somebody ends the session: said once, and started again.
    subprocess.run(["logman", "stop", dns_watch.SESSION, "-ets"], check=True)
    time.sleep(2)
    assert collector.reports()[0]["watch"]["state"] == "failed"
    collector.follow_lookups(True)
    assert collector.watch == {"state": "on"}
    # An update loads the module again while the old session is still there.
    second = dns_watch.Session(dns_watch.Tally(), stop)
    assert second.start() is None
    time.sleep(1)
    ask(address, f"www.{ZONE}")
    time.sleep(3)
    assert second.tally.take()[0], "the second session read nothing"
    stop.set()
    time.sleep(3)
    assert not sessions(), "the tracing session was left behind"
    assert before == powershell("Get-DnsServerDiagnostics | ConvertTo-Json -Compress")
    print("DNS lookups were read from a real DNS server.")


if __name__ == "__main__":
    main()
