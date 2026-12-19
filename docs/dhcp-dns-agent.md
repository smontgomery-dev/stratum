# DHCP and DNS servers, client drill-down

**Network → Clients** lists what switches and controllers see: a MAC on a port or a
station on an access point, often without an IP address or a name. Stratum also reads
the site's Windows DHCP and DNS servers, so Clients shows every client's IP address,
host name and likely device type, and each client opens a drill-down with everything
Stratum knows about it.

The agent only reads. It never changes DHCP or DNS.

## What it adds

- **IP addresses and names.** Leases fill in a missing IP address and name (DHCP host
  name, then the DNS A record). What a switch or controller reports is kept, and DHCP
  only fills gaps.
- **Device type.** The vendor class each client sent (DHCP option 60, from the DHCP
  audit log), the parameter request list (option 55, from relayed packets, see below),
  the host name and the MAC address are matched against built-in rules (`client_identity.py`).
  The result is a likely operating system or device type with a confidence and the
  evidence, for example *Windows 10 or 11 · Computer · 85% sure*. It is a best guess:
  a device can copy another's DHCP behavior. A locally administered MAC is marked as a
  private (randomized) address.
- **DHCP only.** Active leases that no managed switch or access point reports (behind an
  unmanaged switch, a phone or a VPN) are listed with a DHCP icon and their own filter.
  They are listed only when every switch and controller report could be read, so a
  missing report never turns a client into "DHCP only".

## Client drill-down

Click a client (its name, MAC or anywhere on its row). The panel shows:

| Section | From |
|---|---|
| Connection | The switch port (VLAN, description, how the MAC was placed) or the access point (SSID, band, signal), with **Open switch port** or **Signal and roaming history** |
| Identity | IP, MAC, DHCP host name, DNS names, vendor and user class, DHCP options requested, lease state and expiry, scope, reporting server, first and last seen |
| Why Stratum thinks this is … | The fingerprint evidence |
| Security | Findings from Security › Suspicious clients that name this client |
| Traffic, last 24 hours | Firewall logs (Monitor › Firewall): connections, data, blocked, top destinations |
| DNS lookups, last 24 hours | Firewall DNS logs |
| Leases seen by the firewall | Firewall DHCP logs |

The browser asks with `POST /clients/detail {site, mac | ip}` so addresses stay out of
URLs and access logs. Viewers address a client by IP only and see shortened MACs.

## Add a server

1. Make sure the server's IPv4 address is inside the site's management networks
   (Site settings).
2. Open **Network → Clients → DHCP and DNS servers**, enter a name and the address and
   choose **Add and create token**. Copy the token: Stratum keeps only its SHA-256 hash.
3. Choose **Download the agent (PowerShell)** and copy `stratum-dhcp-agent.ps1` to the
   DHCP or DNS server (Windows Server 2016 or later, with the DHCP Server and/or DNS
   Server role and their PowerShell modules).
4. In an elevated PowerShell in that folder, run one of the commands the dialog shows:

```powershell
# HTTPS straight to Stratum (works through Cloudflare Tunnel)
.\stratum-dhcp-agent.ps1 -Install -Hub https://stratum.example.com -Token sdhcp_...

# Or through the site connector: syslog over TLS to TCP 6514
.\stratum-dhcp-agent.ps1 -Install -Connector 10.0.0.20
```

The first report is sent during install, and the result is printed in plain words.
The dialog then shows the server as **Reporting** with its lease and name counts.

Other commands: `-Test` (report once and print the result), `-Status` (task state and
the last log lines), `-Uninstall` (removes the task and folder; remove the server in
Stratum to delete what it reported).

### How the agent runs

- Installed to `%ProgramData%\Stratum\DhcpAgent`, readable by SYSTEM and Administrators
  only. The token is encrypted with DPAPI (machine scope).
- The scheduled task **Stratum DHCP agent** runs as SYSTEM every 2 minutes and at
  startup, so it comes back after a reboot. Only one run at a time; each run is limited
  to 10 minutes.
- Each run reads `Get-DhcpServerv4Scope` and `Get-DhcpServerv4Lease`, and the vendor and
  user class of new leases and renewals from today's and yesterday's DHCP audit log
  (`DhcpSrvLog-<day>.log`, event IDs 10 and 11). Changed leases are sent every run and all
  leases every hour. DNS A records from primary forward zones (not `_msdcs` or
  TrustAnchors, at most 50,000) are sent every hour.
- Log: `%ProgramData%\Stratum\DhcpAgent\agent.log` (1 MB, one previous file kept).

### Transport and security

| Mode | Path | Authentication |
|---|---|---|
| HTTPS | `POST /dhcp/report`, TLS 1.2 or 1.3 | `Authorization: Bearer sdhcp_…`, one token per server, stored as a SHA-256 hash. A new token replaces the old one at once. Failed tokens are throttled per address and logged as `auth.token.rejected`. Reports are limited to 8 MB, 20,000 leases and 50,000 names. |
| Connector | RFC 5424 syslog over TLS (RFC 5425) to the site connector, TCP 6514 | The connector's certificate is pinned on first use (or give `-ConnectorFingerprint`); a changed certificate is refused. Stratum stores leases and names only from the server's registered address. |

- If Stratum uses its own certificate, add `-HubFingerprint <SHA-256 of the certificate>`.
  The agent never turns certificate checks off.
- Behind Cloudflare Access, `/dhcp/report` is exempt from the Access sign-in, like
  connector traffic, because the agent authenticates with its own token.
- No raw packet, raw report or token is logged or stored.

### Plain-language errors

| Message | Fix |
|---|---|
| Stratum did not accept the token | Choose **New token** for the server and run `-Install` again with it. |
| Could not reach … | Use the address you open Stratum with; check DNS and outbound TCP 443. |
| The certificate of … is not trusted | Add `-HubFingerprint` with the value shown, after checking it matches the one in your browser. |
| Stratum refused the request (403) | Behind Cloudflare Access: add a bypass for `/dhcp/report`, or use `-Connector`. |
| The site connector's certificate changed | The connector was reinstalled: run `-Install` again to pin the new certificate. |
| … is not inside this site's management networks (when adding) | Add the server's address or a /32 under Site settings first. |

## DHCP fingerprints from relayed packets

The audit log has no parameter request list (option 55), which is the strongest DHCP
fingerprint. A site connector that receives a copy of client DHCP requests (an extra
`ip helper-address` pointing at the connector) can forward them as `stratum-dhcp-packet`
records. The hub already reads them (`client_identity.packet`: DISCOVER, REQUEST and
INFORM only; option 55, 60, 12, 81, requested address) and they combine with the agent's
data. The connector listener for UDP 67 is not built yet; it belongs to the connector
work (`site_receiver.py`).

## Data and retention

Migration **065**: `dhcp_servers` (name, address, token hash and hint, last report,
counts, scopes, last problem), `client_identities` (one row per site and MAC: IP, host
name, vendor and user class, option 55, fingerprint, lease state, expiry, scope, source),
`client_dns_names` (A records by IP). Names not reported for 3 days and clients not seen
for 30 days are pruned. Removing a server deletes what it reported.

## API

| Route | Who | Purpose |
|---|---|---|
| `GET /dhcp-servers?site=` | Administrators | Servers with status and counts |
| `POST /dhcp-servers` `{site,name,address}` | Administrators | Add; returns the token once |
| `POST /dhcp-servers/{id}/token` | Administrators | New token |
| `POST /dhcp-servers/{id}/remove` | Administrators | Remove with its data |
| `GET /dhcp-servers/agent.ps1` | Administrators | The agent |
| `POST /dhcp/report` | The agent (token) | Leases and names |
| `GET /clients/identities?site=` | Anyone with client access | Identities for Clients (viewers get shortened MACs) |
| `POST /clients/detail` `{site, mac or ip}` | Anyone with client access | The drill-down |

## Tested

`test_client_identity.py` on SQLite and PostgreSQL 16: fingerprints, packet parsing,
registry rules, tokens, HTTPS reports, reports through the connector (only from the
registered address), viewer masking and removal. The agent was parsed with PowerShell 7
and its TLS syslog path (with certificate pinning) and HTTPS path were run against the
real connector receiver and API on Linux. Not yet run on a Windows DHCP server: the
`DhcpServer` / `DnsServer` cmdlets, the audit log reader, DPAPI and the scheduled task
need a pilot on Sam's server.
