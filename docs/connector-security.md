# Site connector: protocols, dependencies and security review

What the site connector (Windows app and Docker) talks to, with what, and what was checked. Reviewed 2026-12-19 against Windows connector 0.6.1.

## How a connector proves itself to the server

| Step | Mechanism |
|---|---|
| First pairing | A one-time setup code (256 random bits, valid one hour, stored on the server only as a SHA-256 hash) plus the SHA-256 fingerprint of the server's certificate authority. The connector checks the authority before it sends the code. |
| Identity | An ECDSA P-256 key generated on the connector. The private key never leaves the computer. The server signs a certificate for it, valid 45 days. |
| Every connection, direct | Mutual TLS on TCP 443: TLS 1.2 or 1.3, forward-secret AEAD suites only (`ECDHE+AESGCM`, `ECDHE+CHACHA20`), no compression or renegotiation. The server looks the certificate up by fingerprint; a removed connector is refused. |
| Every connection, through Cloudflare Tunnel | Public TLS to Cloudflare, then an inner channel that Cloudflare only relays: X25519 key agreement, both sides sign the handshake with their certificate keys, HKDF-SHA-256, AES-256-GCM with per-direction counters. The server is checked against the authority pinned at pairing. |
| Rotation | A new key and certificate every 7 days over the authenticated link, or on request (**Sites → Connectors → Rotate**). The first use of the new certificate makes the old one invalid. Sessions are re-keyed every 12 hours. |
| Updates | Connector code updates are signed by the server's release key (pinned in `release.pub`) and checked before they run; a failed update rolls back. |

There are no shared passwords or long-lived API tokens between a connector and the server.

## Protocols in use

| Direction | Protocol | Port | Notes |
|---|---|---|---|
| Connector → server | WebSocket over TLS (`/stratum/connector/v1`) | TCP 443 outbound | The only connection to the server. No inbound port from the internet. |
| Connector → switches, controllers | SSH 2 | TCP 22 | Host keys pinned. Modern key exchange, ciphers and MACs only. SHA-1, CBC and `ssh-rsa` are used only by the remote console for old switch software, after the modern set failed, with the host key still pinned. |
| Connector → switches | HTTPS (NX-API, RESTCONF) | TCP 443 | Certificate pinned by SHA-256 fingerprint, or checked against `devices.pem`. |
| Connector → firewalls | SNMPv3 read-only (GET, GETBULK) | UDP 161 | SHA-1/224/256/384/512 authentication, AES privacy. MD5 and DES are refused. No SET is ever sent. SNMPv2c only when an administrator chooses it. |
| Devices → connector | Syslog over TLS (RFC 5425) | TCP 6514 | TLS 1.2 or newer. |
| Devices → connector | Syslog | UDP 514 | Plain text, for devices that cannot use TLS. Senders outside the site's management networks are dropped. |
| Devices → connector | SNMPv3 traps | UDP 162 | Same algorithms as polling. |

The connector only contacts addresses inside the site's management networks, which the server sets.

## Dependencies

Pinned in `requirements-connector.txt`:

| Package | Version | Used for |
|---|---|---|
| cryptography | 50.0.2 | Keys, certificates, the tunnel channel, SNMPv3 |
| websockets | 17.3 | The link to the server |
| asyncssh | 2.24.2 | SSH to devices |
| httpx | 0.29.0 | HTTPS to devices |

The Windows app also bundles CPython 3.12, pywin32 312 (service, tray, file permissions) and Tk (setup windows); it is built with PyInstaller 6.22.3.

`pip-audit -r requirements-connector.txt` on 2026-12-19 reported no known vulnerabilities, including indirect dependencies. Run it again before each release.

## On the Windows computer

- The service runs as `NT AUTHORITY\LocalService` with its own service identity, not as an administrator or SYSTEM.
- The `Site` folder (key, certificate, settings) is readable by SYSTEM, Administrators and the service only. Signed-in users can read one fixed status word, which the tray icon shows.
- The service can write only to `Site\updates`. It can delete, but not change, its own key, so an uninstall from Stratum removes it.
- The service path is quoted. Windows restarts the service after a failure (5, 30 and 60 seconds).
- The tray icon runs as the signed-in user and asks for elevation only to open settings or to remove the app.
- Removing the app removes the service, firewall rules, pairing, keys and downloaded updates.

## Known limits

- Plain syslog on UDP 514 is not encrypted. Use TCP 6514 where the device supports it.
- The legacy SSH set for old switches uses SHA-1 and CBC. It is limited to the remote console and to a pinned host key.
- SNMPv2c, when chosen, sends its community string in clear text on the site network.
- The MSI is not code-signed, so Windows SmartScreen may warn on first run. The console shows its SHA-256 next to the download.
