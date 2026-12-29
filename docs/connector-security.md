# Stratum Relay: protocols, dependencies and security review

What the Stratum Relay (Windows app and Docker) talks to, with what, and what was checked. Reviewed 2026-12-19 against Windows Stratum Relay 0.6.1; key protection added 2026-12-22.

## How a Stratum Relay proves itself to the server

| Step | Mechanism |
|---|---|
| First pairing | A one-time setup code (256 random bits, valid one hour, stored on the server only as a SHA-256 hash) plus the SHA-256 fingerprint of the server's certificate authority. The Stratum Relay checks the authority before it sends the code. |
| Identity | An ECDSA P-256 key generated on the Stratum Relay. The private key never leaves the computer. The server signs a certificate for it, valid 45 days. |
| Where the key is kept | In the computer's TPM 2.0 when it has one (Windows: Microsoft Platform Crypto Provider; Linux and Docker: `/dev/tpmrm0`). The key is created inside the TPM and no command exports it. Without a TPM: Windows key storage with export blocked, or on Linux a file only the Stratum Relay can read. See [Key protection](#key-protection). |
| Every connection, direct, key in a file | Mutual TLS on TCP 443: TLS 1.2 or 1.3, forward-secret AEAD suites only (`ECDHE+AESGCM`, `ECDHE+CHACHA20`), no compression or renegotiation. The server looks the certificate up by fingerprint; a removed Stratum Relay is refused. |
| Every connection, direct, protected key | TLS on TCP 443 that checks the server against the authority pinned at pairing, then the same signed channel as through Cloudflare: the Stratum Relay's key signs the handshake inside it. A key in a TPM cannot be handed to the TLS library as a client certificate, so the proof moves inside the channel. The certificate, the fingerprint lookup and revocation are the same. |
| Every connection, through Cloudflare Tunnel | Public TLS to Cloudflare, then an inner channel that Cloudflare only relays: X25519 key agreement, both sides sign the handshake with their certificate keys, HKDF-SHA-256, AES-256-GCM with per-direction counters. The server is checked against the authority pinned at pairing. |
| Rotation | A new key and certificate every 7 days over the authenticated link, or on request (**Sites → Stratum Relays → Rotate**). The first use of the new certificate ends the old sessions; the old certificate still opens a session for 24 hours (1 hour when the old key was a file and the new one is protected), then never again. Sessions are re-keyed every 12 hours. |
| Revocation | **Remove**, **Swap** or cancelling a setup code in the console: the running session ends at its next exchange (within 2 seconds), and the current certificate, the one in its overlap window, a pending renewal and install-file downloads are all refused from then on. The check is a database lookup on every connection, so there is no revocation list to distribute or to go stale. |
| Updates | Stratum Relay code updates are signed by the server's release key (pinned in `release.pub`) and checked before they run; a failed update rolls back. |

There are no shared passwords or long-lived API tokens between a Stratum Relay and the server.

## What a Stratum Relay does not have

Changed 2026-12-24. A Stratum Relay is never sent a device password, API token, SNMP secret or RADIUS shared secret. The server signs in to the site's devices itself and the Stratum Relay passes the encrypted connections on. See [Passwords stay on the server](connectors.md#passwords-stay-on-the-server) for what that covers and what a taken-over Stratum Relay could still do. `test_site_relay.py` records everything a real hub sends a real Stratum Relay during polls, a terminal and RADIUS accounting, and fails if a password is in it. Since 2026-12-26 the Stratum Relay also ignores a switch account left in `guard-grants.json`, refuses a proxy address with a password, and reports credentials it finds at the site. [The Stratum Relay](connector-box.md) covers disk encryption, claim codes and tamper alerts.

Logs that a Stratum Relay keeps during an outage are encrypted for the server before they reach its disk (X25519, HKDF-SHA256, AES-256-GCM, a fresh key for every file). The Stratum Relay holds only the public half. `test_connector_reliability.py` searches everything a real Stratum Relay writes during an outage for the messages it received. See [Logs during an outage](connectors.md#logs-during-an-outage).

## Key protection

Reviewed 2026-12-22. **Sites → Stratum Relays** shows where each Stratum Relay keeps its key.

| Host | Store | Can the key be copied? |
|---|---|---|
| Windows with a TPM 2.0 | TPM (Microsoft Platform Crypto Provider) | No. Checked on Windows 11 with a real TPM: the key signs, and Windows refuses every private export. |
| Windows without a usable TPM | Windows key storage (Microsoft Software Key Storage Provider), export policy 0, encrypted with DPAPI for the service account | Not through Windows' normal export. It is still software: an administrator of that computer with special tools can extract it. |
| Linux or Docker with a TPM 2.0 | TPM, through `tpm2-tools`. The key is created with `fixedtpm`, `fixedparent` and `sensitivedataorigin`; the Stratum Relay keeps only a blob that this TPM alone can load. | No. A copy of the blob is useless on any other computer (tested with two software TPMs). |
| Linux or Docker without a TPM | A file in the Stratum Relay's state folder, mode 600 | Yes, by anyone who can read that folder as root. Linux has no software store that stops root, so Stratum does not pretend otherwise. Rotation, the overlap limit and the retired-certificate warning below are what limit a copy. |

- **Existing Stratum Relays move by themselves.** A paired Stratum Relay reports the store it uses and the best one its host offers. When the key is in a file and a better store works, the server asks for a rotation at the next check-in and the new key is created in that store. Nobody pairs again.
- **Pairing still starts with a file key.** The installer's key exists for about a minute, is replaced by the first rotation, and its certificate stops opening sessions an hour later. This keeps one path for new and existing sites, and a host whose TPM does not work stays connected instead of failing to pair.
- **Docker:** `install.sh` passes `/dev/tpmrm0` into the container when the host has it (`TPM_DEVICE`, `TPM_TARGET`, `TPM_GID` in `.env`). A Stratum Relay installed before this needs `sudo sh /opt/stratum-site/install.sh` once to get the device and `tpm2-tools`; until then its key stays in a file and the console says so. `STRATUM_SITE_TPM=0` keeps the key in a file.
- **Windows:** Stratum Relays that update their code from the server (0.6.0 and later) move to the TPM without a new installer. The key belongs to the service account (`LocalService`).
- **A key in a TPM is tied to that computer.** Replace the motherboard, clear the TPM or move the disk to another machine and the Stratum Relay needs a new setup code. `CONNECTOR_KEY_STORE=file` on the Stratum Relay keeps keys in files where that matters more.
- **A copy of an old key shows up.** When a certificate the Stratum Relay already replaced is presented after its overlap window, the server refuses it, records it (event 1622) and shows **Old certificate used** on the Stratum Relay and on Health. A host restored from an old backup looks the same, which is why it is a warning and not an automatic revocation.
- **What the server cannot check.** The store is what the Stratum Relay reports. There is no TPM attestation, so a Stratum Relay that was already taken over could claim a TPM it does not use.

## Protocols in use

| Direction | Protocol | Port | Notes |
|---|---|---|---|
| Stratum Relay → server | WebSocket over TLS (`/stratum/connector/v1`) | TCP 443 outbound | Two of the same kind: one for reports and settings, one that carries the device connections. Nothing else, and no inbound port from the internet. |
| Server, through the Stratum Relay → switches, controllers | SSH 2 | TCP 22 | Host keys pinned. Modern key exchange, ciphers and MACs only. SHA-1, CBC and `ssh-rsa` are used only by the remote console for old switch software, after the modern set failed, with the host key still pinned. |
| Server, through the Stratum Relay → switches | HTTPS (NX-API, RESTCONF) | TCP 443 | Certificate pinned by SHA-256 fingerprint, or checked against the certificate authorities of the site. The check is made on the server. |
| Server, through the Stratum Relay → firewalls | SNMPv3 read-only (GET, GETBULK) | UDP 161 | SHA-1/224/256/384/512 authentication, AES privacy. MD5 and DES are refused. No SET is ever sent. SNMPv2c only when an administrator chooses it. |
| Devices → Stratum Relay | Syslog over TLS (RFC 5425) | TCP 6514 | TLS 1.2 or newer. |
| Devices → Stratum Relay | Syslog | UDP 514 | Plain text, for devices that cannot use TLS. Senders outside the site's management networks are dropped. |
| Devices → Stratum Relay | SNMPv3 traps | UDP 162 | Same algorithms as polling. |

The Stratum Relay only contacts addresses inside the site's management networks, which the server sets.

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

## Restart orders and the relay's own log

- The only order is "start again": the relay software, or its whole computer. The server cannot send a command, a script or a time. An organization administrator gives it, and the audit log keeps it.
- An order goes over the authenticated session of that one relay, is offered for two minutes, and carries a random number that the relay writes down before it acts. The same order never runs twice.
- A server that was taken over could restart relays again and again. It gets no rights on them that way.
- The log of a relay contains fixed sentences, numbers, addresses and kinds of errors with the line of our code. The text of an error is left out, because it can quote what a device sent. Whatever looks like a password, key or token is replaced at the relay before it reaches its disk, and again on the server.
- Removing a relay deletes its log on both sides.

## Known limits

- Plain syslog on UDP 514 is not encrypted. Use TCP 6514 where the device supports it.
- The legacy SSH set for old switches uses SHA-1 and CBC. It is limited to the remote console and to a pinned host key.
- SNMPv2c, when chosen, sends its community string in clear text on the site network, and through the Stratum Relay.
- The files of kept logs show their size, the number of messages and the times of the first and last one in their names. Their text, senders and kind do not show.
- Someone with root access to the relay can delete kept logs or read new messages as they arrive.
- The MSI is not code-signed, so Windows SmartScreen may warn on first run. The console shows its SHA-256 next to the download.

## Updates of the install itself

Installing software takes SYSTEM or root, so a hacked server alone must not be enough. `outer_update.py` accepts an install only with both:

1. **The publisher's signature** (ECDSA P-256) over the manifest: kind, version, and the size and SHA-256 of each file. The private key is in the Windows key storage of the owner of Stratum, cannot be exported and asks for its password at each use. A second, spare key is kept offline. `PUBLISHERS` in the install lists both public keys; no setting changes them.
2. **Stratum Core's signature** (the Ed25519 key that signs Stratum Relay releases) over that manifest and the time of the offer. An older offer is refused, and so is a version below the installed one's `MINIMUM`.

- The Stratum Relay downloads the file without extra rights. The updater copies it out of the Stratum Relay's reach and checks the copy. It listens on nothing and takes no commands.
- The updater keeps its own copy of the server's public key: `Updater\server.pub` (Windows, SYSTEM and administrators only) or `/var/lib/stratum-site-updater/server.pub` (root only). A Windows administrator who pairs the computer again resets it.
- On Linux the check runs in the installed image, without network. No container gets the Docker socket. The Stratum Relay reads the updater's status through a read-only mount.
- The Python image is pinned by digest and the packages by hash. The optional Debian package `tpm2-tools` is checked by Debian's own signatures.

To make a new install, on the owner's Windows computer: raise `WINDOWS` or `DOCKER` in `outer_version.py`, then `python windows/build.py`, `python outer_build.py build windows`, `python outer_build.py build docker`, `python outer_build.py sign windows docker` and `python outer_build.py check`. `test_outer_build.py` fails while a file of an install has changed without that.
