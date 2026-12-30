# Protocols, ports and dependencies

Every network protocol, port, cryptographic choice and third-party component that Stratum (the hub) and the Stratum Relay use, for security reviews and firewall change requests. Reviewed 19 Dec 2026 as part of the security audit in [security.md](security.md#december-19-2026-audit).

## Hub: inbound

| Port (default) | Protocol | Who connects | Protection |
|---|---|---|---|
| 8000/TCP (`STRATUM_LISTEN`, default 127.0.0.1) | HTTP/1.1 + WebSocket (console, SSH terminal) | Browsers, through Cloudflare Tunnel or a TLS reverse proxy | TLS at the tunnel or proxy (`STRATUM_PUBLIC_URL` https); session cookie `__Host-session`, `HttpOnly`, `Secure`, `SameSite=Strict`; CSRF header plus `Origin`/`Sec-Fetch-Site`; CSP without inline script; HSTS |
| 8001/TCP (`STRATUM_LISTEN`, `STRATUM_CONNECTOR_PORT`) | HTTP/1.1 + WebSocket (`/stratum/connector/`, `/stratum/site/`, `/health` only) | Cloudflare Tunnel for the Stratum Relay hostname. Sites themselves use https on 443 | Every other path answers 404; the channel's own keys as in tunnel mode |
| 443/TCP → 8443 in the `hub` container (`CONNECTOR_BIND`) | TLS 1.2+ WebSocket (`/stratum/connector/v1`) | Stratum Relays, direct mode | Mutual TLS with the hub's private P-256 CA, ECDHE + AEAD suites only, no compression or renegotiation |
| Same path through Cloudflare Tunnel | HTTPS WebSocket, then Stratum's own channel | Stratum Relays, tunnel mode | X25519 key exchange, ECDSA P-256 signatures over the transcript, HKDF-SHA256, AES-256-GCM with per-direction counters (see [cloudflare-tunnel.md](cloudflare-tunnel.md)) |
| `/api/v1` on 8000 | HTTPS, bearer token | Read-only API clients | Tokens stored as SHA-256, read-only (GET only), one organization or site, expiry and revocation |
| Syslog 514/UDP, 6514/TCP-TLS, SNMPv3 traps 162/UDP | Only when the hub itself receives (no Stratum Relay at a site) | Switches and firewalls | Same rules as the Stratum Relay listeners below |

## Hub: outbound

| Destination | Protocol | Why | Notes |
|---|---|---|---|
| `login.microsoftonline.com`, `graph.microsoft.com` | HTTPS | Microsoft 365 sign-in (OpenID Connect discovery, token, keys; Graph only for group overage) | Authorization code + PKCE; certificate client assertion (PS256) or client secret |
| SAML metadata URL, OIDC issuer (Duo, Okta, Google, others) | HTTPS | Single sign-on | HTTPS only, no redirects, 1 MB limit |
| `services.nvd.nist.gov`, `www.cisa.gov`, `api.first.org` | HTTPS | CVE threat intelligence (NVD CVE API 2.0, CISA KEV, FIRST EPSS) | Fixed https URLs, no redirects |
| Status webhooks, alert webhooks and Microsoft Teams | HTTPS (webhooks also HTTP) | Notifications | Loopback, link-local and metadata addresses refused; HMAC-SHA256 signature header |
| `hooks.slack.com`, `events.pagerduty.com`, `events.eu.pagerduty.com` | HTTPS | Alert channels (Slack, PagerDuty), see [alert-channels.md](alert-channels.md) | HTTPS only, no redirects |
| SMTP server (`STRATUM_ALERT_ROUTES`) | SMTP with STARTTLS (587) | Alert email | Certificate verified with system CAs |
| Local AI server (Ollama, OpenAI-compatible, Open WebUI) | HTTP or HTTPS on the LAN | AI reviews | Platform admin: private or loopback addresses only, address pinned, no redirects. Legacy per-organization connections: no loopback, link-local or metadata |
| PostgreSQL (`DATABASE_URL`) | PostgreSQL wire protocol 5432 | Database (SQLite for single-host installs) | Inside the Compose network; TLS per `DATABASE_URL` |
| Devices polled by the hub's own worker (`COLLECTOR=local`) | SSH 22, HTTPS 443/3443, SNMP 161/UDP | Monitoring | As for the Stratum Relay below |

## Stratum Relay

Outbound only, to the hub on TCP 443 (direct mutual TLS or through Cloudflare Tunnel, see above). Optional HTTP proxy with CONNECT (`CONNECTOR_PROXY`) and Cloudflare Access service-token headers.

The Stratum Relay opens the connections below and passes them on. SSH, TLS and SNMPv3 end on the server, which holds the passwords and makes the checks (see [connectors.md](connectors.md#passwords-stay-on-the-server)).

| To devices | Protocol | Algorithms and checks |
|---|---|---|
| SSH 22 (asyncssh) | SSH-2 | Key exchange mlkem768x25519, curve25519, ECDH P-256/384/521, DH group exchange and groups 14/16/18 with SHA-2. Ciphers ChaCha20-Poly1305, AES-GCM, AES-CTR. MACs SHA-2 encrypt-then-MAC, UMAC. Host keys Ed25519, ECDSA, rsa-sha2-256/512. SHA-1 algorithms only with `STRATUM_SSH_LEGACY=1`. Host key checked against known_hosts or the key an administrator confirmed |
| SSH 4118 (asyncssh) | SSH-2, as above | A WatchGuard Firebox that Stratum sets up: only while it is added and when its passwords are changed |
| HTTPS 443 / 3443 (Junos) | TLS 1.2+ | Verified with `DEVICE_CA` or system CAs, or a per-device SHA-256 certificate pin |
| SNMP 161/UDP | SNMPv3 authPriv (HMAC-SHA-1/SHA-2, AES-128; DES only for a WatchGuard Firebox) or v2c | GET and GETBULK only, never SET. v2c sends its community in plain text: use v3 where the device offers it |
| TCP connect 22, 443, 3443 | Discovery probes | Within the site's management networks only |

| Listening at the site | Protocol | Notes |
|---|---|---|
| 514/UDP (5514 in the container) | Syslog, cleartext | Accepted only from addresses in the site's management networks and firewall list. UDP can be spoofed from inside those networks |
| 6514/TCP | Syslog over TLS (RFC 5425), TLS 1.2+, AEAD | Optional client certificates |
| 5515/TCP | Plain syslog over TCP | Optional |
| 162/UDP (5162 in the container) | SNMPv3 traps, authPriv only | HMAC-SHA-1/SHA-2 with AES-128-CFB; v1/v2c, MD5 and DES refused; no informs |
| 67/UDP (6767 in the container), off by default | Copies of client DHCP requests ([dhcp-arp.md](dhcp-arp.md#client-requests)) | None; listen only, nothing is answered |
| 53/UDP and 53/TCP, off by default | DNS ([dns-blocking.md](dns-blocking.md)) | Private addresses only. Runs apart from the Stratum Relay, without its files or secrets. Asks the DNS servers set in Stratum on port 53, in plain text |
| 445, 80 and 23/TCP, off by default | Decoys ([decoys.md](decoys.md)): a fake file share, sign-in page and Telnet | Private addresses only, answered only for the site's networks. Run apart from the Stratum Relay, without network, files or secrets; what is typed is never kept |

Docker installs bind the listeners to 127.0.0.1 unless the installer publishes them; the Windows service listens on the standard ports. UDP 514 and 162 can be [changed in the console or on the host](syslog.md#another-port-when-514-or-162-is-taken).

## Cryptography at rest

| What | How |
|---|---|
| Device logins, SNMP secrets, console logins, AI and NVD keys, SSO client secrets and certificate keys, webhook secrets, MFA secrets, reports and configuration versions | Fernet (AES-128-CBC + HMAC-SHA256) with the installation key (`STRATUM_KEY` or `<state>/key`, created owner-only) |
| Passwords | scrypt N=2^15, r=8, p=3, per-user salt |
| Session tokens, API tokens, pairing codes, console tickets, SSO flow handles, recovery codes | SHA-256 of a 256-bit random value |
| Stratum Relay identities | P-256 keys generated at the site, 45-day certificates rotated every 7 days; hub certificate 90 days; private CA with `path_length=0` |
| Stratum Relay releases | Ed25519 signatures and per-file SHA-256 |
| Microsoft 365 sign-in certificate | RSA 3072, self-signed, one year, key kept by Stratum |

## Dependencies

Pinned Python packages (`requirements.lock` for the hub, made from `requirements.txt`; `requirements-connector.lock` for the Stratum Relay; `requirements-updater.lock` for the updater and backups; `requirements-ha.lock` for Patroni in a redundant pair) and what they pull in, with hashes. Hub versions as of 30 Dec 2026. `pip-audit` against the PyPI advisory database found **no known vulnerabilities** that day; see [security.md](security.md#december-26-2026-what-sign-in-rests-on) for two updates it did not name.

| Package | Version | Used by | Purpose |
|---|---|---|---|
| fastapi | 0.168.0 | hub | HTTP API |
| starlette | 1.11.2 | hub | (fastapi) |
| uvicorn | 0.56.0 | hub | ASGI server |
| wsproto | 1.2.0 | hub | WebSocket protocol for uvicorn |
| h11 | 0.16.0 | hub | HTTP/1.1 (uvicorn, httpcore) |
| pydantic / pydantic_core | 2.14.4 / 2.50.5 | hub | Request validation |
| sqlalchemy | 2.1.10 | hub | Database |
| psycopg[binary] | 3.3.10 | hub | PostgreSQL driver |
| signxml | 5.4.0 | hub | SAML signature verification |
| lxml | 6.2.1 | hub | XML (SAML) with a hardened parser |
| webauthn / cbor2 | 3.1.0 / 6.3.0 | hub | Passkeys |
| PyJWT | 2.15.1 | hub | Cloudflare Access tokens |
| segno | 1.6.6 | hub | QR code for MFA setup |
| tzdata | 2026.6 | hub | Time zones for schedules |
| websockets | 17.4 (hub), 17.3 (Stratum Relay) | hub, Stratum Relay | Stratum Relay link |
| httpx / httpcore | 0.29.0 / 1.0.9 | hub, Stratum Relay | Outbound HTTPS |
| cryptography | 51.0.1 (hub), 50.0.2 (Stratum Relay) | hub, Stratum Relay | TLS certificates, Fernet, signatures |
| asyncssh | 2.24.2 | hub, Stratum Relay | SSH to devices |
| anyio, idna, certifi, cffi, pycparser, click, typing_extensions, typing-inspection, annotated-types, annotated-doc, opentelemetry-api | (transitive) | hub | Pulled in by the packages above |

Development only (`requirements-dev.txt`): pytest 9.2.0, pyyaml 6.0.4, ruff 0.17.7, mypy 2.4.1.

Browser: `vendor/xterm.js` 6.x and `vendor/addon-fit.js` (MIT, served from Stratum, no CDN), `inter.woff2` font. No other third-party JavaScript.

Container images: `python:3.12-slim` (hub, updater), `python:3.12-alpine` (Stratum Relay), `postgres:17-bookworm` (HA), `postgres:17-alpine` (Compose), `cloudflare/cloudflared` (`CLOUDFLARED_VERSION`, default 2026.12.1). Images are pinned by tag, not by digest.

Windows Stratum Relay: the MSI bundles CPython and the Stratum Relay packages above; see [windows-connector.md](windows-connector.md).
