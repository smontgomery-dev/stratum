# Security model and internet exposure

This page records the December 2026 review done before publishing Stratum on the internet (see [Cloudflare Tunnel](cloudflare-tunnel.md)), what changed, and what is still open. It complements [administration](administration.md) (tenant isolation) and [Stratum Relays](connectors.md).

## Already sound (kept)

- **Tenant and site isolation.** Every route resolves the organization and site scope per request (`tenancy.context`) and every read or write filters by `tenant` and site in SQL. Delegation rules stop site administrators from granting more than they have.
- **RBAC on routes.** Each API route either checks `require_admin` (with `organization=` or `platform=` where needed) in the route or in the module it calls, or filters to the caller's scope. Reviewed route by route, including backups, Stratum ChangeGuard, vPC, discovery, Stratum Relays, updates and alerts.
- **Secrets at rest.** Device credentials, AP and wired reports and configuration versions are Fernet-encrypted with the installation key. Passwords use scrypt (N=32768, r=8, p=3). Session tokens, pairing codes and console tickets are stored only as SHA-256 hashes.
- **SSH console.** Off unless a grant file names the account, device and purpose; single-use tickets bound to the session; verified host keys; device lock shared with vPC; WebSocket origin checked.
- **Updater.** Runs only from a separate opt-in container. The API only writes a request file; the updater applies only the commit it fetched itself, backs up first and rolls back on failed health checks.
- **Stratum Relay pairing.** One-hour, single-use codes stored as hashes and spent in the same transaction that binds the certificate; site keys never leave the site; the hub derives scope on every exchange and sites check their own management ranges before any device read.
- **Dependencies.** `pip-audit` against the PyPI advisory database found no known vulnerabilities in `requirements.txt` (16 Dec 2026).

## Fixed in this change

| Area | Before | Now |
|---|---|---|
| Brute force | One global limit of 20 sign-ins a minute: anyone could lock everyone out, and passwords could be guessed at that rate | Failures counted in the database per address (20 / 15 min), per account and address (5 / 15 min) and per account (50 / 15 min); 10 attempts a minute per address; at most 4 scrypt hashes at once (each uses 64 MiB) |
| Second factor | none | TOTP (RFC 6238) with QR setup, 10 single-use recovery codes, replay protection, re-authentication to turn on or off. `STRATUM_REQUIRE_MFA=all|admins|off` (default `all` with an https public URL). Accounts that must use it can only set it up after the password; nothing else works until they do. `./stratumctl reset-mfa NAME` for a lost phone |
| Sessions | 8 h fixed, never idle-expired, no self-service | Also end after 30 minutes idle (`STRATUM_SESSION_IDLE`), unless the person chose to [stay signed in](signing-in.md) on that device, which then needs a passkey or password before a change; change password and "sign out other sessions" end every other session; turning on two-step sign-in ends other sessions. All of these, and an administrator who disables an account or signs it out, also stop the alerts on its [phones](mobile-app.md), which need no session |
| Cookies behind a proxy | `Secure` only when `LOCAL_HTTP` was not 1, which the Compose default set to 1 | `Secure` whenever `STRATUM_PUBLIC_URL` is https (or `LOCAL_HTTP` is not 1), explicit `Path=/`, `SameSite=Strict`, `HttpOnly` |
| CSRF | custom header on non-GET | also refuses another origin (`Origin`) and `Sec-Fetch-Site` other than same-origin |
| Headers | CSP, nosniff, no-store | adds `object-src 'none'`, `form-action 'self'`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, COOP, CORP, `Permissions-Policy`, HSTS on https; no `Server` header |
| Client addresses | the proxy's address for everyone | `CF-Connecting-IP` / `X-Forwarded-For` only from `STRATUM_TRUSTED_PROXIES` (default: the `cloudflared` container); logged with sign-ins |
| API schema | `/openapi.json` public | needs a session |
| Console WebSocket behind TLS proxy | refused (scheme was ws) | accepts the public origin |
| SSH to devices | asyncssh defaults, including SHA-1 key exchange, MACs and ssh-rsa signatures | SHA-2 only unless `STRATUM_SSH_LEGACY=1` |
| Stratum Relay TLS | Python defaults (TLS 1.2 also allowed CBC and DHE suites) | ECDHE with AEAD only, no compression or renegotiation |
| HTML escaping | `&` and `<` only, so quotes in device-reported names could break out of attributes (inline scripts were still blocked by the CSP) | also `>`, `"` and `'` |
| Containers | non-root | also read-only root file system, `/tmp` tmpfs, all capabilities dropped, `no-new-privileges` for api, worker, hub, changeguard and cloudflared |
| Stratum Relays through Cloudflare | impossible (mTLS ends at the edge) | signed, end-to-end encrypted channel, see [Cloudflare Tunnel](cloudflare-tunnel.md#why-not-mutual-tls-through-the-tunnel) |

## Still open

- **First sign-in enrolment.** Where two-step sign-in is required, the first person to sign in with an account's password sets up its authenticator. Create accounts with strong passwords and have people enrol right away.
- **The updater container mounts the Docker socket** (root on the host) and keeps running while its profile is on. Keep the `updater` profile off on internet-facing hosts and upgrade with `sudo ./stratumctl upgrade`; `./stratumctl doctor`, the installer and the Health page warn when it runs. A short-lived, operator-started updater is not built yet.
- **Helm and `k8s.yaml`** do not yet set the new variables or a read-only root file system; set `STRATUM_PUBLIC_URL`, `STRATUM_TRUSTED_PROXIES` and `STRATUM_REQUIRE_MFA` yourself there.
- **Rate limits are per API replica's database**, so they hold across restarts and replicas; the per-minute pacing is per process.
- **Single sign-on.** SAML 2.0 and OpenID Connect sign-in methods (Microsoft 365, Duo, Okta, Google Workspace and others), with groups mapped to access, are set up with a guided setup on Settings → Authentication; see [sso.md](sso.md). Local accounts remain the break-glass path. Cloudflare Access (for example with Duo) can still sit in front; `./stratumctl set-sso TEAM AUD` makes Stratum verify the Access token so the console cannot be reached around it.
- **Stratum Relay client certificates** still have no renewal (825 days); pair again before expiry (Health warns 30 days ahead).

## Protocols in use

| Link | Protocol |
|---|---|
| Browser → Cloudflare | HTTPS with Cloudflare's certificate (set minimum TLS 1.2, Always Use HTTPS); HSTS from Stratum |
| Stratum Relay → hub, direct | TLS 1.2+ with mutual certificates, TLS 1.2 limited to ECDHE with AES-GCM or ChaCha20-Poly1305; TLS 1.3 preferred |
| Stratum Relay → hub, tunnel | the same TLS to Cloudflare, plus X25519 + HKDF-SHA256 + AES-256-GCM inside, ECDSA P-256 signatures |
| Stratum → switches, HTTPS | TLS 1.2+ with certificate verification (`DEVICE_CA` for private CAs), or a SHA-256 certificate pin an administrator confirmed for a self-signed certificate |
| Stratum → switches, SSH | verified host keys; Curve25519/ML-KEM/ECDH/DH-SHA2 key exchange, AES-GCM/ChaCha20/AES-CTR, SHA-2 MACs, Ed25519/ECDSA/RSA-SHA2 host keys. SHA-1 algorithms only with `STRATUM_SSH_LEGACY=1` (older IOS 15 switches may need it) |
| Passwords | scrypt; one-time codes TOTP SHA-1 per RFC 6238 (what authenticator apps support) |
| Data at rest | Fernet (AES-128-CBC + HMAC-SHA256) with the installation key |

Static checks: Bandit reports no injection, shell or deserialization issues (its SQL warnings are constant table names). Browser output escaping now covers quotes too, and the CSP blocks inline scripts as a second layer.

## December 19, 2026 audit

A second full review of the hub (every API route, tenancy, sessions, single sign-on, the browser console and the features added on 18 and 19 December) and a read-only review of the Stratum Relay. No critical issue and no way across organizations was found: every route checks the session or token, and every query filters by organization and site. Protocols and dependencies are listed in [protocols.md](protocols.md).

### Fixed in the hub

| Area | Before | Now |
|---|---|---|
| Microsoft 365 sign-in | Client secret only; ID token checked for signature, issuer, audience, expiry, nonce; tenant checked only when entered as a GUID | Certificate credential (Stratum keeps an RSA 3072 key, signs a PS256 client assertion per sign-in, rotation without downtime, 30-day expiry warning). Also checks `iat`, `azp` with several audiences, JWT type and no critical headers, keys of 2048 bits or more, the tenant also when entered as a domain; unknown key ids re-read Microsoft's keys at most once a minute |
| AI connection set by organization admins | Plain http allowed to any "private" address, which included loopback (the hub itself) and 169.254.169.254 (cloud metadata); Test reported status and model names, so it could map the hub's network | Loopback, link-local, metadata, multicast, reserved and 100.64/10 refused when saving and again before each use |
| Status webhooks | Any address, including loopback and metadata | Same refusal when saving and before each delivery |
| Firewall summary and leases | Monitor-only accounts and viewers saw client MACs, addresses, DNS queries and DHCP leases | Monitor-only accounts get totals without client details (as every other client view); viewers see masked MACs; the leases route requires client access |
| Moving a device to another site | Scheduled restarts, staged software updates, a queued save to startup and the console login carried over to the new site's Stratum Relay and administrators | Cancelled or removed on the move |
| Save to startup | A save queued before the setting was turned off was still sent | Refused when the poll claims it |
| Recovery codes | Two simultaneous sign-ins could spend the same code | Spent once |
| Console | Configure-mode SSH consoles (an interactive shell, usually with the privilege-15 monitoring login) worked while device writes were off, and site-only administrators could set them up; an idle-expired session could still open a console | Configure mode is a device write: **Settings › Device writes › Configure-mode console**, off by default. While off, only Observe with its own read-only login opens. Console setup needs an organization administrator; an idle-expired session cannot open one |
| Firmware images | Site-only administrators could upload or delete organization-wide images | Organization administrators only (the CVE refresh is now platform administrators only) |
| API v1 behind Cloudflare Access | An empty `Authorization: Bearer` header skipped the Access check and then fell back to the session cookie | Refused |
| Encryption key file | Created with the default umask, then made owner-only | Created owner-only |
| Firewall syslog parser | A hostile line full of `SRC=` made one pattern quadratic | Such lines are skipped |
| Discovery page | An unknown scan state was shown without escaping (server value, not exploitable) | Escaped |

### Open (not changed here)

- **Syslog and SNMP over UDP** can be spoofed from inside a site's management networks; firewall DHCP and DNS data can be forged that way. Use syslog over TLS where the firewall offers it.
- **Webhook and AI checks resolve names twice** (when checked and when connecting), so a DNS-rebinding name can still slip through; the central Local AI server pins the address and is not affected.

### Stratum Relay findings (handed to the Stratum Relay work)

Reviewed by the audit without changes. Status after the Stratum Relay work of 19 December (Windows Stratum Relay 0.6.1):

| # | Status |
|---|---|
| 1 | **Fixed.** The hub signs every file a paired site fetches (path, the site's timestamp and the file's SHA-256, with the hub key from the CA the site pinned at pairing). The site refuses a file without a valid signature before anything runs. A site built before this fix gains the check the first time it is rebuilt. |
| 2 | **Fixed.** Pairing now also requires the hub certificate to be a current server certificate that names the hub address. |
| 3 | Open. Needs a decision on where a site-side ceiling would be set. |
| 4 | Open. The first download of an install is made by `curl` before any key exists; the code is single-use and expires in an hour. |
| 5 | **Fixed.** The hub signs a renewal only when a rotation is due or an administrator asked for one. |
| 6 | **Fixed.** The expensive password step is done once per password, so each unknown engine ID costs one small hash; senders are already rate-limited and limited to the management networks. |
| 7 | Open. |
| 8 | Partly fixed: removing the app or a remote uninstall now removes the keys (0.6.0), the service path is quoted and the `Site` folder is closed to standard users, and an over-long TCP syslog frame closes that connection cleanly. Open: firewall rule profile, images pinned by digest, keys written before `chmod`. |

The findings as written by the audit:

1. *High, tunnel mode:* the rebuild path downloads and runs `install.sh` / `install.ps1` as root/administrator over plain public TLS (Cloudflare or a TLS-inspecting proxy could replace it). Sign the install files with the release key or fetch them over the secure channel.
2. *Medium-high, direct mode:* pairing accepts any certificate from the hub's CA as the hub (no server-auth usage or hostname check), so another site's Stratum Relay certificate could pose as the hub.
3. *Medium:* the hub can widen a site's management networks without a site-side ceiling.
4. *Medium, tunnel mode:* the pairing code is sent in a download header that Cloudflare can read.
5. *Medium:* a stolen current Stratum Relay key can rotate itself a new certificate at any time and lock out the real site; renewals should wait for rotation to be due.
6. *Medium:* SNMPv3 traps with random engine IDs force a 1 MiB key derivation each before authentication (CPU exhaustion).
7. *Medium:* releases trust the first signing key seen and have no rollback counter; the signing key lives with the internet-facing API in tunnel mode.
8. *Lower:* pre-authentication message size and handshake limits, Windows install folder permissions and firewall profile, uninstall leaving keys, keys written before `chmod`, uncaught `LimitOverrunError` on long TCP syslog frames, images not pinned by digest.

## December 19, 2026 server review

An external review of a running dev server (Docker configuration, file modes and settings; no tests against the application). Credential rotation on that host is the owner's and is not tracked here. What changed in the code:

| Area | Before | Now |
|---|---|---|
| Console access saved on the device page | Never expired | Lasts 7, 30 (default) or 90 days, chosen at setup (migration 070). Existing access runs out 30 days after it was set up. Expired access is not renewed by the first-open setup: an organization administrator renews it on the device page (same pinned key and login, audited), or sets it up again. The grant is checked at ticket issue, at connection and every 5 seconds while open, so an expiry or renewal ends an open session |
| Container logs | Size-bounded only in the lab overlay; hub, updater, cloudflared and backup used json-file without limits | Every service in `compose.yaml` keeps at most 5 × 10 MiB |
| Worker and hub health | No Docker health check | Worker: its event loop touches a pulse file every 2 s (also used by HA); hub: TCP connect to 8443. A stalled worker shows unhealthy in `docker compose ps`. This proves the process runs, not that polls are fresh: stale sites still show on Health |
| Broad listener | `set-listen all|local` only | `set-listen ADDRESS` binds one private address of the host, for a cloudflared or proxy on another machine. `doctor` warns when the console listens on every interface, more strongly when a public URL is set |
| Proxy trust | A `cloudflared` name that resolved nowhere trusted no one, silently | Health (platform administrators) and `doctor` say so |
| Updater | Off by default, but nothing warned when it ran | Health, `doctor` and the installer warn; Settings › Updates offers `sudo ./stratumctl upgrade` before turning the updater on |
| Off-host logs, backups, pending reboot | Not checked | `doctor` warns when security events stay on the server, when no backup is newer than 2 days, none was ever test-restored, backups are not scheduled or the last scheduled one failed, and when Ubuntu needs a restart; Health shows the log warning |

### Restricting the console when the tunnel runs on another host

Docker publishes ports in its own iptables chains, so UFW rules do not apply to them. With cloudflared on another machine:

1. `sudo ./stratumctl set-listen 10.0.0.20` (this host's LAN address), so the console is not on every interface.
2. Allow only the tunnel host to reach it, in the `DOCKER-USER` chain (persist it with your firewall tooling):

   ```sh
   sudo iptables -I DOCKER-USER -p tcp --dport 8000 -m conntrack --ctorigdstport 8000 ! -s 10.0.0.5 -j DROP
   ```

   Add the same rule for port 8001, the Stratum Relay port ([two hostnames](cloudflare-tunnel.md#two-hostnames-two-ports)). Repeat with `ip6tables` if Docker publishes on IPv6.
3. Set `STRATUM_TRUSTED_PROXIES=10.0.0.5/32` in `.env` and `docker compose up -d`, so only the tunnel host may set the client address.
4. Check from another machine that port 8000 is refused, and that sign-in, the console terminal (WebSocket) and Stratum Relay reconnects still work through the public hostname. Undo with `sudo ./stratumctl set-listen all` and by deleting the rule.

Moving cloudflared onto this host (`./stratumctl set-tunnel HOSTNAME`) and `set-listen local` avoids the firewall rule altogether.

### Still open from this review

- **Updater design.** A short-lived updater started by an operator for one approved update (no standing Docker socket) needs a decision on how the Update now button should work without it.
- **Backup encryption and off-server copies.** Backups hold the installation key; encrypt them with a separately kept key before they leave the server, keep an offline copy and test a restore in a disposable environment. Not automated.
- **Off-host security events and alerting**, separate **Stratum Relay hostname** for machine traffic and **Cloudflare Access / Entra** in front of the console: operator choices, see [logging.md](logging.md), [cloudflare-tunnel.md](cloudflare-tunnel.md) and [sso.md](sso.md).
- **Stale-poll alerts** independent of the console (the health checks above only show a stopped process).

## December 26, 2026: what sign-in rests on

A review of the protocols, libraries and server setup under sign-in: passwords and one-time codes, passkeys, kept sessions, SAML 2.0, OpenID Connect, Cloudflare Access, cookies, client addresses and the server image. The protocol checks themselves needed no change: OpenID Connect uses the code flow with PKCE, state and nonce and accepts RS256 only; SAML reads only what the signature covers and binds each answer to one sign-in in one browser; passkeys need the person checked on the device.

| Area | Before | Now |
|---|---|---|
| Libraries | lxml 6.1.3 reads the XML of a SAML sign-in, before its signature can be checked. 6.2.0 and 6.2.1 fix memory errors in lxml and libxml2 (GHSA-59qx-3jjv-x996, GHSA-27mw-m39x-fm32, GHSA-23p9-v872-36p9). Stratum does not call the functions named there. cryptography 50.0.2 carried OpenSSL 4.0.3 | lxml 6.2.1, and cryptography 51.0.1 with OpenSSL 4.1.1 (1 December 2026). `pip-audit` had reported neither |
| Server image | The named packages were pinned, what they pull in was not, and nothing was checked against a hash | `requirements.lock` pins all of them with hashes and pip refuses anything else |
| Cookies | A page on a neighbouring name of the same domain could plant a sign-in cookie | `__Host-` names over https: only this exact address can set them. Everybody signs in once after the upgrade. Plain http and `localhost` keep the plain names |
| Account lockout | 50 failures from anywhere kept an account's owner out for 15 minutes | A browser that signed in with a password before has its own count (10 in 15 minutes) and pace, whatever strangers do. Its mark lasts 180 days, belongs to one account and opens nothing |
| IPv6 | Each address counted alone, and one customer has 2^64 of them | A /64 counts as one visitor |
| `CF-Connecting-IP` | Believed from every trusted proxy, also one that is not Cloudflare's and passes a visitor's own header on. That gave each guess a new address | Believed when `X-Forwarded-For` agrees, or names Cloudflare or a tunnel on the local network |
| Passwords | 14 characters, any | New ones made of common words, years, the username or keyboard runs are refused, also when an administrator or `db.py` sets them. Existing ones keep working |
| Plain http | Nothing said so | The sign-in page warns and links to the https address. Health reports it, and also when no second step is required |

### Still open here

- **The Stratum Relay** still has cryptography 50.0.2 (OpenSSL 4.0.3). Its list is named by the signed installers, so it moves with the next signed build.
- **A second step for Microsoft, Google, Duo and others** is the provider's: Stratum cannot see whether it asked for one. Require it there (in Entra ID, with a Conditional Access policy).
- **Known leaked passwords** are not looked up, because that would ask an outside service.
- The addresses of Cloudflare are a list in `security.py` (<https://www.cloudflare.com/ips/>). Check it once in a while.

## December 30, 2026: full audit

Sign-in, sessions, permissions, stored credentials, every changing API route, the code and its whole Git history (for secrets), the packages, images and build workflows. No way past the sign-in, no way across organizations and no secret in the code or its history was found. Passwords, one-time codes, passkeys, single sign-on, cookies and the encryption of stored credentials needed no change.

| Area | Before | Now |
|---|---|---|
| SAML sign-in | With a SAML method on, anyone who could reach the sign-in page could start a sign-in and post a response built to be slow: checking the signature of one of 150 KB took close to five minutes of a processor. signxml 5.6.2, published on the day of this audit, has limits of its own | `sso._check_shape` refuses such a response before its signature is looked at, in about 0.02 seconds. A response that the signature schema does not allow is refused instead of failing |
| SAML metadata | Every response that did not verify made the server read the identity provider's metadata again | At most once a minute for each method |
| Request size | The server read a whole request into memory before it looked at who sent it | `body_limit.py`: 64 KB for sign-in, 600 KB for a SAML response, 1 MB without a valid session, 16 MB with one. Image uploads go to a file in chunks and need a valid session above 1 MB |
| User names in logs | Viewers see `***`, but a search for the name found the line | A viewer's search looks only at what the viewer is shown |
| SSH console behind the older Access gate (`set-sso`) | The console's WebSocket did not ask for the Access token. It still needed a session and its one-time ticket | It asks for it, as every page does |
| Updater, backup and database images | Packages by version only, and what they pull in not at all. The updater has the Docker socket and the backups | `requirements-updater.lock` and `requirements-ha.lock`, with hashes. pip refuses anything else |
| Base images | `python:3.12` and `postgres:17-bookworm` by tag: whatever a server had fetched first, without later fixes | Named by digest in the Dockerfiles, so what is tested is what runs, and a newer one comes with an update |
| websockets | 17.3 | 17.4 on the server, which refuses a message in too many fragments |

Packages: `pip-audit` finds nothing known in the four lock files, no pinned version is withdrawn, and none is among the packages reported as taken over in December 2026. OpenSSL's three issues of 22 December 2026 are rated low and are in parts Stratum does not use; no release of cryptography has the fix yet.

### Still open here

- **signxml 5.6.2 or later** once it has been out for a while.
- **The Stratum Relay** still has cryptography 50.0.2 and websockets 17.3, and the Windows build has Pillow 13.0.0 (GHSA-rr9w-vmjp-9cg9, no fixed version yet, only used while building). They are named by the signed installers and move with the next signed build. No known issue affects a relay through them.
- **The repository decides what servers run.** `./stratumctl upgrade` and the updater run what is on `main`, without checking a signature. Protect the GitHub account with a passkey, protect `main`, and turn on secret scanning.
- **Base images**: take the newest digest of the same tag with a release now and then.
