# Security model and internet exposure

This page records the December 2026 review done before publishing Stratum on the internet (see [Cloudflare Tunnel](cloudflare-tunnel.md)), what changed, and what is still open. It complements [administration](administration.md) (tenant isolation) and [connectors](connectors.md).

## Already sound (kept)

- **Tenant and site isolation.** Every route resolves the organization and site scope per request (`tenancy.context`) and every read or write filters by `tenant` and site in SQL. Delegation rules stop site administrators from granting more than they have.
- **RBAC on routes.** Each API route either checks `require_admin` (with `organization=` or `platform=` where needed) in the route or in the module it calls, or filters to the caller's scope. Reviewed route by route, including backups, ChangeGuard, vPC, discovery, connectors, updates and alerts.
- **Secrets at rest.** Device credentials, AP and wired reports and configuration versions are Fernet-encrypted with the installation key. Passwords use scrypt (N=32768, r=8, p=3). Session tokens, pairing codes and console tickets are stored only as SHA-256 hashes.
- **SSH console.** Off unless a grant file names the account, device and purpose; single-use tickets bound to the session; verified host keys; device lock shared with vPC; WebSocket origin checked.
- **Updater.** Runs only from a separate opt-in container. The API only writes a request file; the updater applies only the commit it fetched itself, backs up first and rolls back on failed health checks.
- **Connector pairing.** One-hour, single-use codes stored as hashes and spent in the same transaction that binds the certificate; site keys never leave the site; the hub derives scope on every exchange and sites check their own management ranges before any device read.
- **Dependencies.** `pip-audit` against the PyPI advisory database found no known vulnerabilities in `requirements.txt` (16 Dec 2026).

## Fixed in this change

| Area | Before | Now |
|---|---|---|
| Brute force | One global limit of 20 sign-ins a minute: anyone could lock everyone out, and passwords could be guessed at that rate | Failures counted in the database per address (20 / 15 min), per account and address (5 / 15 min) and per account (50 / 15 min); 10 attempts a minute per address; at most 4 scrypt hashes at once (each uses 64 MiB) |
| Second factor | none | TOTP (RFC 6238) with QR setup, 10 single-use recovery codes, replay protection, re-authentication to turn on or off. `STRATUM_REQUIRE_MFA=all|admins|off` (default `all` with an https public URL). Accounts that must use it can only set it up after the password; nothing else works until they do. `./stratumctl reset-mfa NAME` for a lost phone |
| Sessions | 8 h fixed, never idle-expired, no self-service | Also end after 30 minutes idle (`STRATUM_SESSION_IDLE`); change password and "sign out other sessions" end every other session; turning on two-step sign-in ends other sessions |
| Cookies behind a proxy | `Secure` only when `LOCAL_HTTP` was not 1, which the Compose default set to 1 | `Secure` whenever `STRATUM_PUBLIC_URL` is https (or `LOCAL_HTTP` is not 1), explicit `Path=/`, `SameSite=Strict`, `HttpOnly` |
| CSRF | custom header on non-GET | also refuses another origin (`Origin`) and `Sec-Fetch-Site` other than same-origin |
| Headers | CSP, nosniff, no-store | adds `object-src 'none'`, `form-action 'self'`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, COOP, CORP, `Permissions-Policy`, HSTS on https; no `Server` header |
| Client addresses | the proxy's address for everyone | `CF-Connecting-IP` / `X-Forwarded-For` only from `STRATUM_TRUSTED_PROXIES` (default: the `cloudflared` container); logged with sign-ins |
| API schema | `/openapi.json` public | needs a session |
| Console WebSocket behind TLS proxy | refused (scheme was ws) | accepts the public origin |
| SSH to devices | asyncssh defaults, including SHA-1 key exchange, MACs and ssh-rsa signatures | SHA-2 only unless `STRATUM_SSH_LEGACY=1` |
| Connector TLS | Python defaults (TLS 1.2 also allowed CBC and DHE suites) | ECDHE with AEAD only, no compression or renegotiation |
| HTML escaping | `&` and `<` only, so quotes in device-reported names could break out of attributes (inline scripts were still blocked by the CSP) | also `>`, `"` and `'` |
| Containers | non-root | also read-only root file system, `/tmp` tmpfs, all capabilities dropped, `no-new-privileges` for api, worker, hub, changeguard and cloudflared |
| Connectors through Cloudflare | impossible (mTLS ends at the edge) | signed, end-to-end encrypted channel, see [Cloudflare Tunnel](cloudflare-tunnel.md#why-not-mutual-tls-through-the-tunnel) |

## Still open

- **First sign-in enrolment.** Where two-step sign-in is required, the first person to sign in with an account's password sets up its authenticator. Create accounts with strong passwords and have people enrol right away.
- **The updater container mounts the Docker socket** (root on the host). Keep the `updater` profile off on internet-facing hosts unless you need it.
- **Helm and `k8s.yaml`** do not yet set the new variables or a read-only root file system; set `STRATUM_PUBLIC_URL`, `STRATUM_TRUSTED_PROXIES` and `STRATUM_REQUIRE_MFA` yourself there.
- **Rate limits are per API replica's database**, so they hold across restarts and replicas; the per-minute pacing is per process.
- **Single sign-on.** SAML 2.0 and OpenID Connect sign-in methods (Microsoft 365, Duo, Okta, Google Workspace and others), with groups mapped to access, are set up with a guided setup on Settings → Authentication; see [sso.md](sso.md). Local accounts remain the break-glass path. Cloudflare Access (for example with Duo) can still sit in front; `./stratumctl set-sso TEAM AUD` makes Stratum verify the Access token so the console cannot be reached around it.
- **Connector client certificates** still have no renewal (825 days); pair again before expiry (Health warns 30 days ahead).

## Protocols in use

| Link | Protocol |
|---|---|
| Browser → Cloudflare | HTTPS with Cloudflare's certificate (set minimum TLS 1.2, Always Use HTTPS); HSTS from Stratum |
| Site connector → hub, direct | TLS 1.2+ with mutual certificates, TLS 1.2 limited to ECDHE with AES-GCM or ChaCha20-Poly1305; TLS 1.3 preferred |
| Site connector → hub, tunnel | the same TLS to Cloudflare, plus X25519 + HKDF-SHA256 + AES-256-GCM inside, ECDSA P-256 signatures |
| Stratum → switches, HTTPS | TLS 1.2+ with certificate verification (`DEVICE_CA` for private CAs), or a SHA-256 certificate pin an administrator confirmed for a self-signed certificate |
| Stratum → switches, SSH | verified host keys; Curve25519/ML-KEM/ECDH/DH-SHA2 key exchange, AES-GCM/ChaCha20/AES-CTR, SHA-2 MACs, Ed25519/ECDSA/RSA-SHA2 host keys. SHA-1 algorithms only with `STRATUM_SSH_LEGACY=1` (older IOS 15 switches may need it) |
| Passwords | scrypt; one-time codes TOTP SHA-1 per RFC 6238 (what authenticator apps support) |
| Data at rest | Fernet (AES-128-CBC + HMAC-SHA256) with the installation key |

Static checks: Bandit reports no injection, shell or deserialization issues (its SQL warnings are constant table names). Browser output escaping now covers quotes too, and the CSP blocks inline scripts as a second layer.
