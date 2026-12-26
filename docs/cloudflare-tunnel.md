# Publish Stratum through Cloudflare Tunnel

Stratum can be published at `https://stratum.example.net` through a Cloudflare Tunnel. The server opens no inbound port. The console and the remote-site Stratum Sensor channel share the same hostname on 443, so remote sites point at the tunnel too.

```text
browser ──https──▶ Cloudflare edge ──tunnel──▶ cloudflared ──http──▶ api:8000 ─┬─ console and API
site connector ──wss──▶ Cloudflare edge ──tunnel──▶ cloudflared ──▶ api:8000 ──┴─ /stratum/connector/v1
                                                                                   /stratum/site/*
```

## One hostname, two kinds of client

You use `https://stratum.example.net` in a browser like a cloud dashboard. Stratum Sensors use the same hostname and port. Stratum tells them apart by path and by how they authenticate, so nothing has to be split:

| Path | Who | How it is protected |
|---|---|---|
| `/`, the console and its JSON API | people in a browser | password plus two-step sign-in, session cookie (`Secure`, `HttpOnly`, `SameSite=Strict`), CSRF header and origin checks, sign-in limits |
| `/stratum/connector/v1` (WebSocket) | Stratum Sensors | no cookies or passwords: the site proves its certificate's key inside an encrypted channel; unpaired or revoked keys are closed at once |
| `/stratum/site/*` | site installers | a pending one-time pairing code, or a request signed by a paired site's key |

A browser session cannot use the Stratum Sensor channel, and a Stratum Sensor key cannot sign in to the console.

## Two hostnames, two ports

Give remote sites their own hostname when the dashboard and the Stratum Sensors have separate Cloudflare tunnels, or when only the dashboard sits behind Cloudflare Access. One Stratum app then listens on two ports:

| Hostname (example) | Cloudflare service | Serves |
|---|---|---|
| `app.example.net` | `http://SERVER:8000` | The dashboard, its API and the terminal. Stratum Sensor traffic gets 404 |
| `connect.example.net` | `http://SERVER:8001` | Only `/stratum/connector/`, `/stratum/site/` and `/health`. Everything else gets 404 |

Browsers and site installs always use `https://` on 443: Cloudflare ends HTTPS and passes the request on to the port. Setup codes and install commands say `https://connect.example.net`, never a port.

```sh
# your own cloudflared, one or two tunnels, on this or another machine
sudo ./stratumctl set-tunnel app.example.net --connector connect.example.net --own-cloudflared
# the bundled cloudflared: one tunnel with two public hostnames (http://api:8000 and http://api:8001)
sudo ./stratumctl set-tunnel app.example.net --connector connect.example.net
```

- For `SERVER`, use `localhost` when cloudflared runs on the Stratum host. From another machine use the server's address, publish the ports with `./stratumctl set-listen ADDRESS`, and allow only cloudflared to reach both ports ([security.md](security.md)).
- `STRATUM_PORT` and `STRATUM_CONNECTOR_PORT` in `.env` change the ports on the host.
- Sites paired under the earlier hostname keep working: it stays in `CONNECTOR_ALIASES`, and the dashboard port still answers Stratum Sensors that use it. Leave that hostname in Cloudflare until those sites are moved ([below](#moving-existing-sites)), then remove it from `CONNECTOR_ALIASES`.
- `connect.example.net` needs no Access application. If a wildcard application covers it, add a **Bypass** policy.
- Until you run the command, Stratum Sensors keep working on 8000 as before. Port 8001 is ready either way.

## Set it up

1. In the Cloudflare dashboard, open **Zero Trust → Networks → Tunnels → Create a tunnel**, choose **Cloudflared**, name it, and copy the token from the install command it shows (the long string after `--token`).
2. On the tunnel's **Public hostnames** tab, add your hostname (for example `stratum.example.net`) with service type **HTTP** and URL **`api:8000`**. No path rule is needed: everything goes to the API.
3. On the Stratum host:

   ```sh
   # new install
   curl -fsSL https://raw.githubusercontent.com/smontgomery-dev/stratum/main/install.sh | sudo sh -s -- --tunnel stratum.example.net
   # existing install
   ./stratumctl set-tunnel stratum.example.net
   ```

   Either asks for the token (hidden), or reads `CLOUDFLARE_TUNNEL_TOKEN`. Pasting Cloudflare's whole install command also works: the last word is used. On Windows, set `$env:STRATUM_TUNNEL = 'stratum.example.net'` before running `install.ps1`.

`set-tunnel` writes these settings to `.env` and starts the `cloudflared` container (profile `tunnel`):

| Setting | Value | Effect |
|---|---|---|
| `CLOUDFLARE_TUNNEL_TOKEN` | the token | `cloudflared` connects outbound to Cloudflare |
| `STRATUM_PUBLIC_URL` | `https://stratum.example.net` | Secure cookies, HSTS, the only accepted browser origin besides the request's own host (the terminal WebSocket follows the same rule, HTTPS only) |
| `CONNECTOR_HOST` | `stratum.example.net` | The name in the hub certificate and in site install commands |
| `CONNECTOR_TUNNEL` | `1` | The API serves the Stratum Sensor channel and the install files |
| `CONNECTOR_DEDICATED` | `0`, or `1` with `--connector` | `1`: Stratum Sensors use port 8001 only |
| `CONNECTOR_BIND` | `127.0.0.1` | The direct hub listener (if the `connectors` profile runs) stays off the network |
| *(default)* | | With an https public URL every account sets up two-step sign-in at its next sign-in, unless Cloudflare Access is verified (`set-sso`). Override with `./stratumctl set-mfa all\|admins\|off` |

`STRATUM_TRUSTED_PROXIES` defaults to `cloudflared` (the Compose service name), so `CF-Connecting-IP` and `X-Forwarded-For` are believed only from that container. Sign-in limits and the audit log then use each visitor's real address. Nothing else can set those headers.

Turn it off with `./stratumctl tunnel off`.

### You already run cloudflared

If your own cloudflared (on another machine, or outside Stratum's Compose project) already publishes the console, do not start a second one. Run:

```sh
cd /opt/stratum && sudo ./stratumctl set-tunnel stratum.example.net --own-cloudflared
```

Use the console's public hostname, or another hostname whose Cloudflare service points at the same place. It needs no token and starts no container: it sets `CONNECTOR_TUNNEL=1`, `CONNECTOR_HOST` and `CONNECTOR_BIND=127.0.0.1`, keeps `STRATUM_PUBLIC_URL` if it is set, restarts Stratum, and checks that `https://HOST/stratum/connector/v1` answers through Cloudflare. `tunnel off` restores the direct hub.

Also set `STRATUM_TRUSTED_PROXIES` in `.env` to the address of each machine that runs cloudflared, for example `10.0.0.5/32,10.0.0.6/32`, and run `docker compose up -d`. The default names the bundled container, which does not run here, so every visitor would share the tunnel's address in sign-in limits and logs.

### Cloudflare settings that matter

- **SSL/TLS:** the edge serves HTTPS. Use **Always Use HTTPS** and a minimum TLS version of 1.2.
- **Bot Fight Mode / Super Bot Fight Mode** can challenge the Stratum Sensor and `curl`. Leave it off for this hostname, or add a WAF skip rule for the path prefix `/stratum/`.
- **Cloudflare Access (recommended for the console):** see [Single sign-on with Duo](#single-sign-on-with-duo-cloudflare-access) below.
- **WAF rate limiting** on `POST /login` (for example 20 requests per minute per IP) adds an edge limit in front of Stratum's own.

## Single sign-on with Duo (Cloudflare Access)

Put the console behind your identity provider without touching the Stratum Sensors. The idea: one Access application protects the whole hostname with Duo, and a second, more specific application for the `/stratum/` path lets Stratum Sensors through. Cloudflare applies the most specific path, so the Stratum Sensor path does not inherit the Duo rule.

1. **Duo as the identity provider.** In Zero Trust, **Settings → Authentication → Login methods → Add new**, choose SAML (or OIDC) and enter the values from Duo's Cloudflare/Generic SAML application (Duo Admin Panel → Applications → Protect an application → Cloudflare or Generic SAML Service Provider). Test it from the Cloudflare page.
2. **The console.** **Access → Applications → Add → Self-hosted**, domain `stratum.example.net` (no path), login method Duo, and an **Allow** policy for your people (for example emails ending in your domain, or a Duo group). Copy the application's **AUD tag** from its overview.
3. **The Stratum Sensor path.** Add a second self-hosted application for `stratum.example.net` with path `stratum/` and one policy:
   - **Bypass, Everyone** (simplest). Safe here: every Stratum Sensor proves its own key inside an encrypted channel, unpaired keys are refused, and install files need a one-time pairing code or a paired key. Or:
   - **Service Auth** with a service token (stricter: only holders of the token reach the path). Give it to each site at install time: `sudo CF_ACCESS_CLIENT_ID=… CF_ACCESS_CLIENT_SECRET=… sh stratum-site.sh …` (Windows: set `$env:CF_ACCESS_CLIENT_ID` and `$env:CF_ACCESS_CLIENT_SECRET` first). The site keeps them in its `.env` and sends them on every connection and download.
4. **Tell Stratum to insist on it:** `./stratumctl set-sso TEAM AUD` (TEAM is your Zero Trust team name, as in `TEAM.cloudflareaccess.com`). Stratum then verifies the signed `Cf-Access-Jwt-Assertion` token (RS256, issuer, audience, expiry, keys from your team's certificate endpoint) on every console request that arrives through the tunnel, so a misconfigured Access rule cannot expose the console. `/stratum/` and `/health` are exempt, and so are local requests that do not come through the tunnel (health checks, the updater).

Stratum's own sign-in still applies after Duo. With `set-sso`, its built-in two-step sign-in defaults to off because Duo already asks for a second factor. Turn it back on with `./stratumctl set-mfa all` (or `admins`) if you want both. If you add SSO later, nothing changes for paired sites as long as step 3 is in place before step 2 is switched on.

## Remote sites through the tunnel

In **Sites → Stratum Sensors**, the install command now targets `https://stratum.example.net` and uses normal public certificate checks (no `-k` and no key pin, because the site sees Cloudflare's certificate). The downloaded script is still verified against the SHA-256 embedded in the command, and the script verifies the bundle's SHA-256, so what runs is exactly what the console showed.

### Windows app through the tunnel

MSI 0.5.0 and later pair through the tunnel. In **Sites → Stratum Sensors** choose **Create setup code**, pick the **Windows app** tab and **Copy setup code**. On a tunnel hub the code starts with `https://` and the tunnel hostname. Paste it into the app's guided setup; the app pairs, tests and runs over the same channel as Docker sites. Older MSIs pair over direct TLS only: install 0.5.0 over them.

The app cannot send a Cloudflare Access service token, so if Access protects the hostname, give `/stratum/` a **Bypass** policy (or no Access application) and keep the WAF and Bot Fight Mode skip for that path.

### Why not mutual TLS through the tunnel?

Direct Stratum Sensors authenticate with client certificates in the TLS handshake. Cloudflare terminates TLS at its edge, so the hub never sees the site's certificate and the site never sees the hub's. Cloudflare's own mTLS for client certificates needs an Enterprise plan or Cloudflare-issued certificates, and it would still end at Cloudflare.

Stratum keeps the same certificates and keys and moves the proof inside the WebSocket instead (`connector_link.py`):

1. The site sends a fresh X25519 key and nonce.
2. The hub answers with its own X25519 key and nonce, its certificate and CA, and an ECDSA signature by the hub key over the whole exchange.
3. The site checks the CA (against the pin in its install token, or the `ca.pem` saved when it paired), that the hub certificate was issued by it, is current and names `CONNECTOR_HOST`, and the signature. Only then does it continue.
4. Both derive AES-256-GCM keys from the X25519 secret (HKDF over the transcript). Every later frame is encrypted with a per-direction counter, so a relay cannot read, change, replay or reorder frames.
5. Inside the channel, the site sends its certificate and a signature by its key over the transcript. The hub checks the certificate against its CA and looks up its fingerprint exactly as it does for mutual TLS (paired, not revoked, one site).

The site's signature in step 5 is made wherever its key lives. With a TPM (Windows or Linux) the key never leaves the chip: the Stratum Sensor asks the TPM to sign the transcript, so nothing that could be copied from the site's disk can open this channel from another computer. See [connector-security.md](connector-security.md#key-protection). Since 2026-12-22 a Stratum Sensor with a protected key uses this same channel on a direct hub too, after ordinary TLS has checked the hub's certificate.

Pairing works the same way: the hub proves its key before the site sends the one-time code and its certificate request, and the code travels encrypted. Paired sites fetch updated install files with a request signed by their key (valid five minutes) instead of a client certificate.

### Keeping the link healthy through Cloudflare

- **Keepalive:** the Stratum Sensor talks to the hub every 1.5 seconds and sends WebSocket pings every 20 seconds, well inside Cloudflare's 100-second idle limit. When Cloudflare restarts an edge and drops the WebSocket, the Stratum Sensor reconnects within seconds with a fresh key exchange.
- **Large messages:** inside the encrypted channel, messages larger than 512 KiB (a big routing table, a software image stream, a busy syslog batch) are split into records and joined again on the other side. Each record is encrypted and authenticated in order, so a relay cannot drop, reorder or splice them. Hubs and Stratum Sensors from before this release keep using single records with each other.
- **Clear diagnostics:** when Cloudflare refuses the connection, the Stratum Sensor's own log (`docker compose logs` at the site, or the Windows status panel) says why: `cloudflare-blocked` (Bot Fight Mode or a WAF challenge; add the skip rule for `/stratum/`), `cloudflare-origin` (Cloudflare could not reach Stratum: 502 to 504, 520 to 524 or 530; check `cloudflared` and the API), `no-connector-path` (404: tunnel mode is off on the server; run `./stratumctl set-tunnel HOSTNAME`, with `--own-cloudflared` if you run cloudflared yourself) or `refused` (401/403 from Access: check the service token or the Bypass policy), as event `connector.link.blocked`.
- **Handshake limit:** the server works on at most 64 new tunnel handshakes at a time (`CONNECTOR_HANDSHAKES`) and asks the rest to retry, so a burst of reconnects after an outage cannot starve the console.
- **Certificates:** each connection re-proves the site's current certificate, and sessions last at most 12 hours. [Rotation](connectors.md#certificate-rotation) works the same through the tunnel and the direct hub.
- **Proxies:** a site behind an HTTP proxy sets `CONNECTOR_PROXY` (see [Stratum Sensors](connectors.md#outbound-proxy)). The tunnel channel's own checks do not depend on the proxy.

### Trade-offs

| | Direct hub (TCP 443, mutual TLS) | Through Cloudflare Tunnel |
|---|---|---|
| Inbound port | 443 open to sites | none |
| Who sees traffic | only hub and site | Cloudflare relays ciphertext of the channel; console traffic is visible to Cloudflare as with any proxied site |
| Site authentication | client certificate in TLS | the same certificate, proven by signature inside the channel |
| Hub authentication | pinned key in TLS | the same key, proven by signature inside the channel, plus Cloudflare's public certificate |
| Forward secrecy | TLS 1.2+/1.3 | X25519 per connection |
| Extra limits | none | Cloudflare WebSocket idle timeout (100 s; the Stratum Sensor talks every 1.5 s), Bot Fight Mode must allow it |
| Hardened by | firewall source allow-lists | Access Service Auth token or Bypass on `/stratum/`, WAF |

What is not covered: the console itself, like any site behind Cloudflare, is decrypted at Cloudflare's edge. Device credentials, configurations and observations sent to sites stay inside the encrypted Stratum Sensor channel; device credentials typed into the console travel through Cloudflare inside the HTTPS session. If that is not acceptable, keep the console on a private network and publish only the Stratum Sensor path, or use the direct hub.

### Moving existing sites

Sites paired with the direct hub keep their certificate. To move one, set the hub behind the tunnel, then on the site run `sudo sh /opt/stratum-site/install.sh` once while the direct hub is still reachable. The new script switches the site to `CONNECTOR_TRANSPORT=tunnel`. Sites with operator-managed certificates still need the direct hub. A Windows app moves by running **Guided setup** again with a new setup code.

## Limits

- The tunnel uses the hub's built-in CA (`connector-pki` in the state volume). Operator-managed hub certificates keep working on the direct listener only.
- Not yet run against a live Cloudflare account from this repository's tests. The tests run the same code path through a TLS-terminating front end on loopback.
