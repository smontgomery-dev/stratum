# Read-only API for other applications

Other applications (for example Colony) read Stratum's monitoring data from `/api/v1` with a token. No user account, password or session is involved, and tokens do not count against the sign-in limit.

- **Read-only.** Only `GET` routes exist under `/api/v1`. A token is accepted nowhere else, so it cannot change a device, a setting or an account.
- **Scoped.** A token reads one organization, or one site in it.
- **Stored hashed, shown once.** Stratum keeps the SHA-256 hash of the token and its last four characters. Copy the token when it is shown.
- **Revocable, with an expiry.** Choose 7, 30, 90, 180 or 365 days, or no expiry. Revoking takes effect on the next request.
- **Stable.** Fields may be added within v1. Nothing is renamed or removed without a new `/api/v2`. The published schema is [api-v1.openapi.json](api-v1.openapi.json), and the test suite fails if the routes drift from it.

## Create a token

**Settings › API access › Read-only API tokens** (platform administrators). Give it a name, an expiry, an organization and optionally a site, then **Create token**. The token (`stm_…`) is shown once. The list shows each token's scope, creator, expiry and when it was last used (updated at most once a minute), with **Revoke**.

Send it on every request:

```sh
curl -s https://stratum.example.lan/api/v1/summary \
  -H "Authorization: Bearer stm_..."
```

A wrong, expired or revoked token gets `401` with `WWW-Authenticate: Bearer`. Repeated wrong tokens from one address get `429` for a minute and are logged as `auth.token.rejected` (1209).

## Endpoints

| Route | Returns |
|---|---|
| `GET /api/v1/summary` | One row per device in scope, plus totals. `?site=<name>` narrows an organization token to one site. |
| `GET /api/v1/sites` | Sites in scope with device totals. |
| `GET /api/v1/devices/{id}` | One device: the summary row plus `interfaces` (port, state, speed, description, VLAN). |
| `GET /api/v1/token` | What the token is: name, organization, site, expiry. Useful as a connection test. |
| `GET /api/v1/openapi.json` | The OpenAPI 3.1 schema for the routes above. |

The console's own session can call the same routes, which is handy for trying them in a browser.

### Summary row

```json
{
  "id": "4f0c…", "name": "core-1", "site": "HQ", "platform": "nxos", "role": "switch",
  "status": "online", "stale": false, "reason": null,
  "last_poll": 1797656400, "last_ok": 1797656400, "next_poll": 1797656520,
  "release": "10.3(4a)", "model": "N9K-C93180YC-FX", "serial": "FDO…",
  "uptime_seconds": 864000, "booted_at": 1796792400,
  "ports": {"total": 54, "up": 31, "down": 21, "disabled": 2},
  "access_points": null, "clients": null
}
```

- `status` is the result of the last poll: `online`, `partial` (some data unavailable), `error`, `pending` (not polled yet) or `ignored` ([marked offline](offline.md) in Stratum, not polled).
- `stale` is `true` when the next poll is more than 60 seconds overdue (`stale_after_seconds` in the response). The other fields are then the last values reported. This is the same rule the console uses.
- `last_ok` is the last successful (online or partial) poll; a failed poll does not move it.
- `uptime_seconds` is as of `last_poll`; `booted_at` is `last_poll - uptime_seconds`. Both are `null` on platforms that do not report uptime (Dell OS10, ArubaOS-Switch, ArubaOS 8).
- `ports` counts interfaces by link state: `up` (up or connected), `disabled` (administratively shut down), `down` (everything else, including err-disabled). `null` for controllers.
- Controllers (`role: "controller"`) have `access_points` `{joined, total}` and `clients` instead of `ports`.
- Times are Unix seconds (UTC).

## Status webhooks

**Settings › API access › Status webhooks** posts to an address of yours whenever a device in scope changes state:

| From | To |
|---|---|
| online | error |
| error | online |
| online or error | stale |
| stale | online or error |

`partial` counts as online. Stratum checks every 15 seconds, so a change is sent within about 20 seconds of the poll that found it. The first check after adding a webhook, and the first poll of a new device, only set the starting point.

The body is JSON:

```json
{
  "id": "9b1e…", "event": "device.status_changed", "stamp": 1797656410,
  "organization": "default", "from": "online", "to": "error",
  "device": { …the summary row… }
}
```

**Send test** posts `{"event": "webhook.test", …}`.

Each request carries:

| Header | |
|---|---|
| `X-Stratum-Event` | `device.status_changed` or `webhook.test` |
| `X-Stratum-Delivery` | The event id. A retry repeats it, so ignore ids you have already handled. |
| `X-Stratum-Timestamp` | Unix seconds when this attempt was sent |
| `X-Stratum-Signature` | `sha256=` + HMAC-SHA256 of `<timestamp>.<raw body>` with the signing secret |

The signing secret (`whsec_…`) is shown once when the webhook is added. To check a delivery:

```python
import hashlib, hmac, time


def valid(secret: str, headers, body: bytes) -> bool:
    stamp = headers["X-Stratum-Timestamp"]
    if abs(time.time() - int(stamp)) > 300:
        return False
    expected = (
        "sha256="
        + hmac.new(
            secret.encode(), stamp.encode() + b"." + body, hashlib.sha256
        ).hexdigest()
    )
    return hmac.compare_digest(expected, headers["X-Stratum-Signature"])
```

Any `2xx` answer counts as delivered. Otherwise Stratum retries after 1, 2, 4, 8 and 16 minutes, then gives up; the webhook row shows the last problem (for example `HTTP 500` or `Could not connect`). Requests time out after 10 seconds and do not follow redirects or use the server's HTTP proxy settings. Deliveries are logged as `alert.webhook.delivered` (1503) and `alert.webhook.failed` (1504) without the address.

Addresses may be `http://` or `https://`. Use `https://` unless the receiver is on a network you trust.

## Reaching Stratum from the LAN

The Compose stack publishes the console on `127.0.0.1:8000` only. For another server on the LAN (Colony calls Stratum from its server, so no CORS change is needed), put a TLS reverse proxy in front of it on the Stratum host. The proxy forwards everything to `127.0.0.1:8000`; nothing else changes.

**Caddy** (simplest; `tls internal` uses Caddy's own CA, so trust its root certificate on the Colony server, or give Caddy a certificate from your internal CA):

```caddyfile
stratum.example.lan {
    tls internal
    reverse_proxy 127.0.0.1:8000
}
```

**nginx**:

```nginx
map $http_upgrade $connection_upgrade { default upgrade; '' close; }

server {
    listen 443 ssl;
    server_name stratum.example.lan;
    ssl_certificate     /etc/ssl/stratum.example.lan.crt;
    ssl_certificate_key /etc/ssl/stratum.example.lan.key;

    location / {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        # The device terminal uses WebSockets.
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
    }
}
```

Then, in `/opt/stratum/.env`:

```sh
LOCAL_HTTP=0
STRATUM_PUBLIC_URL=https://stratum.example.lan
# The address the proxy reaches Stratum from, so client addresses and sign-in limits use the real caller.
# For a proxy on the same host through the published port this is the Docker bridge gateway.
STRATUM_TRUSTED_PROXIES=cloudflared,172.16.0.0/12
```

and apply it with `cd /opt/stratum && sudo docker compose up -d`. If the proxy runs on another machine, also set `STRATUM_LISTEN` to the Stratum host's LAN address and allow only the proxy to reach port 8000 (see [install.md](install.md)).

Check from the Colony server:

```sh
curl -s https://stratum.example.lan/api/v1/token -H "Authorization: Bearer stm_..."
```

With Cloudflare Access in front of the console, requests to `/api/v1/` that carry a bearer token skip the Access check; everything else still needs it.
