# Logging and event types

Every Stratum service (api, worker, hub and site connectors) writes structured logs through `events.py`. Each record has a defined **event type** from a fixed catalog, so you can filter, alert and search on names instead of free text.

## Where logs go

| Destination | What | How to read it |
|---|---|---|
| Container output (stderr) | Every record at `STRATUM_LOG_LEVEL` and above | `docker compose logs api worker hub` (or `-f` to follow). One JSON object per line, or readable text with `STRATUM_LOG_FORMAT=text`. |
| **System log** page (Operations → More) | Warnings, errors and the key events marked below, from all services | Platform administrators. Filter by level, category, time and text. Kept `STRATUM_EVENT_DAYS` (30) days. |
| Your SIEM (optional) | Every record | `STRATUM_LOG_FORWARD=tls://siem.example.net:6514` ships RFC 5424 messages over TLS (RFC 5425, octet-counted). The certificate and host name are verified against the system store or `STRATUM_LOG_FORWARD_CA`; set `STRATUM_LOG_FORWARD_CERT` and `_KEY` for mutual TLS. `tcp://` and `udp://` work too, but log a `system.insecure_transport` warning. |

A JSON record looks like this:

```json
{"ts":"2026-12-16T20:54:11.423Z","level":"warning","service":"api","event":"auth.login.failed","category":"auth","message":"Sign-in failed","request_id":"4fbcc058ed71c1ed","actor":"bob","fields":{"action":"login failed","ip":"198.51.100.7"}}
```

## Finding the cause of an error

Every API response carries an `X-Request-ID` header. When the console shows "Stratum hit an internal error. Reference 4fbcc058ed71c1ed", search the System log (or `docker compose logs api | grep 4fbcc058ed71c1ed`) for that reference. The `http.error` record holds the route and the traceback. Database errors never include bound values (the engine runs with `hide_parameters`), so tracebacks carry no secrets or device data.

For more detail, set `STRATUM_LOG_LEVEL=debug` in `.env` and restart. Debug adds every read request and connector exchange failure tracebacks. Set it back to `info` afterwards.

## What is never logged

Fields whose names look like secrets (password, secret, token, cookie, authorization, key, credential, csr, code) are replaced with `[redacted]` before any handler sees them. Values are truncated to 512 characters and control characters are removed. Device output, configurations, request bodies, webhook URLs and SNMP secrets are not passed to the logger. Syslog message text from devices is stored separately (see [syslog](syslog.md)) with passwords, secrets and community strings redacted.

## Settings

| Variable | Default | Meaning |
|---|---|---|
| `STRATUM_LOG_FORMAT` | `json` | `json` or `text` |
| `STRATUM_LOG_LEVEL` | `info` | `debug`, `info`, `warning`, `error` |
| `STRATUM_EVENT_STORE` | `1` | `0` turns off the System log table |
| `STRATUM_EVENT_DAYS` | `30` | System log retention |
| `STRATUM_LOG_FORWARD` | empty | `tls://host:6514`, `tcp://host:514` or `udp://host:514` |
| `STRATUM_LOG_FORWARD_CA`, `_CERT`, `_KEY` | empty | Files inside the container for TLS forwarding |

## Event types

Names are `<category>.<subject>[.<outcome>]`. Records from ordinary `logging` calls use `app.log`. Rows marked "not stored" go to the container output only.

| Event | Category | Level | Meaning |
|---|---|---|---|
| `alert.delivered` | alert | info | Alert delivered |
| `alert.evaluation.failed` | alert | error | Alert evaluation failed |
| `alert.failed` | alert | warning | Alert delivery failed |
| `http.error` | api | error | Request failed with an internal error |
| `http.request` | api | info | Request served | (not stored)
| `http.slow` | api | warning | Slow request |
| `audit.change` | audit | info | Configuration change in Stratum |
| `auth.login.blocked` | auth | warning | Sign-in blocked after repeated failures |
| `auth.login.failed` | auth | warning | Sign-in failed |
| `auth.login.setup` | auth | info | Signed in, two-step setup required |
| `auth.login.succeeded` | auth | info | Signed in |
| `auth.logout` | auth | info | Signed out |
| `auth.mfa.changed` | auth | info | Two-step sign-in changed |
| `auth.password.changed` | auth | info | Password changed |
| `auth.sessions.revoked` | auth | info | Sessions revoked |
| `connector.connected` | connector | info | Site connector connected |
| `connector.disconnected` | connector | info | Site connector disconnected |
| `connector.enrolled` | connector | info | Site connector paired |
| `connector.exchange.failed` | connector | error | Connector exchange failed |
| `connector.link.down` | connector | warning | Hub link unavailable |
| `connector.tunnel.unavailable` | connector | warning | Connector tunnel unavailable |
| `connector.update.confirmed` | connector | info | Connector update confirmed |
| `connector.update.rejected` | connector | warning | Connector update rejected |
| `connector.update.staged` | connector | info | Connector update staged |
| `check.failed` | poll | warning | Connection test worker error |
| `poll.failed` | poll | warning | Device poll failed |
| `poll.recovered` | poll | info | Device poll recovered |
| `poll.worker.failed` | poll | error | Polling worker error |
| `connector.link.certificate` | security | error | Hub certificate rejected |
| `connector.rejected` | security | warning | Site connector rejected |
| `http.rejected` | security | warning | Request rejected by origin or SSO check |
| `syslog.tls.failed` | security | warning | Syslog TLS handshake failed |
| `system.insecure_transport` | security | warning | Unencrypted transport enabled |
| `syslog.dropped` | syslog | warning | Syslog messages dropped |
| `syslog.forwarded` | syslog | debug | Syslog batch received | (not stored)
| `syslog.listener.failed` | syslog | error | Syslog listener could not start |
| `syslog.listener.started` | syslog | info | Syslog listener started |
| `syslog.rate_limited` | syslog | warning | Syslog sender rate limited |
| `syslog.sender.unknown` | syslog | warning | Syslog from an unknown sender |
| `syslog.store.failed` | syslog | error | Syslog messages could not be stored |
| `app.log` | system | info | Application message |
| `log.forward.failed` | system | warning | Log forwarding unavailable |
| `system.config.warning` | system | warning | Configuration needs attention |
| `system.database.unavailable` | system | error | Database unavailable |
| `system.started` | system | info | Service started |
| `system.stopped` | system | info | Service stopped |
| `system.task.failed` | system | error | Background task failed |

Sign-in and account events are produced from the audit trail, so every audited action also appears as `auth.*` or `audit.change` with the actor, site and subject. To add an event type, add it to `events.CATALOG` and call `events.emit("name", key=value)`; the catalog test checks names and categories.
