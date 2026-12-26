# Logging and event types

Every Stratum service (api, worker, hub and Stratum Sensors) writes structured logs through `events.py`. Each record has a defined **event type** from a fixed catalog, so you can filter, alert and search on names instead of free text.

## Where logs go

| Destination | What | How to read it |
|---|---|---|
| Container output (stderr) | Every record at `STRATUM_LOG_LEVEL` and above | `docker compose logs api worker hub` (or `-f` to follow). One JSON object per line, or readable text with `STRATUM_LOG_FORMAT=text`. |
| **System log** page (Operations → More) | Warnings, errors and the key events marked below, from all services | Platform administrators. Filter by level, category, time and text. Kept `STRATUM_EVENT_DAYS` (30) days. |
| Journal folder (optional, Settings → Logging) | Every record at the chosen level | JSON lines in `stratum-api.jsonl`, `stratum-worker.jsonl` and `stratum-hub.jsonl`, rotated by size (default 50 MB, 10 files kept). The folder must be inside the state volume (`/state/logs` by default) or a root listed in `STRATUM_LOG_ROOTS`; to keep it on the host, mount a folder into the api, worker and hub containers and add its path there. |
| External PostgreSQL (optional, Settings → Logging) | Every record at the chosen level | Written to a table (`stratum_events` by default, created if missing) with columns `ts, event_id, event, level, category, service, host, message, request_id, actor, tenant, fields (jsonb), error`. **TLS is required**: `verify-full` (default), `verify-ca` or `require`; host names only, and each connection is checked with `pg_stat_ssl` before writing. Password and CA certificate are stored encrypted with the installation key. Records are held (up to 20,000) and retried while the database is unreachable; outages are logged as 1802 and 1803. |
| Your SIEM (optional) | Every record | `STRATUM_LOG_FORWARD=tls://siem.example.net:6514` ships RFC 5424 messages over TLS (RFC 5425, octet-counted). The certificate and host name are verified against the system store or `STRATUM_LOG_FORWARD_CA`; set `STRATUM_LOG_FORWARD_CERT` and `_KEY` for mutual TLS. `tcp://` and `udp://` work too, but log a `system.insecure_transport` warning. |

A JSON record looks like this:

```json
{"ts":"2026-12-16T20:54:11.423Z","level":"warning","service":"api","event":"auth.login.failed","category":"auth","message":"Sign-in failed","request_id":"4fbcc058ed71c1ed","actor":"bob","fields":{"action":"login failed","ip":"198.51.100.7"}}
```

## Finding the cause of an error

Every API response carries an `X-Request-ID` header. When the console shows "Stratum hit an internal error. Reference 4fbcc058ed71c1ed", search the System log (or `docker compose logs api | grep 4fbcc058ed71c1ed`) for that reference. The `http.error` record holds the route and the traceback. Database errors never include bound values (the engine runs with `hide_parameters`), so tracebacks carry no secrets or device data.

For more detail, set `STRATUM_LOG_LEVEL=debug` in `.env` and restart. Debug adds every read request and Stratum Sensor exchange failure tracebacks. Set it back to `info` afterwards.

## What is never logged

Fields whose names look like secrets (password, secret, token, cookie, authorization, key, credential, csr, code) are replaced with `[redacted]` before any handler sees them. Values are truncated to 512 characters and control characters are removed. Device output, configurations, request bodies, webhook URLs and SNMP secrets are not passed to the logger. Syslog message text from devices is stored separately (see [syslog](syslog.md)) with passwords, secrets and community strings redacted.

## Settings

| Variable | Default | Meaning |
|---|---|---|
| `STRATUM_LOG_FORMAT` | `json` | `json` or `text` |
| `STRATUM_LOG_LEVEL` | `info` | `debug`, `info`, `warning`, `error` |
| `STRATUM_EVENT_STORE` | `1` | `0` turns off the System log table |
| `STRATUM_EVENT_DAYS` | `30` | System log retention, unless Settings › History sets another |
| `STRATUM_LOG_FORWARD` | empty | `tls://host:6514`, `tcp://host:514` or `udp://host:514` |
| `STRATUM_LOG_FORWARD_CA`, `_CERT`, `_KEY` | empty | Files inside the container for TLS forwarding |
| `STRATUM_LOG_ROOTS` | empty | Extra folders (comma-separated, inside the containers) allowed as the journal folder |

The journal folder, the PostgreSQL destination and the level they keep are chosen in **Settings → Logging** (platform administrators) and stored in the database. Use **Test** to write a test event (1804) to each destination before saving. Every service applies a saved change within 30 seconds, and the Services table shows whether each one is writing.

## Event types and IDs

Every event type has a permanent numeric **event ID** (like Windows event IDs) as well as a name. IDs are never reused or renumbered; new types only get new numbers. Each record carries both (`event_id` and `event`), so you can filter on `event_id=1201` in a SIEM, the journal files or the PostgreSQL table, and search the System log by ID.

| Range | Area |
|---|---|
| 1000–1099 | Service lifecycle and configuration |
| 1100–1199 | Console API |
| 1200–1299 | Sign-in and accounts |
| 1300–1399 | Audit (changes made in Stratum) |
| 1400–1499 | Polling and connection tests |
| 1500–1599 | Alerts |
| 1600–1699 | Stratum Sensors |
| 1700–1799 | Syslog and SNMP trap intake |
| 1800–1899 | Delivery of Stratum's own logs |
| 1900–1999 | Cluster health: failover, replication and degraded service |
| 2000–2099 | External database, failover and the onboard fallback ([database.md](database.md)) |
| 2100–2199 | RADIUS accounting at the Stratum Sensor ([authentication.md](authentication.md)) |
| 9000 | Uncatalogued log lines |

Names are `<category>.<subject>[.<outcome>]`. Records from ordinary `logging` calls use `app.log`. Rows marked "not stored" go to the container output only.

| ID | Event | Category | Level | Meaning |
|---|---|---|---|---|
| 1000 | `system.started` | system | info | Service started |
| 1001 | `system.stopped` | system | info | Service stopped |
| 1002 | `system.config.warning` | system | warning | Configuration needs attention |
| 1003 | `system.insecure_transport` | security | warning | Unencrypted transport enabled |
| 1004 | `system.task.failed` | system | error | Background task failed |
| 1005 | `system.database.unavailable` | system | error | Database unavailable |
| 1100 | `http.request` | api | info | Request served (not stored) |
| 1101 | `http.slow` | api | warning | Slow request |
| 1102 | `http.error` | api | error | Request failed with an internal error |
| 1103 | `http.rejected` | security | warning | Request rejected by origin or SSO check |
| 1200 | `auth.login.succeeded` | auth | info | Signed in |
| 1201 | `auth.login.failed` | auth | warning | Sign-in failed |
| 1202 | `auth.login.blocked` | auth | warning | Sign-in blocked after repeated failures |
| 1203 | `auth.login.setup` | auth | info | Signed in, two-step setup required |
| 1204 | `auth.logout` | auth | info | Signed out |
| 1205 | `auth.mfa.changed` | auth | info | Two-step sign-in changed |
| 1206 | `auth.password.changed` | auth | info | Password changed |
| 1207 | `auth.sessions.revoked` | auth | info | Sessions revoked |
| 1208 | `auth.sso.failed` | auth | warning | Single sign-on refused |
| 1209 | `auth.token.rejected` | security | warning | API token refused |
| 1210 | `auth.permission.denied` | security | warning | Permission denied |
| 1211 | `auth.access.failed` | security | warning | Cloudflare Access token refused |
| 1212 | `auth.access.denied` | auth | warning | Cloudflare Access identity has no Stratum access |
| 1300 | `audit.change` | audit | info | Configuration change in Stratum |
| 1400 | `poll.failed` | poll | warning | Device poll failed |
| 1401 | `poll.recovered` | poll | info | Device poll recovered |
| 1402 | `poll.worker.failed` | poll | error | Polling worker error |
| 1403 | `check.failed` | poll | warning | Connection test worker error |
| 1404 | `poll.restarted` | poll | warning | Device restarted |
| 1500 | `alert.delivered` | alert | info | Alert delivered |
| 1501 | `alert.failed` | alert | warning | Alert delivery failed |
| 1502 | `alert.evaluation.failed` | alert | error | Alert evaluation failed |
| 1503 | `alert.webhook.delivered` | alert | info | Status webhook delivered |
| 1504 | `alert.webhook.failed` | alert | warning | Status webhook delivery failed |
| 1505 | `alert.webhook.unavailable` | alert | error | Status webhook evaluation failed |
| 1506 | `alert.compliance.failed` | alert | warning | Configuration not compared with its baseline |
| 1510 | `alert.automation.finished` | alert | info | Automation run finished |
| 1511 | `alert.automation.step.failed` | alert | warning | Automation step failed |
| 1512 | `alert.automation.delivery.failed` | alert | warning | Automation notification failed |
| 1513 | `alert.automation.worker.failed` | alert | error | Automation engine turn failed |
| 1520 | `alert.report.created` | alert | info | Weekly report created |
| 1521 | `alert.report.sent` | alert | info | Weekly report emailed |
| 1522 | `alert.report.failed` | alert | warning | Weekly report failed |
| 1523 | `alert.report.incomplete` | alert | warning | Weekly report is missing a part |
| 1600 | `connector.connected` | connector | info | Stratum Sensor connected |
| 1601 | `connector.disconnected` | connector | info | Stratum Sensor disconnected |
| 1602 | `connector.rejected` | security | warning | Stratum Sensor rejected |
| 1603 | `connector.enrolled` | connector | info | Stratum Sensor paired |
| 1604 | `connector.exchange.failed` | connector | error | Stratum Sensor exchange failed |
| 1605 | `connector.link.down` | connector | warning | Hub link unavailable |
| 1606 | `connector.link.certificate` | security | error | Hub certificate rejected |
| 1607 | `connector.update.staged` | connector | info | Stratum Sensor update staged |
| 1608 | `connector.update.confirmed` | connector | info | Stratum Sensor update confirmed |
| 1609 | `connector.update.rejected` | connector | warning | Stratum Sensor update rejected |
| 1610 | `connector.tunnel.unavailable` | connector | warning | Stratum Sensor tunnel unavailable |
| 1611 | `connector.uninstall` | connector | info | Stratum Sensor uninstall requested |
| 1612 | `connector.uninstalled` | connector | warning | Stratum Sensor uninstalled |
| 1613 | `connector.certificate.rotated` | security | info | Stratum Sensor certificate rotated |
| 1614 | `connector.certificate.reverted` | security | warning | Rotated Stratum Sensor certificate refused |
| 1615 | `connector.link.blocked` | connector | error | Proxy in front of the hub blocked the Stratum Sensor |
| 1616 | `connector.hub.renewed` | security | info | Hub certificate renewed |
| 1617 | `connector.hub.renewal_failed` | security | error | Hub certificate renewal failed |
| 1618 | `connector.config.applied` | connector | info | Stratum Sensor settings from Stratum applied |
| 1619 | `connector.result.rejected` | connector | warning | Site poll result did not match this Stratum version |
| 1620 | `console.refused` | connector | warning | Remote console session could not be opened |
| 1621 | `console.legacy` | security | warning | Remote console used older SSH algorithms |
| 1622 | `connector.certificate.retired_used` | security | warning | Retired Stratum Sensor certificate presented and refused |
| 1623 | `connector.key.protected` | security | info | Stratum Sensor key moved to protected storage |
| 1624 | `connector.update.incomplete` | connector | warning | Stratum Sensor update does not receive everything |
| 1700 | `syslog.listener.started` | syslog | info | Syslog listener started |
| 1701 | `syslog.listener.failed` | syslog | error | Syslog listener could not start |
| 1702 | `syslog.tls.failed` | security | warning | Syslog TLS handshake failed |
| 1703 | `syslog.sender.unknown` | syslog | warning | Syslog from an unknown sender |
| 1704 | `syslog.rate_limited` | syslog | warning | Syslog sender rate limited |
| 1705 | `syslog.dropped` | syslog | warning | Syslog messages dropped |
| 1706 | `syslog.store.failed` | syslog | error | Syslog messages could not be stored |
| 1707 | `syslog.forwarded` | syslog | debug | Syslog batch received (not stored) |
| 1750 | `flows.listener.started` | connector | info | Flow record listener started |
| 1751 | `flows.listener.failed` | connector | error | Flow record listener could not start |
| 1800 | `log.forward.failed` | logging | warning | Log forwarding unavailable |
| 1801 | `log.destination.changed` | logging | info | Log destinations changed |
| 1802 | `log.destination.failed` | logging | warning | Log destination unavailable |
| 1803 | `log.destination.recovered` | logging | info | Log destination recovered |
| 1804 | `log.destination.test` | logging | info | Log destination test |
| 1900 | `cluster.failover` | cluster | warning | Active node changed |
| 1901 | `cluster.demoted` | cluster | warning | Node gave up the active role |
| 1902 | `cluster.standby.unavailable` | cluster | error | Standby node unavailable |
| 1903 | `cluster.standby.recovered` | cluster | info | Standby node ready again |
| 1904 | `cluster.degraded` | cluster | error | Service degraded |
| 1905 | `cluster.recovered` | cluster | info | Service recovered |
| 2000 | `database.failover` | database | warning | Database moved to another server |
| 2001 | `database.unavailable` | database | error | External database unreachable |
| 2002 | `database.recovered` | database | info | External database reachable again |
| 2003 | `database.fallback` | database | error | Running on the onboard fallback database |
| 2004 | `database.restored` | database | info | Back on the external database, outage history copied |
| 2005 | `database.read_only` | database | error | Database server is a read-only standby |
| 2006 | `database.staging` | database | info | Preparing the external database |
| 2007 | `database.connected` | database | info | Switched to the external database |
| 2008 | `database.staging.failed` | database | error | Preparing the external database failed |
| 2009 | `database.test` | database | info | Database connection test |
| 2010 | `database.mirror.failed` | database | warning | Onboard fallback copy failed |
| 2100 | `radius.listener.started` | connector | info | RADIUS accounting listener started |
| 2101 | `radius.listener.failed` | connector | error | RADIUS accounting listener could not start |
| 9000 | `app.log` | system | info | Application message |

Sign-in and account events are produced from the audit trail, so every audited action also appears as `auth.*` or `audit.change` with the actor, site and subject. To add an event type, add it to `events.CATALOG` and call `events.emit("name", key=value)`; the catalog test checks names and categories.
