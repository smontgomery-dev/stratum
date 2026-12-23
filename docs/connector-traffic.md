# Connector traffic

**Administration → Connector traffic** ranks every site, and every site connector, by what it sends the hub. Use it to find the site making the most noise: a switch logging at debug level, an SNMP trap storm, or a firewall that sends every allowed connection.

Only Global administrators see the page. Organization and site administrators, read-only accounts and anyone signed in through a customer address do not have it in the menu, and the server refuses them its figures.

## What is counted

On each check-in (`connector_hub.exchange` → `syslog_intake.accept_from_site` → `hub_traffic.record`) the hub adds to the connector's current 10-minute bucket in `connector_traffic` (migration 067):

| Column | Meaning |
|---|---|
| `exchanges` | Check-ins. An idle connector still checks in every few seconds. |
| `bytes` | Size of the check-in as JSON, as the hub reads it (before TLS). An estimate of upload volume. |
| `syslog` | Switch and other syslog lines forwarded by the site. |
| `traps` | SNMP traps forwarded by the site. |
| `firewall` | Syslog lines from a registered firewall (see Firewall logs). |
| `results` | Poll, connection check, scan and UniFi action results returned. |

Only counts are stored. Rows are kept for 35 days, or 400 with an external PostgreSQL server ([history.md](history.md)); the page offers the periods that are kept. Sites polled by the server itself (no connector) do not appear.

## Page

- Rank by data sent, log lines and traps, check-ins or device results.
- **Loudest site** names the top site, its share and what makes it loud (mostly switch syslog, SNMP traps or firewall logs). With a single site in view it names the loudest connector instead.
- A stacked chart shows data per 10 minutes for the eight busiest sites; the rest are grey.
- API: `GET /traffic/connectors?hours=24&site=` (Global administrators only; anyone else gets 403).
