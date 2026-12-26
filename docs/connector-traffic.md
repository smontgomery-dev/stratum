# Stratum Sensor traffic

**Administration → Stratum Sensor traffic** ranks every site, and every Stratum Sensor, by what it sends the hub. Use it to find the site making the most noise: a switch logging at debug level, an SNMP trap storm, or a firewall that sends every allowed connection.

Only Global administrators see the page. Organization and site administrators, read-only accounts and anyone signed in through a customer address do not have it in the menu, and the server refuses them its figures.

## What is counted

On each check-in (`connector_hub.exchange` → `syslog_intake.accept_from_site` → `hub_traffic.record`) the hub adds to the Stratum Sensor's current 10-minute bucket in `connector_traffic` (migration 067):

| Column | Meaning |
|---|---|
| `exchanges` | Check-ins. An idle Stratum Sensor still checks in every few seconds. |
| `bytes` | Size of the check-in as JSON, as the hub reads it (before TLS). An estimate of upload volume. |
| `syslog` | Switch and other syslog lines forwarded by the site. |
| `traps` | SNMP traps forwarded by the site. |
| `firewall` | Syslog lines from a registered firewall (see Firewall logs). |
| `results` | Polls, connection checks, scans and UniFi actions done through the Stratum Sensor. |

`bytes` also holds what the devices of the site sent over the Stratum Sensor's relay link: the server [signs in to them itself](connectors.md#passwords-stay-on-the-server), so their encrypted answers cross the link in full. They count as device results in the types below. What the server sends them counts as download, and switch images apart.

The same check-in is added to one row per day in `connector_days` (migration 135): the total with the size of the hub's replies, and the size of each type of content (`hub_traffic.TYPES`: device results, syslog, firewall logs, flow records, decrypted traffic findings, RADIUS, DHCP and DNS, packet captures). Those rows are kept for 400 days, or 1,830 with an external PostgreSQL server.

Only counts are stored. Rows are kept for 35 days, or 400 with an external PostgreSQL server ([history.md](history.md)); the page offers the periods that are kept. Sites polled by the server itself (no Stratum Sensor) do not appear.

## Page

- Rank by data sent, log lines and traps, check-ins or device results.
- **Loudest site** names the top site, its share and what makes it loud (mostly switch syslog, SNMP traps or firewall logs). With a single site in view it names the loudest Stratum Sensor instead.
- A stacked chart shows data per 10 minutes for the eight busiest sites; the rest are grey.
- API: `GET /traffic/connectors?hours=24&site=` (Global administrators only; anyone else gets 403).

## Projected

**Stratum Sensor traffic › Projected** shows how much each site will put on the link between its Stratum Sensor and the server. It is not the internet use of the client. The list covers the organization in view, or **All organizations** at once. Click a site, or choose it at the top, for its days, the coming months, what the traffic is made of, and what more devices would add.

| Based on | When | What it gives |
|---|---|---|
| Trend | 21 full days or more | Up to three times the measured days ahead, at most a year |
| Early | 1 to 20 full days | The next 30 days, if the site stays as it is |
| Estimate | no full day, but devices | The next 30 days, from what a device causes at the measured sites |

- A day (UTC) counts when the Stratum Sensor checked in during at least 20 of its 24 hours.
- The trend compares the same weekdays and takes the middle growth, as on [Capacity](capacity.md). Without a clear growth the site is projected to stay as it is. After a jump only the days since then count.
- **Likely range**: nine out of ten projections of this kind end inside it. For an early site it is at least a quarter up and down. It cannot foresee new devices, a new firewall log or debug logging.
- **Plan a new site** and **If devices are added** multiply the devices with the middle of all measured sites, of every organization. Only that one figure is shared between organizations. The range is the middle half of the sites.

### What the figures include

Upload is the counted size of the check-ins plus 7% for the spaces the Stratum Sensor sends, download is the size of the replies, and both get the TCP/IP, TLS and WebSocket headers (134 bytes per check-in and direction, 5% of the content). The headers are calculated, not measured. A Stratum Sensor without any devices uses roughly 1.2 GB a month by this calculation, because it checks in every 1.5 seconds.

Switch software and Stratum Sensor installs that the server sends are counted from migration 135 on and shown on their own, outside the projection. Remote consoles and firewall pages count as device traffic. The first download of an installer is not counted. A site uploads more after its Stratum Sensor starts to pass device traffic (release with migration 140); the projection then uses only the days since. Days before the update count for the upload, as far as the 10-minute rows were kept; their download is taken from the days since.

API, Global administrators only: `GET /traffic/projection?everyone=false` and `GET /traffic/projection/site?site=&organization=` (`traffic_forecast.py`).
