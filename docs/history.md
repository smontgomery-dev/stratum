# History

**Overview › History** shows the ports, devices and clients of a site over 24 hours, 7, 30 or 90 days, and 1, 2 or 5 years, and any such period in the past. Nothing extra is asked of a device: history is what every poll already brings, added up.

## What it shows

- **Interfaces**: the ports with the most traffic, by total, average use or highest use, with the change of the average rate against the period before. Click a port for its chart with total, average, highest value and 95th percentile.
- **Devices**: the share of polls each device answered, processor, memory and clients. Click a device for all its figures and its ports. A device page links here with **Long-term history**.
- **Clients**: traffic of all clients over time and the clients with the most. Viewers see shortened MAC addresses. Not shown to monitor-only accounts.
- **CSV** saves what is on the screen. Times in the file are UTC.

A selected port on a device page has the same traffic chart. The other pages offer longer periods too: polling activity and WAN links up to a year, Internet up to 2 years, virtual machine traffic, issues, top talkers, Stratum Relay traffic, firewall logs and syslog up to a year. A page can only show what was kept.

Only devices that report port rates have port traffic: IOS XE over RESTCONF, FortiSwitch, firewalls read over SNMP, and the uplinks of virtual hosts that report them. Others still have availability and their own figures. Traffic totals are worked out from the rate at each poll, so they are estimates and not counters for billing.

## How it is stored

`history.py` adds each poll to a row per device and 5 minutes as it is stored, and the worker adds those into hours and days every 15 minutes (migration 096, table `history`). A row keeps the number of readings, their sum and the highest value, so an average over a year is exact. The lowest value is kept for device figures. Hours and days are UTC. A chart reads the finest rows that cover its period: 5 minutes up to two days, hours up to 100 days, days beyond.

After the update the worker once adds up the polls that are still stored, so the first days are there at once. Older history was never recorded and cannot be recovered.

A port that was down takes no room. As a guide, a 48-port switch with half its ports up and reporting traffic takes about 2 KB per row, so roughly 60 MB in all at the longer defaults, before PostgreSQL compresses it. Check the real sizes in the settings after a week.

## How long it is kept

A platform administrator sets this in **Settings › History**, for the whole installation. The page shows the oldest record and, on PostgreSQL, the size of each kind. An empty field is the default. Changes are audited and used within minutes. A shorter time deletes older history for good and is confirmed first.

| History | Default | With an external PostgreSQL server | Limits (days) |
| --- | --- | --- | --- |
| Full poll results | 7 days | 7 days | 1 to 400 |
| Devices and ports, every 5 minutes | 14 days | 30 days | 3 to 400 |
| Devices and ports, hourly | 180 days | 730 days | 35 to 1,830 |
| Devices and ports, daily | 1,830 days | 1,830 days | 90 to 3,660 |
| Client traffic | 180 days | 730 days | 35 to 1,830 |
| Where clients were ([search](search.md)) | 90 days | 400 days | 7 to 1,830 |
| Internet connections | 400 days | 1,830 days | 30 to 3,660 |
| Wi-Fi signal of each client | 1 day | 7 days | 1 to 30 |
| Ended issues | 90 days | 400 days | 7 to 1,830 |
| Syslog and traps | 30 days | 30 days | 1 to 400 |
| Firewall logs | 7 days | 30 days | 1 to 400 |
| Flow analysis | 30 days | 90 days | 3 to 400 |
| Authentication: sign-ins, ended sessions and RADIUS server checks ([authentication](authentication.md)) | 30 days | 90 days | 3 to 400 |
| Client VPN: ended sessions ([client VPN](client-vpn.md)) | 90 days | 400 days | 7 to 1830 |
| Normal behavior of devices ([unusual behavior](unusual-behavior.md)) | 30 days | 60 days | 14 to 400 |
| Synthetic monitoring | 180 days | 400 days | 7 to 1,830 |
| Call quality | 30 days | 90 days | 1 to 400 |
| Stratum Relay traffic | 35 days | 400 days | 8 to 1,830 |
| Stratum Relay traffic, daily ([projection](connector-traffic.md#projected)) | 400 days | 1,830 days | 35 to 3,660 |
| Weekly reports | 400 days | 1,830 days | 30 to 3,660 |
| System log | 30 days | 30 days | 1 to 400 |

`STRATUM_SAMPLE_DAYS`, `STRATUM_SYSLOG_DAYS`, `STRATUM_FIREWALL_DAYS` and `STRATUM_EVENT_DAYS` still set the default of their kind. A value chosen in the console wins.

Full poll results are by far the largest. They are only needed for link changes and recommendations, so leave them short and lengthen the others.

Offboarding or deleting a device deletes its history. Replacing its hardware keeps it. While the onboard fallback database is in use, polls are collected as before and added up after they were sent to the main database.

## API

`GET /history/interfaces`, `/history/devices`, `/history/clients`, `/history/client`, `/devices/{id}/long-history` and `/devices/{id}/long-history/port` take `hours` (1 to 43,920) and `end` (a Unix time, 0 for now) and follow the organization and site access of the account. `GET` and `POST /settings/history` are for platform administrators.
