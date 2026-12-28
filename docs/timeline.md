# Network change timeline

**Overview › Timeline** lists every configuration change, restart, outage, fault and alert at a site, newest first. Outages, faults and restarts also show what changed in the hour before, so that you can see what happened just before something broke.

Choose a site at the top left, or all sites. Filter by kind, period (24 hours to 1 year) or device. **Up to** ends the list at a moment in the past. **What changed before** next to an issue in **Overview › Stratum Pulse** opens the timeline of that site up to the moment the issue began.

"Changed in the hour before" is only about time. It does not say that the change was the cause. It names up to three changes, first those on the same device, and counts the rest.

## What is in it

| Kind | What | Read from |
|---|---|---|
| Changes | Port, VLAN, VRF and switch changes, port bounces, quarantines, firmware, password rotations and devices added, moved or removed in Stratum | Audit log |
| Changes | A configuration that differs from the last backup | [Config backups](config-backups.md) |
| Changes | A configuration changed on the device or firewall itself | Syslog and [firewall logs](firewall.md) |
| Restarts | A device whose uptime went back | Polling |
| Outages | Device unreachable, UPS on battery, internet down, Stratum Relay offline | Issues, [internet monitoring](internet.md), alerts |
| Faults | Every other issue, such as link down, a routing neighbor down or a failed fan | [Monitoring](monitoring.md) |
| Alerts | Every other alert that a rule raised | Alerts |

- One change can appear up to three times, as the change in Stratum, the syslog message of the device and the next backup, because each was seen at its own time.
- A change and its result are one entry. A change that never reached the device is not listed.
- The same thing four or more times within five minutes is one entry that can be opened.
- An alert about an outage or fault that is already in the list is left out.

## Who sees what

Everyone sees only the sites they have access to.

| | Administrators | Everyone else at the site |
|---|---|---|
| Outages, faults, restarts | Yes | Yes |
| That a device or firewall reported a configuration change | Yes, with the message and account | Yes, without them |
| Changes made in Stratum and by whom, backups, alerts | Yes | No |

## How long it is kept

The timeline shows each record for as long as its source is kept, see **Settings › History**. Restarts are kept as long as ended issues. When this release starts for the first time, it takes over the restarts that are still in the system log.

## Limits

- A change made on a device itself shows only when the device sends syslog to Stratum or its configuration is backed up. The time of a backup is when it was taken, not when the change was made.
- A restart shows only when polling reads the uptime of the device. Its time is worked out from the uptime.
- RADIUS server outages and failed [synthetic checks](synthetic-monitoring.md) show only when an alert rule reports them.
- Power, weather and provider outages of an area are on **Overview › Outages**, not here.

## For developers

`timeline.py` (sources, grouping, "in the hour before"), `timeline.js` (page), `GET /timeline?site=&device=&kinds=&hours=&until=&before=`, migration 134 (`device_restarts`). The page writes nothing and asks no device anything. A new audit action that changes the network has to be added to `OTHER` in `timeline.py`.
