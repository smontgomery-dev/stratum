# Incidents

**Overview › Incidents** puts alarms that belong together into one incident per site, with everything in order. When the internet connection drops and ten things follow, that is one incident and, if you want, one alert.

The page is for administrators, because detections and DNS lookups say what people do. The number in the menu counts the open incidents. Choose a site at the top left, or all sites.

![An incident with its events, notes, devices and clients](incidents.png)

## What is in an incident

| Source | Events |
|---|---|
| [Internet](internet.md) | Internet down, one internet link down |
| [Monitoring](monitoring.md) | Every issue, such as a device or link that is down, and restarts |
| [Stratum Relays](connectors.md) | Stratum Relay offline |
| [Synthetic monitoring](synthetic-monitoring.md) | Failing checks |
| [Intrusion detection](intrusion-detection.md) | Matches, one event per client and topic |
| DHCP and ARP | Unknown DHCP server, possible ARP spoofing |
| Threat lists | A client that connected to or looked up a known bad address or name |
| [Firewall logs](firewall.md) | A client with at least 200 blocked connections in 10 minutes and ten times its usual number |
| Quarantine | Clients that were put in quarantine |

DNS lookups, site scans, decoy services and [unusual behavior](unusual-behavior.md) add their own findings when the release has them.

Small things, such as a restart, a weak optic, a burst of blocked connections or an internet outage under a minute, join an incident. They never start one.

## Why events are together

Every event says why it is there. The strongest reason counts:

| Reason | When |
|---|---|
| Same client | The same MAC or IP address, within 30 minutes |
| Same device | The same switch, firewall or access point, within 30 minutes |
| Outage at the same site | Something stopped working within 10 minutes of the site's internet outage |
| Only close in time | Within 10 minutes of the beginning of the incident, and nothing else links them. Marked with a dashed line. |

The order shows what came first. It does not show what caused what, and Stratum never names a cause. **Changed in the hour before** lists changes at the site from the [timeline](timeline.md), with the same reservation.

**Not related** takes an event out. It gets an incident of its own, together with the events that were linked only through it, and is not put back.

An incident takes in nothing that began more than 24 hours after or before its own beginning, and never events of another site.

## Status

| Status | |
|---|---|
| Open | Nobody has looked at it |
| Acknowledged | Somebody is on it. Acknowledging its alert on the phone does the same. |
| Resolved | Done. New events start a new incident. |

An incident of outages and faults alone is resolved by itself 30 minutes after everything recovered. An incident with a security finding waits for a person. Notes, status changes and removed events are kept in the history of the incident with the name and time.

## One alert per incident

Add the rule **Incident: related alarms as one alert** under **Alerts** for a site. It is off until you add it. It sends

- one alert about two minutes after an incident began, so that what belongs together has arrived,
- a second one if the incident becomes serious later,
- one when it is over: 5 minutes after the last outage ended, or for a security finding when somebody resolved it or after a day without anything new.

The other rules keep sending. For fewer alerts, turn off those that the incident covers, such as **Device down for 5 minutes**, **Port down**, **Stratum Relay down** and **Serious match in Intrusion detection**.

## Limits

- When this release first starts, it reads the last 24 hours. Older alarms are not in an incident.
- Two devices that are connected to each other are not linked for that reason, only by time or by the internet outage.
- RADIUS server outages are not included.
- A finding that was marked as normal on its own page stays in the incident it is in.
- Threat lists, blocked connections, DNS lookups, scans and decoys are read every five minutes, the rest every minute.
- An incident that has been over for about three days can no longer be taken apart.
- Resolved incidents are kept as long as **Settings › History** says.

## For developers

`incidents.py` (readers in `SOURCES`, ties in `_link`, worker, alerts), `incidents.js` (page), migration 151 (`incidents`, `incident_events`, `incident_log`, `incident_turns`). `GET /incidents`, `/incidents/summary?site=`, `/incidents/{id}`, `POST /incidents/{id}/status`, `/notes` and `/separate`, all for administrators.

A module adds its findings with a function `incident_events(c, tenant, since, until)` and its name in `HOOKS`; the docstring of `incidents.py` lists the fields. `key` has to stay the same for the same finding.
