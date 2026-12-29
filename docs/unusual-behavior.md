# Unusual behavior

Stratum learns what each device usually does on the network and flags what it never did before: a camera that uploads gigabytes at night, or a PC that contacts a hundred others. The findings are on **Security → Suspicious clients** with the other signals about a client ([suspicious-clients.md](suspicious-clients.md)). It is advice only. Nothing here changes a switch or a firewall.

![A camera that sent 4.2 GB in one hour](unusual-behavior.png)

## Where the data comes from

No new device reads. `behavior.py` adds up, for every device inside the network and every hour, what two sources already say:

- **Firewall logs** ([firewall.md](firewall.md)): who contacted whom and whether it was blocked. FortiGate, Palo Alto, WatchGuard, Check Point, Juniper SRX, SonicWall and Sophos also say how much went in each direction. Cisco ASA, pfSense, UniFi and Meraki logs do not, so unusual uploads are not found from those logs alone.
- **Flow records** ([flow-analysis.md](flow-analysis.md)) of switches, routers and firewalls, always with the direction.

When a firewall and a switch report the same traffic, the larger figure counts, never the sum. A device is known by its MAC address, so what was learned stays with it when its IP address changes.

**Only traffic that passes one of these is seen.** Two PCs on the same switch, whose traffic no firewall and no flow exporter sees, can talk unnoticed.

## Learning

A device is known after 7 days, when it was active on at least 3 of them. Until then nothing is flagged, with one exception: a new device at a site that is already known, which contacts 100 or more others in an hour. What Stratum kept from before the upgrade counts. The direction in firewall logs counts from the upgrade on.

Compared is each hour with the most that the device ever did in an hour, and with the most at this time of the day (an hour earlier or later included). A nightly backup is normal at night. The same amount at noon is a finding with low severity.

An hour with a finding is not learned as normal, until somebody marks the finding as expected.

## Signals

| Signal | Flagged at normal sensitivity | Severity |
|---|---|---|
| Unusual upload to the internet | 500 MB or more in an hour and 5 times the most before, or 5 times the most at this time of the day | high from 10 GB on, and for cameras, printers, phones and media devices; medium from 1 GB on; low otherwise |
| Device contacted unusually many others | 25 or more addresses inside the network in an hour and 4 times the most before | high when most of it is file sharing, Remote Desktop, SSH and the like; medium otherwise |
| Device contacted unusually many internet addresses | 400 or more in an hour and 5 times the most before | as above, low when most of it is web traffic |
| Device used a service it never used before | A device that used 8 services or fewer for a week uses Remote Desktop, SSH, file sharing and the like for the first time, or a camera, printer or phone uses any new service | medium, or low |

The same thing again within a day is the same finding. Blocked attempts count as contacted addresses and not as a new service.

Left out of the last three: Stratum Core, every Stratum Relay and the scanners approved on Security → Deception. Broadcast and multicast count for nobody.

## In the console

- **Sensitivity** per site, on Suspicious clients under **Unusual behavior**: Off, Low (for example 2 GB and 10 times the most before), Normal or High (100 MB and 3 times). On at Normal unless changed. The change is in the audit log.
- A finding shows what happened, where to, and two weeks hour by hour with the most before as a line.
- **Mark as expected** also teaches: the amount is normal for this device from then on, and much more than that is a new finding. **Watch again** takes it back.
- **Quarantine** where the MAC address is known ([client-quarantine.md](client-quarantine.md)). Automatic quarantine does not use these signals: unusual is not proven, so a person decides.
- **Alerts**: the rule **Unusual behavior of a device** sends findings with medium or high severity, at most 10 at once per site and one line for the others. It ends a day after the device last did it, or when it is marked as expected.
- Findings join other alarms about the same device in an incident ([incidents.md](incidents.md)). One with low severity never starts one.
- Viewers see what happened and no addresses.

## Limits

- Never tried against the logs of a real network yet. It was tested with four weeks of simulated traffic of 200 devices: a camera that uploaded 4 GB and a PC that tried 119 others were found, and about two of 150 PCs a day were flagged because somebody sent a file larger than ever.
- FortiGate reports long sessions every two minutes with the amount since the last report (`sentdelta`, `rcvddelta`). Releases that leave these out count when the session ends.
- What is slow stays below the amounts: 50 MB every hour is not flagged.
- History: hours and findings are kept 30 days, 60 with an external PostgreSQL server (**Settings → History**).

## API

| Call | Who | Returns |
|---|---|---|
| `GET /behavior?site=` | anyone with client access | per site: on or off, sensitivity, devices heard and known, when learning ends, whether directions are known |
| `GET /behavior/chart?finding=` | anyone with client access | hours of the device around a finding, without addresses |
| `POST /behavior/settings` `{site, enabled, sensitivity}` | administrators | `sensitivity` is `low`, `normal` or `high` |

Findings are in `GET /suspicious` (rules `unusual_upload`, `unusual_spread`, `unusual_contacts`, `unusual_service`). Tables: migration 174, `behavior_hours`, `behavior_services`, `behavior_findings`, `behavior_sites` and `behavior_turns`. One worker adds up the last two hours every five minutes, and the last twelve every six hours for logs that a site sent after an outage.
