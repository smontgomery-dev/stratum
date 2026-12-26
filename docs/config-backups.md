# Config backups

**Configuration › Config backups** keeps a history of every device's configuration: what it was, what changed and when. Administrators only.

## Schedules

- **Schedule by site** sets how often every device at a site is backed up: every hour, 6 hours, 12 hours, day or week. Devices you add or move to the site later follow it on their own. **Save for all sites** sets the same schedule everywhere.
- A device can have its own schedule: open it, or select several in the list. **Site's schedule** goes back to following the site.
- **Back up now** runs with the device's next poll, within a few seconds for a device that is not being polled.
- When a device with a schedule reports a configuration change over syslog or SNMP traps, its next backup moves forward to about a minute later, at most once every 10 minutes.

A schedule is off until you set one.

## What is read

The backup is one fixed read with the monitoring account, at the server or the Stratum Sensor, with the normal poll.

| Device | Read |
|---|---|
| Cisco NX-OS, IOS and Business 250/350, Arista EOS, Aruba AOS-CX and AOS-S | `show running-config` or its API equivalent, as CLI text |
| Cisco IOS XE and Catalyst 9800, Juniper Junos, Dell OS10, SONiC | The configuration as structured data, one line per setting |
| Ubiquiti UniFi | A settings snapshot of the console: networks, Wi-Fi, ACLs, firewall policies and device inventory |
| FortiGate | The global configuration file over the REST API, with every VDOM and the FortiSwitches and FortiAPs it manages |

**FortiGate** needs the REST API token from [fortinet.md](fortinet.md), and FortiOS only hands out the file to a token whose profile has **System: Read/Write**. That is more access than monitoring needs, so leave it out if you do not want these backups. Limit the token to the server's or Stratum Sensor's address as a trusted host. Stratum only asks for the file. References, checked 2026-12-22: Fortinet's notes on [the 7.6 change from GET to POST](https://community.fortinet.com/fortigate-3/troubleshooting-tip-resolving-405-method-not-allowed-error-when-generating-system-backup-via-api-on-fortigate-7-6-0-217301) and on [the minimum permissions](https://community.fortinet.com/t5/FortiGate/Technical-Tip-Minimum-permissions-required-to-backup-the-config/ta-p/333853).

Not backed up: firewalls and switches read over SNMP, Aruba Mobility controllers, Meraki (the Dashboard keeps the configuration), UPS units and virtualization hosts. The page lists them with the reason.

## Secrets

Passwords, keys, communities, hashes, certificates and user names are removed before a configuration is stored, and the rest is encrypted. A line keeps its command words, such as `snmp-server community [redacted]`. Two consequences:

- A change of only a password or key does not show as a new version.
- A backup cannot replace a device's configuration by itself.

Redaction is best effort. Limit who is an administrator, and keep the vault key with your recovery materials.

## Versions

A new version is stored when something changed. **What changed** compares it with the one before, unchanged parts folded. For structured data, list entries are matched by name, so a new interface does not mark everything after it. **View** can search, copy and download. **Note** adds a remark and can keep a version for good.

Versions are kept 5 years unless **Settings › History › Configuration versions** says otherwise. The newest 10 of each device and those marked as always kept stay.

A version belongs to the site where it was taken. After a move to another site, history starts again there.

## Going back

**Go back to this** writes the lines that take the device from its newest backup to an earlier version, for Cisco NX-OS, IOS and Business, Arista EOS, and Aruba AOS-CX and AOS-S. Stratum never sends them: review them and paste them in configuration mode. Lines that hold a secret, banners, physical ports that are missing and AOS-S port lists are listed for doing by hand. Take a new backup first if the device changed since the last one. For the other platforms the page points to the device's own rollback.

The plans were checked against simulated configurations, not on hardware. Try the first one on a lab switch.

To put the ports of a failed switch back on its replacement, see [replace-switch.md](replace-switch.md).

## When a backup fails

The page says why: no answer, too slow, no rights, unsupported release, untrusted certificate, incomplete or too large (4 MB or 60,000 lines). A failed backup is tried again after 5 minutes, then at doubling intervals up to 6 hours or the schedule, whichever is shorter. **Alerts › Configuration backup failing** sends one message after the third failure in a row and one when it works again. A device that does not answer is left to the Device down alert.

## API

`GET /backups` (overview), `POST /backups/policy` (`site`, empty for all; `hours`; `replace`), `POST /backups/devices` (`devices`, with `hours`, `follow` or `immediate`), `GET` and `POST /devices/{id}/backups`, `GET /devices/{id}/backups/{version}`, `/restore`, `POST .../note`, `GET /devices/{id}/comparison?left=&right=&context=`. Code: `backups.py`, `config_reader.py` (runs in Stratum Sensors), `config_restore.py`, `config_backups.js`, migration 098.
