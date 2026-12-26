# Security: exposure scan

**Security › Exposure scan** answers two questions about a site: what can strangers reach from the internet, and which devices and weak spots are on its network. It is for administrators only. Migration 150.

![Exposure scan](site-scanning.png)

## From the internet

1. Choose the site in the site selector.
2. **Public address**: the address the site was seen with in the last three hours, through its Stratum Sensor or its firewall. No other address can be scanned.
3. The first time, confirm that the address is yours. Stratum keeps who confirmed it. When the provider gives the site another address, that one needs a confirmation of its own.
4. **Check** the usual 130 or so ports, or all 65,535.

The Stratum server looks from outside. When it stands behind the same public address, it would only see itself. The page then says that the scan proves nothing, and nothing from it is counted. Choose a Stratum Sensor at another site under **Look from** instead.

A firewall may take the scan for an attack and block the address it comes from. If the site's Stratum Sensor reaches Stratum over that same address, its link would drop too. Allow the address in the firewall first.

## Inside the network

The site's Stratum Sensor looks for devices in the subnets you choose, all inside the site's management networks. A site without a Stratum Sensor is scanned by the server. **Leave out** takes single addresses (`10.0.0.40/32`) or subnets for machines that must not be disturbed.

At most 4,096 addresses are scanned at a time. A scan ends after an hour, and says so when it did not finish.

## What it does, and does not

- It sends a ping and opens connections to about 130 usual ports, at most 120 a second for a whole site and 4 at a time to one device.
- It reads what a service says about itself: a greeting, the first web page, the certificate. It asks whether SMB version 1 or a remote desktop without Network Level Authentication is offered, whether Redis, Memcached, Elasticsearch or Docker answer without a password, and whether SNMP answers to `public`.
- It never signs in, guesses a password or tries out a weakness.
- It never writes to printer ports, because a printer prints what arrives there. It does not touch the usual ports of machine controllers (Modbus, S7, EtherNet/IP). Leave such machines out all the same.
- On the Stratum Sensor it runs at a low priority, so that logs and traffic inspection on the same computer go first. It stores nothing on that computer and needs no password there.

## Findings

Each finding says why it matters and what to do. The same weakness on many devices is one entry.

| Severity | Examples |
|---|---|
| Serious | Remote Desktop, databases or file sharing open to the internet; SMB version 1; a database without a password; a version with a vulnerability that is used in attacks |
| Medium | A sign-in page or SSH open to the internet; Telnet; SNMP with the password `public` |
| Low | A sign-in page without encryption; old TLS versions inside the network |

Versions are compared with the National Vulnerability Database and CISA's list of vulnerabilities used in attacks. Only the product and its version are sent, never an address or a name. It needs threat intelligence to be on ([threat-intel.md](threat-intel.md)). A Linux distribution repairs vulnerabilities without changing the version, so those matches count as low, or as medium when they are used in attacks.

A finding is a hint, not proof. A device that answers nothing is not found, and a service on an unusual port inside the network is missed.

**This is meant to be so** takes a finding off the list, with a reason. It counts again when the version or the port changes.

## New devices

The first scan of a subnet is the baseline. A device that a later scan finds for the first time is listed under **New on the network**, until an administrator chooses **Belongs here**.

Devices are told apart by their hardware address. The Stratum Sensor learns it in its own subnet, and from switches and gateways for the others. A device whose hardware address is unknown is marked New in the table, but raises no alert. Phones and laptops that make up a hardware address never raise one either. Virtual machines with a made-up address are left out for the same reason.

## Repeat and alerts

**Repeat it** scans every day, week or 30 days at an hour of the site's own time. A site that is away at that hour is scanned once it is back.

Two rules under **Administration › Alerts** tell about changes: **Serious finding in an exposure scan** and **New device on the network**. An alert about a new device ends when somebody confirms it, or after a week.

The last 20 scans of each kind are kept per site. Starting, stopping, scheduling, confirming and accepting are in the audit log.

## How it works

`site_scan_probe.py` does the looking, in the Stratum Sensor or on the server. It is plain Python and comes to installed Stratum Sensors with their normal update (`connector_release.ADDED`), so it needs no new signed install. A Stratum Sensor from before those updates has to be installed again once; the page says so.

The exchange carries a `site_scan` key: `{busy, report}` from the Stratum Sensor, and a job or `{stop}` from the hub. Devices are reported 40 at a time and repeated until the hub has them. `site_scans.py` holds the boundaries, the queue, the schedule, the baseline and the alerts, and checks everything a Stratum Sensor sends. The Stratum Sensor checks its management networks once more. `site_scan_findings.py` judges results when somebody looks, so a vulnerability published later shows for an old scan as well.

For other features: `site_scans.summary` (`GET /site-scans/summary?site=`), `site_scans.incident_events` for incidents, `site_scans.alerted` for open alerts about new devices. `lan_switches.listed` and `decoys.open_ports` are used when those modules are installed.
