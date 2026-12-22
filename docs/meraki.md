# Cisco Meraki

Stratum reads a Meraki organization through the Meraki Dashboard API. Every MS switch and MX security appliance in it shows up on Devices with its status, firmware, ports or uplinks, and wired clients. Meraki syslog becomes events, and open dashboard alerts become issues, like they do for other switches. Stratum never changes anything in the dashboard.

## Add an organization

1. In the Meraki dashboard, turn on **Organization › Settings › Dashboard API access**.
2. Create an API key under **My profile › API access**. An organization administrator with read-only access is enough. Keys belong to a person, so use a service account if you can.
3. In Stratum, open **Add device**, choose **Switch** or **Firewall**, then **Cisco Meraki**.
4. Fill in:
   - **Organization name in Stratum**: any device name, for example `meraki-hq`.
   - **Dashboard API host**: `api.meraki.com`. Use `api.meraki.ca` (Canada), `api.meraki.cn` (China), `api.meraki.in` (India) or `api.gov-meraki.com` (Government) for those dashboards.
   - **Site**: where the organization itself is listed. Its devices go to the site whose name matches their Meraki network, and to this site otherwise.
   - **Organization ID or name**: as shown in the dashboard. `default` works when the key sees one organization.
   - **API key**.
5. **Test connection** shows the organization and how many MS and MX it holds. Then add it.

The Stratum server reads the Dashboard API itself, over HTTPS, every poll interval (`INTERVAL`, 120 seconds by default). It needs outbound HTTPS to the API host; a site connector is not used, even when the organization is listed at a connector site. Behind an outbound proxy, set `HTTPS_PROXY` for the server.

## What is read

| Data | Dashboard API v1 |
|---|---|
| Organization | `GET /organizations` |
| Network names (used to place devices on sites) | `GET /organizations/{id}/networks` |
| MS and MX inventory, LAN IP, firmware | `GET /organizations/{id}/devices` |
| Online, alerting, offline | `GET /organizations/{id}/devices/availabilities` |
| LAN and public IP when the inventory has none | `GET /organizations/{id}/devices/statuses` |
| MX uplinks and warm spare | `GET /organizations/{id}/appliance/uplink/statuses` |
| MX uplink latency and packet loss, last 5 minutes (optional) | `GET /organizations/{id}/devices/uplinksLossAndLatency` |
| MS port status, speed, PoE, errors | `GET /organizations/{id}/switch/ports/statuses/bySwitch` |
| MS port names and VLANs | `GET /organizations/{id}/switch/ports/bySwitch` |
| Wired clients of the last hour | `GET /networks/{id}/clients` (switch networks, first 20) |
| Open alerts | `GET /organizations/{id}/assurance/alerts` |

Meraki allows 10 requests a second per organization. A poll makes about ten requests plus one per switch network; a `429` is retried after `Retry-After`. The API key is sent only to the Meraki host you chose: redirects and paging links to any other host are refused.

Each MS switch becomes a `meraki-ms` device and each MX a `meraki-mx` device, read through the organization (like UniFi switches through their console). They are never polled on their own and have no terminal, wizards or replace action: change them in the Meraki dashboard. A device needs an IPv4 address (LAN IP, or for an MX its active uplink) to be listed; otherwise the organization poll notes it. Firmware is shown as a version (`switch-17-1-4` reads as `17.1.4`), which Firmware and CVEs use.

An MX with a LAN IP inside its site's networks is registered under **Security › Firewall logs** (vendor Meraki), so its flows, URLs, IDS alerts, VPN and DHCP lines are kept there.

## Syslog

Under **Network-wide › General › Reporting**, add a syslog server: the site connector's address, port 514. Choose the roles you want (Event Log, Switch Event Log, Appliance Event Log, Flows, URLs, Security events). MS switches send from their LAN IP, which is how Stratum matches the lines to the switch.

Meraki lines (`1 <epoch> <device> <category> <message>`) are read for:

| Line | Event |
|---|---|
| `port 3 status changed from 100fdx to down` | link down / up on Port 3, feeds port flap issues |
| `Port 5 received an STP BPDU …`, `STP role change` | spanning tree change |
| `Blocked DHCP server response from …` | client security |
| `type=8021x_…` failures | sign-in failure on the port |
| `type=vpn_connectivity_change … connectivity='false'` | Auto VPN peer down / up |
| `failover to wan2`, cellular up/down, VRRP | redundancy change |
| `Power supply …` | hardware |

## Alerts, SNMP and webhooks

**Dashboard alerts.** Each poll reads the organization's open alerts (`GET /organizations/{id}/assurance/alerts`, active and not dismissed). An alert about an MS or MX opens a **Meraki dashboard alert** issue on that device, and one about no single device opens it on the organization. The issue closes on the first poll after Meraki resolves the alert. Critical alerts are critical issues, the rest warnings. This is how Stratum gets the events that Meraki would otherwise send as SNMP traps or webhooks.

**Cloud SNMP traps are not supported.** Meraki sends traps from the Meraki cloud, not from the devices (Network-wide › Alerts), so they need a receiver on a public address. Site connectors sit behind NAT and accept traps only from their management networks, and opening them to the internet would widen what can reach them. Use the dashboard alerts above. Should a Meraki trap reach a receiver anyway, Stratum still names all 33 MERAKI-CLOUD-CONTROLLER-MIB notifications, files each under the MS or MX it names by MAC address, and drops sign-in e-mail addresses and administrator names.

**SNMP polling.** Meraki devices also answer local SNMP (SNMPv2-MIB and IF-MIB, Network-wide › General › Reporting), and the cloud answers at `snmp.meraki.com`. Stratum reads Meraki through the Dashboard API instead, which gives the same data and more.

## Not yet

- MR access points, MV cameras and MG gateways are not read.
- Port traffic rates, LLDP/CDP neighbors and uptime are not in the org-wide reads, so they show as unavailable.
- Auto VPN tunnel status per peer is not read yet (`/organizations/{id}/appliance/vpn/statuses`).
