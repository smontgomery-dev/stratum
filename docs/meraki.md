# Cisco Meraki

Stratum reads Meraki through the Meraki Dashboard API. Paste one API key, match each Meraki network to a site, and its switches, MX appliances, access points, clients and VLANs appear at that site. Meraki syslog becomes events, and open dashboard alerts become issues, like they do for other switches. Stratum never changes anything in the dashboard.

## Match networks to sites

Open **Devices → Add device → Cisco Meraki → Match networks to sites** and choose **Start guided setup**. Only an administrator who sees every site can run it. Nothing is installed at the customer's site.

1. **API key.** Choose the dashboard you sign in to and paste a Dashboard API key. In the Meraki dashboard it is under **Organization → Configure → API & Webhooks → API keys and access → Generate API key**, or under your name, **My profile → API access**.
   - An administrator with **read-only** access to the organization is enough.
   - One key covers every organization its administrator can open, so one key can bring in all your customers.
   - An administrator who signs in through single sign-on cannot create a key. Use one with an email address and password. Each administrator can have two keys, and Meraki shows a key once.
2. **Match networks.** Stratum lists every network by organization, with its MX appliances, switches, access points, clients of the last day and offline devices. For each one choose a Stratum site, a new site, or **Do not import**.
   - Networks whose name, or organization, is already a Stratum site are matched for you. **Match all by name** creates a site for each of the others.
   - Several networks can go to one site. For a customer with several networks, the choice next to the customer's name sends all of them to one site.
   - An organization with its API access turned off is named in a note, with where to turn it on.
3. **First read.** The first poll starts at once and the counts appear as they arrive. You can close the window.

Each matched network is one device named `meraki-<network>` at its site, listed on Devices and under Wireless. Its MS switches and MX appliances are devices under it. Access points, SSIDs and wireless clients are under **Wireless**, all clients under **Clients**, and VLANs with their subnets under **Network → VLANs**. Moving the network to another site moves its devices with the next poll.

To change the key, open a matched network and choose **Update API key**. Every network that used the old key gets the new one. If the new key does not reach some of them, Stratum says how many.

Run the setup again at any time to add networks. The ones that are already read are marked.

### What a matched network reads

| Data | Dashboard API v1 | How often |
|---|---|---|
| Networks, devices, status, addresses, uplinks, switch ports, alerts | the organization reads [below](#what-is-read) | each poll, once per organization |
| SSIDs, channels, channel width and power per access point | `GET /organizations/{id}/wireless/ssids/statuses/byDevice` | each poll, once per organization |
| Channel utilization | `GET /organizations/{id}/wireless/devices/channelUtilization/byDevice` | each poll, once per organization |
| Clients seen in the last 30 minutes; the online ones count | `GET /networks/{id}/clients` | each poll, per network |
| VLANs and subnets of the MX | `GET /networks/{id}/appliance/vlans`, or `singleLan` without VLANs | every 15 minutes |
| LLDP and CDP neighbors of the switches | `GET /organizations/{id}/switch/ports/topology/discovery/byDevice` | every 15 minutes |

**Request limit.** Meraki allows 10 requests a second per organization, shared by every tool that reads it. Networks of one organization share one read, and Stratum spreads its requests to about half of that limit. When Meraki answers `429`, every read of that organization waits as long as Meraki asks.

Wi-Fi passphrases are never read: Stratum does not call the one SSID endpoint that contains them.

**Same private addresses.** Two customers may both use 192.168.1.2. Both switches are added.

## Add one whole organization

**One whole organization** reads the MS switches and MX appliances of an organization as one entry, without Wi-Fi, VLANs or a site per network. An organization is read one way or the other: delete this entry before you match its networks.

1. In the Meraki dashboard, check that API access is on under **Organization › Configure › API & Webhooks**. It is on by default.
2. Create an API key there, or under **My profile › API access**. An organization administrator with read-only access is enough. Keys belong to a person, so use a service account if you can.
3. In Stratum, open **Add device**, choose **Switch** or **Firewall**, then **Cisco Meraki** and **One whole organization**.
4. Fill in:
   - **Organization name in Stratum**: any device name, for example `meraki-hq`.
   - **Dashboard API host**: `api.meraki.com`. Use `api.meraki.ca` (Canada), `api.meraki.cn` (China), `api.meraki.in` (India) or `api.gov-meraki.com` (Government) for those dashboards.
   - **Site**: where the organization itself is listed. Its devices go to the site whose name matches their Meraki network, and to this site otherwise.
   - **Organization ID or name**: as shown in the dashboard. `default` works when the key sees one organization.
   - **API key**.
5. **Test connection** shows the organization and how many MS and MX it holds. Then add it.

The Stratum server reads the Dashboard API itself, over HTTPS, every poll interval (`INTERVAL`, 120 seconds by default). It needs outbound HTTPS to the API host; a Stratum Sensor is not used, even when the organization is listed at a Stratum Sensor site. Behind an outbound proxy, set `HTTPS_PROXY` for the server.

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

Under **Network-wide › General › Reporting**, add a syslog server: the Stratum Sensor's address, port 514. Choose the roles you want (Event Log, Switch Event Log, Appliance Event Log, Flows, URLs, Security events). MS switches send from their LAN IP, which is how Stratum matches the lines to the switch.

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

**Cloud SNMP traps are not supported.** Meraki sends traps from the Meraki cloud, not from the devices (Network-wide › Alerts), so they need a receiver on a public address. Stratum Sensors sit behind NAT and accept traps only from their management networks, and opening them to the internet would widen what can reach them. Use the dashboard alerts above. Should a Meraki trap reach a receiver anyway, Stratum still names all 33 MERAKI-CLOUD-CONTROLLER-MIB notifications, files each under the MS or MX it names by MAC address, and drops sign-in e-mail addresses and administrator names.

**SNMP polling.** Meraki devices also answer local SNMP (SNMPv2-MIB and IF-MIB, Network-wide › General › Reporting), and the cloud answers at `snmp.meraki.com`. Stratum reads Meraki through the Dashboard API instead, which gives the same data and more.

## Not yet

- Signal strength, retries and roaming of single wireless clients are not read. For an SSID on several bands, the client's band is not known.
- MV cameras, MG gateways and MT sensors are listed with their status only.
- MR access points need **Match networks to sites**; a whole organization entry does not read them.
- Port traffic rates and uptime are not in the organization reads, so they show as unavailable.
- The guided setup has run against simulated dashboards built from Meraki's published API document (v1.77.0), not yet against a real one.
- Auto VPN tunnel status per peer is not read yet (`/organizations/{id}/appliance/vpn/statuses`).
