# Cisco Meraki

Stratum reads Meraki through the Meraki Dashboard API. Paste one API key, choose the site of each Meraki network, and its firewall, switches, access points, clients and VLANs appear there. The setup is the same whether a site has only an MX firewall or the whole stack. With the key of a full administrator, its last step sets up syslog, SNMP and logging of connections at every site with one click.

Stratum changes nothing in Meraki that you did not start and confirm: [syslog and SNMP](#syslog-and-snmp), [its own logins](#access-stratum-manages), and the outbound rules of [Stratum Flare](flare.md#a-meraki-mx).

## Add Meraki

Open **Devices → Add device**, choose **Cisco Meraki** and **Start guided setup**. It is the same under Switch, Wireless controller and Firewall, and **Security › Firewall logs › Add firewall** leads to it too. Only an administrator who sees every site can run it.

1. **API key.** Choose the dashboard you sign in to and paste a Dashboard API key. In the Meraki dashboard it is under **Organization → Configure → API & Webhooks → API keys and access → Generate API key**, or under your name, **My profile → API access**.
   - Use an administrator with **full** access to the organization. Stratum then does the rest itself. It keeps the key encrypted, and whoever controls Stratum Core can change Meraki with it.
   - A **read-only** administrator's key works too. You then do step 4 yourself, with the exact steps from Stratum.
   - One key covers every organization its administrator can open, so one key can bring in all your customers.
   - An administrator who signs in through single sign-on cannot create a key. Use one with an email address and password. Each administrator can have two keys, and Meraki shows a key once.
   - The next time, Stratum uses the key it already has and starts at step 2. **Use another key** is there when you need it. With several saved keys you choose one. A key itself is never shown again.
2. **Choose sites.** Stratum lists every network by organization, with its firewalls, switches, access points, clients of the last day and offline devices. For each one choose a Stratum site, a new site, or **Do not add**. Networks without any device are left out and counted.
   - Networks whose name, or organization, is already a Stratum site are matched for you. **Match all by name** creates a site for each of the others.
   - Several networks can go to one site. For a customer with several networks, the choice next to the customer's name sends all of them to one site.
   - An organization with its API access turned off is named in a note, with where to turn it on.
3. **First read.** The first poll starts at once and the counts appear as they arrive. Only what the site has is listed. You can close the window.
4. **Syslog and SNMP.** For each network, Stratum lists what it will set, or what is missing first. **Set up** does all of them, one after the other. See [below](#syslog-and-snmp). You can finish here and do it later.

### A site with only a firewall

Without a Stratum Relay and without any setup on the MX, Stratum shows:

- the MX on **Devices** as a firewall, with its uplinks, public address, latency and packet loss
- its clients under **Clients** and its VLANs under **Network › VLANs**
- its Auto VPN and other IPsec tunnels under **Network › VPN tunnels**
- intrusion and malware events under **Security › Firewall logs**. They need the Advanced Security license; without it the page of the MX says so and everything else works.

Each matched network is one device named `meraki-<network>` at its site, listed on Devices and under Wireless. Its MS switches and MX appliances are devices under it. Access points, SSIDs and wireless clients are under **Wireless**, all clients under **Clients**, and VLANs with their subnets under **Network → VLANs**. Moving the network to another site moves its devices with the next poll.

To enter another key, open a matched network or its MX and choose **Access › Enter another key**. Every network that used the old key gets the new one. If the new key does not reach some of them, Stratum says how many.

Run the setup again at any time to add networks. The ones that are already read are marked.

### What Stratum reads

| Data | Dashboard API v1 | How often |
|---|---|---|
| Networks, devices, status, addresses, uplinks, switch ports, alerts | the organization reads [below](#what-is-read) | each poll, once per organization |
| SSIDs, channels, channel width and power per access point | `GET /organizations/{id}/wireless/ssids/statuses/byDevice` | each poll, once per organization |
| Channel utilization | `GET /organizations/{id}/wireless/devices/channelUtilization/byDevice` | each poll, once per organization |
| Clients seen in the last 30 minutes; the online ones count | `GET /networks/{id}/clients` | each poll, per network |
| VPN tunnels: name, public address, reachable or not | `GET /organizations/{id}/appliance/vpn/statuses` | each poll, once per organization |
| Security events of the MX | `GET /networks/{id}/appliance/security/events` | every 5 minutes, the last 2 hours; a day the first time |
| VLANs and subnets of the MX | `GET /networks/{id}/appliance/vlans`, or `singleLan` without VLANs | every 15 minutes |
| LLDP and CDP neighbors of the switches | `GET /organizations/{id}/switch/ports/topology/discovery/byDevice` | every 15 minutes |

Left out on purpose, because nothing in Stratum needs it: traffic per client, applications, uplink usage history, configuration of the MX, and events of files that were clean. Of a malware event the web address is not kept, because it can hold private data.

**Request limit.** Meraki allows 10 requests a second per organization, shared by every tool that reads it. Networks of one organization share one read, and Stratum spreads its requests to about half of that limit. When Meraki answers `429`, every read of that organization waits as long as Meraki asks.

Wi-Fi passphrases are never read: Stratum does not call the one SSID endpoint that contains them.

**Same private addresses.** Two customers may both use 192.168.1.2. Both switches are added.

## A whole organization as one entry

This older way is offered only to administrators of a single site, who cannot run the guided setup. Entries that exist keep working. It reads the MS switches and MX appliances of an organization, without Wi-Fi, VLANs or a site per network. An organization is read one way or the other: delete this entry before you match its networks.

1. In the Meraki dashboard, check that API access is on under **Organization › Configure › API & Webhooks**. It is on by default.
2. Create an API key there, or under **My profile › API access**. An organization administrator with read-only access is enough. Keys belong to a person, so use a service account if you can.
3. In Stratum, open **Add device**, choose **Switch** or **Firewall**, then **Cisco Meraki**.
4. Fill in:
   - **Organization name in Stratum**: any device name, for example `meraki-hq`.
   - **Dashboard API host**: `api.meraki.com`. Use `api.meraki.ca` (Canada), `api.meraki.cn` (China), `api.meraki.in` (India) or `api.gov-meraki.com` (Government) for those dashboards.
   - **Site**: where the organization itself is listed. Its devices go to the site whose name matches their Meraki network, and to this site otherwise.
   - **Organization ID or name**: as shown in the dashboard. `default` works when the key sees one organization.
   - **API key**.
5. **Test connection** shows the organization and how many MS and MX it holds. Then add it.

Stratum Core reads the Dashboard API itself, over HTTPS, every poll interval (`INTERVAL`, 120 seconds by default). It needs outbound HTTPS to the API host; a Stratum Relay is not used, even when the organization is listed at a Stratum Relay site. Behind an outbound proxy, set `HTTPS_PROXY` for the server.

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

For an entry of a whole organization, an MX with a LAN IP inside its site's networks is registered under **Security › Firewall logs** (vendor Meraki), so its flows, URLs, IDS alerts, VPN and DHCP lines are kept there.

## Syslog and SNMP

They add what the Dashboard API does not have:

| | Gives | Needs |
|---|---|---|
| Syslog | Every connection, sign-ins and VPN clients of the MX, events of the switches | A Stratum Relay at the site |
| SNMP | Traffic on every interface of the MX, read inside the site | A Stratum Relay at the site |

Open the last step of the setup, or later the firewall's page or **Security › Firewall logs › Firewalls**, and choose **Set up syslog and SNMP**. Stratum reads what the network has now and shows what it will set:

1. **Syslog.** The Stratum Relay is added as a syslog server with the appliance event log, flows and security events, and the switch event log when there are switches. Other syslog servers stay.
2. **Connections.** An MX reports whether it allowed or blocked a connection only where **Syslog** is on for the rule that decided it. It does not name the rule. Stratum turns it on for every outbound rule without it, and for the default rule. Nothing else about the rules changes, and their order stays. Untick it to leave the rules alone. A busy site then sends more syslog, which needs room on the server.
   - Meraki takes all outbound rules at once, so Stratum reads them first, checks that they are still the ones you reviewed, reads back, and puts the old ones back when something else was saved.
   - A network that gets its rules from a configuration template is left alone, and Stratum says so. Syslog and SNMP are set anyway.
3. **SNMP.**
   - Off: Stratum turns on SNMPv3 with a user named `stratum`, SHA-1 and AES-128, and a password that it makes and nobody sees. This setting covers the whole Meraki network. By default Meraki answers SNMP only from inside the network.
   - On: Stratum uses the user or community that is there and changes nothing. When Meraki does not show its password to the API key, Stratum asks for it. SNMPv3 with DES is not used: change it to AES-128 first.

Choose **Set it up**. Stratum sends it, reads it back, and puts the old settings back when the result differs. Then the Stratum Relay reads the MX over SNMP as `<name of the MX>-snmp`. It belongs to the MX: the page of the MX has **Interfaces and traffic**, and lists and the diagram show one firewall.

**The API key may only read.** Stratum asks for the key of a full administrator. It takes the place of the read-only one, or is used once and not stored when you untick **Keep this key**. Or open **Or set it yourself in the Meraki dashboard**: it has the exact values for **Network-wide › Configure › General › Reporting**, and **Check** reads the result.

**Device writes are off, or changes need a second administrator.** Stratum changes nothing then. It gives the same steps and checks them.

**What it can say instead:** the site has no Stratum Relay yet, the Stratum Relay is not ready for syslog, or the LAN of the MX is not in the management networks of the site. Each comes with where to fix it.

An MX sends its syslog from the address of the VLAN that the Stratum Relay is in. MS switches send from their LAN IP, which is how Stratum matches the lines to the switch.

When you remove the Meraki network from Stratum, remove `<name of the MX>-snmp` too. The settings in the Meraki dashboard stay until you remove them there.

### Access Stratum manages

Open a matched network or its MX and choose **Access**. It shows the logins Stratum has there, never the secrets, with when they were last changed and by whom.

- **Dashboard API key.** **Replace it with one only Stratum knows** has Meraki make a new key. Later it is **Change it now**.
  - The key belongs to the same Meraki administrator, because Meraki has no accounts for programs. If that person leaves the organization, the key stops working: use a service account if you can.
  - Meraki can take five minutes until a new key works in every organization. Stratum stores both, uses the old one until then, and changes over by itself. All networks that shared the old key change together, and so does Stratum Flare. When Meraki does not accept the new key within a day, Stratum stays with the old one and says so.
  - A key that Stratum made is revoked when it is replaced. One you pasted keeps working at Meraki, because something else may use it. Tick **Also revoke the pasted key** if nothing does.
  - Meraki allows two keys for each administrator. With two in use, revoke one in the dashboard first.
- **SNMP login.** **Change it now** gives the user `stratum` a new password, in Meraki and in Stratum. Other SNMP users stay. SNMP can pause for a few minutes until the MX has the new password. It is there once Stratum has set up SNMP itself.

Only an administrator who sees every site can do this, with **Settings › Device writes** on. While the organization needs a second administrator for changes, it is off. Nothing changes on a schedule. Stratum has no use for the login of the local status page, so it leaves that alone.

| | |
|---|---|
| Code | `meraki_access.py`; `run_due` changes over, called by the worker in `threat_feeds.py` |
| Table | `managed_logins`, migration 195. The secrets are in `devices.secret`; a new key that is not in use yet is in `pending`, encrypted |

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

**Cloud SNMP traps are not supported.** Meraki sends traps from the Meraki cloud, not from the devices (Network-wide › Alerts), so they need a receiver on a public address. Stratum Relays sit behind NAT and accept traps only from their management networks, and opening them to the internet would widen what can reach them. Use the dashboard alerts above. Should a Meraki trap reach a receiver anyway, Stratum still names all 33 MERAKI-CLOUD-CONTROLLER-MIB notifications, files each under the MS or MX it names by MAC address, and drops sign-in e-mail addresses and administrator names.

**SNMP polling.** An MX answers only SNMPv2-MIB (its name and uptime) and IF-MIB (its interfaces), and stays silent about anything else, so Stratum asks for nothing else. The cloud SNMP at `snmp.meraki.com` is not used: the Dashboard API gives the same and more.

## Not yet

- Signal strength, retries and roaming of single wireless clients are not read. For an SSID on several bands, the client's band is not known.
- MV cameras, MG gateways and MT sensors are listed with their status only.
- MR access points need the guided setup; a whole organization entry does not read them.
- Port traffic rates and uptime are not in the organization reads, so they show as unavailable.
- The guided setup has run against simulated dashboards built from Meraki's published API document (v1.77.0), not yet against a real one.
- Syslog and SNMP setup, VPN tunnels and security events were checked against simulated answers only. Needs one real MX, also to see whether it answers SNMP on the address of its first VLAN.
- Renewing the API key and the logging of rules were checked against simulated answers only. Whether a read-only administrator may make a new key is unknown.
- After a wireless-only or camera-only network there is nothing to set up for syslog or SNMP.
