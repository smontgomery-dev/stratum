# Ubiquiti UniFi

Stratum supports UniFi hardware like its other platforms. You enroll the **UniFi console** once, with an API key. Each console poll then keeps one Stratum device for every UniFi **switch and gateway**. Those devices appear in Devices, Interfaces, the switch face, Health, NOC, Alerts, Firmware, Wired clients and the Network diagram, like any other switch. Access points and wireless clients stay under the console, the same way they sit under a Catalyst 9800.

Reads use the console's local **UniFi Network API** (`/proxy/network/integration/v1`, header `X-API-KEY`), not the Ubiquiti cloud. An administrator can also **change** switch ports, networks and Wi-Fi, restart devices and restart the power of a port. All of it goes to the UniFi controller, never over SSH. See [Changing UniFi from Stratum](#changing-unifi-from-stratum).

**Status:** checked against Ubiquiti's published Network API documents for every release from 9.0.120 to 11.1.61, against a simulated console built from those documents (`unifi_lab.py`), and against a real self-hosted UniFi Network Application 10.0.162. It has not yet been run against a physical UniFi OS console. See [Validation](#validation).

## What you need

| | Requirement |
|---|---|
| Console | A **UniFi OS** console: Dream Machine (UDM, UDM Pro, UDM SE), Dream Router (UDR), Cloud Gateway (UCG Ultra, UCG Max, UCG Fiber), Cloud Key Gen2 / Gen2 Plus, UniFi Express, or **UniFi OS Server** (self-hosted). |
| UniFi Network | **9.0 or later** for devices, ports, PoE (9.1+), radios, clients and statistics. **10.0 or later** for SSIDs, WAN names, settings snapshots and the integration network list. 10.1 or later is recommended. |
| Not supported | The old standalone **UniFi Network Application** (the Java/MongoDB install on Windows, Linux or Docker without UniFi OS). It has no API keys and refuses every Network API request. Stratum says so in Test connection. Move it to UniFi OS Server or a console. |
| Network | HTTPS from the Stratum worker, or the **Stratum Relay** at that location, to the console: port **443** on a console, **11443** on UniFi OS Server. The console's management IPv4 must be inside `MANAGEMENT_CIDRS` and the site's networks. |
| Account | A UniFi OS admin who can open UniFi Network settings, to create the key. |

## Step 1 · Create the API key

1. Sign in to the console's local web page (`https://<console IP>`) as an admin.
2. Open **UniFi Network → Settings → Control Plane → Integrations**. (On some releases it is **Settings → Integrations**.)
3. Under **API keys**, choose **Create API Key**, name it `stratum`, and pick an expiry that suits you.
4. Copy the key now. UniFi shows it once. Store it only in Stratum.

The key acts with the permissions of the admin who created it. Stratum only sends the reads listed below until you allow changes for the console.

## Step 2 · Add the console in Stratum

1. Open **Devices → Add switch**, choose **Ubiquiti → UniFi Network**.
2. Enter a console name, the console's **management IPv4** and the Stratum site.
3. **UniFi site**: `default` for a one-site console, the UniFi site name, or `all` to read every UniFi site on the console (up to 10).
4. **Console HTTPS port**: leave **443** for a console. Use **11443** for UniFi OS Server.
5. Paste the **API key** and choose **Test connection**.
6. The first test reads the console's certificate **without sending the key** and shows its SHA-256 fingerprint. UniFi consoles use a self-signed certificate that names the console, not its IP, so no CA bundle can verify it. To confirm it, open `https://<console IP>` in a browser on the same network, view the certificate and compare its SHA-256 fingerprint. Then choose **Trust this certificate and test again**.
7. The second test sends the key and shows the UniFi site and UniFi Network version. Save.

**Send its logs to the Stratum Relay of this site** is ticked in the last step. Stratum then enters the Stratum Relay as the console's syslog server, with every kind of log, and takes them under **Security › Firewall logs**. UniFi has one syslog server: when another one is there it stays, and the page says so. The API key has to belong to an administrator who may change settings. This uses UniFi Network's own API (`get/setting` and `set/setting/rsyslogd`), which Ubiquiti does not document, so Stratum reads the setting back and restores the former one when it was not kept.

From then on every connection checks that the console presents that exact certificate before anything is sent. If the console's certificate changes (factory reset, replacement, some upgrades), polls stop with **The console certificate changed**. Edit the console, run Test connection again and confirm the new fingerprint.

Advanced: the UniFi site field stores the settings as `site;pin=<sha256>;port=<n>`. A console whose certificate the worker's `DEVICE_CA` bundle already verifies (including its IP) works without a pin.

At a remote site, the server signs in to the console through the Stratum Relay, which only passes the encrypted connection on. The API key, or the password, [stays on the server](connectors.md#passwords-stay-on-the-server).

## Hosted or cloud controller

Use this when the UniFi controller is **not on a network Stratum reaches**: a console you open at unifi.ui.com, Official UniFi Hosting, a controller at a hosting provider, or a UniFi Network Application on your own server. Stratum Core signs in over HTTPS, lists the controller's sites, and you match each one to a Stratum site. Nothing is installed on the customer's network and no Stratum Relay is involved.

Open **Devices → Add device → Ubiquiti → UniFi hosted or cloud controller** and choose **Start guided setup**. Only an administrator who sees every site can run it. The walkthrough has four steps and shows where to find each thing it asks for.

1. **Where it runs.** Choose **At unifi.ui.com** or **At its own address**.
2. **Sign in.** One of three ways:

   | Way in | You need | Works with |
   |---|---|---|
   | **Ubiquiti cloud** | A **Site Manager API key**: unifi.ui.com → Settings → API Keys → Create API Key. | Consoles on the UI account with UniFi OS 5.0.3 or later and UniFi Network 9.0 or later. Read through `api.ui.com`. |
   | **User name and password** | The controller's address and a **local** administrator (View Only is enough to read, Site Admin is needed to change settings) without multi-factor sign-in. | Every controller: the UniFi Network Application (hosted or self-hosted) and UniFi OS. |
   | **API key** | The controller's address and a **Network API key** (UniFi Network → Settings → Control Plane → Integrations). | UniFi OS Server and UniFi OS consoles with UniFi Network 9.0 or later. |

   Paste the address as it is in your browser (`https://unifi.example.com:8443/manage/...` is fine). Without a port Stratum tries 443, 8443 and 11443. If the controller's certificate is self-signed, Stratum shows its SHA-256 fingerprint **before it sends the password or key** and asks you to confirm it.
3. **Match sites.** Every UniFi site is listed with its device and client counts. Sites whose name matches a Stratum site are matched for you. For the others pick a Stratum site, choose **New site** (Stratum creates it with the UniFi name), or leave it out. **Import all as new sites** fills the rest in one click.
4. **First read.** Stratum reads each site at once and shows switches, access points, clients and networks as they arrive.

Each matched UniFi site becomes one **UniFi console** device at its Stratum site, named `unifi-<site>`. Its switches and gateways become devices under it, exactly as for a local console; access points, wireless clients, wired clients (with their switch port where the controller reports it) and the site's **networks and VLANs** are on the console's page. Stratum Core polls hosted consoles itself on the normal schedule, also at sites that have a Stratum Relay.

**Changing the password or key:** open the console, choose **Update sign-in**. One change covers every site imported from the same controller. **Adding more sites later:** run the guided setup again; sites that are already imported are marked.

What differs from a local console:

- The devices' addresses are the customer's LAN addresses. Stratum does not connect to them: per-device polls are not available, and `MANAGEMENT_CIDRS` does not apply to them.
- With a **user name and password** Stratum reads the controller's classic API (`/api/s/<site>/stat/device`, `stat/sta`, `stat/health`, `rest/networkconf`, `rest/wlanconf`) and keeps the session between polls.
- Through the **Ubiquiti cloud**, requests are limited by Ubiquiti to 100 a minute per console. Stratum's poll of one site is well under that.
- Stratum only connects to a controller whose address is public or inside `MANAGEMENT_CIDRS`, only over HTTPS, and never follows a redirect with the credentials.

| The walkthrough says | Do this |
|---|---|
| The controller rejected that user name or password | Use a local administrator of the controller, not a UI.com account, and check the password. |
| This account asks for a second sign-in step | Create a local administrator without multi-factor sign-in for Stratum. |
| This API key sees no UniFi consoles | Create the Site Manager API key with the account that owns the consoles. A Network API key from a console is a different key: choose **At its own address** for that. |
| No UniFi sign-in was found at this address | Check the address and port (8443 for a UniFi Network Application, 11443 for UniFi OS Server), and that the hosting provider's firewall lets Stratum Core in. |
| Confirm the controller's certificate | Compare the fingerprint with the one your browser shows for the controller, then confirm. |
| The controller's certificate changed | Open the console, choose **Update sign-in** and confirm the new certificate. |

## Switches and gateways as devices

After each console poll, Stratum creates or updates one device per UniFi switch and gateway:

- Platform **Ubiquiti UniFi**, with the device's own IP, model, firmware, port states, speeds and PoE.
- The switch face shows UniFi ports by number, with fibre cages in their own bank.
- **Read through \<console\>** appears on the device page. **Poll now** polls the console. A member device cannot be moved or polled on its own, and has no credentials.
- When a console reads `all` UniFi sites, a member goes to the Stratum site with the same name as its UniFi site, if there is one. Otherwise it stays at the console's site.
- A gateway on the console's own address (UDM, UCG, UX) is the console itself. It gets no separate device, and the diagram roots the site at the console. Gateways are recognised by the API's `gateway` feature, or by model (UDM, UDR, UCG, UXG, USG, UX, EFG) on releases that do not report it.
- A device whose address is outside the permitted ranges or already registered is skipped, and the console's poll says why.
- A device that is removed from UniFi is released from Stratum by itself. See [Removing a device](#removing-a-device).

### Removing a device

Remove (forget) a switch or gateway in UniFi, and Stratum releases it at the next polls:

1. The device shows **Removed from UniFi** while Stratum makes sure. It takes three complete device lists in a row without the device, over at least ten minutes.
2. Stratum then offboards it: it leaves the device list, the counts, issues and alerts. Its history is kept under **Operations › Offboarded switches**, and the audit log names the console that released it.
3. A device that is adopted again is added again, as a new device.

Stratum keeps a device in these cases:

- It is only offline. UniFi still lists it.
- The console cannot be reached, refuses the API key or the sign-in, or sends an incomplete list. When the list is incomplete, a missing device shows **No longer reported by the UniFi console** and is an issue.
- A change of one of its ports is still running. It is released after that.

Stratum waits a full day when something else may explain it: the console lists no device at all, or a whole UniFi site is missing from the answer.

The console itself is never released: when it is removed from UniFi Site Manager, Stratum only sees that it does not answer. Use **Offboard** on its page. A Stratum Relay must run this release or later, because older ones do not say whether a list is complete.

## What Stratum reads

Network API paths are relative to `https://<console>[:port]/proxy/network/integration`. Lists are read with `limit=200` (the documented maximum), up to 10 pages.

| Read | Path | From | Used for |
|---|---|---|---|
| Version | `GET /v1/info` | 9.0 | UniFi Network version, shown as the console's release. Chooses which reads to make. |
| Sites | `GET /v1/sites` | 9.0 | Picks the UniFi site by name or internal reference |
| Devices | `GET /v1/sites/{siteId}/devices` | 9.0 | Name, model, IP, state, role. Firmware and update flag from 10.1 |
| Device details | `GET /v1/sites/{siteId}/devices/{deviceId}` | 9.0 | Uplink device, ports (state, connector, speed, PoE from 9.1), radios (band, channel, width, standard), firmware before 10.1 |
| Latest statistics | `GET …/devices/{deviceId}/statistics/latest` | 9.0 | Uptime, CPU, memory, uplink rates, per-radio TX retries |
| Clients | `GET /v1/sites/{siteId}/clients` | 9.0 | Wireless clients per AP, wired clients per switch, counts |
| Wi-Fi broadcasts | `GET /v1/sites/{siteId}/wifi/broadcasts` | 10.0 | Configured SSIDs (Wireless → SSIDs). Passphrases are never read from the list |
| WANs | `GET /v1/sites/{siteId}/wans` | 10.0 | WAN link names |
| Networks | `GET /v1/sites/{siteId}/networks` | 10.0 | Settings snapshots only |
| ACL rules | `GET /v1/sites/{siteId}/acl-rules` | 10.0 | Settings snapshots only |
| Firewall policies | `GET /v1/sites/{siteId}/firewall/policies` | 10.1 | Settings snapshots only |

Four **legacy** reads add what the Network API does not publish. UniFi OS accepts the same API key for them on current releases; older ones answer `api.err.LoginRequired`, and then these extras show as unavailable without affecting anything else:

| Read | Path | Used for |
|---|---|---|
| Site health | `GET /proxy/network/api/s/{site}/stat/health` | WAN status, public IP, ISP, latency, availability, last speed test |
| Clients | `GET /proxy/network/api/s/{site}/stat/sta` | Wired client switch port and VLAN; wireless client SSID, channel, radio, signal (dBm), noise, frames sent again and link speed |
| Devices | `GET /proxy/network/api/s/{site}/stat/device` | How busy each access point radio's channel is. Also each radio's channel, width, transmit power, frames sent again and clients, and the own radios to leave out of the nearby networks |
| Nearby networks | `GET /proxy/network/api/s/{site}/stat/rogueap` | **Wireless › Nearby networks** and the channel map: SSID, radio MAC, channel, signal, security and which access point hears it best. Not asked when the console refused the read before it |

Details and statistics are read for up to 30 devices per poll across all sites. The local API publishes no request limit; Ubiquiti's cloud proxy allows 100 requests a minute per console, and Stratum stays under that at the default 120-second poll interval. If a console answers **429 Too Many Requests**, the poll keeps what it already read, marks the result partial and tries again next time. Larger sites report the remaining devices as unavailable.

### Differences between UniFi Network releases

Stratum handles these automatically:

- 9.0: sites have no internal reference (a one-site console is treated as `default`); no PoE in port details; no firmware in the device list.
- Before 10.1, radio bands are strings (`"2.4"`); from 10.1 they are numbers. Both read the same.
- 10.0 adds networks, Wi-Fi broadcasts and WANs. Older consoles are not asked for them.
- 11.0 adds radio TX power mode and switch LAGs, and a 0.9 GHz band. Stratum reads bands it knows.

## What an imported UniFi site shows, next to a Cisco site

Stratum stores what it reads from UniFi in the same records as for a Cisco switch, so Clients, client profiles, search, Interfaces, the switch face, the Network diagram, top talkers and history work the same way. How much UniFi reports depends on the way in.

| | Cisco switch | UniFi, when the controller answers the classic reads | UniFi, Network API only |
|---|---|---|---|
| Client MAC, IP address and name | MAC table, ARP, LLDP | Yes | Yes |
| Client's switch **and port** | Yes | Yes | Switch only |
| Client's VLAN | Yes | Yes | No |
| Addresses a port learned that are not listed as clients | Yes | Yes (port MAC table) | No |
| Wireless client's access point, SSID, band, signal | From a wireless controller | Yes | Access point only |
| Port state, speed, PoE | Yes | Yes | Yes |
| Port name, native VLAN, traffic rate | Yes | Yes | No |
| Neighbors with both ports, other vendors included | LLDP and CDP | LLDP | Uplink device only, no ports |
| Serial number | Yes | Yes | No |
| VLANs of the site with subnets | Yes | Yes | UniFi Network 10.0 or later |
| Traffic per client over time | Yes | Yes | No |
| Port flaps, outages, firmware, uptime, CPU and memory | Yes | Yes | Yes |

The middle column is what Stratum reads from the controller's classic reads (`stat/device`, `stat/sta`, `rest/networkconf`), ten requests per site. A sign-in with a **user name** always gets it. With an **API key**, at the controller or through **Ubiquiti's cloud**, Stratum asks for the same reads first (`Classic.with_key`): a UniFi OS console takes the key there on current releases. Where the controller refuses, Stratum reads the Network API alone and the site shows the right-hand column.

### No open port at the controller

A controller hosted by another company does not need 8443, or any port, open to the internet. Choose **Through Ubiquiti's cloud** and paste a Site Manager API key from unifi.ui.com. Ubiquiti's connector (`https://api.ui.com/v1/connector/consoles/<id>/…`) passes each request on to the controller's own `/proxy/…` over the connection the controller already keeps to Ubiquiti, so the read comes from the same API with the same detail. Ubiquiti's limits apply: 100 requests a minute per console, 25 seconds a request, UniFi OS 5.0.3 or later. A UniFi Network Application without UniFi OS (the older Java install, usually on port 8443) is not served by the Stratum Relay, even when unifi.ui.com shows it: the walkthrough then says that the console could not be reached through Ubiquiti's cloud, and the host has to move it to UniFi OS Server or allow Stratum Core's address on its firewall.

Not read from UniFi yet, by any way in: the tagged VLANs of each port, spanning tree state, port error counters and optic light levels. UniFi has no CDP and no running configuration to back up (Stratum keeps a settings snapshot instead). A UniFi switch has no command line, so there is no remote console for it.

## Changing UniFi from Stratum

A UniFi device takes its settings from its controller. Anything set on the device itself over SSH is overwritten at the next provision and gone after a restart. So Stratum changes the **controller**, which gives the setting to the device and keeps it. There is no SSH fallback: what the controller cannot take is refused, with the reason.

Changes are **off for every console** until an administrator of the whole organization turns them on: open the console, choose **Networks and Wi-Fi**, then **Access**. The account or key needs the **Site Admin** role.

| Works | Where |
|---|---|
| Port description, on or off, access or trunk, access, native and allowed VLANs, speed and duplex, PoE on or off, broadcast storm control | **Configure** on a port, or **Change ports** on the switch |
| Restart the power of a port (PoE) | In **Configure** on the port |
| Add, rename and remove a VLAN-only network, and change its VLAN | **Networks and Wi-Fi** on the console, **VLANs** on a switch |
| Add, change, turn off and remove a Wi-Fi network: name, password, WPA2, WPA3 or open, network, hidden name | **Networks and Wi-Fi › Wi-Fi** |
| Restart a device | The restart wizard |
| One address list and the block policies that use it, for [Stratum Flare](flare.md#a-unifi-gateway) | **Security › Flare** |

| Does not work | Why |
|---|---|
| Networks UniFi routes itself (addresses, DHCP, firewall rules) | Their settings depend on each other. Change them in UniFi |
| VLANs of ports with a port profile, in a link aggregation or mirroring | Only the description changes here |
| VLANs or shutdown of a switch's own uplink | It would cut the switch off from its controller, which could then not put it back |
| The ports of a gateway | They carry its internet connection |
| Switches that are offline | The controller would keep the change and apply it later, unseen |
| Spanning tree, MTU, port isolation and access point radios | Not in Stratum yet |

Every change is read first, reviewed, sent once, and read back over a new connection. It is called done only when the controller shows the new values. After a change that can cut a link, Stratum also waits until the switch reports to its controller again, and puts the old settings back in the controller if it does not. [Change approvals](approvals.md) and the audit log cover these changes as well. A Wi-Fi password is kept encrypted only until the change is sent, and never shown.

It works the same on a **local console** (through the Stratum Relay if the site has one), a **hosted controller** and **Ubiquiti's cloud**. Stratum Core sends every change itself, and no API key or password goes to a Stratum Relay.

**How it is sent.** Stratum Flare's list and policies go through Ubiquiti's published Network API (`traffic-matching-lists`, `firewall/policies`). Ubiquiti's published Network API (up to 11.2) has no way to set a switch port. Restart and PoE use it where an API key is used. Ports, networks and Wi-Fi use the controller's own API, the one its web page uses (`rest/device`, `rest/networkconf`, `rest/wlanconf`, `cmd/devmgr`). Ubiquiti does not document it and may change it in a release; a change that is not taken as expected then shows as failed, not as done. A cloud key needs access to the UniFi Network application as well as Site Manager.

## Clients

- **Wireless clients** appear under **Clients** (Wireless) with name, IP, MAC, access point, and (when the legacy read works) SSID, channel, band and signal. Encrypted at rest like Catalyst 9800 clients.
- **Wired clients** appear under **Clients** (Wired) for the switch or gateway they connect through, with the switch port and VLAN when the legacy read works, otherwise **Connected to this switch**. Encrypted at rest.

## Nearby networks and RF

**Wireless › Overview, RF and channels, Nearby networks** and **Events and sign-ins** work with a UniFi controller in every way of signing in, also through Ubiquiti's cloud, when the controller answers the legacy reads. A network heard by several access points is listed once, where it is strongest, and the site's own radios are left out. The 400 strongest are kept.

UniFi does not report these, and the pages leave them out or say so:

- whether a nearby access point is plugged into your own switches, how many clients it has, and when it was first heard;
- sign-in counts and the reasons sign-ins fail;
- the noise floor, and how busy the channels are that no access point of yours uses. So Stratum recommends no quieter channel from UniFi's data.

**Marked rogue by UniFi** is the controller's own mark (`is_rogue`). Stratum does not judge it. If the console refuses the API key for these reads, the pages say that. The path is not in Ubiquiti's published API; its fields are taken from the open source clients unpoller and unifly.

## Wizards and actions

UniFi works in the same wizards as other platforms.

- **Restart device** and **PoE power-cycle** can be **sent to the console** after approval. They use the Network API's documented `RESTART` device action and `POWER_CYCLE` port action, and nothing else. Requirements: device writes turned on for the installation (`STRATUM_CHANGEGUARD=1`, the same switch as Stratum ChangeGuard), an administrator, an approved plan from the last 24 hours, and targets that are UniFi switches or gateways read through their console. After **Approve rehearsal**, choose **Send to UniFi** and confirm. Each target or port is sent once; a step that gets no answer is marked failed and never resent, because the restart may already have happened. At a site with a Stratum Relay, the Stratum Relay sends it; older Stratum Relays never pick these jobs up. Every send is in the audit log.
- **Site-wide VLAN**, **Wireless setup** and **Port profile** produce reviewed plans for a UniFi network, Wi-Fi broadcast or port profile. They are not sent. To make the change, see [Changing UniFi from Stratum](#changing-unifi-from-stratum).
- **Firmware upgrade** stays a rehearsal.

## Backups and compliance

The Network API has no configuration export or restore. When a backup schedule is set on the console, Stratum saves a **settings snapshot**: the device list, plus networks, Wi-Fi broadcasts and ACL rules from 10.0 and firewall policies from 10.1. Backups reuse the console port and TLS trust settings selected at enrollment. If the poll has no usable release, the snapshot checks the console version once and skips version-specific lists when it remains unknown. Passphrases and keys are redacted. It is kept in the same encrypted version history as other backups and compared the same way. Member switches are covered by their console's snapshot.

## No command line

UniFi switches have no network command line, so Stratum offers none: their pages have no remote console and no command guide, and the server refuses a console for them, also with an SSH login that was stored before. Change them with **Configure** on a port, **VLANs** on the switch, or in UniFi. **Operations › Command helper** lists the steps in UniFi Network.

## On the NOC dashboard

- Where UniFi reports traffic per port, the dashboard adds up the ports, as for any switch.
- Where it does not (see the table above), it shows the traffic of the switch's **uplink**, says so, and cannot measure the traffic of single clients.
- A switch that is offline in UniFi, also when it is first added, or that is missing from an incomplete device list, is a **Device unreachable** issue.
- While the console itself cannot be read, its switches count as not answering once their last report is five minutes old.

## Troubleshooting

| Test connection says | Do this |
|---|---|
| Confirm the console certificate | Expected on first contact. Compare the fingerprint and trust it. |
| The console certificate changed | Confirm the new fingerprint, or find out why it changed. |
| UniFi rejected the API key (401) | Create a new key; check it was not deleted or expired. |
| This is a standalone UniFi Network Application | Move to UniFi OS Server or a console. The standalone app has no API keys. |
| UniFi Network API not found (404) | Update UniFi Network to 9.0 or later. Check the port (443, or 11443 for UniFi OS Server). |
| UniFi site not found | Use `default`, `all`, or the site name shown in UniFi Network. |
| Outside permitted ranges | Add the console's network to `MANAGEMENT_CIDRS` and the site. |

## Not included

- Per-port traffic rates and LLDP neighbors from UniFi switches to non-UniFi switches. The Network API names a device's uplink device, not the ports.
- Port profiles, routed networks and firewall rules on the console.
- Controller accounts that require multi-factor sign-in, and UI.com single sign-on to a hosted controller.

## Validation

- `test_unifi_api.py` runs the driver against `unifi_lab.Console` for eight published releases (9.0.120, 9.1.119, 9.5.21, 10.0.162, 10.1.84, 10.3.58, 11.0.104, 11.1.61): roles, firmware, string and numeric bands, PoE, version-gated reads, paging past 200 rows, a 429 mid-poll, a rejected key, the standalone application, `all` sites, port 11443, legacy WAN and client extras on and off, the Stratum Relay result contract, and the restart and power-cycle flow (central worker and Stratum Relay, once only, failures reported). A real-TLS test serves the simulated console with a self-signed certificate on loopback: the first test returns the fingerprint and sends no request, a pinned client reads normally, and a wrong pin is refused before any request.
- `test_unifi.py` keeps the earlier coverage: member devices through a poll, encrypted wired clients, wizards, snapshot redaction and the connection test.
- Lab: a real self-hosted UniFi Network Application 10.0.162 (Docker) was used to confirm the error body shape, that `/integration/v1` refuses API keys and session cookies there (`api.forbidden`), that its certificate names only `UniFi` (so pinning is required), and that legacy reads without a session answer `api.err.LoginRequired`. Stratum's Test connection against it returns the fingerprint first, then the standalone-application message.
- `test_unifi_hosted.py` runs the hosted setup against a simulated Ubiquiti cloud (`unifi_lab.Cloud`) and simulated hosted controllers (`unifi_lab.Controller`, classic and UniFi OS): the three ways in, pasted addresses, port search, wrong password, multi-factor accounts, the address guard, certificate confirmation over real TLS, the whole setup through the API to the first poll, session reuse, sign-in rotation and Stratum Relay exclusion. **Not yet run against a real hosted controller or the real `api.ui.com`.**
- `test_unifi_config.py` makes every change on simulated controllers for the five ways in (console, cloud, hosted with a key, user name on the Network Application and on UniFi OS). With a user name the port, network and Wi-Fi changes also ran against a real UniFi Network Application 10.6.111 in a lab, with a switch record that was not a live device. **Not tried:** a real console, a live switch, and changes with a real API key or through the real cloud.
- Still to do: one pass against a physical UniFi OS console (Sam's residential gateway is ideal) to confirm the legacy reads accept the key on that release, and one restart and one PoE power-cycle on a lab device.
