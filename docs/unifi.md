# Ubiquiti UniFi

Stratum supports UniFi hardware like its other platforms. You enroll the **UniFi console** once, with an API key. Each console poll then keeps one Stratum device for every UniFi **switch and gateway**. Those devices appear in Devices, Interfaces, the switch face, Health, NOC, Alerts, Firmware, Wired clients and the Network diagram, like any other switch. Access points and wireless clients stay under the console, the same way they sit under a Catalyst 9800.

Reads use the console's local **UniFi Network API** (`/proxy/network/integration/v1`, header `X-API-KEY`), not the Ubiquiti cloud. Writes are limited to the two actions you approve in a wizard: **restart a device** and **power-cycle a PoE port**. Network, Wi-Fi and port-profile plans stay review-only.

**Status:** checked against Ubiquiti's published Network API documents for every release from 9.0.120 to 11.1.61, against a simulated console built from those documents (`unifi_lab.py`), and against a real self-hosted UniFi Network Application 10.0.162. It has not yet been run against a physical UniFi OS console. See [Validation](#validation).

## What you need

| | Requirement |
|---|---|
| Console | A **UniFi OS** console: Dream Machine (UDM, UDM Pro, UDM SE), Dream Router (UDR), Cloud Gateway (UCG Ultra, UCG Max, UCG Fiber), Cloud Key Gen2 / Gen2 Plus, UniFi Express, or **UniFi OS Server** (self-hosted). |
| UniFi Network | **9.0 or later** for devices, ports, PoE (9.1+), radios, clients and statistics. **10.0 or later** for SSIDs, WAN names, settings snapshots and the integration network list. 10.1 or later is recommended. |
| Not supported | The old standalone **UniFi Network Application** (the Java/MongoDB install on Windows, Linux or Docker without UniFi OS). It has no API keys and refuses every Network API request. Stratum says so in Test connection. Move it to UniFi OS Server or a console. |
| Network | HTTPS from the Stratum worker, or the **site connector** at that location, to the console: port **443** on a console, **11443** on UniFi OS Server. The console's management IPv4 must be inside `MANAGEMENT_CIDRS` and the site's networks. |
| Account | A UniFi OS admin who can open UniFi Network settings, to create the key. |

## Step 1 · Create the API key

1. Sign in to the console's local web page (`https://<console IP>`) as an admin.
2. Open **UniFi Network → Settings → Control Plane → Integrations**. (On some releases it is **Settings → Integrations**.)
3. Under **API keys**, choose **Create API Key**, name it `stratum`, and pick an expiry that suits you.
4. Copy the key now. UniFi shows it once. Store it only in Stratum.

The key acts with the permissions of the admin who created it. Stratum only sends the reads listed below, plus a restart or PoE power-cycle when you approve one.

## Step 2 · Add the console in Stratum

1. Open **Devices → Add switch**, choose **Ubiquiti → UniFi Network**.
2. Enter a console name, the console's **management IPv4** and the Stratum site.
3. **UniFi site**: `default` for a one-site console, the UniFi site name, or `all` to read every UniFi site on the console (up to 10).
4. **Console HTTPS port**: leave **443** for a console. Use **11443** for UniFi OS Server.
5. Paste the **API key** and choose **Test connection**.
6. The first test reads the console's certificate **without sending the key** and shows its SHA-256 fingerprint. UniFi consoles use a self-signed certificate that names the console, not its IP, so no CA bundle can verify it. To confirm it, open `https://<console IP>` in a browser on the same network, view the certificate and compare its SHA-256 fingerprint. Then choose **Trust this certificate and test again**.
7. The second test sends the key and shows the UniFi site and UniFi Network version. Save.

From then on every connection checks that the console presents that exact certificate before anything is sent. If the console's certificate changes (factory reset, replacement, some upgrades), polls stop with **The console certificate changed**. Edit the console, run Test connection again and confirm the new fingerprint.

Advanced: the UniFi site field stores the settings as `site;pin=<sha256>;port=<n>`. A console whose certificate the worker's `DEVICE_CA` bundle already verifies (including its IP) works without a pin.

At a remote site, the site connector polls the console like any other device. Only the normalized result crosses the connector link.

## Switches and gateways as devices

After each console poll, Stratum creates or updates one device per UniFi switch and gateway:

- Platform **Ubiquiti UniFi**, with the device's own IP, model, firmware, port states, speeds and PoE.
- The switch face shows UniFi ports by number, with fibre cages in their own bank.
- **Read through \<console\>** appears on the device page. **Poll now** polls the console. A member device cannot be moved or polled on its own, and has no credentials.
- When a console reads `all` UniFi sites, a member goes to the Stratum site with the same name as its UniFi site, if there is one. Otherwise it stays at the console's site.
- A gateway on the console's own address (UDM, UCG, UX) is the console itself. It gets no separate device, and the diagram roots the site at the console. Gateways are recognised by the API's `gateway` feature, or by model (UDM, UDR, UCG, UXG, USG, UX, EFG) on releases that do not report it.
- A device whose address is outside the permitted ranges or already registered is skipped, and the console's poll says why.
- A device that the console stops reporting is marked **No longer reported by the UniFi console**.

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

Two **legacy** reads add what the Network API does not publish. UniFi OS accepts the same API key for them on current releases; older ones answer `api.err.LoginRequired`, and then these extras show as unavailable without affecting anything else:

| Read | Path | Used for |
|---|---|---|
| Site health | `GET /proxy/network/api/s/{site}/stat/health` | WAN status, public IP, ISP, latency, availability, last speed test |
| Clients | `GET /proxy/network/api/s/{site}/stat/sta` | Wired client switch port and VLAN; wireless client SSID, channel, radio, signal (dBm), noise, frames sent again and link speed |
| Devices | `GET /proxy/network/api/s/{site}/stat/device` | How busy each access point radio's channel is. Read only when the site has wireless clients |

Details and statistics are read for up to 30 devices per poll across all sites. The local API publishes no request limit; Ubiquiti's cloud proxy allows 100 requests a minute per console, and Stratum stays under that at the default 120-second poll interval. If a console answers **429 Too Many Requests**, the poll keeps what it already read, marks the result partial and tries again next time. Larger sites report the remaining devices as unavailable.

### Differences between UniFi Network releases

Stratum handles these automatically:

- 9.0: sites have no internal reference (a one-site console is treated as `default`); no PoE in port details; no firmware in the device list.
- Before 10.1, radio bands are strings (`"2.4"`); from 10.1 they are numbers. Both read the same.
- 10.0 adds networks, Wi-Fi broadcasts and WANs. Older consoles are not asked for them.
- 11.0 adds radio TX power mode and switch LAGs, and a 0.9 GHz band. Stratum reads bands it knows.

## Clients

- **Wireless clients** appear under **Clients** (Wireless) with name, IP, MAC, access point, and (when the legacy read works) SSID, channel, band and signal. Encrypted at rest like Catalyst 9800 clients.
- **Wired clients** appear under **Clients** (Wired) for the switch or gateway they connect through, with the switch port and VLAN when the legacy read works, otherwise **Connected to this switch**. Encrypted at rest.

## Wizards and actions

UniFi works in the same wizards as other platforms.

- **Restart device** and **PoE power-cycle** can be **sent to the console** after approval. They use the Network API's documented `RESTART` device action and `POWER_CYCLE` port action, and nothing else. Requirements: device writes turned on for the installation (`STRATUM_CHANGEGUARD=1`, the same switch as ChangeGuard), an administrator, an approved plan from the last 24 hours, and targets that are UniFi switches or gateways read through their console. After **Approve rehearsal**, choose **Send to UniFi** and confirm. Each target or port is sent once; a step that gets no answer is marked failed and never resent, because the restart may already have happened. At a site with a connector, the connector sends it; older connectors never pick these jobs up. Every send is in the audit log.
- **Site-wide VLAN**, **Wireless setup** and **Port profile** produce reviewed plans for a UniFi network, Wi-Fi broadcast or port profile. They are not sent.
- **Firmware upgrade** stays a rehearsal.

## Backups and compliance

The Network API has no configuration export or restore. When a backup schedule is set on the console, Stratum saves a **settings snapshot**: the device list, plus networks, Wi-Fi broadcasts and ACL rules from 10.0 and firewall policies from 10.1. Backups reuse the console port and TLS trust settings selected at enrollment. If the poll has no usable release, the snapshot checks the console version once and skips version-specific lists when it remains unknown. Passphrases and keys are redacted. It is kept in the same encrypted version history as other backups and compared the same way. Member switches are covered by their console's snapshot.

## Remote console

UniFi switches and gateways can be opened in the remote console like other switches, through the same operator grant file (`STRATUM_CONSOLE_GRANTS`) with the site's **UniFi device SSH** login and a pinned host key. UniFi devices open a Linux shell, not a network CLI.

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
- Creating networks, Wi-Fi broadcasts or port profiles on the console.
- The cloud Site Manager API (`api.ui.com`).

## Validation

- `test_unifi_api.py` runs the driver against `unifi_lab.Console` for eight published releases (9.0.120, 9.1.119, 9.5.21, 10.0.162, 10.1.84, 10.3.58, 11.0.104, 11.1.61): roles, firmware, string and numeric bands, PoE, version-gated reads, paging past 200 rows, a 429 mid-poll, a rejected key, the standalone application, `all` sites, port 11443, legacy WAN and client extras on and off, the connector result contract, and the restart and power-cycle flow (central worker and site connector, once only, failures reported). A real-TLS test serves the simulated console with a self-signed certificate on loopback: the first test returns the fingerprint and sends no request, a pinned client reads normally, and a wrong pin is refused before any request.
- `test_unifi.py` keeps the earlier coverage: member devices through a poll, encrypted wired clients, wizards, snapshot redaction and the connection test.
- Lab: a real self-hosted UniFi Network Application 10.0.162 (Docker) was used to confirm the error body shape, that `/integration/v1` refuses API keys and session cookies there (`api.forbidden`), that its certificate names only `UniFi` (so pinning is required), and that legacy reads without a session answer `api.err.LoginRequired`. Stratum's Test connection against it returns the fingerprint first, then the standalone-application message.
- Still to do: one pass against a physical UniFi OS console (Sam's residential gateway is ideal) to confirm the legacy reads accept the key on that release, and one restart and one PoE power-cycle on a lab device.
