# Ubiquiti UniFi

Stratum supports UniFi hardware like its other platforms. You enroll the **UniFi console** once, with an API key. Each console poll then keeps one Stratum device for every UniFi **switch and gateway**. Those devices appear in Devices, Interfaces, the switch face, Health, NOC, Alerts, Firmware, Wired clients and the Network diagram, like any other switch. Access points and wireless clients stay under the console, the same way they sit under a Catalyst 9800.

Every read is a fixed `GET` to the console's own **UniFi Network Integration API v1**. Nothing is changed on the UniFi side. Wizards produce reviewed rehearsals with no device writes, as for every other platform.

**Status:** built and tested against sanitized fixtures that follow the published v1 schema. It has not yet been run against a real console. See [Validation](#validation).

## Requirements

- A UniFi console (UniFi OS 5.0.3 or later, or a self-hosted UniFi Network application with the Integration API). Settings backups need UniFi Network 10.0 or later.
- The console's management IPv4 address, inside `MANAGEMENT_CIDRS` and the site's networks, as for any other device. Switches and gateways must use addresses in the same ranges.
- An API key. In UniFi Network, open **Settings → Control Plane → Integrations** and create a key. Store it only in Stratum.
- HTTPS 443 from the polling worker, or from the **site connector** at that location, to the console. Consoles usually present a self-signed certificate. Add it, or the CA that signed it, to `DEVICE_CA` on the worker or connector.

## Add a console

1. Open **Devices → Add switch** and choose **Ubiquiti → UniFi Network**.
2. Enter a console name, the console's **management IPv4** and the Stratum site.
3. Under **UniFi site**, enter the UniFi site name or its internal reference. Use `default` for a console with one site, or `all` to read every UniFi site on the console (up to 10).
4. Paste the **API key**, choose **Test connection** to check the key and the UniFi site, and save.

At a remote site, the site connector polls the console like any other device. Only the normalized result crosses the connector link.

## Switches and gateways as devices

After each console poll, Stratum creates or updates one device per UniFi switch and gateway:

- Platform **Ubiquiti UniFi**, with the device's own IP, model, firmware, port states, speeds and PoE.
- The switch face shows UniFi ports by number, with fibre cages in their own bank.
- **Read through \<console\>** appears on the device page. **Poll now** polls the console. A member device cannot be moved or polled on its own, and has no credentials.
- When a console reads `all` UniFi sites, a member goes to the Stratum site with the same name as its UniFi site, if there is one. Otherwise it stays at the console's site.
- A gateway on the console's own address (UDM, UCG, UX) is the console itself. It gets no separate device, and the diagram roots the site at the console.
- A device whose address is outside the permitted ranges or already registered is skipped, and the console's poll says why.
- A device that the console stops reporting is marked **No longer reported by the UniFi console**.

## What Stratum reads

All paths are relative to `https://<console>/proxy/network/integration`. Lists are read in pages of 200, up to 10 pages.

| Read | Path | Used for |
|---|---|---|
| Sites | `GET /v1/sites` | Picks the UniFi site by name or internal reference |
| Devices | `GET /v1/sites/{siteId}/devices` | Name, model, IP, state, role (gateway, switch, access point), firmware and whether an update is available |
| Device details | `GET /v1/sites/{siteId}/devices/{deviceId}` | Uplink device, switch ports (state, connector, speed, PoE) and AP radios (band, channel, width, standard) |
| Latest statistics | `GET /v1/sites/{siteId}/devices/{deviceId}/statistics/latest` | Uptime, CPU, memory, uplink receive and transmit rates, and per-radio TX retries |
| Clients | `GET /v1/sites/{siteId}/clients` | Wireless clients per AP, wired clients per switch, and counts |
| Networks, Wi-Fi | `GET /v1/sites/{siteId}/networks`, `GET /v1/sites/{siteId}/wifi/broadcasts` | Settings backups only |

Details and statistics are read for up to 30 devices per poll across all sites. That stays under the console's limit of about 100 requests a minute at the default 120-second poll interval. Larger sites report the rest as unavailable.

## Clients

- **Wireless clients** appear under **Wireless → Clients** with name, IP, MAC and access point, encrypted at rest like Catalyst 9800 clients. The Integration API does not report SSID, band or signal, so those show a dash.
- **Wired clients** appear under **Wired clients** for the switch or gateway they connect through, encrypted at rest. The API names the switch but not the port, so they are marked **Connected to this switch** with no port.

## Wizards

UniFi works in the same wizards as other platforms. They produce reviewed, approved rehearsals and never write to a device.

- **Site-wide VLAN**: plans a UniFi network with its VLAN ID. Ports on the Allow All profile carry it.
- **Wireless setup**: plans a UniFi Wi-Fi broadcast mapped to a network.
- **Port profile**: plans a UniFi port profile with a native VLAN.
- **Firmware upgrade**, **Restart device** and **PoE power-cycle**. PoE power-cycle only offers ports that deliver PoE.

## Backups and compliance

The Integration API has no configuration export or restore. When a backup schedule is set on the console, Stratum saves a **settings snapshot**: UniFi networks, Wi-Fi broadcasts and the device list with firmware. Passphrases and keys are redacted. It is kept in the same encrypted version history as other backups and compared the same way. Member switches are covered by their console's snapshot.

## Remote console

UniFi switches and gateways can be opened in the remote console like other switches, through the same operator grant file (`STRATUM_CONSOLE_GRANTS`) with the site's **UniFi device SSH** login and a pinned host key. UniFi devices open a Linux shell, not a network CLI.

## Not included

- WAN health such as ISP name, latency and packet loss. The Integration API v1 has no WAN health read.
- The port a wired client uses, and LLDP neighbors from UniFi switches to non-UniFi switches.
- Applying wizard plans to devices. This matches every other platform.

## Validation

- `test_unifi.py` covers the full stack read, several sites, member devices created through a poll, wired and wireless client storage, wizards, the settings snapshot, the connection test, the management range check, site selection, a rejected key and the connector result contract, all with `httpx.MockTransport`.
- The field names follow the published Integration API v1 schema and community references. Before relying on it, run it against a lab console and compare a sanitized response with the fixtures.
