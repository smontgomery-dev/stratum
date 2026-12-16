# Ubiquiti UniFi

Stratum monitors a UniFi Network site read-only through the console's own **UniFi Network Integration API v1**. One Stratum device stands for one UniFi site on one console. It reports that site's whole stack: the gateway, switches with their ports and PoE, access points with their radios, and client counts.

Nothing is ever changed on the UniFi side. Every request is a fixed `GET`. Wireless clients are kept per access point, encrypted, exactly as for the Catalyst 9800, and appear under **Wireless → Clients**. Wired clients are counted only.

**Status:** built and tested against sanitized fixtures that follow the published v1 schema only. It has not yet been run against a real console. See [Validation](#validation).

## Requirements

- A UniFi console (UniFi OS 5.0.3 or later, or a self-hosted UniFi Network application with the Integration API).
- The console's management IPv4 address, inside `MANAGEMENT_CIDRS` and the site's networks, as for any other device.
- An API key. In UniFi Network, open **Settings → Control Plane → Integrations** and create a key. Store it only in Stratum.
- HTTPS 443 from the polling worker, or from the **site connector** at that location, to the console. Consoles usually present a self-signed certificate. Add it, or the CA that signed it, to `DEVICE_CA` on the worker or connector.

## Add a console

1. Open **Devices → Add switch** and choose **Ubiquiti → UniFi Network**.
2. Enter a console name, the console's **management IPv4** and the Stratum site.
3. Under **UniFi site**, enter the UniFi site name or its internal reference. Use `default` for a console with one site. Stratum allows one device per management address, so a console with several UniFi sites can be monitored for one of them only for now.
4. Paste the **API key** and save. There is no connection test step for UniFi yet. The first poll shows the result.

At a remote site, the site connector polls the console like any other device. Only the normalized result shown below crosses the connector link.

## What Stratum reads

All paths are relative to `https://<console>/proxy/network/integration`. Lists are read in pages of 200, up to 10 pages.

| Read | Path | Used for |
|---|---|---|
| Sites | `GET /v1/sites` | Picks the UniFi site by name or internal reference |
| Devices | `GET /v1/sites/{siteId}/devices` | Name, model, IP, state, role (gateway, switch, access point), firmware and whether an update is available |
| Device details | `GET /v1/sites/{siteId}/devices/{deviceId}` | Uplink device, switch ports (state, connector, speed, PoE) and AP radios (band, channel, width, standard) |
| Latest statistics | `GET /v1/sites/{siteId}/devices/{deviceId}/statistics/latest` | Uptime, CPU, memory, uplink receive and transmit rates, and per-radio TX retries |
| Clients | `GET /v1/sites/{siteId}/clients` | Wired and wireless client counts per site and per device |

Details and statistics are read for up to 30 devices per poll. That stays under the console's limit of about 100 requests a minute at the default 120-second poll interval. Larger sites report the rest as unavailable.

## What you see

Open the console from **Wireless** or **Devices**. The device page shows:

- **Internet ↓ / ↑**: the gateway's uplink receive and transmit rates;
- devices online, wired clients and wireless clients;
- **UniFi devices**: each device's role, model, status, firmware (with **Update available**), clients, CPU and memory, and its uplink;
- **Switch ports**: one chip per port, coloured when up, with an orange underline when PoE is on;
- **Radios**: band, channel, width, Wi-Fi standard and TX retries for each AP.

Access points also appear under the console on the **Network diagram** and in the Wireless pages' AP counts. A value the console did not report stays a dash and the poll is marked **Partial** with the reason.

## Not included yet

- SSID, band and signal for wireless clients. The Integration API's client list does not report them, so they show a dash.
- Wired client lists. Only counts are kept until switches become their own devices (see the plan below).
- WAN details such as ISP name, latency and packet loss. The Integration API v1 has no WAN health read. Ubiquiti's cloud Site Manager API has it and could be added later as an option.
- Guided changes, backups, the remote console, routing tables and firmware plans. UniFi consoles are excluded from these on purpose.
- Neighbor (LLDP) links from UniFi switches to other managed switches.

## Validation

- `test_unifi.py` covers the full stack read, the management range check, site selection, a missing client list, a rejected key and the connector result contract, all with `httpx.MockTransport`.
- The field names follow the published Integration API v1 schema. Before relying on it, run it against a lab console and compare a sanitized response with the fixtures.

## Plan to bring UniFi up to the other platforms

Sam's goal is for UniFi hardware to be supported the same as every other platform. Today the console is one device, like a Catalyst 9800, and its switches and gateway only appear inside its page. This is the plan to close the gap. Steps 1 and 2 change the database and API, and step 3 adds changes to devices, so they wait for Sam's approval and Codex's review.

1. **UniFi switches and gateways become their own devices.** The console stays the enrolled item that holds the API key, the APs and the wireless clients. Each poll creates or updates one child device per UniFi switch and gateway, with its own IP, model, firmware, ports, PoE and rates. Children then appear in Devices, Interfaces, the switch face, Health, NOC, Alerts, Firmware and the Network diagram like any other switch. They need no credentials of their own, and they are removed with the console. This needs migration 022 (a `parent` column on devices) and inventory and poll changes.
2. **Multi-site consoles.** One console can serve several UniFi sites. Allow one console entry per UniFi site on the same address, or let one entry map each UniFi site to a Stratum site.
3. **Guided changes, off by default as for other platforms.** The Integration API (Network 10.x) can create and edit networks (VLANs) and Wi-Fi broadcasts (SSIDs), restart a device and power-cycle a PoE port. Wizards would offer those, with the same review and approval steps. Per-port VLAN profiles are not in the API as of Network 10.6, so port configuration stays out.
4. **Backups and compliance.** The API has no configuration export. Stratum would save a sanitized JSON snapshot of networks, Wi-Fi (passphrases removed) and device settings, keep it in the same encrypted history and compare it, like other backups. Restoring from Stratum is not possible through the API.
5. **Topology and wired clients.** Device uplinks from the API become diagram links between UniFi devices. Wired clients are listed per switch, with the port where the API reports it.
6. **Connection test.** Add UniFi to the connection test in the Add device wizard.
7. **Remote console.** Once switches and gateways are their own devices, the existing SSH console (with its separate grant) can open them with the site's UniFi device SSH credentials, entered in Stratum. Note that UniFi devices open a Linux shell rather than a network CLI.
