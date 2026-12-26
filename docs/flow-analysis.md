# Flow analysis (NetFlow, IPFIX and sFlow)

**Overview › Flow analysis** shows who uses a link, for which applications and with whom. Interface counters only say how busy a port is. Flow records say why.

Pick a device, then one of its interfaces or all of them, and a period from an hour to 90 days. Click a talker or an application to see only its traffic.

## Set it up

1. The site needs a [Stratum Sensor](connectors.md) at the current version. Stratum Sensors update themselves.
2. Open **Overview › Flow analysis** and choose **Turn on flow analysis** for the site (administrators). The Stratum Sensor then listens on UDP 2055 for NetFlow and IPFIX and on UDP 6343 for sFlow. Until then nothing listens. The ports can be changed there.
3. Under **Point a device here**, choose the kind of device and run the shown commands on it yourself. Stratum never sends them.

The first figures appear within a minute or two. NetFlow v9 and IPFIX devices first have to send the layout of their records (the template), which they repeat every few minutes. The page says when it waits for one.

The page shows each Stratum Sensor's state and what to do when flow records cannot reach it:

| Stratum Sensor | What may be needed once |
|---|---|
| Docker on Linux | Run `sudo sh /opt/stratum-site/install.sh` again. It publishes UDP 2055 and 6343 when they are free and allows the site's networks in ufw or firewalld. The ports are those the host publishes (`FLOW_NETFLOW_PUBLISH`, `FLOW_SFLOW_PUBLISH` in `.env`), not the ones set on the page. |
| Windows | A Stratum Sensor installed before this feature has no Windows Firewall rule for these ports. The page shows the command to run as administrator. Add the site's networks to `remoteip` when they are outside the private ranges. |

## Devices

Any device that sends NetFlow v5 or v9, IPFIX or sFlow v5 works. The format is recognized from the packet, on either port. The commands on the page come from these sources:

| Device | Format | Source |
|---|---|---|
| Cisco Catalyst 9000 (IOS XE) | NetFlow v9 | [Cisco 218311](https://www.cisco.com/c/en/us/support/docs/switches/catalyst-9300-series-switches/218311-configure-and-verify-netflow-avc-and-e.html), [Cisco 226065](https://www.cisco.com/c/en/us/support/docs/quality-of-service-qos/netflow/226065-troubleshoot-netflow-on-ios-xe.pdf), output interface from [ManageEngine](https://manageengine.com/products/netflow/help/configuring-cisco-catalyst-9300.html) |
| Cisco Nexus (NX-OS) | NetFlow v9 | Cisco Nexus 9000 NetFlow guide |
| Arista EOS | sFlow | [Arista EOS sFlow](https://www.arista.com/en/um-eos/eos-sflow) |
| Aruba CX | sFlow | [Plixer AOS-CX](https://www.plixer.com/university/library/exporter-configurations/arubaos-cx-series/) and HPE's sFlow guide |
| Juniper EX, QFX | sFlow | Juniper sFlow guide |
| FortiGate | NetFlow v9 | Fortinet CLI reference |
| MikroTik | NetFlow v9 | MikroTik Traffic Flow manual |

None of them was tried on real hardware yet.

## How to read it

- **Received** and **Sent** are as the interface sees them: received came in from the cable, sent went out to it.
- The **client** and **server** of a conversation are told apart by the port: the side with a known service port is the server.
- **Applications** carry the name the device sends (FortiGate, Cisco NBAR). Otherwise the name is the usual service of the port, so everything on TCP 443 reads HTTPS.
- **Names** of hosts come from what Stratum already knows: devices, client nicknames, DHCP and DNS agents and firewall logs.
- **Interface names** come from the device's own records, or from its ports as Stratum polls them. A device is matched by the address it sends from, so send from the address Stratum polls. Otherwise an interface shows as its number.

## Limits

- **One device at a time.** The same packet crosses several devices. Adding them up would count it more than once.
- **Sampling.** sFlow, and NetFlow with a sampler, look at one packet in many. The figures are multiplied up: good for the large talkers, rough for small ones. The page shows the rate.
- **Long transfers.** A device reports a running transfer only when its active timeout ends. With the usual 30 minutes, that shows as a spike. The commands set one minute.
- **Enable every interface.** Where only some ports report, traffic between two others is not seen, and Sent of a port shows only what came in on a reporting port.
- **Small conversations are summed.** The Stratum Sensor sends the 250 largest conversations of each device per 5 minutes and sums the rest per application and interface. Each hour keeps its 300 largest. Totals stay complete.
- A Stratum Sensor takes up to 64 devices and about 4,000 packets a second. It holds batches for a while when the hub cannot be reached, in memory only.
- Senders must have an IPv4 address inside the site's management networks. The traffic they report may be IPv6.
- When two Stratum Sensors at a site hear the same device, one counts. The other takes over after 10 minutes of silence.
- A FortiGate reports what passes through the firewall itself, not traffic between two ports of a switch behind it.

## What is kept

Two addresses, protocol, service port, application, two interfaces and counters. Never packet contents, and not each connection's own port. 5-minute sums are kept two days, hourly sums 30 days (90 with an external PostgreSQL server), changed in **Settings › History**.

Monitor-only accounts see totals, interfaces and applications, but no talkers or conversations. Accounts limited to a site see that site.

## How it works

`flow_collector.py` runs in the Stratum Sensor: it listens, decodes and adds up. Batches travel inside the Stratum Sensor's encrypted channel like syslog does. `flow_analysis.py` stores them (migration 101: `flow_sites`, `flow_receivers`, `flow_exporters`, `flow_interfaces`, `flow_usage`) and `flows.js` is the page.

A device can report a packet where it comes in and again where it goes out. The record made on the way out is left out when the port the packet came in on reports too. If the record does not name that port, it counts for its own interface only.

`GET /flows`, `GET /flows/summary?exporter=&interface=&hours=&host=&app=`, `POST /flows/settings` and `POST /flows/exporters/{id}/remove` (administrators, audited).
