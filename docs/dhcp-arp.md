# Rogue DHCP servers and ARP spoofing

**Security → DHCP and ARP** shows three things somebody inside the network can plug in to
redirect other people's traffic or let others in:

- **Unknown DHCP servers.** A home router on a wall port, or an attacker, hands out
  addresses with a false gateway or DNS server.
- **ARP spoofing.** A device answers for the gateway or for another client, so traffic
  passes through it.
- **Unknown switches.** A switch that nobody added to Stratum.

A [Stratum Sensor on Linux](#what-the-stratum-sensor-hears-itself) hears all three on its own network
port. Stratum adds what switches, firewalls and DHCP servers report. It changes nothing on
a switch. **What Stratum can see** on the page
says which sources report. Without them an empty list does not mean a clean network.

## What the Stratum Sensor hears itself

A Stratum Sensor on Linux listens on every network card that is connected to the site, for ARP,
DHCP, LLDP, CDP and spanning tree and nothing else. No switch has to send syslog. The
Stratum Sensor stores nothing of it on its disk and uses no password for it.

It also asks two questions, unless an administrator chooses **Only listen** for the site:

- Every 10 minutes, in each VLAN it hears: which DHCP servers are there? It never accepts
  an offer. A server may hold the offered address back for a few minutes.
- Every minute: who has the protected addresses (up to 256, gateways first)?

It does not ask on a card without an address, where a copy of traffic usually arrives.

It needs packet capture to be on for the Stratum Sensor
([how](packet-capture.md#turn-on-captures-on-a-stratum-sensors-host)). In a Docker install the
capture service must also be from this release or later, so install the Stratum Sensor again
once. The Linux service gets it with its automatic update. A Stratum Sensor on Windows cannot
listen, because Windows does not allow it.

### Which VLANs it hears

A switch port carries only its own VLANs. The page lists every VLAN of the site:

| Heard | Meaning |
|---|---|
| Yes | The port of the Stratum Sensor carries the VLAN |
| Partly | A switch or gateway reports ARP entries from there. ARP spoofing can show, a second DHCP server only in switch logs or traffic records |
| No | Nothing reports from there |

To add a VLAN, tag it on the switch port of the Stratum Sensor. The Stratum Sensor needs no address
in it.

## Unknown DHCP servers

| Source | What it shows | What it needs |
|---|---|---|
| Stratum Sensor | Every server that answers in the VLANs it hears, with the gateway and DNS servers it hands out. Reported within about two minutes of an answer | A Stratum Sensor on Linux with packet capture |
| Switch logs | The port of a server whose answers the switch dropped. Read every minute | DHCP snooping on the switch, and [syslog](syslog.md) to Stratum |
| Client DHCP requests | Which server each client accepted, also where no switch blocks it | [A copy of the requests](#client-requests) at the Stratum Sensor |
| Firewall logs, flow records | Who sends from the DHCP server port | [Firewall syslog](firewall.md) or [NetFlow and sFlow](flow-analysis.md) |

The MAC address and the switch port come from ARP and MAC tables. Of all switches that
learned the address, Stratum names the port with the fewest other devices.

A Windows server with a [DHCP/DNS agent](dhcp-dns-agent.md) is listed and trusted by
itself when the agent finds the DHCP role on it. **DNS servers** lists the ones where it
finds the DNS role. Nobody has to hear them first. Only the agent on the server itself
counts: an answer heard on the network never makes a server trusted. The trust ends when
the role or the agent is removed. A server with only the DNS role that answers DHCP is
reported.

A server also needs no approval when it is the failover partner of such a server, a managed
device, a registered firewall, or the gateway of a subnet. Every other server is
**Unknown** until an administrator chooses **Trust**. The same address on another MAC
address is a different server and is reported again. A server nobody trusts leaves the
alerts after a day without a sign of it, and the list after 30 days.

If a switch drops answers from your own server, the page says so: the port towards that
server is not trusted for DHCP snooping.

### Client requests

A Stratum Sensor that receives a copy of client DHCP requests sees the server each client
chose (option 54). For a Docker Stratum Sensor installed or reinstalled from this release:

1. In the Stratum Sensor's `.env` set `CONNECTOR_INTAKE=udp,tls,snmp,dhcp` and
   `INTAKE_DHCP_PUBLISH=0.0.0.0:67`, then run
   `docker compose -f compose.connector.yaml up -d`. The host must not
   run a DHCP server itself.
2. Allow UDP 67 from the gateways in the host's firewall.
3. On each client VLAN of the gateway add the Stratum Sensor as an extra helper, for example
   `ip helper-address 192.0.2.20` on Cisco. Keep the existing one. The
   gateway's address must be in the site's management networks.

The Stratum Sensor never answers. The Windows Stratum Sensor has no setting for this yet.

## ARP spoofing

Stratum remembers the MAC address of each gateway, managed device, DHCP server and DNS server the
first time it sees one (**Protected addresses**). ARP tables, and the answers a Stratum Sensor
hears, are compared every five minutes.

| Finding | When | Severity |
|---|---|---|
| Another device answers for a protected address | Its MAC address is in an ARP table, a "duplicate address" message or a blocked ARP packet | High |
| One device answers for other clients | It holds two or more addresses leased to others, or one that another client had first and still has. Must last 10 minutes | Medium |
| Forged ARP packets blocked | ARP inspection dropped packets of one device that claimed 3 or more addresses | High |
| ARP packets blocked | The same with one or two addresses, usually a typed-in address. No alert | Low |

- **It was replaced** takes the new MAC address as the right one, after a hardware swap.
- **Ignore** hides a finding. A Wi-Fi extender answers for its clients, for example.
- Virtual addresses of HSRP, VRRP and GLBP, and the MAC addresses of gateways and managed
  devices, are never reported: routers answer for others on purpose.
- A finding from ARP tables ends after 30 minutes without a sign of it, one from switch
  logs after a day.

## Unknown switches

| Source | What it shows |
|---|---|
| Stratum Sensor | The switch it is plugged into, and the switch that leads the spanning tree (LLDP, CDP, STP) |
| LLDP and CDP of managed switches | A neighbor that calls itself a switch or router and is not in Stratum |
| MAC tables of managed switches | Four or more clients on one access port without a neighbor, for 10 minutes. A cheap switch announces nothing, but the clients behind it show |

- What was there when Stratum first looked is listed as **Was there before** and raises no
  alert. That is the first hour for announcements, and the first day for clients on a port.
- **Mark as known** ends the alert. A switch that is added on Devices leaves the list.
- Access points, phones, trunks, port-channels, virtual machines and random (private) MAC
  addresses do not count.

## Alerts

**Configuration → Alerts → Rogue DHCP server, ARP spoofing or unknown switch** sends to email, chat,
phones and on-call. PagerDuty gets it as critical.

## What it cannot do

- See an attack that no source reports. A switch does not pass on what one client sends
  only to another, so the Stratum Sensor does not hear ARP spoofing aimed at a single client.
  It shows when the switch or the gateway reports its ARP table.
- See a small switch with fewer than four clients that announces nothing.
- Know that the first MAC address was the right one. Look through **Protected addresses**
  once after setup.
- Stop an attack. DHCP snooping and dynamic ARP inspection on the switches do.

## API

| Call | Who | Does |
|---|---|---|
| `GET /lan-threats?site=` | anyone with client access; viewers get shortened MAC addresses | DHCP servers, DNS servers (`dns`), findings, protected addresses, sources |
| `POST /lan-threats/servers` `{site, ip, note}` | administrators | trusts a server before it was heard |
| `POST /lan-threats/servers/{id}` `{trusted, note}` | administrators | trusts a server or stops |
| `POST /lan-threats/arp/{id}` `{action}` | administrators | `accept`, `ignore` or `watch` |
| `POST /lan-threats/switches/{id}` `{known, note}` | administrators | marks a switch as known, or removes the mark |
| `POST /lan-threats/box` `{site, ask}` | administrators | lets the Stratum Sensors of a site ask, or only listen |

Decisions are in the audit log. Data: migration 114 (`dhcp_sources`, `arp_bindings`,
`arp_threats`), 157 (`lan_watch`, `lan_watch_sites`, `lan_switches`,
`lan_switch_sources`) and 143 (`dhcp_servers.dhcp_role` and `dns_role`: when the agent last
confirmed the role).
