# Segmentation

**Security › Segmentation** shows whether the guest, camera, phone and other device networks of a site can reach its servers, and writes the rules that close the gaps. Only administrators see it. It reads what Stratum already has and sends nothing to a device.

![The Segmentation page](segmentation.png)

## What it checks

1. **What each network is for.** Networks come from IP addresses, routing tables and the UniFi and Meraki controllers. Their purpose is guessed from the name (such as `GUEST_WIFI` or `CCTV`) and from the devices in them. The quarantine network that Stratum made is known without a guess. Choose a site and correct it under **What each network is for**: the check depends on it.
2. **The way between them.** From the gateway of the first network, Stratum follows the routing tables to the second one, through up to a few routers.
3. **Every filter on that way.** FortiGate rules in their order, zones, and access lists on routed interfaces from the newest configuration backup.
4. **What is really used.** Answered connections in the flow records of the last day.

| Result | Meaning |
|---|---|
| Open | Every port is let through |
| Partly open | Some ports, or only for some addresses. The page names them |
| Only what it needs | DNS, DHCP and time, and for phones the call ports |
| Blocked | A rule, an access list or a missing route stops it |
| In use | The rules say blocked or cannot be read, but connections get an answer |
| Not known | Stratum cannot read something on the way. **What Stratum cannot tell** says what to turn on |

A rule that depends on something Stratum cannot compare (a schedule, a user group, a host name) never counts as a block. Cameras or phones in the same network as servers are listed apart, because no firewall rule can come between them.

Findings also count in the Security menu, on Security › Overview and in the alerts, where they can be dismissed.

## What each kind of network should not reach

| Used for | Should not reach |
|---|---|
| Quarantine | Any other network of the site |
| Untrusted, DMZ | Anything inside: servers, people and devices. Untrusted may reach the DMZ |
| Guests | Servers, people, industrial systems, payment terminals, test networks |
| Cameras, Phones, Other devices | Servers, industrial systems, payment terminals |
| Industrial systems | Servers, people, payment terminals |
| Payment terminals | Servers, people, industrial systems, test networks |
| Test and lab | Servers, industrial systems, payment terminals |
| Office, Remote access (VPN) | Payment terminals |
| Servers, Applications, Databases, Storage and backup, Network management | Not checked as a source |
| Transit, Something else | Not checked as a source. Something else counts as a target for Quarantine, and when it has servers |

"Servers" in this table means all five kinds in the last row but one. An office or unnamed network with known servers in it counts as one too. DNS, DHCP and time are always fine. Use Transit for links between routers and firewalls: only the traffic that crosses them is checked, not the link.

A connection that is needed, such as a web server in the DMZ that uses a database, can be marked as meant to be so.

## Closing a gap

**Show the rules to add** lists the connections that are known: DNS and DHCP servers, and what flow records saw. What is not ticked stops. For guests, untrusted and quarantine networks, only what they need is ticked at first.

- **FortiGate** — address and service objects, one rule per server that stays reachable, the block, and `move` lines that put them above the rule that lets the traffic through now.
- **IOS, IOS XE, NX-OS, EOS, OS10 and AOS-CX** — entries for the access list on the gateway of the network, or a new list with its binding. Answers to connections that servers open keep working for TCP.

Stratum does not change the device. Read the lines, paste them yourself, and try them outside working hours. The page follows after the next read of the rules or the next backup.

**This is meant to be so…** takes a finding off the list with a reason. It comes back when something else opens between the same networks.

## What it needs

| For | Needed |
|---|---|
| The way between networks | Routing tables of the gateway, at most two days old |
| FortiGate rules | A REST API token with Read on Firewall, see [firewall-rules.md](firewall-rules.md) |
| Zones of a FortiGate | A Stratum Relay with this release. Until then a check through a zone shows Not known |
| Access lists | Configuration backups of the switch or router |
| Connections in use | Flow records from the site |

## Limits

- Rules are read from FortiGate firewalls only. UniFi, Meraki, Palo Alto and other firewalls on the way show Not known.
- IPv4 only. Access lists on switch ports, policy routing, private VLANs and client isolation on access points are not considered.
- Not tried on a real FortiGate or switch yet. The rules were tested against recorded shapes of their answers, and the suggested lines by reading them back into the same check.

## For developers

`segmentation.py` (networks, way, filters, plan), `segmentation.js`, `175.sql` (`segment_roles`, `segment_accepted`), `test_segmentation.py`, `tests/segmentation_app.py` (browser). `GET /segmentation`, `/segmentation/summary`, `/segmentation/plan`, `POST /segmentation/role`, `/segmentation/accept`. `drivers.FortiRules.zones` reads the zones.
