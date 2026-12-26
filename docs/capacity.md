# Capacity: when it runs out

**Overview › Capacity** lists what fills up and when: uplinks, the power over Ethernet (PoE) budget of switches, and DHCP ranges. The first to run out is on top. Click a row for its days, the trend and the likely range of the date.

## What is measured

One number per full day (UTC) is kept, for 400 days. The first forecast shows after 21 measured days. Until the first full day is over, the page shows the busiest hour so far, about half an hour after the first poll.

| Kind | Each day | Counts as full |
|---|---|---|
| Uplink | average of the busiest hour, in the busier direction | 80% of the line, because short bursts already fill it |
| Power over Ethernet | the most power reported in the day, per switch or stack member | 90% of the budget, because a switch can refuse a device before the last watt |
| DHCP range | the most addresses in use at once | 100% |

Where the numbers come from:

- **Uplinks**: ports with a network neighbor or a WAN role on devices that report traffic: Catalyst over RESTCONF, FortiSwitch, SNMP devices and firewalls. UniFi switches and gateways count too, see below. NX-OS, EOS and AOS-CX do not report port traffic to Stratum yet.
- **PoE**: Catalyst IOS XE (`Cisco-IOS-XE-poe-oper`), AOS-CX (`poe_power` of a chassis), FortiSwitch (sum of its ports against `max_poe_budget`) and SNMP switches (POWER-ETHERNET-MIB). Other platforms do not report a budget. PoE history starts with the release that added this page.
- **DHCP ranges**: a [DHCP/DNS agent](dhcp-dns-agent.md), as on [IP addresses](ipam.md), or a UniFi gateway.

### UniFi

Everything comes from the controller's `stat/device`, which each poll already reads. No request is added.

- **Uplinks**: the port UniFi marks as uplink, the internet ports of a gateway, and ports with an LLDP neighbor. Uplink traffic from before the port was known counts too.
- **PoE**: the sum of `poe_power` of the ports against `total_max_power`.
- **DHCP ranges**: the networks a gateway serves (`network_table`): `active_dhcp_lease_count` against the size of the range. Fixed addresses outside the range can be among the leases, so use can look slightly too high.
- A gateway that is the console itself (UDM, UCG, UX) is measured under the console.

A controller can refuse that read. The page then names the console. PoE and DHCP ranges are missing there, and an uplink shows as **Uplink**, without its port, only where its speed is certain: one speed that fits a port in use on both ends.

Uplink days before the update count too, as far as [History](history.md) kept them.

## How the date is found

- The trend compares the same weekdays with each other and takes the middle growth, so weekends and a single odd day do not move it.
- After a jump, such as 30 new phones, only the days since then count, and the 21 days start again.
- No date is given when the growth is not clear, or when it is further away than a year or three times the measured days. The page then says **Not soon** or **Not expected**.
- **Likely between** is the range the measured days allow. A forecast assumes that things go on as they did. New equipment or a move changes the date.

## Alert and recommendation

- The alert rule **Uplink, PoE or DHCP range runs out within 30 days** ([alert channels](alert-channels.md)) warns when something is full or will be within 30 days. It clears above 45 days, so it does not go back and forth.
- [Recommendations](recommendations.md) says what to do about it.

## API

- `GET /capacity` lists the forecasts of the organization's sites that the account can see.
- `GET /capacity/days?source=&kind=&subject=` gives the days of one of them.

Forecasts are made every six hours by the worker, and every half hour while something waits for its first full day (`capacity.py`, tables `capacity_days` and `capacity_forecasts`, migrations 125 and 145).
