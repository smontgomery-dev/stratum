# Change impact

Every dialog that changes a switch has a **Change impact** tab next to the review. It lists what the change can affect: services, networks, ports, downstream devices, access points, phones, virtual machines, clients and whole sites. The review keeps a one-line summary, and the dot on the tab shows the worst case: red when something is cut off, yellow when something can be affected, green when nothing is known to be. The tab reads what Stratum already knows and sends nothing to a device.

![Restarting a switch](what-if.png)

## Where it shows

| Change | Where |
|---|---|
| VLANs, IP interfaces, static routes, port-channels, spanning tree, access lists, routing on or off | **Configure** on a switch, in the review |
| A new VRF | **Configure › VRFs**, in the review |
| Scheduled restart, Catalyst 9000 software update | **Schedule** on a device page, and **Operations › Scheduled tasks** |
| Site firmware rollout | **Firmware › New rollout**, one part per wave |
| One port: shut down, PoE off, another mode, VLAN, speed or duplex | **Configure port** |
| Several ports at once | **Network › Interfaces**, tick ports |
| Bouncing a port | The phone app |
| UniFi restart, firmware plan, PoE power-cycle and the other wizards | **Wizards**, in the review |
| Commands to type by hand | The command plan of a switch |
| vPC pair | The review of the vPC builder |
| Any of these waiting for approval | **Configuration › Approvals**, worked out again when the approver looks |

Only administrators see it, because it names clients. Someone with access to some sites sees only the names of those sites. Devices elsewhere are counted without a name.

"Loses connection", "Cut off" and "Stops working" mean the change takes it away. "Can be affected" means it depends on something Stratum can't settle, such as a second gateway. For command lines typed by hand, Stratum lists everything that relies on the switch, because it does not read what the commands do.

## How it works

1. **Cables.** LLDP and CDP reports, matched from both ends, plus the links people added or hid in the network diagram. A firewall or UPS that sends no LLDP is placed by its management address in the switches' MAC tables. A cable whose port is down does not count.
2. **The way out.** Everything has to reach a device with a working internet link (WAN links), or a firewall when none reports one. What can't after the change is cut off. A device with a second path stays connected, and the box says so.
3. **Clients.** Where [network search](search.md) last saw each client: switch port, access point or virtual host.

4. **Networks.** Which device is the gateway of which VLAN or subnet: the switch configuration read for the Configure page, routing tables and **IP addresses**. A gateway address that HSRP, VRRP or a similar protocol shares can move to the other device.
5. **Services.** DHCP and DNS servers, RADIUS servers, what synthetic monitoring checks, VPN tunnels and client VPN, wireless controllers and the Stratum Sensor. With [flow analysis](flow-analysis.md) on, also what clients used in the last day.
6. **Ports.** The ports that go down at both ends of a cable, or that carry a VLAN that changes.
7. **Changes that cut no cable.** Removing a gateway, a route, a VLAN or an access list rule affects whoever uses it. An access list is compared, before and after, with the services Stratum knows.

The red lines are the ones to stop for:

- A site goes offline, loses its internet connection, or loses its VPN tunnel.
- The Stratum Sensor loses its connection.
- A network loses its gateway or its way out, or an access list blocks a service.
- The port is Stratum's own way to that switch, so Stratum may not be able to turn it back on.

## What it does not know

The tab says so when one of these applies:

- A neighbor is not in Stratum. What is behind it is unknown.
- A device has no known cable. Add the link in the network diagram.
- A switch does not report neighbors, or has not answered recently.
- The members of a port-channel come from the Configure page. Until that has read the switch, shutting the port-channel itself may cut off more than the list shows.
- The IP interfaces of a device that carries the traffic have not been read. Networks behind it can be missing. Open **Configure** once on a switch to read them.
- No device at the site sends flow records. Services are then only those set up in Stratum.
- A phone or access point on a trunk: Stratum does not know which VLANs it uses.
- A route is in a VRF, or an access list has a rule Stratum can't read.
- No internet link or firewall is known at the site. The smaller part of the network is then counted as cut off.

It works with the state of the last poll. A VLAN that is missing on the second path, a link that spanning tree has blocked, routing between sites, IPv6 networks, and access lists used for SNMP, sign-ins or NAT are not checked. A device that moves to its second path can still lose a few seconds.

The tab informs and does not block a change.

## Code

- `impact.py`: what loses its connection, and `POST /impact` with `targets`, `effect` (`restart`, `shut`, `bounce`, `change` or `depends`) and, for one item of a switch's configuration, `change` (`topic`, `before`, `after`).
- `impact_scope.py`: networks, services and ports, and the changes that cut no cable.
- `impact.js`: `impact.tabs(html, targets, effect, change)` wraps a finished review; `impact.live(form, targets, effect, change)` adds the tab to a form that changes while someone types; `impact.slot` is the panel alone.
- `test_impact.py`, `test_impact_scope.py`. There is no migration.
