# What a change would disconnect

Before a switch restarts or a port is shut, Stratum lists what loses its connection: switches and other devices, access points, phones, virtual machines, clients, and whole sites. The box **What loses its connection** is part of the dialog that makes the change. It reads what Stratum already knows and sends nothing to a device.

![Shutting an uplink](what-if.png)

## Where it shows

| Change | Where |
|---|---|
| Scheduled restart, Catalyst 9000 software update | **Schedule** on a device page, and **Operations › Scheduled tasks** |
| Site firmware rollout | **Firmware › New rollout**, one box per wave |
| One port: shut down, PoE off, another mode or VLAN | **Configure port** |
| Several ports at once | **Network › Interfaces**, tick ports |
| Bouncing a port | The phone app |
| UniFi restart, firmware plan and PoE power-cycle | **Wizards**, in the review |
| A port change or a single software update that waits for approval | **Configuration › Approvals**, worked out again when the approver looks |

Only administrators see it, because it names clients. Someone with access to some sites sees only the names of those sites. Devices elsewhere are counted without a name.

## How it works

1. **Cables.** LLDP and CDP reports, matched from both ends, plus the links people added or hid in the network diagram. A firewall or UPS that sends no LLDP is placed by its management address in the switches' MAC tables. A cable whose port is down does not count.
2. **The way out.** Everything has to reach a device with a working internet link (WAN links), or a firewall when none reports one. What can't after the change is cut off. A device with a second path stays connected, and the box says so.
3. **Clients.** Where [network search](search.md) last saw each client: switch port, access point or virtual host.

The red lines are the ones to stop for:

- A site goes offline, loses its internet connection, or loses its VPN tunnel.
- The site connector loses its connection.
- The port is Stratum's own way to that switch, so Stratum may not be able to turn it back on.

## What it does not know

The box says so when one of these applies:

- A neighbor is not in Stratum. What is behind it is unknown.
- A device has no known cable. Add the link in the network diagram.
- A switch does not report neighbors, or has not answered recently.
- A port-channel: switches do not report its member ports in a poll, so shutting the port-channel itself may cut off more than the list shows. Clients on one may have a second path.
- No internet link or firewall is known at the site. The smaller part of the network is then counted as cut off.

It works with the state of the last poll. A VLAN that is missing on the second path, a link that spanning tree has blocked, and routing between sites are not checked. A device that moves to its second path can still lose a few seconds.

The box informs and does not block a change.

## Code

`impact.py` (`assess`, and `POST /impact` with `targets` and `effect`: `restart`, `shut`, `bounce` or `change`), `impact.js` (`impact.slot` for any dialog), `test_impact.py`. There is no migration.
