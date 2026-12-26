# VMware ESXi hosts

**Infrastructure › Virtual hosts** shows what is inside each ESXi host at the chosen site: its virtual switches, the port groups and virtual machines on them, the physical uplinks they leave by, and the traffic of every virtual network adapter (vNIC). A host is added like any other device and polled on the normal schedule by the Stratum Sensor or the central worker.

Stratum only reads. The driver (`drivers.EsxiHost`) sends a fixed list of vSphere Web Services calls, all of which the built-in Read-only role allows. It cannot change the host, a virtual switch or a virtual machine.

## Adding a host

1. In the ESXi Host Client, open **Host › Manage › Security & users › Users** and add a user for Stratum.
2. Open **Host › Actions › Permissions**, add that user with the **Read-only** role and leave **Propagate to all children** on. Without it Stratum sees no virtual machines. Do not use root.
3. Make sure the Stratum Sensor (or the central worker) reaches the host's management address on TCP 443.
4. In Stratum: **Add device → Virtualization host → VMware**, or **Add host** on the page. Enter the host's own address and that user. Run **Test connection**: a self-signed certificate is shown with its fingerprint, and you accept it once.

Add each host by its own address. A vCenter address is refused with that explanation. Hosts managed by vCenter work too. A host in lockdown mode refuses the login unless the user is on its exception list.

ESXi locks an account after several wrong passwords, so correct a wrong password in Stratum soon.

## What the page shows

- **Virtual switches**: one card per standard or distributed switch. Port groups with their VLAN and members on the left, uplinks with link, speed and traffic on the right. When the physical switch sends CDP or LLDP, the uplink also names that switch and port. A card says when an uplink has lost its link and when a switch has only one uplink.
- **Virtual machines**: every machine with its host, networks, IP addresses, traffic out and in, processor and memory. Sort by traffic, or search by name, IP, MAC, port group or VLAN. IP addresses need VMware Tools in the machine.
- **One machine**: a chart per vNIC over 1 hour, 24 hours, 7, 30 or 90 days or a year. **Out** is what the machine sends, **In** is what it receives. The same charts exist for each uplink.

## Clients and the network diagram

- **Network › Clients** lists every running virtual machine with a **Virtual** icon, one row per connected network adapter, with its host, virtual switch, port group and VLAN. Such a row replaces the wired sighting of the same MAC address on the physical switch. Clicking it opens the client's details, where it can get a nickname. Machines that are off are not clients and are not listed.
- **Network diagram** draws a tile under each host with its virtual switches and the machines on them, busiest first. The rates beside a virtual switch are those of its physical uplinks. Click a virtual switch for its uplinks and all its machines, or a machine for its charts. **Virtual** in the bar above the diagram turns this off; with **Clients** on, the machines then appear as clients of the host.
- The line from a host to its physical switch comes from CDP or LLDP. A standard virtual switch speaks only CDP, so with switches that send only LLDP, add that link by hand with **Edit diagram**.

## Where traffic comes from

The host averages each adapter over 20 seconds and keeps an hour of that. Each poll reads the last five minutes. Samples newer than the previous poll become one stored point with their average and their highest value, so a short burst between polls still shows as a peak. With a poll interval over five minutes, the time in between is not covered.

## Issues

An uplink of a virtual switch that loses its link opens the same **link down** issue as a switch port and closes when the link returns.

## Data

Migration 089 adds `esxi` to `device_platforms` and two tables: `esxi_hosts` (the latest report per host, encrypted) and `esxi_traffic` (rates per poll, kept as long as poll history). Inventory and poll history keep only counts. The Stratum Sensor result contract is `remote_results.Esxi`. A Stratum Sensor needs a release that contains `EsxiHost`; it updates itself.

`GET /virtual` returns the hosts and `GET /virtual/traffic` one machine's or host's traffic, both limited to the user's organization and site.

## Limits

- Not run against a real ESXi host yet. It was tested with simulated answers and with VMware's own open-source simulator, `vcsim`, which does not simulate real traffic.
- Distributed port group names live in vCenter. Stratum shows the name VMware Tools reports, else the port group's key, and no VLAN.
- Traffic is per adapter. ESXi does not say which machine talks to which.
- vCenter, clusters, datastores and vMotion history are not read. A machine that moves to another host starts a new chart there.
