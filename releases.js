const stratumReleases = [
  {
    "version": "2026.12.17.10",
    "date": "2026-12-17",
    "id": "54dfc283acc9",
    "features": [
      "Maintenance update · Service"
    ],
    "fixes": []
  },
  {
    "version": "2026.12.17.9",
    "date": "2026-12-17",
    "id": "e3a1d58f0dd7",
    "features": [
      "Maintenance update · Service"
    ],
    "fixes": []
  },
  {
    "version": "2026.12.17.8",
    "date": "2026-12-17",
    "id": "d1b4b489e034",
    "features": [
      "The Windows site connector (0.4.0) receives syslog and SNMPv3 traps from site devices and opens their ports in Windows Firewall.",
      "The site installer and the connectors guide show how to remove a site connector from its host."
    ],
    "fixes": [
      "A new installation no longer logs a database error on its first start.",
      "Turning on the in-app updater, by install option or ./stratumctl, now leaves it off if it cannot start, so Stratum keeps starting normally.",
      "Publishing through Cloudflare Tunnel now reports a tunnel that keeps stopping, such as one with a wrong token, instead of saying it is published.",
      "Turning Cloudflare Tunnel off restores sign-in on the local console and direct connections from remote sites."
    ]
  },
  {
    "version": "2026.12.17.7",
    "date": "2026-12-17",
    "id": "50fdd0ac82ad",
    "features": [
      "Add UniFi consoles with an API key, confirm the console certificate once, and use port 11443 for UniFi OS Server.",
      "See UniFi WAN links, ISP, latency and speed test results on the console report.",
      "Administrators can send approved UniFi restart and PoE power-cycle plans to the console when device changes are enabled.",
      "Neighbor, client and routing views now work on more software releases, including NX-OS 9.3, IOS XE 16.12 to 17.15 and EOS 4.2x.",
      "Read access lists from saved configurations on Cisco, Arista, Juniper, Dell, SONiC, HPE Aruba and UniFi in one rule format, with the interfaces each list is attached to.",
      "Create or edit an ACL once in the Access control list wizard and get each switch's own configuration, or UniFi API requests, to apply in a maintenance window.",
      "The switch face now looks like a rack-mounted switch and lays out every vendor's ports from its model, including stacks, line cards, fabric extenders and breakout cables.",
      "Step through ports with the previous and next buttons beside the port search.",
      "Port states use the same socket picture on every page.",
      "New organization, site, alert and wizard artwork."
    ],
    "fixes": [
      "UniFi clients now show their switch port and VLAN, and gateways are recognized on every console model.",
      "Clearer messages when a UniFi key is rejected, the console is too old, or the app is a standalone install without API keys.",
      "Nexus switches now show LLDP neighbors and learned client addresses.",
      "Arista switches now show learned client addresses with their IP addresses.",
      "Juniper EX and QFX switches now show learned client addresses.",
      "Catalyst switches polled over SSH now show their software release on IOS XE 16 and later, and port tables with private VLANs or long status text are read.",
      "Catalyst 9800 controllers on IOS XE 17.3 to 17.9 now list access points, clients and counts.",
      "UniFi restart and PoE actions no longer fail to complete on PostgreSQL (`unifi_actions.finish` casts the optional owner parameter)."
    ]
  },
  {
    "version": "2026.12.17.6",
    "date": "2026-12-17",
    "id": "77e09beb5aae",
    "features": [
      "Neighbor, client and routing views now work on more software releases, including NX-OS 9.3, IOS XE 16.12 to 17.15 and EOS 4.2x."
    ],
    "fixes": [
      "Nexus switches now show LLDP neighbors and learned client addresses.",
      "Arista switches now show learned client addresses with their IP addresses.",
      "Juniper EX and QFX switches now show learned client addresses.",
      "Catalyst switches polled over SSH now show their software release on IOS XE 16 and later, and port tables with private VLANs or long status text are read.",
      "Catalyst 9800 controllers on IOS XE 17.3 to 17.9 now list access points, clients and counts."
    ]
  },
  {
    "version": "2026.12.17.5",
    "date": "2026-12-17",
    "id": "a5a7f335b6bc",
    "features": [
      "Open Security to inspect port locks and secure MACs across switches at your site.",
      "Review access lists from saved configurations in the ACLs tab."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.17.4",
    "date": "2026-12-17",
    "id": "06ddb1241f1e",
    "features": [
      "New illustrated navigation icons help distinguish network, operations and administration tools."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.17.3",
    "date": "2026-12-17",
    "id": "1a4665b69585",
    "features": [
      "Filter Interfaces by switch and port state, inspect learned MAC counts and open configuration directly from a port.",
      "Set an untagged access VLAN or a native trunk VLAN and add tagged VLANs separately.",
      "Map a port VLAN to a VXLAN segment on an existing Nexus EVPN fabric."
    ],
    "fixes": []
  },
  {
    "version": "2026.12.17.2",
    "date": "2026-12-17",
    "id": "26d0ee8092af",
    "features": [
      "Open Wireless → SSIDs to review configured networks on Cisco Catalyst 9800, Ubiquiti UniFi and Aruba Mobility controllers."
    ],
    "fixes": [
      "Networks with no connected clients can appear in the configuration list."
    ]
  },
  {
    "version": "2026.12.17.1",
    "date": "2026-12-17",
    "id": "2ac9c80b4d12",
    "features": [
      "Select a port in Interfaces or Devices to see its secure MACs, VLANs and address types on supported Cisco switches. Address details require administrator access.",
      "Open a locked port from the dashboard. The affected socket pulses red, or stays red when reduced motion is on.",
      "Edit an interface description without changing its VLAN or link settings. ChangeGuard reverts unconfirmed changes after 60 seconds.",
      "Review features and fixes after an update. Open What's new in the sidebar to browse previous versions."
    ],
    "fixes": [
      "Catalyst interfaces disabled by a port-security violation now show as locked instead of an ordinary down link.",
      "The site connector ZIP now includes the event, site receiver and SNMP trap modules required to build its container."
    ]
  },
  {
    "version": "2026.12.16.1",
    "date": "2026-12-16",
    "id": "a9f43f61b4d7",
    "features": [
      "Choose from seven themes or follow your system appearance.",
      "Switch organizations and sites from the header and collapse sidebar sections."
    ],
    "fixes": [
      "Organization and site names no longer overflow the compact sidebar."
    ]
  }
];
