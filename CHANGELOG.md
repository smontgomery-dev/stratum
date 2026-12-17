# Stratum release notes

Generated from public release entries. Newest first.

## 2026.12.17.7 · 2026-12-17 · `7abd42c2ba12`

### Features and improvements

- The switch face now looks like a rack-mounted switch and lays out every vendor's ports from its model, including stacks, line cards, fabric extenders and breakout cables.
- Step through ports with the previous and next buttons beside the port search.
- Port states use the same socket picture on every page.
- New organization, site, alert and wizard artwork.

## 2026.12.17.6 · 2026-12-17 · `b38660f94154`

### Features and improvements

- The switch face now looks like a rack-mounted switch and lays out every vendor's ports from its model, including stacks, line cards, fabric extenders and breakout cables.
- Step through ports with the previous and next buttons beside the port search.
- Port states use the same socket picture on every page.
- New organization, site, alert and wizard artwork.

## 2026.12.17.5 · 2026-12-17 · `a5a7f335b6bc`

### Features and improvements

- Open Security to inspect port locks and secure MACs across switches at your site.
- Review access lists from saved configurations in the ACLs tab.

## 2026.12.17.4 · 2026-12-17 · `06ddb1241f1e`

### Features and improvements

- New illustrated navigation icons help distinguish network, operations and administration tools.

## 2026.12.17.3 · 2026-12-17 · `1a4665b69585`

### Features and improvements

- Filter Interfaces by switch and port state, inspect learned MAC counts and open configuration directly from a port.
- Set an untagged access VLAN or a native trunk VLAN and add tagged VLANs separately.
- Map a port VLAN to a VXLAN segment on an existing Nexus EVPN fabric.

## 2026.12.17.2 · 2026-12-17 · `26d0ee8092af`

### Features and improvements

- Open Wireless → SSIDs to review configured networks on Cisco Catalyst 9800, Ubiquiti UniFi and Aruba Mobility controllers.

### Bug fixes

- Networks with no connected clients can appear in the configuration list.

## 2026.12.17.1 · 2026-12-17 · `2ac9c80b4d12`

### Features and improvements

- Select a port in Interfaces or Devices to see its secure MACs, VLANs and address types on supported Cisco switches. Address details require administrator access.
- Open a locked port from the dashboard. The affected socket pulses red, or stays red when reduced motion is on.
- Edit an interface description without changing its VLAN or link settings. ChangeGuard reverts unconfirmed changes after 60 seconds.
- Review features and fixes after an update. Open What's new in the sidebar to browse previous versions.

### Bug fixes

- Catalyst interfaces disabled by a port-security violation now show as locked instead of an ordinary down link.
- The site connector ZIP now includes the event, site receiver and SNMP trap modules required to build its container.

## 2026.12.16.1 · 2026-12-16 · `a9f43f61b4d7`

### Features and improvements

- Choose from seven themes or follow your system appearance.
- Switch organizations and sites from the header and collapse sidebar sections.

### Bug fixes

- Organization and site names no longer overflow the compact sidebar.
