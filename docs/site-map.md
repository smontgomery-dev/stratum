# Site map and internet connection

Both are on **Overview → Network-wide**. Migrations 083 (site positions) and 084 (WAN links and their history).

## Site map

The map is a side panel on the left, with the internet connection beside it and the device status below. A site without a firewall has its charts beside the map instead. On narrow windows and phones the panels stack.

Every site you may open is a dot in the colour of its health: online, needs attention, offline, no poll yet or no devices. Offline sites pulse. Sites close together form a circle whose ring shows the mix; click it to zoom in. Click a dot for the device counts, the site's internet address and **Open site**. The coloured counts at the top filter by state; point at one for its name. Zoom with the buttons or Ctrl and the mouse wheel, drag to move, and use **Hide** to fold it away in this browser.

**Where a site is.** Add site and the New site wizard ask for one of the two:

| You give | The pin lands on |
|---|---|
| An address or city, for example `1200 Main St, Dallas, TX` | The **city**. The street is kept as text only. |
| Latitude and longitude, typed or pasted as one pair | That exact spot |

When a name fits several cities (Springfield), the form asks for the state or country. Sites that existed before use the location they already have. Any that cannot be placed are listed behind **sites not on the map** in the lower left corner: an organization administrator can place them by searching for a town or clicking the map. The pin button on a site's card does the same.

**No outside map service.** The map (Natural Earth, public domain) and the city list (GeoNames, CC BY 4.0, credited on the map) ship with Stratum. Site names and locations are never sent anywhere, and the map works without internet access. The trade-off is that there are no streets or satellite images. `python map_data.py <folder>` rebuilds both files; the script lists its sources.

## Internet connection

For the chosen site: each WAN link of its firewall or gateway with the address, whether it is the primary or a backup, and for the last 24 hours, 7 days or 30 days:

- **Availability**: polls that found the link up, out of the polls the firewall answered.
- **Drops**: how many times the link was seen going down.
- **Latency, jitter and packet loss**: measured by the firewall itself, not by Stratum.
- **No data**: time when the firewall did not answer. It is shown hatched and never counted as up or down.

Links are read with every normal poll, so an outage shorter than the polling interval can be missed. History starts with the update to this version and is kept for 30 days. If the address is private, the firewall sits behind another router and Stratum says so. For measurements every second, shorter outages, the provider and outages in the area, see [internet.md](internet.md). Monitor-only accounts see the state and figures without addresses.

| Firewall or gateway | Address and link state | Latency and loss |
|---|---|---|
| FortiGate (SNMPv3) | The port holding the default route, plus SD-WAN members and link monitors | From an SD-WAN **performance SLA**, or a **link monitor** (`config system link-monitor`). With neither, link state only. When probes to every target fail, the link counts as down even if the cable is up. |
| Cisco ASA and FTD, Palo Alto, WatchGuard, pfSense and other SNMP firewalls | The port holding the default route | Not available over SNMP |
| Cisco Meraki MX | Uplinks from the Dashboard API, including the public address | Dashboard API `uplinksLossAndLatency` (latency and loss) |
| UniFi gateway | WAN links from the console | Latency from the console |

SNMP is read-only and nothing is configured on the firewall. A site behind a Stratum Sensor needs its Stratum Sensor on this version; Stratum Sensors update themselves unless that is turned off.

API: `GET /wan?site=&hours=` (1 to 720 hours), scoped to the caller's organization and sites. Code: `wan.py`, `wan.js`, `drivers.SnmpFirewall.internet`, `meraki.attach_quality`, `places.py`, `sitemap.js`.

## Limits

- Checked with simulated SNMP and API answers only. The FortiGate, ASA, Palo Alto and Meraki reads still need a real unit.
- No alert is raised for an unstable link yet.
