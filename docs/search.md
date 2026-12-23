# Search

**Network → Search** answers where a MAC address, IP address, host name or VLAN is, on which
port and at which site, and where it was before. It covers every site your account may see.
The same answers appear in the search box at the top of every page (Ctrl+K) while you type.

![Search for a MAC address](search.png)

## What you can type

| Type | Finds |
|---|---|
| `3c:52:82:1a:7f:04`, `3c52.821a.7f04`, `3C-52-82-1A-7F-04` | That client, now and before |
| `1a:7f`, `3c5282` | Clients whose MAC address has this part (four digits with separators, six without) |
| `10.1.2.3`, `2001:db8::5` | Who uses the address now, who had it before and until when, its subnet and note |
| `10.1.2.0/24`, `10.1.2.` | Clients with an address in that network |
| `20`, `vlan 20` | The VLAN by site: name, subnets, switches with access ports in it, its clients now and earlier |
| `maria-laptop`, `till` | Clients by reported name, DHCP name, DNS name, nickname or address note, and devices in Stratum by name |

A search returns up to 50 clients, those that fit right now first. Open one for the list of
places it was seen; a place opens the port or access point.

Notes that hold what you typed are listed too, see [notes.md](notes.md).

## How a place is chosen

A switch learns a client's MAC address on every uplink on the way, so many ports report it.
Stratum keeps the one nearest to the client, with the same reasoning as **Clients** and
**Trace MAC**: a virtual machine is on its host, a wireless client on its access point, and a
wired client on the access port that learned it. The label says how sure that is:

- **Learned here**, **Advertised here**: this port.
- **Shared port**, **Behind …**: this port, but a phone, hub or unmanaged switch may sit between.
- **Seen through an uplink**, **Seen on a trunk**: no switch closer to the client reports it.

When a switch stops reporting, its clients stay at their last port. Only after an hour does a
sighting on an uplink replace it.

IP addresses come from any switch, firewall or controller at the site that knows them, then
from DHCP leases.

## Over time

The poll worker looks every 2 minutes and stores each stay: port, VLAN, IP address, first and
last time. A new stay starts when the port, VLAN or IP address changes, or after a day of
absence. "Now" means seen within the last 23 minutes. A move shorter than the time between two
polls is missed.

History starts when this version is installed; earlier places are not known. It is kept for 90
days, or 400 days with an external PostgreSQL server. Change it under **Settings › History**,
"Where clients were". While the onboard fallback database runs, nothing is recorded and earlier
places are not available.

## Access

Clients need an administrator of the site or organization, because the answers hold full MAC
addresses and where people's devices were. Read-only accounts can search devices, VLANs and
subnets. Monitor-only accounts do not have the page. What is typed is sent with POST and never
appears in the URL or an access log.

## Data

Migration **112**, table `client_places`; `netsearch.py` (`work`, `search`) and `netsearch.js`.
MAC addresses and names are stored in plain text, as in `client_identities` and `ip_sightings`.
Rows go with their device or site. One round with 400 switches and 19,200 clients took about
3 seconds.
