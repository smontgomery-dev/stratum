# IP addresses

**Network → IP addresses** lists the IPv4 subnets of a site, how full they and their DHCP
scopes are, and addresses that more than one device uses. Stratum only reads: nothing on
the page changes a device or a DHCP server.

## Where the figures come from

| What | Source |
|---|---|
| Subnets, VLAN, gateway | Connected routes in the routing tables Stratum reads, DHCP scopes, and subnets an administrator adds. Links with room for two routers (/30, /31) and host routes are left out. |
| Scope range, use, exclusions, reservations, leases | The [DHCP/DNS agent](dhcp-dns-agent.md) on a Windows DHCP server. |
| DNS names | The same agent, from the zones of a Windows DNS server. |
| Addresses in use without a lease | ARP and client reports of switches, controllers and firewalls, and the management addresses of devices in Stratum. |
| Duplicate address messages | [Syslog](syslog.md) from devices in Stratum. |

An address counts as in use when it is leased, reserved, noted or the gateway, or was seen
in the last 24 hours. An address with only a DNS name does not count, but is not offered as
the next free one. Without a DHCP/DNS agent the page still works, but it has no scope
use and finds only duplicates.

The page names the agents it reads from, warns when one stops reporting, still waits for
setup or must update, and opens the DHCP/DNS agents window for administrators. **DHCP and DNS
servers** at the bottom lists each agent with its scopes, leases, DNS names and last report,
and the sites without one. An address shows which server leased it and which holds its DNS name.

A subnet Stratum found and has not seen for 30 days goes away. One you added or edited stays.

## A subnet

Choose a subnet to see its next free static address (outside every DHCP range), its
scopes with their use over 7 days, 30 days or a year, a map of up to 1,024 addresses, and
the list of addresses, which downloads as CSV. Choose an address to note what it is for. A
noted address counts as in use and is never offered as free.

**Remove** takes a subnet off the list, also when Stratum still finds it. Add the same
subnet again to bring it back. Notes on its addresses are kept.

## Conflicts

| Shown as | Meaning |
|---|---|
| Marked bad by the DHCP server | The server wanted to lease the address and something answered (BAD_ADDRESS). |
| Used by two devices | Two MAC addresses answer for one address at the same time, or it keeps moving between two. |
| Leased to another client | The lease belongs to one client, but another device uses the address. |
| Duplicate reported by a device | A device logged a duplicate address in the last 24 hours. |
| Static address in a DHCP range | A device has an address the server hands out, without a lease or reservation. It works until the server gives it to somebody else. |

A finding must last 10 minutes before it shows, unless the DHCP server or a device reported
it. First-hop redundancy addresses (HSRP, VRRP, GLBP) are not compared. **Ignore** hides one
that is meant to be so, such as a failover pair, and stops its alert.

## Alerts

The rule **DHCP/DNS agent stopped reporting or cannot read its server** tells you when the
source of this page is gone ([dhcp-dns-agent.md](dhcp-dns-agent.md#when-something-goes-wrong)).

Two rules under **Alerts**: **DHCP scope almost full** (90 % in use; ends under 85 %) and
**IP address conflict** (every kind but static addresses in a DHCP range).

## Access

Everyone with client access sees the page. Viewers see shortened MAC addresses. Changes need
an administrator of the site. Monitor-only accounts do not have the page.

## Data

Migration **102**: `dhcp_scopes`, `dhcp_usage` (highest use per scope and hour, kept as set
under Settings › History, "DHCP scope use"), `ipam_subnets`, `ipam_addresses` (notes),
`ip_sightings`, `ip_conflicts`. The poll worker compares every 5 minutes (`ipam.worker`).

| Route | Purpose |
|---|---|
| `GET /ipam?site=` | Subnets, scopes, conflicts and the state of the agents |
| `GET /ipam/subnets/{id}` | One subnet with its addresses (at most 5,000) |
| `GET /ipam/usage?server=&scope=&days=` | Use of a scope over time |
| `POST /ipam/subnets` `{id?, site, prefix, name, vlan, gateway, note}` | Add or edit |
| `POST /ipam/subnets/{id}/remove` | Take off the list |
| `POST /ipam/addresses` `{site, ip, name, note}` | Note an address; empty fields clear it |
| `POST /ipam/conflicts` `{site, ip, kind, ignored}` | Ignore or watch again |

## Not covered

IPv6, DHCP servers other than Windows (their leases do not reach Stratum), and overlapping
subnets in different VRFs of one site, which show as one.
