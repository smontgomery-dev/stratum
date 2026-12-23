# Client profiles

**Network › Clients**, then click a client. The profile is one device with everything
Stratum knows about it: who made it, every IP address it had, every user who signed in
on it, where it has been, its sign-ins, its traffic and the findings that name it.

A device is a MAC address at a site. The profile starts from a MAC address or an IP
address and ties the rest to it. Search (Ctrl+K) and related devices open the same
profile.

![The profile of a laptop](client-profile.png)

## In the Clients list

![Vendor and user in the Clients list](clients-vendors.png)

- **Vendor** sits under each MAC address: the maker of the device when something names
  it ("Apple · private address" for an iPhone that hides its address), "Intel adapter"
  when only the adapter's maker is known, and **Private address** when nothing is.
  Hover over it to see what it was worked out from.
- **User** shows who is signed in on the client, or who signed in last (30 days). The
  column appears when Authentication knows a user at the site.
- The search matches vendor and user names, and the list sorts by either.

## Vendor names

The first bytes of a MAC address are a block that the IEEE assigns to a manufacturer.
Stratum ships the public registry (about 55,000 blocks, including the small MA-M and MA-S
blocks) as `mac_vendors.tsv.gz`, so no address is sent to a lookup service.

- The registry names who made the **network adapter**. That is usually who made the
  device, but not always, so it is one clue among several (see below).
- **Private (randomized) addresses name no vendor.** Phones, tablets and laptops make up
  an address per network. Stratum recognizes these (the locally administered bit) and
  never names whoever owns those bytes.
- Virtual machines and containers also use made-up blocks (QEMU/KVM and Proxmox VE
  `52:54:00`, Docker `02:42`, Xen, VirtualBox). Those are shown as what they are, not
  as private phones.

### How the vendor is worked out

Stratum weighs the MAC address with what the device says about itself
(`mac_vendors.discover`). Each clue has a weight:

| Clue | Example | Weight |
|---|---|---|
| Its virtualization host lists it as a machine | a VM on an ESXi host | 95 |
| What it tells the switch over CDP or LLDP | "Polycom VVX 411" | 90 |
| How it names itself to the DHCP server (option 60) | "Hewlett-Packard JetDirect" | 85 |
| A block that virtualization software gives out | `52:54:00` is QEMU/KVM | 85 |
| An operating system only one maker ships | iOS, iPadOS and macOS are Apple | 80 |
| Its MAC address in the IEEE registry | `3c:22:fb` is Apple | 70 |
| Its host name | "Galaxy-S24", "BRN3C2AF4…" | 55 |
| A MAC address of a parts maker | Intel, Realtek, Murata, Espressif | 30 |

- Clues that name the same maker add 10 each, up to 97. A second maker with real
  backing takes 15 off. 85 and up reads **Sure**, 60 and up **Likely**, below that
  **Possibly**.
- **An iPhone with a private address is still Apple**: its DHCP behavior and host name
  say so, even though its address does not.
- **An Intel adapter is not an Intel computer.** When the only clue is the address of a
  parts maker, the profile says "Intel adapter" and that the maker of the device is not
  known. A host name such as "Dell-7420" then decides.
- The DHCP client name of an operating system ("MSFT 5.0", "android-dhcp-14") says
  nothing about the maker and is ignored.
![An iPhone with a private address](client-profile-vendor.png)

- The Overview tab lists every clue under **How the vendor was worked out**, strongest
  first, and Identity shows the network adapter's registered maker separately.
- A maker of one kind of device (Raspberry Pi, Axis cameras, Zebra printers, Polycom
  phones and so on) gives a weak hint at the device type, at 35% confidence, only when
  DHCP says nothing.
- Viewers see shortened MAC addresses, so the list shows them no vendor. The profile
  still does, because the server looks it up.

Refresh the registry with `python mac_vendors.py <index.json of the npm package oui-data>`.

## The profile

The card at the top answers "which device is this": status, vendor, user, IP address,
MAC address and where it is connected. Below it are six tabs.

| Tab | What it shows | From |
|---|---|---|
| Overview | Nickname, connection, identity (addresses, vendor, DHCP facts), related devices, why Stratum thinks it is this kind of device, and which sources feed the profile | Switches and controllers, DHCP/DNS agent, the IEEE registry |
| Addresses and places | Every IP address with who reported it and when; every switch port, access point or virtual switch it was on; every name it went by | Search's location history, DHCP, firewall DHCP log, the address table, RADIUS accounting |
| Users and sign-ins | Every user of the device with sessions, last place and failed sign-ins; passed and failed sign-ins of 7 days; recent sessions; the certificates it signs in with; client VPN sessions when that feature is installed | Authentication |
| Traffic | Connections and destinations through the firewall, applications and the hosts it talks to most, DNS lookups, all for 24 hours | Firewall logs, Flow analysis |
| Security | Suspicious-client findings, IP address conflicts, ARP spoofing and rogue DHCP findings that name it | Security pages, IP addresses |
| History | Places, sign-ins, failures and findings in one line of time, newest first | All of the above |

**Related devices** are tied to this one in two ways: the same user signed in on them,
or they report the same host name. The same host name behind another private address is
most likely the same phone or laptop on another network or after it changed its address.

**Where this profile comes from** lists the five sources and says, for each one that is
off, what to turn on. A profile is only as full as its sources: without Authentication
there are no users, without a DHCP/DNS agent few names, without firewall logs or flows
no traffic.

A user name opens that user in **Authentication › Users and devices**, which covers
every site and the whole timeline.

## Notes

Notes on a client come from the Notes feature and sit under the nickname on the Overview
tab.

## API

- `POST /clients/profile {site, mac | ip}`: the whole profile. It contains everything
  `POST /clients/detail` returns, plus `vendor`, `summary`, `addresses`, `users`,
  `maker` (`name`, `confidence`, `level`, `source`, `evidence`, `adapter`, `private`,
  `component`), `names`, `places`, `auth`, `vpn`, `flows`, `findings`, `related`, `events` and
  `sources`. Viewers ask by IP address and get shortened MAC addresses.
- `POST /clients/facts {site, macs}`: vendor names for up to 5,000 MAC addresses and the
  user of each client at the site, for the Clients list. Each vendor is `{name, level,
  source, private, adapter}`.
- `mac_vendors.lookup(mac)` returns `{name, short, block}` and, for single-purpose
  makers, `kind` and `category`; `{private: true}` for a randomized address;
  `{unknown: true}` for a block that is not registered. `mac_vendors.name(mac)` is the
  short name or `None`.

Both requests are POST so that addresses stay out of URLs and access logs. Nothing here
writes, and there is no migration.

## Limits

- Users need the Authentication section turned on for the site. A device that signs in
  with its MAC address has no user.
- Traffic is matched to the IP address the device has now, not to addresses it had
  earlier.
- Related devices by host name are a likelihood, not a proof. Two devices can share a
  name.
- Tested with synthetic data on SQLite and PostgreSQL and in Chromium on a local
  server. Not yet seen with a real RADIUS server or DHCP server.
