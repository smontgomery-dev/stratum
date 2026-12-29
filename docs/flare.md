# Stratum Flare

**Stratum Flare** is a [plugin](plugins.md). When one firewall sees an internet address scan or attack, every firewall with Flare gets that address and can block it, at every client.

![Stratum Flare](flare.png)

## Turn it on

1. **Relays → Plugins**, **Stratum Flare**: choose every site or some. **Security → Flare** appears in the menu.
2. **Let the firewall log what it denies**, and send its logs to Stratum. Without that a site cannot report scans. A FortiGate does not log denied connections to itself by default. In its CLI:

   ```
   config log setting
       set fwpolicy-implicit-log enable
       set local-in-deny-unicast enable
   end
   ```

3. **Let the firewall read the list.** On the page, **Set up the firewall** has the steps for a FortiGate, a Palo Alto and others. The Stratum Relay offers the list on the site's own network. Nothing is blocked until rules on the firewall use the list: one for traffic from these addresses, one for traffic to them, and on a FortiGate one for the firewall's own VPN and sign-in pages.

The page shows both for each site: whether its firewall reports, and whether it reads the list. A site can do either without the other.

A site without the plugin adds nothing, gets nothing and is not told that others were attacked.

## What puts an address on the list

| What a firewall reported | How much | Stays |
|---|---|---|
| **Port scan** | Blocked connections to 5 or more different services at one site on one day (UTC). TCP only, ports up to 1023 and 18 well-known higher ones | 2 days after the last one |
| **Same port tried at several firewalls** | The same service blocked at 3 or more sites on one day, also of different clients. Not web, DNS and mail ports, which search engines, monitoring and mail servers try everywhere | 2 days |
| **Scan found by a firewall** | One event of the firewall's own scan detection. Not for UDP, ICMP and floods, whose sender can be made up | 2 days |
| **Password guessing** | 10 or more failed VPN or administrator sign-ins on one day, for at least 4 accounts. One account over and over is usually a phone with an old password | 7 days |
| **Attack on a firewall** | 3 or more intrusion prevention events that the firewall calls high or critical. Not on mail ports | 7 days |

Stratum makes the list again every 5 minutes. Palo Alto and FortiGate read it every 5 minutes with the steps on the page, so a new address usually reaches the other firewalls within about 15 minutes. How soon a firewall's log arrives comes on top.

## What never gets on it

One wrong address would be blocked at every client. These are always left out:

- The internet addresses and networks of your sites.
- An address with a working VPN session, or a sign-in to Stratum, from before it was first noticed. One that came only afterwards may be a guess that worked, so it does not count.
- Services in use: an address that 5 or more devices inside reached in the last day. For scans one device is enough, because the sender of a scan can be made up.
- Cloudflare and Amazon CloudFront, which pass on other people's visits, and public DNS resolvers.
- Whatever a firewall blocked while Stratum's own [exposure scan](site-scanning.md) looked at that site.
- The allowlist of [Threat intelligence](threat-intel.md). A platform administrator adds an address with **Never list**, and the firewalls let it through after their next update.

One organization can add at most 500 attackers and 2,500 scanners. The file for the firewalls holds the first 10,000 addresses, attackers before scanners and the latest first.

## What clients see of each other

An address and the reason, never whose firewall reported it. Each client also sees what its own firewalls added. Only platform administrators, who can open every organization anyway, see the organization and site.

The file can be read from the site's own networks without a password, as the [other lists](firewall-feeds.md#security). It holds only addresses.

## Warnings

At sites with Flare, an allowed connection from or any connection to an attacker is a finding under **Suspicious clients** and in **Incidents**. A scanner is context only: it tries every published server, so a connection alone means little. Flare never puts a client in quarantine by itself.

## Which firewalls can read the list

| Firewall | Can it? | What it is called there |
|---|---|---|
| FortiGate | Yes, steps on the page | [IP address threat feed](https://docs.fortinet.com/document/fortigate/7.4.0/administration-guide/891236), also as source of a local-in policy, which protects the FortiGate's own VPN |
| Palo Alto Networks | Yes, steps on the page | [External dynamic list](https://docs.paloaltonetworks.com/ngfw/help/10-1/objects/objects-external-dynamic-lists) |
| Check Point | Yes, R81.20 or later | [Network feed](https://sc1.checkpoint.com/documents/R81.20/WebAdminGuides/EN/CP_R81.20_SecurityManagement_AdminGuide/Content/Topics-SECMG/Network_Feed.htm). It checks the certificate: import the Stratum Relay's, or accept it |
| Cisco Secure Firewall with a Management Center | Yes, if the Management Center reaches the Stratum Relay | [Custom Security Intelligence feed](https://docs.manage.security.cisco.com/cdfmc/c_custom_security_intelligence_feeds.html). The Management Center downloads it, not the firewall |
| Sophos Firewall | Yes, version 21 or later with the Xstream Protection license | [Third-party threat feed](https://www.avanet.com/en/kb/sophos-firewall-threat-feeds/). It checks the certificate. IPv4 only |
| SonicWall | Yes, SonicOS 7 | [Dynamic external address group](https://www.sonicwall.com/support/technical-documentation/docs/sonicos-7-1-objects/Content/Match_Objects/Dynamic_Group/about-deag-file.htm) |
| WatchGuard | Newer models, Fireware 2026.4 or later | Custom dynamic alias |
| UniFi | Yes by a [guide](https://lazyadmin.nl/home-network/unifi-network-11-heres-what-actually-changed/), UniFi Network 11 or later | Network list with a dynamic source. It reads the list every 24 hours at best, so new scanners arrive late. The guide shows a list of names; one of addresses is not confirmed |
| OPNsense | Yes | Alias of the type URL Table (IPs) |
| pfSense | Yes, but once a day | [URL Table alias](https://docs.netgate.com/pfsense/en/latest/firewall/aliases-types.html), which is checked once a day |
| Cisco Meraki MX | **No** | [It uses Cisco's own feeds only](https://community.cisco.com/t5/routing-and-sd-wan/mx-ingestion-of-external-threat-feed/td-p/5538414) |
| Cisco ASA | **No** | [Only Cisco's newer firewalls have this](https://community.cisco.com/t5/network-security/using-custom-feed-for-block-ip-on-asa-9-14/m-p/5294405) |

This comes from the makers' documentation and, for Meraki, ASA, Sophos and OPNsense, from forums and guides of others, read on 2026-12-29. None was tried with a real firewall. A Meraki or an ASA still reports what it sees, and Stratum still warns at its site.

The Stratum Relay's certificate is its own. A firewall that checks certificates needs that turned off for this address, or the certificate imported.

## Limits

- The scans were tested with FortiGate log lines and not yet with a real firewall.
- A scanner that tries a single port at one or two of your sites is not noticed. The public lists of [Threat intelligence](threat-intel.md), **Scanners and password guessers**, know most of those.
- Other delivery networks, such as Fastly, Akamai and Azure Front Door, are not known by address. If a client's website is behind one, add its networks to the allowlist.
- A security company that you pay to scan a client looks like a scanner. Add its addresses to the allowlist.
- Logs can be faked from inside a site. The rules above limit what that could do to other clients.
- [Decoys](decoys.md) add nothing: they only answer devices inside a site, whose private addresses mean nothing elsewhere.
- When the plugin is removed from a site, its Stratum Relay stops offering the list. A firewall that read it keeps blocking with its last copy until you take the list out of its rules.
- It needs threat intelligence turned on at the server (`STRATUM_THREAT_INTEL`, `STRATUM_THREAT_FEEDS`).

## For developers

| Part | Where |
|---|---|
| Rules, who is spared, the list, API | `flare.py`: `collect` works it out, `make` writes it, `run_due` is called by the worker in `threat_feeds.py` |
| Page | `flare.js` (Security › Flare), firewall steps in `firewall_feeds.js` |
| File for the firewalls | list `flare` in `firewall_feeds.py` and `feed_serve.py`. A site offers it because it has the plugin, not through `feed_sites` |
| Older Stratum Relays | `feed_serve.settings` refuses every list because of one unknown name. So a Stratum Relay says which lists it `knows`, and the hub names `flare` only to one that does |
| Matches | `threat_sources.FLARE` and `threat_feeds._flare`: hits only for sites with the plugin. `match_ips` leaves them out |
| Table (migration 178) | `flare_reports`, one row per organization, address and kind |
| API | `GET /flare?site=`, administrators only |
| Tests | `test_flare.py`, `tests/flare_app.py` (Chromium) |

A round over a million log rows of three days takes about 5 seconds on SQLite and 3 on PostgreSQL.
