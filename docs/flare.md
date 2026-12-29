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

3. **Let the firewall read the list.** On the page, **Set up the firewall** has the steps for a FortiGate, a Palo Alto, a UniFi gateway, a WatchGuard Firebox and others. The Stratum Relay offers the list on the site's own network. Nothing is blocked until rules on the firewall use the list: one for traffic from these addresses, one for traffic to them, and on a FortiGate one for the firewall's own VPN and sign-in pages.

The page shows both for each site: whether its firewall reports, and whether it reads the list. A site can do either without the other.

A site without the plugin adds nothing, gets nothing and is not told that others were attacked.

### A FortiGate that Stratum manages

For a FortiGate that was added with an API key, **Set up the firewall** can do step 3 for you. **Check the FortiGate** reads it and lists every change. Nothing is written until you confirm, once for each firewall:

- the threat feed `stratum-flare`, read every 5 minutes,
- the policies `stratum-flare-in` and `stratum-flare-out`, which deny these addresses in both directions, above all other policies, with logging,
- a local-in policy for the FortiGate's own VPN and sign-in pages, from FortiOS [7.2.4](https://community.fortinet.com/fortigate-3/technical-tip-use-an-external-connector-ip-address-threat-feed-in-local-in-policy-129651).

Every change is read back, and all are taken back if one fails. Your own rules stay as they are. **Remove Flare from it** deletes these four again.

- **The API key needs more rights.** A key from Stratum's own setup can read policies and not change them. When the FortiGate refuses, the page shows the lines to paste.
- **Device writes** must be on in Settings. An organization that wants a second administrator for changes uses the steps by hand.
- It stops, without writing, at a FortiGate with VDOMs, in policy-based mode, or run by a FortiManager.
- The rules are for IPv4 and any interface, so the policy list no longer offers the view **Interface Pair**.
- FortiOS lets the first packets of an IPsec VPN past a local-in policy [unless you change a setting](https://community.fortinet.com/fortigate-3/technical-tip-unable-to-block-ike-negotiation-with-threat-feed-list-207821) that Stratum leaves alone.

### A Palo Alto that Stratum manages

For a Palo Alto that was added with an API key (**Edit** on its page), **Set up the firewall** works the same way: it lists every change, writes nothing until you confirm, and can take all of it away again. It adds:

- the external dynamic list `stratum-flare`, read every 5 minutes,
- the security rule `stratum-flare-in`, which denies everything from these addresses. It is for all zones, so it also covers the firewall's own outside address with GlobalProtect,
- the security rule `stratum-flare-out`, which denies everything to them. Both stand above all other rules, log, and forward their logs with the Log Forwarding profile that most of your rules use.

A Palo Alto applies changes only with a **commit**, and a commit takes along whatever waits there from anybody. So Stratum:

- does not start while changes of somebody else wait, or while a commit runs. Commit or revert them on the firewall first,
- locks the configuration while it writes, so nobody else's change gets into its commit,
- follows the commit, which can take some minutes. When the firewall refuses it, nothing changed, and Stratum takes its changes back. The page then names the job under **Tasks** on the firewall. If you closed the page before that, the next check clears what is left.

What it needs, and where it stops:

- **The API key's administrator** needs a role with **Configuration**, **Operational Requests** and **Commit** under XML API, or must be a superuser. A key made for GlobalProtect users only has Operational Requests. When the firewall refuses, the page says what to change.
- **The management port** must reach the list, unless a service route says otherwise. The firewall reads the list itself.
- It stops, without writing, at a firewall that a **Panorama** runs, one with several virtual systems, and the passive one of a pair. Use the steps by hand there.
- **Device writes** must be on in Settings, as for a FortiGate.

### A UniFi gateway

UniFi Network 11 can read a list from an address, but only every 24 hours at best, so a new attacker would arrive a day late. For a controller that Stratum reads with an **API key**, **Set up the firewall** therefore writes the addresses itself, through UniFi's own API, and Stratum keeps them up to date. It lists every change and writes nothing until you confirm. It adds:

- the address list `Stratum Flare (kept by Stratum)`, IPv4, with at most 500 addresses, attackers first and the latest first,
- one **Block** policy from the zone **External** to every other zone, also to **Gateway**, which is UniFi's own VPN and sign-in pages,
- one **Block** policy from every zone inside to **External**.

These policies log, and stand above every other policy between the same two zones. Every step is read back, and all are taken back if one fails. Your own policies are never changed.

- **You confirm once for each UniFi site.** From then on Stratum renews the addresses in its own list there with a poll of the controller when that site's addresses change, once an hour at most, and with the next poll after a false positive. It stops when you press **Remove Flare from it** and when you no longer allow changes on that controller. It also stops, until you set it up again, when UniFi refuses a change and when you delete the list or its policies in UniFi. When UniFi only does not answer, Stratum tries again after an hour.
- **A controller with several UniFi sites.** Each site of Stratum gets only its own UniFi site, with its own addresses, and nothing at one changes another. A UniFi site belongs to the Stratum site of the same name, as its switches do, and otherwise to the site of the controller. If several belong to one site, you choose the UniFi site, and come back for the next one. An entry that reads one UniFi site belongs to the site you added it to.
- **It needs** a gateway with the zone-based firewall on UniFi Network 10.1 or later, an API key of an administrator who may change the network, **Allow changes** for that controller (its page, **Networks and Wi-Fi**), and **Device writes** in Settings. An organization that wants a second administrator for changes uses the steps by hand.
- It works for a console on the site's network, with or without a Stratum Relay, and for one behind Ubiquiti's cloud. A hosted controller that Stratum reads with a **user name** has no API for this: use the steps by hand.
- **A zone you add later is not covered** until you choose **Set up the firewall** again. It then adds what is missing.
- **Turn Flare off at a site** and the next poll of the controller deletes the policies and the list there. Turn it on again and Stratum makes them again.
- With no address to block, the list holds `192.0.2.1`, an address nobody has, because UniFi keeps no empty list.
- **Small gateways** get the same 500 addresses. Ubiquiti names no number for a list like this one. Others report 10,000 for a list by hand and [100,000 for one that UniFi reads itself, 500,000 for a gateway](https://threathive.net/docs/unifi.html), and none has a lower number for a small model.
- A site cannot be deleted from Stratum while its list is in a gateway.
- **Remove Flare from it before you delete the controller from Stratum.** Otherwise the last addresses stay blocked until you delete the policies and the list in UniFi.

**So that it reports scans too**, send UniFi's log to a Stratum Relay (**Activity Logging**, **SIEM Server**), and log what is blocked from **External** to **Gateway**. Stratum reads the format of Network 9.3 and later: blocked connections, and the threats that UniFi calls high risk.

### A WatchGuard Firebox

A Firebox reads the list by itself, every 20 minutes, and one entry under **Blocked Sites** denies these addresses in **both directions**. Fireware offers no API for these settings that Stratum could find, so you make them once by hand. **Set up the firewall**, **WatchGuard Firebox** shows the steps with the address to copy:

1. **Firewall › Aliases › Add**: name `stratum-flare`, member type **IP Address/Domain Feed**, the address, refresh every 20 minutes, no authentication.
2. **Firewall › Blocked Sites › Add**: type **Custom dynamic alias**, `stratum-flare`.
3. On the **Settings** tab there, turn on logging.

To undo it, delete the entry under Blocked Sites, then the alias.

- **It needs Fireware [2026.4](https://www.watchguard.com/help/docs/help-center/en-US/Content/en-US/Fireware/policies/custom_dynamic_aliases.html)** on the models T115-W, T125, T145, T175, T185, M295, M395, M495, M595, M695, M4850, M5850 and M6850. WatchGuard [announced](https://www.watchguard.com/wgrd-blog/update-your-firebox-fireware-20264-12124-and-12522) it with 2026.5 for NV5, T25, T45, T85-PoE, M290 to M690, M4800, M5800, FireboxV and Firebox Cloud. **A Firebox that stays on Fireware 12 cannot do this**, but still reports scans.
- WatchGuard does not say whether a Firebox accepts the certificate that a Stratum Relay made for itself. If the alias stays empty, that is the first thing to check.

**So that it reports scans too**, send its log to a Stratum Relay (**System › Logging › Syslog Server**) and keep logging on for unhandled packets. Stratum counts what the Firebox denied. The Firebox's own alarm for a port scan is shown under **Firewall logs** and lists nobody alone: it does not say whether the scan was TCP, and on UDP anybody can write somebody else's address.

### A Meraki MX

A Meraki MX cannot read a list. For an MX that Stratum reads through the Meraki dashboard, **Set up the firewall** writes the addresses into the MX's **layer 3 outbound rules** instead, and Stratum keeps them up to date.

- **Outbound only.** Devices inside cannot reach these addresses. **Inbound is not blocked:** an MX lets nobody in except through port forwards, 1:1 NAT and client VPN, and Cisco documents no rule that stops single addresses there. To limit who gets in, set **Allowed remote IPs** on each port forward. The [layer 7 rules do not stop client VPN](https://documentation.meraki.com/SASE_and_SD-WAN/MX/Design_and_Configure/Configuration_Guides/Firewall_and_Traffic_Shaping/MX_Firewall_Settings) either.
- **At most 500 addresses**, IPv4 only, attackers first and the latest first, in rules named `Stratum Flare 1` to `5` above all others.
- **You confirm once for each MX.** From then on Stratum renews these rules by itself when the list changes, every 30 minutes at most, and at once after a false positive. It stops when you press **Remove Flare from it**, or when you delete the rules in the Meraki dashboard.
- **Your own rules stay.** Meraki's API takes all outbound rules of a network at once, so Stratum reads them, writes them back unchanged below its own, reads again, and puts the old ones back if Meraki saved something else. If somebody saves rules in the dashboard in the same second, one of the two changes can be lost.
- **It needs an API key that may write.** Most keys in Stratum may only read. The page then asks for one: give an administrator **Full** access to that network only, and create a key as them. Stratum keeps it encrypted, uses it for these rules only and deletes it when you remove Flare.
- It stops at a network whose rules come from a configuration template.
- Without the plugin at that site the rules go away with the next renewal.
- **Remove Flare from it before you delete the MX from Stratum.** Otherwise the last addresses stay in its rules until you delete those in the Meraki dashboard.
- For [hits](#hits) the MX must send **Flows** to a Stratum Relay by syslog.

### A site without a Stratum Relay

The firewall can read the list straight from Stratum over the internet. **Set up the firewall** then makes a secret address for that site, `https://<your Stratum>/stratum/flare/<secret>/flare.txt`, and shows it once inside the same steps. Make a new one when it got out: the old one ends at once.

- **It opens one page on Stratum Core** that needs no sign-in, and only for whoever has the secret (256 random bits). There is nothing to read until an administrator makes an address.
- **What it gives away:** the addresses on the list. No client, site, reason or number of firewalls. Somebody who has it could scan a firewall from an address of their own and see whether that address turns up, which tells them that this firewall reports to Flare.
- **The secret is in the firewall's settings and backups**, and in the logs of a proxy in front of Stratum, such as Cloudflare. Stratum keeps only a checksum and writes neither the secret nor the full address to its log.
- The page shows when and from which address it was last read. A read from elsewhere means that the secret got out.
- Without the plugin at that site the address answers with an empty list, so the firewall lets everybody through again.
- Stratum needs a public https address. Behind Cloudflare Access the path `/stratum/` needs a **Bypass** policy, as for [Stratum Relays](cloudflare-tunnel.md). Bot protection that asks for a browser check stops a firewall too.

## What puts an address on the list

| What a firewall reported | How much | Stays |
|---|---|---|
| **Port scan** | Blocked connections to 5 or more different services at one site on one day (UTC). TCP only, ports up to 1023 and 18 well-known higher ones. All web and mail ports together count as one service, because a mail program that looks for its server tries most of them | 2 days after the last one |
| **Same port tried at several firewalls** | The same service blocked at 3 or more sites on one day, also of different clients. Not web, DNS and mail ports, which search engines, monitoring and mail servers try everywhere | 2 days |
| **Scan found by a firewall** | One event of the firewall's own scan detection. Not for UDP, ICMP and floods, whose sender can be made up | 2 days |
| **Password guessing** | 10 or more failed VPN or administrator sign-ins on one day, for at least 4 accounts. One account over and over is usually a phone with an old password | 7 days |
| **Attack on a firewall** | 3 or more intrusion prevention events that the firewall calls high or critical. Not on mail ports | 7 days |

Stratum makes the list again every 5 minutes. Palo Alto and FortiGate read it every 5 minutes with the steps on the page, so a new address usually reaches the other firewalls within about 15 minutes. How soon a firewall's log arrives comes on top.

## What never gets on it

One wrong address would be blocked at every client. These are always left out:

- The internet addresses and networks of your sites.
- An address with a working VPN session, or a sign-in to Stratum, from before it was first noticed. One that came only afterwards may be a guess that worked, so it does not count.
- Services in use: an address that 5 or more devices inside reached in the last 4 days, so also over a weekend. For scans one device is enough, because the sender of a scan can be made up.
- Cloudflare and Amazon CloudFront, which pass on other people's visits, and public DNS resolvers.
- Microsoft 365 and Google's own services, such as Gmail and Search. Nobody attacks from there, but anybody can write such an address on a made-up scan. Servers that customers rent at Microsoft or Google can still be listed.
- What somebody took off as a [false positive](#take-one-off-the-list).
- Whatever a firewall blocked while Stratum's own [exposure scan](site-scanning.md) looked at that site.
- The allowlist of [Threat intelligence](threat-intel.md).

One organization can add at most 500 attackers and 2,500 scanners. The file for the firewalls holds the first 10,000 addresses, attackers before scanners and the latest first.

## Take one off the list

**False positive**, beside each address or after a click on it. Write down why, for later.

- **A platform administrator** takes it off for everybody. It leaves the list at once and the firewalls after their next update, usually within 10 minutes. It does not come back by itself, whoever reports it, until somebody presses **May be listed again** under **Taken off as false positives**.
- **An administrator of an organization** takes back what their own firewalls report. If another client's firewall reports the address too, it stays on the list, and the page says so. Administrators of a single site cannot take addresses off.

This is for Flare only. An address on the allowlist of [Threat intelligence](threat-intel.md) is also left out of the public lists.

Click an address, or enter one under **Look up an address**, to judge it: why and since when it is listed, its hits, which of your devices it met on which ports, and whether one of your people signed in to a VPN from there.

## Hits

**Hits on the list** counts the connections from or to each listed address, for today, 7 or 30 days: blocked inbound, blocked outbound, let through, at which sites, and the last one. Above it stands how many of the addresses on the list now had a hit at all.

- It counts from the moment an address is on the list. What put it there is not a hit.
- It comes from the firewalls' logs, so a firewall that does not log what it denies shows none.
- **Blocked** means that the firewall blocked it, by the rules for Flare or by another rule.
- **Got through** should stay near zero. More means that this site's firewall does not use the list in its rules.
- "3 devices inside tried to reach it" is a hint: either it is a service you use, so a false positive, or something inside is infected.
- Kept for 30 days, also after an address left the list. You see your own organization; platform administrators see all.

## What clients see of each other

An address and the reason, never whose firewall reported it. Each client also sees what its own firewalls added. Only platform administrators, who can open every organization anyway, see the organization and site.

The file can be read from the site's own networks without a password, as the [other lists](firewall-feeds.md#security). It holds only addresses.

## Warnings

At sites with Flare, an allowed connection from or any connection to an attacker is a finding under **Suspicious clients** and in **Incidents**. A scanner is context only: it tries every published server, so a connection alone means little. Flare never puts a client in quarantine by itself.

## Which firewalls can read the list

| Firewall | Can it? | What it is called there |
|---|---|---|
| FortiGate | Yes, steps on the page | [IP address threat feed](https://docs.fortinet.com/document/fortigate/7.4.0/administration-guide/891236), from FortiOS 7.2.4 also as source of a local-in policy, which protects the FortiGate's own sign-in pages and SSL VPN |
| Palo Alto Networks | Yes, steps on the page | [External dynamic list](https://docs.paloaltonetworks.com/ngfw/help/10-1/objects/objects-external-dynamic-lists) |
| Check Point | Yes, R81.20 or later | [Network feed](https://sc1.checkpoint.com/documents/R81.20/WebAdminGuides/EN/CP_R81.20_SecurityManagement_AdminGuide/Content/Topics-SECMG/Network_Feed.htm). It checks the certificate: import the Stratum Relay's, or accept it |
| Cisco Secure Firewall with a Management Center | Yes, if the Management Center reaches the Stratum Relay | [Custom Security Intelligence feed](https://docs.manage.security.cisco.com/cdfmc/c_custom_security_intelligence_feeds.html). The Management Center downloads it, not the firewall |
| Sophos Firewall | Yes, version 21 or later with the Xstream Protection license | [Third-party threat feed](https://www.avanet.com/en/kb/sophos-firewall-threat-feeds/). It checks the certificate. IPv4 only |
| SonicWall | Yes, SonicOS 7 | [Dynamic external address group](https://www.sonicwall.com/support/technical-documentation/docs/sonicos-7-1-objects/Content/Match_Objects/Dynamic_Group/about-deag-file.htm) |
| WatchGuard | Newer models, Fireware 2026.4 or later, steps on the page | [Custom dynamic alias](https://www.watchguard.com/help/docs/help-center/en-US/Content/en-US/Fireware/policies/custom_dynamic_aliases.html) in [Blocked Sites](https://www.watchguard.com/help/docs/help-center/en-US/Content/en-US/Fireware/intrusionprevention/blocked_sites_permanent_c.html). See [A WatchGuard Firebox](#a-watchguard-firebox) |
| UniFi | Yes by a [guide](https://lazyadmin.nl/home-network/unifi-network-11-heres-what-actually-changed/), UniFi Network 11 or later, and Stratum can write it instead from Network 10.1 | Network list with a dynamic source, also of [addresses](https://threathive.net/docs/unifi.html). It reads the list every 24 hours at best, so new scanners arrive late. See [A UniFi gateway](#a-unifi-gateway) |
| OPNsense | Yes | Alias of the type URL Table (IPs) |
| pfSense | Yes, but once a day | [URL Table alias](https://docs.netgate.com/pfsense/en/latest/firewall/aliases-types.html), which is checked once a day |
| Cisco Meraki MX | **No**, but Stratum can write outbound rules | [It uses Cisco's own feeds only](https://community.cisco.com/t5/routing-and-sd-wan/mx-ingestion-of-external-threat-feed/td-p/5538414). See [A Meraki MX](#a-meraki-mx) |
| Cisco ASA | **No** | [Only Cisco's newer firewalls have this](https://community.cisco.com/t5/network-security/using-custom-feed-for-block-ip-on-asa-9-14/m-p/5294405) |

This comes from the makers' documentation and, for Meraki, ASA, Sophos and OPNsense, from forums and guides of others, read on 2026-12-29. None was tried with a real firewall. An ASA still reports what it sees, and Stratum still warns at its site.

Whether a Meraki MX can block traffic *from* single addresses is unclear: people [say](https://community.cisco.com/t5/routing-and-sd-wan/meraki-mx-how-to-block-malicious-ips-inbound-on-an-active-port/m-p/5540789) both [yes and no](https://community.cisco.com/t5/routing-and-sd-wan/l7-rules-for-inbound-traffic/td-p/5540613). It needs a try on a real one.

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
| Straight from the server | `flare_link.py`: `serve` for a firewall, `save` for an administrator. Migration 179, `flare_links`, one row per site with the checksum of its secret |
| Setting up a firewall | `flare_setup.py`: `ask` serves the page for every make, checks who may, and writes down what was done |
| On a FortiGate | `flare_fortigate.py`: `Flare` plans, writes and takes back. It rides on `fortigate_setup.run` with `op` `flare-read` and `flare-apply`, on this server or on the Stratum Relay |
| On a Palo Alto | `flare_paloalto.py`: `Gate` plans, locks, writes, commits and takes back, over the XML API. `op` `paloalto-read`, `paloalto-apply` and `paloalto-watch` of the same job; `watch` follows the commit, whose number is `job` in the answer |
| On a Meraki MX | `flare_meraki.py`: `Writer.put` for the rules, `ask` for the page, `run_due` renews them, called by the worker in `threat_feeds.py`. Migration 181, `flare_meraki` |
| On a UniFi gateway | `flare_unifi.py`: `run` for the page, with `op` `unifi-read` and `unifi-apply` of the same job, or straight from this server for a console behind the cloud. `claim`, `renew` and `record` renew the list on a poll of the console (`poll.py`, `site_jobs.py`, `connector_hub.py`). Migration 183, `flare_unifi`: a row for each UniFi site |
| Logs of UniFi and WatchGuard | `firewall_logs.py`: `_unifi` (CEF), `_watchguard_path`, `_watchguard_scan` |
| Hits and false positives | `flare_hits.py`: `count` in each round of `flare.make`, `save` takes an address off or lets it on, `detail` for one address. Migration 180: `flare_hits` (organization, site, address, direction, day), `flare_false`, `flare_reports.listed` |
| Table (migration 178) | `flare_reports`, one row per organization, address and kind |
| API | `GET /flare?site=&days=`, `GET /flare/address?address=`, `POST /flare/false`, `POST /flare/link` and `POST /flare/firewall`, administrators only. `GET /stratum/flare/{secret}/flare.txt` for a firewall |
| Tests | `test_flare.py`, `test_flare_hits.py`, `test_flare_link.py`, `test_flare_fortigate.py`, `test_flare_paloalto.py`, `test_flare_meraki.py` and `test_flare_unifi.py` (simulated firewalls), `test_flare_logs.py`, `tests/flare_app.py` and `tests/flare_unifi_app.py` (Chromium) |

A round over a million log rows of three days takes about 7 seconds on SQLite and 5 on PostgreSQL, 1.5 of them for the hits.
