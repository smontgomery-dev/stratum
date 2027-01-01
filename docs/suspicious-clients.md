# Suspicious clients

**Security → Suspicious clients** lists access ports and wired clients that behave oddly: a port that keeps getting unplugged, a desk port with a small switch behind it, one MAC address on two desks, a gateway address answered by two MACs, port security or DHCP snooping violations. It is advice only. Nothing here changes a switch.

![Suspicious clients](suspicious-clients.png)

## Where the data comes from

No new device reads. Every signal uses data Stratum already keeps (`suspicious.py`):

| Data | Kept | Used for |
|---|---|---|
| Port up/down changes from polls and syslog (`issue_changes`) | 7 days | Replugs, after-hours plug-ins |
| Ports with `mac_count`, `security_locked`, LLDP/CDP neighbors (`devices.latest`) | latest poll | Many MACs, lockouts, which ports are access ports |
| MAC table with ARP address and name (`wired_reports`, encrypted) | latest poll | One MAC on two ports, one IP with two MACs, many IPs behind a MAC, randomized MACs, who is on a port now |
| Issues (`mac_flap`, `err_disabled` with its reason) | 7 days | MAC flapping, security error-disables |
| Syslog kinds `client_security` and `duplicate_address` | syslog retention | Port security, DHCP snooping, ARP inspection, IP source guard, storm control, 802.1X/MAB failures, duplicate IPs |
| Firewall traffic and DNS lookups (`firewall_flows`, `firewall_dns`, see [firewall.md](firewall.md)) and open threat feeds | 7 days | Clients and managed devices that reach listed addresses and domains, see [threat-intel.md](threat-intel.md) |

**Only access ports count.** Trunks, port channels, uplinks and ports whose neighbor is a switch, router or access point are skipped, the same test the Monitoring page uses for link-down alarms. A port with an IP phone on it stays an access port, and the phone's own MAC is allowed for.

Unknown DHCP servers and devices that answer for a gateway have their own page, see [dhcp-arp.md](dhcp-arp.md).

## Signals

| Signal | Severity | Rule |
|---|---|---|
| Port unplugged and replugged repeatedly | low 4, medium 8, high 20 unplugs in 24 h | `STRATUM_SUSPECT_REPLUG_LOW/MEDIUM/HIGH` |
| Many MAC addresses on one access port | low 4, medium 8, high 32 MACs (a phone adds one) | `STRATUM_SUSPECT_MACS_LOW/MEDIUM/HIGH` |
| Same MAC address on two access ports | high | Cloned or spoofed MAC, or a loop between wall ports. Both ports are at one site: a laptop carried to another site does not count |
| One IP address claimed by several MACs | high | ARP spoofing or a conflict. HSRP, VRRP and GLBP virtual MACs are ignored. Compared within one site, because sites often use the same private range |
| Many IP addresses behind one MAC | medium, 8 or more (`STRATUM_SUSPECT_IPS_PER_MAC`) | A router or NAT box at a desk |
| MAC address moving between ports | high | From the switch's MAC flap message |
| Port security locked the port | high | Reported now by the switch |
| Port shut by a security feature | high for port security and BPDU guard, medium for DHCP, ARP and storm control | From the err-disable reason |
| Security violations logged on the port | medium, high with 5 or more in 24 h | Syslog kind `client_security` |
| Duplicate IP address logged | medium | Syslog kind `duplicate_address` |
| Randomized or locally administered MAC on a wired port | low | VMs and containers do this too |
| Client reached an address on a threat list | only when the match is enough for a finding: a checked list, or two wide collections of different publishers ([threat-intel.md](threat-intel.md), "What raises a finding"). Then the list's severity when allowed (high for botnet C2, hijacked networks and malware sites); medium for repeated blocked attempts to C2 or malware infrastructure; low when every attempt was blocked | Firewall traffic matched against threat feeds |
| Client looked up a domain on a threat list | as above, for DNS lookups | Firewall DNS logs |
| Address on a threat list connected in | only for a checked list such as Spamhaus DROP; lists of attackers and scanners are noted, and blocked inbound attempts are ignored (Internet noise) | Allowed inbound connections |
| Managed device talked to an address on a threat list | one step higher when allowed | The internal address belongs to a switch, firewall or controller Stratum manages. **Open device** opens it |
| Unusual upload, unusually many others or internet addresses contacted, a service never used before | low to high | The device did what it never did in the weeks before. See [unusual-behavior.md](unusual-behavior.md) |
| Plugged in after hours | low | Link up between 22:00 and 06:00 site time. Needs a site time zone (Site settings) |

Two or more signals on the same port raise a low finding to medium. Polling only sees a replug that outlasts a poll (2 minutes by default). Send syslog to Stratum ([syslog.md](syslog.md)) to catch every one and to get the security violation messages.

## Marking a finding as expected

Administrators can **Mark as expected** with a short note (a hot desk dock, a lab hub, a VM host). The finding stays listed under **Show marked expected** but leaves the counts, until someone chooses **Watch again**. Both are in the audit log. Viewers see findings with MAC addresses shortened and no IP addresses; monitor-only accounts do not see the page.

## AI review

![AI review of suspicious clients](suspicious-clients-ai.png)

Where the organization connected its own AI server (Operations › Recommendations › AI review, see [recommendations.md](recommendations.md)) and turned AI review on for the site, **Ask AI about these clients** sends the site's findings, the thresholds and the MAC addresses, IP addresses and names on each flagged port to that server. It answers with what looks hostile, what is likely benign, what to check and which switch features would help. **What is sent** downloads the exact request body. Reports are stored encrypted with the site's other AI reports (`ai_reports.kind = 'clients'`), 50 per site. The general site review also gets a short list of the top 25 suspicious-client findings.

## API

| Call | Who | Returns |
|---|---|---|
| `GET /suspicious?site=` | anyone with client access | findings, counts, thresholds, access ports watched |
| `POST /suspicious/expected` `{finding, note}` | administrators | marks a current finding as expected |
| `POST /suspicious/expected/reset` `{finding}` | administrators | watches it again |
| `GET /suspicious/ai?site=` | administrators | AI connection state, sites turned on, client reviews |
| `POST /suspicious/ai` `{site}` | administrators | starts a review (202) |
| `GET /suspicious/ai/preview?site=` | administrators | the exact prompt and data |
| `GET /suspicious/feeds` | anyone with client access | threat feed status, entries and settings state |
| `POST /suspicious/feeds/refresh` | administrators | queues a feed refresh (202) |
| `POST /suspicious/feeds/settings` `{disabled, abuse_key, vt_key, vt}` | platform administrators | turns feeds off, saves or removes keys, turns VirusTotal lookups on |

Reports are read with `GET /recommendations/ai/reviews/{id}`.

## Not yet covered

- Wireless clients (rogue APs, deauthentication, roaming storms): controllers do not report these to Stratum yet.
- 802.1X identities: with them a finding could name the user, not only the MAC.
