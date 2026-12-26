# Security overview

**Security → Overview** puts every Security page of the selected site in one list. It answers two questions: what needs a look, and can each page see anything at all. An empty page says nothing by itself. A site with no firewall logs has no clients on threat lists, and that is not the same as a clean network.

![Security overview](security-overview.png)

## The three groups

| Group | Meaning |
|---|---|
| **Needs a look** | The page found something, or it is turned on and does not work. |
| **Working, nothing found** | The page receives what it needs and found nothing. **Partly** means that a part of it cannot see yet, for example ARP tables without switch logs. |
| **Cannot see anything yet** | Nothing arrives, or it is not set up. The line says what is missing. |

Pages that only hold tools, such as Quarantine with nobody recommended, are under **Nothing to report**.

## What each line reads

| Line | Needs a look when | Cannot see when |
|---|---|---|
| Suspicious clients | high or medium findings | no access port is read |
| DHCP and ARP | an unknown DHCP server answers now, or an ARP spoofing finding | no ARP tables, switch logs, DHCP requests or traffic records |
| Quarantine | a client is recommended for quarantine | — |
| CVEs | a known exploited vulnerability, or one to patch now | no download has finished, or no device is checked |
| Port security | a port is locked | — |
| Firewall rules | rules to look at first | no FortiGate |
| Firewall logs | some firewalls went silent (15 minutes) | no firewall, or none sends |
| Decrypted traffic | turned on and not arriving | — (off is normal) |
| Intrusion detection | serious or medium findings in 24 hours, or turned on and not working | off, or nothing arrives |
| Threat intelligence | matches in 24 hours | turned off, or no list downloaded |
| DNS lookups | a client looked up a known bad name | no DNS server reports |

The last two lines appear when the server has those pages.

## How it works

`security_overview.js` asks the addresses the pages themselves use, with the same permissions. Nothing is stored and no device is read. A page that fails or answers in an unknown way gets the line **Could not be read**, and the others still show. Viewers see the lines of the pages they may open.

The same answers fill the counts beside the Security pages in the sidebar. They are read after sign-in, when the site changes and every five minutes, so a count no longer waits until its page is opened.
