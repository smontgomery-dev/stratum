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

## From the red mark to the finding

The number on **Security** in the closed menu is the sum of the numbers on the entries inside it. Red means that something serious is among them, yellow that nothing is. **Overview** shows the same sum.

Each page with a number starts with a list of its alerts. **Show** leads to the finding, opens the tab it is in and outlines it for a moment. On **CVEs** the tab **Vulnerabilities** has the number too.

## Dismiss an alert

An administrator can choose **Dismiss** beside an alert, **Dismiss all** on a page, or **Dismiss all alerts** on the overview. The mark goes away for everybody who sees that site. The finding stays on its page, nothing is fixed, and detection, email and incidents go on as before. The audit log says who dismissed what.

A dismissed alert returns:

- when the finding gets more serious, or a new one appears,
- after 30 days for CVEs, firewall rules and the exposure scan, which stay as they are until somebody works on them,
- after 7 days for everything else,
- on **Decoys** and **Intrusion detection**, as soon as it happens again. Dismissing there is the same as **Mark as handled**.

If the same thing happens again on the same port or client within those 7 days, no new mark appears. **Bring back**, under the list of a page, undoes it at any time. To silence something for good, use what the page offers, such as **Mark as expected**, **Trust** or **Keep as it is**.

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
| Threat intelligence | matches in 24 hours, or a lookalike domain nobody filed | turned off, or no list downloaded |
| DNS lookups | a client looked up a known bad name | no DNS server reports |

The last two lines appear when the server has those pages.

## How it works

`security_overview.js` asks the addresses the pages themselves use, with the same permissions, and no device is read. Only dismissed alerts are stored (`security_alerts.py`, table `security_dismissed`). A page that fails or answers in an unknown way gets the line **Could not be read**, and the others still show. Viewers see the lines of the pages they may open.

The same answers fill the marks in the menu and the list above each page. They are read after sign-in, when the site changes and every five minutes, and every minute for the page on the screen. `securityOverview.alerts()` gives other pages the open alerts of the selected site: `{page, name, item, sites, severity, title, where}`.
