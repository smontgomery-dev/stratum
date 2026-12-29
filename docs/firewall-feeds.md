# Lists for your firewalls

The Stratum Relay at a site offers the [threat lists](threat-intel.md) as plain text files on the site's own network. The firewall reads them from there and blocks what is on them. FortiGate calls this an **external threat feed**, Palo Alto an **external dynamic list**. The firewall needs no access to Stratum or to the publishers of the lists.

It is off until an administrator turns it on for a site.

## Turn it on

1. Open **Security › Threat intelligence** and find **Lists for your firewalls**.
2. Choose **Turn on** next to the site, the firewall it has, and the lists. **Bad addresses** and **Bad domains** are ticked.
3. Choose **Set up the firewall**. It shows what to enter: commands to paste on a FortiGate, the fields on a Palo Alto, or the addresses for another firewall.
4. Use the lists in a rule. Until then nothing is blocked.

The panel then shows which firewall reads which list, and when it did last.

| List | Address | What is on it |
|---|---|---|
| Bad addresses | `https://<sensor>:6516/feeds/ips.txt` | Botnet servers, malware hosts, criminal networks |
| Bad domains | `https://<sensor>:6516/feeds/domains.txt` | Names used for malware and phishing |
| Bad web addresses | `https://<sensor>:6516/feeds/urls.txt` | Single pages. The firewall has to decrypt HTTPS to see them |
| Malware files | `https://<sensor>:6516/feeds/hashes.txt` | SHA-256, SHA-1 and MD5. Not for Palo Alto, which reads none |
| Scanners and password guessers | `https://<sensor>:6516/feeds/scanners.txt` | Addresses that scan or guess passwords, and Tor exits. Only for traffic from the internet |

`<sensor>` is the address of the Stratum Relay on the site's network. Give it a fixed address or a DHCP reservation.

## What goes in

[Stratum Flare](flare.md) is a list of its own, for sites with that plugin. The rest of this section is about the other lists.

- Only lists of high or medium weight, because a weak list is wrong too often to block by itself. Scanners are a list of their own.
- Only lists that are turned on under Threat intelligence. The terms of a list also apply to the firewall that uses it: a list that is not for commercial use stays out unless a platform administrator turned it on.
- Never: the allowlist, big providers, the best known sites (Majestic), the internet addresses of your own sites, and the public name of Stratum Core. A listed network that holds an allowed address is split around it.

If something harmless is blocked, a platform administrator adds it to the allowlist. The lists are made again within minutes, and the firewall lets it through after its next update.

## How much a firewall takes

The strongest entries come first: lists of high weight, then entries on the most lists. The panel says when a list was cut.

| Choice | Entries per list |
|---|---|
| FortiGate | 131,000. Every model and version takes this |
| FortiGate with FortiOS 7.4.4 or later | 300,000 addresses, 1,000,000 domains, 150,000 web addresses or files |
| Palo Alto Networks | 25,000 addresses, 15,000 scanners and 10,000 of Stratum Flare (smaller models take 50,000 addresses in all lists together), 50,000 domains, 50,000 web addresses |
| Another firewall | 50,000 |

## How they stay current

The server reads each list again on its own schedule and makes the files after that. A connected Stratum Relay hears of a new file with its next site settings, downloads it over its existing link, checks the checksum and replaces the old file in one step. The firewall fetches it at its next update, hourly in the steps that Stratum shows.

An outage never empties a firewall:

| What happens | What the firewall gets |
|---|---|
| Stratum Core or the internet is away | The last complete lists, also after a restart of the Stratum Relay |
| The Stratum Relay is away | No answer. FortiGate and Palo Alto keep their last copy |
| A list is not ready yet | Error 503, never an empty list |
| A list cannot be read from its publisher | Its entries from before |

**Turn off** removes the files from the Stratum Relay. A firewall keeps blocking with its last copy until you take the lists out of its rules.

## Security

- HTTPS only, on TCP 6516, which every Stratum Relay already opens for [DHCP and DNS agents](dhcp-dns-agent.md). No new port and no new install.
- The certificate is the Stratum Relay's own. FortiGate and Palo Alto accept it as long as `server-identity-check` is `none` and **Certificate Profile** is None, which are the defaults.
- Only addresses in the site's networks may read. Others get error 403 and appear in the panel as **Refused**. The lists are public information and hold nothing about your network, so there is no password.
- Only these files can be read, nothing else on that computer.

## When it does not work

| The panel or the firewall says | Do this |
|---|---|
| Refused | Add the firewall's address to the site's networks under **Sites** |
| No firewall has read a list yet | Allow TCP 6516 from the firewall to the Stratum Relay. A Palo Alto asks from its management port unless a service route says otherwise |
| It has not said yet that it serves the lists | The Stratum Relay is older than this feature. It updates itself first |
| It could not open TCP 6516 | Another program on that computer holds the port |
| Its own TLS settings demand a client certificate | The Stratum Relay was set to that. Use another Stratum Relay at the site, or remove the setting |

## For developers

| Part | Where |
|---|---|
| What goes in, limits, worker, API | `firewall_feeds.py` (`make`, `SIZES`, `run_due`, called by the worker in `threat_feeds.py`) |
| Web server at the site | `feed_serve.py`, called by `dhcp_role.Listener` when a connection starts with `GET` or `HEAD` |
| Download | `connector.lists_fetch`, hub channel `feeds:<sha256>` in `connector_hub.py` |
| Page | `firewall_feeds.js` inside `threat_feeds.js` |
| Tables (migration 163) | `feed_sites` settings, `feed_files` the packed files (made again when lost, so not copied to the fallback database), `feed_status` what each Stratum Relay said |
| API | `GET /firewall-feeds?site=`, `POST /firewall-feeds/settings`, administrators only |
| Tests | `test_firewall_feeds.py`, `tests/firewall_feeds_app.py` (Chromium) |

Not tried yet: a real FortiGate and a real Palo Alto.
