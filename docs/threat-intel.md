# Threat intelligence

Stratum uses public threat intelligence in two places. Both are read-only, both run in the worker, and `STRATUM_THREAT_INTEL=0` turns every outbound call off.

| Where | What is checked | Sources | Details |
|---|---|---|---|
| Security › CVEs | The firmware each switch and firewall runs | NVD, CISA KEV, FIRST EPSS, Cisco CSAF advisories, Palo Alto advisories (all keyless); Cisco openVuln optional | [cves.md](cves.md) |
| Security › Threat intelligence | Addresses, domains, web addresses, file hashes and TLS fingerprints from 36 public lists, compared with what Stratum sees | below | this page |

## What the page shows

**Security › Threat intelligence** (`threat_feeds.js`, page id `threatintel`) has five parts.

- **Numbers**: lists in use, entries by kind, strong matches of the last 7 days.
- **Look something up**: type an address, a domain, a web address or a file hash and see which lists hold it. Nothing leaves the server.
- **Seen on your network**: every client, VPN sign-in and site address that touched a list in the last 7 days, strongest first. Strong matches are also findings under [Suspicious clients](suspicious-clients.md), where they can be marked as expected or quarantined.
- **Sources**: every list with what it finds, how many entries it holds, its state, its last download and its terms. Platform administrators switch lists on and off, save keys and keep an allowlist.
- **Every known source**: a directory of 163 sources and 111 MISP default feeds that were reviewed on 2026-12-26 (`threat_directory.json`). Each one is either read, or shows why not: it costs money, needs an account, its terms do not allow it, it would send your data to another company, or Stratum has nothing to compare it with.

Lists are shared by every organization. Matches are scoped to the organization and sites of the person looking.

## Stratum Flare

A site with the plugin [Stratum Flare](flare.md) is also told about addresses that scanned or attacked the firewalls of other sites. That list is not among the sources below: Stratum makes it from its own firewall logs, and only sites with the plugin see matches with it.

## Lists

`threat_sources.py` holds the catalog. *Weight* is the severity of an allowed connection to a listed entry. Lists of low weight only add context: they never raise a finding alone (`threat_feeds.alerting`).

### Free for anyone (on unless switched off)

| List | Finds | Weight | Terms as read on 2026-12-26 |
|---|---|---|---|
| Spamhaus DROP and DROPv6 | Hijacked or criminal networks | high | Free with credit to The Spamhaus Project |
| abuse.ch Feodo Tracker | Botnet command and control | high | CC0 |
| abuse.ch SSL Blacklist: botnet servers, certificates, JA3 fingerprints | Botnet servers, malware TLS certificates (SHA-1), TLS fingerprints | high, high, low | CC0 |
| Emerging Threats compromised hosts and block list | Compromised hosts, hijacked networks | medium | ET Open (BSD) |
| CERT Polska dangerous websites | Phishing domains | high | Any use, also commercial |
| Phishing.Database: active domains, pages, addresses | Phishing | medium, medium, low | MIT |
| HaGeZi Threat Intelligence Feeds: domains, addresses | Malware, phishing and scam | medium | GPL-3.0 |
| DigitalSide Threat-Intel | Reported malware infrastructure | medium | MIT |
| Botvrij.eu | Reported malware infrastructure and files | medium | Free, also commercial; no resale |
| Threatview.io high confidence | Reported malware infrastructure | medium | Free community feed, no licence text |
| Infoblox Threat Intel (MISP feed) | Malware, phishing and scam domains of named actors | medium | CC BY 4.0 |
| CIRCL OSINT feed (MISP feed) | Indicators from public reports, last 90 days | medium | No licence text; events marked TLP:CLEAR |
| IPsum, blocklist.de, CINS Army | Scanners and brute force sources | low | Unlicense; free without licence text; free to use |
| Tor exit nodes, Maltrail known Internet scanners | Tor exits, research scanners | low | Public list; MIT |
| Majestic Million top 10,000 sites (MISP warning list) | Not a threat list: see "Fewer false alarms" | none | CC BY 3.0 and CC0 |

### Free with an account key

| List | Finds | Weight | Key and terms |
|---|---|---|---|
| abuse.ch URLhaus, ThreatFox, MalwareBazaar | Malware download sites, malware infrastructure, malware files (SHA-256, SHA-1, MD5) | high | One free Auth-Key from auth.abuse.ch. CC0 within fair use; abuse.ch says a business may need a paid plan from Spamhaus |
| AbuseIPDB blacklist | The 10,000 addresses most reported for abuse | low | Free plan: 5 downloads a day, Stratum makes one |
| AlienVault OTX subscribed pulses | Indicators of the reports the account follows, last 30 days | low | Free account; anyone can publish a report |

### Not for commercial use (off until a platform administrator turns one on)

Turning one on asks for confirmation and is written to the audit log with the licence text.

| List | Finds | Terms |
|---|---|---|
| C2IntelFeeds | Botnet command and control | CC BY-NC-SA 4.0 |
| OpenPhish community feed | Phishing | Personal use; a business needs OpenPhish's written consent |
| Phishing Army | Phishing | CC BY-NC 4.0 |
| SANS ISC DShield block list | Scanners | CC BY-NC-SA 4.0 on the site, while the feed page allows commercial use without resale: ask SANS when in doubt |
| Binary Defense ban list | Scanners | Not for use in paid services |
| GreenSnow | Scanners | All rights reserved |

### Sources that are not read, and why

The directory on the page has the reason for each. In short:

- **Paid (23)**: Recorded Future, CrowdStrike, Google Threat Intelligence, Flashpoint, Intel 471, Proofpoint ET Intelligence, Team Cymru, Dragos, Nozomi, Claroty, Anomali, ThreatConnect, DomainTools, DNSDB, SecurityTrails, Censys, ANY.RUN, Cisco Umbrella Investigate, Google Web Risk, Have I Been Pwned, Spamhaus DQS, SURBL, Abusix. Bambenek feeds now need a licence too.
- **Needs an account that could not be opened here (2)**: PhishTank (registration is often closed), CrowdSec community lists (need its agent).
- **Members only (2)**: Shadowserver, MS-ISAC.
- **Terms do not allow it yet**: Google Safe Browsing (non-commercial only), the Talos block list (licence must be accepted on snort.org), Dataplane and ELLIO (no terms found), two feeds without HTTPS.
- **Lookup services (9)**: GreyNoise, CrowdSec CTI, urlscan.io, Pulsedive, ThreatMiner, Hybrid Analysis, Triage, Malware Hash Registry, Shodan InternetDB. Each check would send an address or name of yours to another company. Stratum only compares locally. VirusTotal is the one built-in exception, off by default.
- **Belongs elsewhere**: detection rules (Emerging Threats Open is read by [Intrusion detection](intrusion-detection.md); Sigma, YARA, Zeek and Falco rules have no engine in Stratum), vulnerability advisories (33 vendor feeds that Security › CVEs does not read yet), and context such as who owns an address.
- **Not reviewed (44 MISP feeds)**: small or personal projects, and 14 feeds in MISP format whose publishers have not been checked. The MISP reader can read them once someone has.

## How lists are kept

- One row per entry and list in `threat_indicators (kind, value, feed, label)`; one row per list in `threat_sources` (migration 147). Kinds: `ip`, `cidr`, `domain`, `url`, `sha256`, `sha1`, `md5`, `cert` (SHA-1 of a TLS certificate), `ja3`, and `good` for the well-known sites. Only networks are held in memory. Both tables can be rebuilt from the Internet, so the onboard fallback database does not mirror them.
- Each list has its own schedule: every 12 or 24 hours, never more often than `STRATUM_THREAT_FEED_HOURS`. A download that did not change is not written again. A change is written as a difference, so 1.6 million entries cost a few seconds, not a rewrite.
- A failed download is tried again after an hour and the last good copy stays in use for 30 days. A list that comes back empty, or loses more than four fifths of its entries overnight, is not believed for 7 days.
- Downloads are HTTPS only, do not follow redirects, are limited to 64 MB and 3 million entries, and a paged source never leaves its host. Only the host and the HTTP status of a failure are stored. Keys are encrypted with the installation key and never shown again.
- A MISP feed is read from its `manifest.json`: the newest events of the last 90 days (730 for Infoblox), 150 at most, and only attributes marked for detection (`to_ids`). When the manifest names nothing new, no event is downloaded.
- Nothing about a site is sent to any list.

In a trial on 2026-12-26 the 12 lists that the test machine could reach held 1,648,906 entries. The first download took 36 seconds on SQLite (212 MB) and under a minute on PostgreSQL 16 (271 MB). A refresh with nothing changed took 4 seconds. Comparing 10,000 names took 0.1 to 0.2 seconds, 10,000 addresses 0.1 seconds.

## Fewer false alarms

- Only public addresses are kept. Private and reserved ranges, public resolvers such as 8.8.8.8, and networks wider than /8 (IPv4) or /19 (IPv6) are dropped.
- A name is compared with its own entry and those of its parent domains, never with a bare ending such as `co.uk` or `github.io`. The Public Suffix List is shipped unchanged as `public_suffix_list.dat.gz` (MPL-2.0).
- The own names of big providers (Google, Microsoft, GitHub, Dropbox, Discord and similar) never match. On hosting platforms the platform itself never matches, a customer's name under it can.
- Majestic Million's top 10,000 sites: when a list names one of these sites as a whole, that entry is ignored. A longer name under the site, and an exact web address on it, still match. In the trial this removed 24 entries, among them `gravatar.com`, `telegra.ph`, `getpocket.com` and `securityaffairs.com`.
- A web address from a MISP event or an OTX report stays a web address: its site is not flagged with it. Lists of malware and phishing pages (URLhaus, OpenPhish, DigitalSide) do flag the site, because firewall and DNS logs only show names. The three rules above keep that safe.
- Platform administrators can add domains (subdomains included) and networks that never match.

## Matching

`threat_feeds.scan` compares the last 7 days in scope:

- `firewall_flows`: outbound traffic to a listed address, and allowed inbound traffic from one. Blocked inbound attempts are ignored.
- `firewall_dns` and the lookups reported by the DHCP/DNS agent (`dns_lookups.flagged`, when that module is installed): lookups of a listed name.
- NetFlow and sFlow (`flow_usage`): conversations with a listed address. One that was answered counts as allowed, one that only went out as blocked.
- Client VPN sign-ins from a listed address, each site's own Internet address, and for organization administrators the addresses people signed in to Stratum from.

A client is named from the firewall's DHCP leases and name table. Repeated attempts to botnet or malware infrastructure stay medium even when every one was blocked, because they usually mean the client is infected. Only these two categories (`BEACON`) feed [automatic quarantine](auto-quarantine.md) advice.

**VirusTotal is different: it is a lookup.** With a key saved and **Look up top destinations** on, each refresh sends up to 100 (`STRATUM_VT_LOOKUPS`) of the public destinations that clients reached most and that no list covers, 4 a minute. Client addresses, names and sites are never sent. Its free key is not allowed in commercial products.

## Blocking on your firewall

A Stratum Relay can offer the lists to the site's firewall. See [firewall-feeds.md](firewall-feeds.md).

## Names that imitate a client

The same page watches for domains that imitate a client's own. See [lookalike-domains.md](lookalike-domains.md).

## For other modules

| Call | Returns |
|---|---|
| `threat_feeds.enabled()` | whether lists are on |
| `match_ips(c, addresses)`, `match_domains(c, names)`, `match_urls(c, urls)`, `match_hashes(c, kind, values)` | `{value as given: [(feed, label), ...]}` for the listed ones. `kind` is `sha256`, `sha1`, `md5`, `cert` or `ja3` |
| `describe(hits)` | `[{feed, name, category, severity, label}]`, strongest first |
| `alerting(hits)` | True when at least one list is more than context |
| `revision(c)` | a number that moves when any list or the allowlist changes |
| `incident_events(c, tenant, since, until)` | findings for Incidents: `site, key, at, last, severity, title, text, ip, mac, page` |

File hashes and TLS fingerprints are stored and can be looked up, but nothing in Stratum reports them yet. Intrusion detection can call `match_hashes` once its engine reports them.

## API

| Route | Who | Does |
|---|---|---|
| `GET /threat-intel` | anyone with client access | lists, states, totals; errors and settings for administrators |
| `GET /threat-intel/summary` | same | `enabled, sources_ready, sources_total, sources_failing, indicators, finished, matches_24h` |
| `GET /threat-intel/seen?site=` | same | matches of the last 7 days in scope |
| `GET /threat-intel/lookup?q=` | same | which lists hold one value |
| `GET /threat-intel/directory` | same | every known source and why |
| `POST /threat-intel/refresh` | administrators | queues a refresh (202). Lists read within the hour are left alone |
| `POST /threat-intel/settings` | platform administrators | `use`, `disabled`, keys, `vt`, `allow_domains`, `allow_ips` |

The older `/suspicious/feeds` routes still work.

## Settings

| Variable | Default | Purpose |
|---|---|---|
| `STRATUM_THREAT_FEEDS` | `1` | `0` turns the lists off (CVE checks keep running). |
| `STRATUM_THREAT_FEED_HOURS` | `12` | Shortest time between two downloads of a list, at least 2. |
| `STRATUM_ABUSECH_KEY`, `STRATUM_ABUSEIPDB_KEY`, `STRATUM_OTX_KEY`, `STRATUM_VIRUSTOTAL_KEY` | empty | Keys set on the server. Each overrides the saved one. |
| `STRATUM_VT_LOOKUPS`, `STRATUM_VT_MALICIOUS` | `100`, `3` | Lookups per refresh; engines needed to count. |
| `STRATUM_FEED_<ID>_URL` | public endpoints | Internal mirror per list, for example `STRATUM_FEED_SPAMHAUS_DROP_URL`. |

Outbound hosts to allow: `raw.githubusercontent.com`, `www.spamhaus.org`, `feodotracker.abuse.ch`, `sslbl.abuse.ch`, `rules.emergingthreats.net`, `hole.cert.pl`, `www.botvrij.eu`, `threatview.io`, `www.circl.lu`, `lists.blocklist.de`, `cinsscore.com`, `check.torproject.org`. With keys: `urlhaus-api.abuse.ch`, `threatfox-api.abuse.ch`, `mb-api.abuse.ch`, `api.abuseipdb.com`, `otx.alienvault.com`, `www.virustotal.com`. For the opt-in lists: `feeds.dshield.org`, `phishing.army`, `www.binarydefense.com`, `blocklist.greensnow.co`.

## Credit

The credit line on the page names every publisher (`threat_sources.CREDIT`). The directory of MISP default feeds comes from the MISP project (CC BY-SA 3.0).

## Limits

- Matching needs firewall syslog, flow records or the DHCP/DNS agent. A site with switches only gets no matches.
- A listed address can host legitimate services too. Check before blocking; mark false positives as expected or add them to the allowlist.
- Read from the Internet in the trial: Emerging Threats (2 lists), Phishing.Database (3), HaGeZi (2), DigitalSide, IPsum, Maltrail, Infoblox and the Majestic list. The other free lists were parsed from saved samples or documented formats, because the test machine could not reach their hosts.
- Never run with a real key: the abuse.ch exports (the MalwareBazaar column order comes from its documentation), AbuseIPDB and OTX. The CIRCL feed was not reachable from the test machine; its reader is the one that read the Infoblox feed.
- Matches are not stored. They are found again from the last 7 days of logs on each visit, so a match disappears when its log rows age out.
