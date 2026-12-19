# Threat intelligence

Stratum uses public threat intelligence in two places. Both are read-only, both run in the worker, and `STRATUM_THREAT_INTEL=0` turns every outbound call off.

| Where | What is checked | Sources | Details |
|---|---|---|---|
| Security › CVEs | The firmware each switch and firewall runs | NVD, CISA KEV, FIRST EPSS, Cisco CSAF advisories, Palo Alto advisories (all keyless); Cisco openVuln optional | [cves.md](cves.md) |
| Security › Suspicious clients | Where clients and managed devices connect to and what they look up, from firewall syslog | Spamhaus DROP, abuse.ch Feodo Tracker, URLhaus and ThreatFox, Emerging Threats, VirusTotal (optional) | below |

## Threat feeds (`threat_feeds.py`)

| Feed | Lists | Needs | Severity when allowed |
|---|---|---|---|
| Spamhaus DROP and DROPv6 | Networks hijacked or run by criminals ("do not route or peer") | nothing | high |
| abuse.ch Feodo Tracker (recommended list) | Botnet command-and-control servers | nothing | high |
| Emerging Threats compromised hosts | Hosts seen attacking | nothing | medium |
| abuse.ch URLhaus (recent export) | Malware download sites, by host | free abuse.ch Auth-Key | high |
| abuse.ch ThreatFox (last 7 days, confidence 50 or more) | Malware infrastructure: C2 addresses and domains | free abuse.ch Auth-Key | high |
| VirusTotal | Addresses and domains 3 or more engines call malicious (`STRATUM_VT_MALICIOUS`) | API key, and turned on | medium, high with 10 or more engines |

The lists are downloaded every 12 hours (`STRATUM_THREAT_FEED_HOURS`, at least 2; Spamhaus asks for no more than once an hour). Nothing about a site is sent to them. Only public addresses are kept and matched: private, documentation and reserved ranges, and networks wider than /8 (IPv4) or /19 (IPv6), are dropped. Domains of shared hosting and file-sharing services (GitHub, Google, Dropbox, Discord, OneDrive, cloud storage and similar) are never listed, because a malware file stored there says nothing about the service.

**VirusTotal is different: it is a lookup.** With a key saved and **Look up top destinations** on, each refresh sends up to 100 (`STRATUM_VT_LOOKUPS`) of the public destination addresses and domains that clients reached most in the last day and that no list covers to VirusTotal, 4 a minute to stay inside the free API. Client addresses, names and sites are never sent. Answers are kept 7 days, up to 20,000.

Downloads are normalized indicators only (address, network or domain, plus a short label such as the malware family or SBL number), stored in `threat_intel` rows named `feed:<id>`. No migration was needed.

## Matching

On each visit to Suspicious clients, the last 7 days of `firewall_flows` and `firewall_dns` in scope are matched:

- Outbound traffic to a listed address: **Client reached an address on a threat list**.
- DNS lookups of a listed domain or any subdomain of one: **Client looked up a domain on a threat list**.
- Allowed inbound traffic from a listed address: **Address on a threat list connected in**. Blocked inbound attempts are ignored.
- When the internal address is a device Stratum manages (its management address): **Managed device talked to an address on a threat list**, one severity step higher when traffic was allowed.

A client is named from the firewall's DHCP leases and name table, with its MAC address. Each finding lists the indicators, which feed lists them and for what, connections allowed and blocked, and a VirusTotal link for each. Mark as expected works as for any finding.

Repeated attempts to command-and-control or malware infrastructure stay medium even when the firewall blocked every one, because they usually mean the client is infected.

## Settings

Security › Suspicious clients › Threat feeds shows each feed's state, entries and last download. Platform administrators can **Refresh feeds now** (the lists are shared by every organization), turn single feeds off and save the abuse.ch Auth-Key and the VirusTotal key (encrypted with the installation key, never shown again).

| Variable | Default | Purpose |
|---|---|---|
| `STRATUM_THREAT_FEEDS` | `1` | `0` turns the feeds off (CVE checks keep running). |
| `STRATUM_THREAT_FEED_HOURS` | `12` | Refresh interval, at least 2. |
| `STRATUM_ABUSECH_KEY` | empty | abuse.ch Auth-Key, overrides the saved one. |
| `STRATUM_VIRUSTOTAL_KEY` | empty | VirusTotal key, overrides the saved one. |
| `STRATUM_VT_LOOKUPS`, `STRATUM_VT_MALICIOUS` | `100`, `3` | Lookups per refresh; engines needed to count. |
| `STRATUM_FEED_<ID>_URL` | public endpoints | Internal mirror per feed, for example `STRATUM_FEED_SPAMHAUS_DROP_URL`. `{key}` in the URLhaus URL is replaced with the Auth-Key. |

Outbound hosts to allow: `www.spamhaus.org`, `feodotracker.abuse.ch`, `rules.emergingthreats.net`, and with a key `urlhaus-api.abuse.ch`, `threatfox-api.abuse.ch`, `www.virustotal.com`.

## Credit and terms

DROP data © The Spamhaus Project, free for any use with credit. Feodo Tracker, URLhaus and ThreatFox are by abuse.ch (CC0). Emerging Threats compromised hosts is published by Proofpoint. The credit line is shown on the page.

## Limits

- Matching needs firewall syslog (traffic and DNS) sent to Stratum, see [firewall.md](firewall.md). Switch-only sites get no threat-feed findings.
- A listed address can host legitimate services too (shared CDN or hosting). Check before blocking; mark false positives as expected.
- Tested against mocked downloads with the documented formats. A live download from each feed has not been run from a Stratum server yet.
