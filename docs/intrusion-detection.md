# Security: intrusion detection

**Security → Intrusion detection** compares the decrypted traffic that a firewall sends to a site connector with detection rules, and names the client, the site and the rule of each match. The engine is [Suricata](https://suricata.io), the rules are [Emerging Threats Open](https://rules.emergingthreats.net/open/) plus your own. It is for administrators only and off until one turns it on per site.

![Intrusion detection](intrusion-detection.png)

**It detects, it does not block.** The traffic is a copy, so there is nothing to stop. A serious match can raise an alert, and Stratum recommends the client for [quarantine](auto-quarantine.md). It never quarantines on a match by itself: rules can be wrong, so an administrator decides.

Not yet run against a real FortiGate or Palo Alto. It was tested with the real engine and simulated traffic.

## Turn it on

You need [Decrypted traffic](decrypted-traffic.md) running for the site first, with the connector **in Docker** on Linux (x86-64 or arm64) and about 2 GB of free memory on its computer. The connector as a Linux service and the Windows connector cannot do this yet.

1. In **Security → Intrusion detection**, choose **Turn on** for the site.
2. On the connector's computer, run once:

   ```sh
   sudo STRATUM_IDS=1 sh /opt/stratum-site/install.sh
   ```

   It starts one more container. `STRATUM_IDS=0` removes it again.
3. The Stratum server downloads the rules and hands them to the connector. After up to two minutes the site says **Running**.

The server needs to reach `rules.emergingthreats.net`. The connector's computer needs to reach Docker Hub once, for the engine. When `STRATUM_THREAT_INTEL=0` is set, no rules are downloaded.

## Severity

| Severity | What it is | What happens |
|---|---|---|
| Serious | Traffic of malware or of a successful attack, from a rule its authors are at least fairly sure of | Alert rule *Serious match in Intrusion detection*, and a quarantine recommendation |
| Medium | Attack attempts and other notable traffic | Shown on the page |
| Low | Everything else | Shown on the page |

## Too many matches

Choose **Ignore** at a match: for this client, for the whole site, or for every site. Ignored matches are hidden and raise no alert and no recommendation. **Ignored** at the bottom of the page lists them, and **Stop ignoring** brings them back.

Stratum leaves out rules that cannot match decrypted web traffic (TLS, DNS, lists of addresses) and rules that are remarks rather than detections. About 25,000 of 53,000 remain.

## Your own rules

**Add a rule** takes one rule in Suricata's language, which is close to Snort's. They belong to the organization and run at every site that is on. Example:

```
alert http any any -> any any (msg:"Upload to a file sharing site"; http.host; content:"files.example.net"; http.method; content:"POST";)
```

Stratum gives the rule a number. The engine at the site checks it. When it does not accept a rule, the page names the reason next to it and the other rules keep running. Rules that run scripts, read lists or write files are refused, and so is every action other than `alert`. Changing a rule starts the engines again, and they do not look at traffic for up to a minute.

Most rules written for Snort 3 do not load in Suricata.

## What is kept

A match is a rule number, a client address, a site name, a port, a count and two times. The address of the page, headers, and the content that matched stay in the memory of the capture service and are dropped there. Matches are kept as long as the decrypted traffic figures (**Settings → History**). **Delete stored data** in Decrypted traffic deletes them too.

## How it works

| Part | Where |
|---|---|
| Rules download, matches, page | `intrusion.py`, `intrusion.js`, migration 137 |
| The connector's side | `packet_probe.py` (`Engine`), `connector.rules_fetch`, `connector_hub.rules_stream` |
| The engine | service `ids` in `compose.connector.yaml`, pinned by digest |

The engine reads traffic that strangers can shape, so its container has no network, no rights, no writable disk and no access to the connector. The capture service shares one folder with it, which the engine can only read: the rules and settings, a pipe for packets, a pipe for messages, and a socket for matches. Nothing arrives over the network. When the engine stops, it is started again within half a minute, and Decrypted traffic goes on without it. When the engine is too slow, packets are skipped and the page says how many.

The rules go to the connector over its existing link and are checked against the checksum in the signed-in site settings.

## Licences

Suricata is GPL-2.0 and runs as its own program, unchanged, from the image `jasonish/suricata`. Emerging Threats Open is free to use, also for customers' networks (BSD, some rules GPL-2.0). Stratum does not ship either: each installation downloads them. The paid ET Pro rules and Cisco Talos rules need a contract and are not used.
