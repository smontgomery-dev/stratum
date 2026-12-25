# Security: intrusion detection

**Security → Intrusion detection** compares the decrypted traffic that a firewall sends to a site connector with detection rules, and says in plain words what a client did, how serious it is and what to do. You do not need to know detection rules. The engine is [Suricata](https://suricata.io), the rules are [Emerging Threats Open](https://rules.emergingthreats.net/open/) plus your own. It is for administrators only and off until one turns it on per site.

![Intrusion detection](intrusion-detection.png)

**It detects, it does not block.** The traffic is a copy, so there is nothing to stop. A serious match can raise an alert, and Stratum recommends the client for [quarantine](auto-quarantine.md). It never quarantines on a match by itself: rules can be wrong, so an administrator decides.

Not yet run against a real FortiGate or Palo Alto. It was tested with the real engine, with recorded browsing and downloads, and with requests built from the rules. See [what was tested](#what-was-tested).

## Turn it on

You need [Decrypted traffic](decrypted-traffic.md) running for the site first, with the connector **in Docker** on Linux (x86-64 or arm64) and about 1 GB of free memory on its computer. The connector as a Linux service and the Windows connector cannot do this yet.

1. In **Security → Intrusion detection**, choose **Turn on** for the site. Leave **Recommended** selected, and leave the check mark at **Tell me about serious findings**. The check mark is there when the site already sends other alerts, and uses the same way.
2. On the connector's computer, run once:

   ```sh
   sudo STRATUM_IDS=1 sh /opt/stratum-site/install.sh
   ```

   It starts one more container. `STRATUM_IDS=0` removes it again.
3. The Stratum server downloads the rules and hands them to the connector. After up to two minutes the site says **Running**.

The server needs to reach `rules.emergingthreats.net`. The connector's computer needs to reach Docker Hub once, for the engine. When `STRATUM_THREAT_INTEL=0` is set, no rules are downloaded.

## First run on a FortiGate

Do this at one site, with one computer you can use, before clients rely on it.

1. Follow [Decrypted traffic](decrypted-traffic.md) for the network card, the mirror port and the policy. Put only your test computer in that policy at first. Go on when the page says **Reading**.
2. Turn intrusion detection on as above. The site says **Running** and shows when the engine last proved that it detects.
3. On the test computer, open `https://example.com/stratum-detection-test`. The browser shows an ordinary page or an error, both are fine. Within two minutes *Detection works* appears on the page, with that computer's address. This proves the whole way: the firewall decrypts, the copy arrives, the engine matches, and Stratum shows it.
4. Add a rule of your own with severity **Serious** for a site you can visit, for example `alert http any any -> any any (msg:"My test"; http.host; content:"example.org"; startswith;)`. Turn on the alert rule **Serious match in Intrusion detection** for the site. Open that site and check that the alert reaches you. Then delete the rule.
5. On the connector's computer run `sudo docker compose -f /opt/stratum-site/compose.connector.yaml stop ids`. Within a minute the page says in red that intrusion detection is not working, and after 15 minutes the alert comes. Bring it back with `start ids` in place of `stop ids`, and see it recover.
6. Browse normally for a day. Look at every match, and choose **This is normal here…** for what is harmless on your network.
7. Add the other clients to the policy. Look at the page again after an hour: it must say **Running**, not **Overloaded**.

If step 3 shows nothing, open **Decrypted traffic**. When `example.com` is not listed there for that computer, the firewall does not decrypt or mirror it. When it is listed, the fault is in the engine or its container: look at `sudo docker logs stratum-site-capture-1`.

## When it does not work

A page without matches must not be mistaken for a quiet network, so Stratum checks that the engine really detects. Every minute it sends a harmless request of its own through the engine, which a rule has to find.

- **At the top of the page**, in red: nothing is compared at a site, why, and since when. In yellow: the engine works and gets no traffic, or the computer is overloaded and part of the packets is not compared.
- **Times without detection** in the chosen period are listed with their reason.
- **The alert** *Serious match in Intrusion detection* also reports when a site has had no detection for 15 minutes, no decrypted traffic for a day, or loses more than 5% of its packets.

| What happens | What Stratum does |
|---|---|
| The engine stops, hangs, or runs out of memory | Starts it again. This takes about a minute |
| New rules do not start | Goes back to the last rules that worked, and says so |
| The download fails, is damaged, or brings far fewer rules than before | Keeps the rules it has, tries again every hour, and says so after three days |
| The connector loses Stratum | The engine goes on, and up to three hours of matches are sent later |
| One rule matches many clients | Five alerts for that rule, then one for all the others |

## What the page shows

The line at the top says whether something needs you. Below it is one entry for each client and kind of problem, however many rules matched. Each has:

- **What happened**, for example *RECEPTION-PC probably has malware*.
- **What to do**: steps in the order to do them, and when it may be harmless.
- **Technical details**: the rules, sites, counts and times, for a specialist.

| Button | What it does |
|---|---|
| **Mark as handled** | You did the steps. The entry goes away, its alert ends, and it comes back when it happens again |
| **This is normal here…** | Hides these rules for this client, the whole site, or every site. They raise no alert and no quarantine recommendation. **Marked as normal** further down undoes it |
| **Show this client** | What else Stratum knows about it |

Alerts use the same words, with the first step in them.

## Presets

A preset decides what the page, the alerts and the quarantine recommendations use. **Where it runs → Change** sets it for each site. It works at once, also for what was found before, and the engine is not restarted. The engine always looks for everything, and the page says how many matches the preset leaves out.

| Preset | Shows | Rules on 2026-12-24 |
|---|---|---|
| **Recommended** | What is likely to be a real problem. Leaves out remarks, old rule families, and attack attempts from the internet that did not visibly work | 18,156 |
| **Only clear threats** | Serious matches of rules whose authors are very sure of them | 4,789 |
| **Everything** | Every match. Expect many that are harmless | 25,476 |

Your own rules show in every preset.

**Attack attempts from the internet:** a server that can be reached from the internet gets these all day, so Recommended does not show them. It does show signs that a break-in worked. Choose **Everything** to see the attempts too.

## Severity

| Severity | What it is | What happens |
|---|---|---|
| Serious | Traffic of malware, a password on a fake site, or a break-in that seems to have worked, from a rule its authors are at least fairly sure of | Alert rule *Serious match in Intrusion detection*, and a quarantine recommendation |
| Medium | Attack attempts and doubtful cases | Shown on the page |
| Low | Everything else | Shown with **Everything** |

Stratum also leaves out rules that cannot match decrypted web traffic (TLS, DNS, lists of addresses) and rules that are remarks rather than detections. About 25,000 of 53,000 remain.

## Your own rules

For specialists, under **Rules, for specialists**. **Add a rule** takes one rule in Suricata's language, which is close to Snort's. They belong to the organization and run at every site that is on. Example:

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
| Rules download, matches, page | `intrusion.py`, `intrusion.js`, migrations 139 and 141 |
| Presets, topics and the words | `intrusion_words.py` |
| The connector's side | `packet_probe.py` (`Engine`), `connector.rules_fetch`, `connector_hub.rules_stream` |
| The engine | service `ids` in `compose.connector.yaml`, pinned by digest |

The engine reads traffic that strangers can shape, so its container has no network, no rights, no writable disk and no access to the connector. The capture service shares one folder with it, which the engine can only read: the rules and settings, a pipe for packets, a pipe for messages, and a socket for matches. Nothing arrives over the network. When the engine stops, it is started again within half a minute, and Decrypted traffic goes on without it. When the engine is too slow, packets are skipped and the page says how many.

The rules go to the connector over its existing link and are checked against the checksum in the signed-in site settings.

## What was tested

With Suricata 8.0.9 and 25,877 rules, in the container as shipped:

- 218 MB of recorded browsing, package and program downloads (HTTP/1 and HTTP/2, 34 sites): no match.
- 9,441 requests built from the rules: 95% found over HTTP/1 and the same over HTTP/2. With 1% of the packets removed, 98% of those were still found.
- The engine's matches of those attacks, 9,493 of them, sorted by preset: Recommended shows 5,010 findings, Only clear threats 735, Everything 9,039. These numbers say how the presets differ, not how many findings a real site has.
- The engine killed, paused, restarted, given too little memory and given broken rules: each noticed, named and recovered from.
- 3 Gbit/s handed to the engine without loss on a 4-core server. The connector reads packets with one core, about 1.5 Gbit/s here.

## Licences

Suricata is GPL-2.0 and runs as its own program, unchanged, from the image `jasonish/suricata`. Emerging Threats Open is free to use, also for customers' networks (BSD, some rules GPL-2.0). Stratum does not ship either: each installation downloads them. The paid ET Pro rules and Cisco Talos rules need a contract and are not used.
