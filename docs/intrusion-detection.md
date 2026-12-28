# Security: intrusion detection

**Security → Intrusion detection** compares what a firewall sends with detection rules, and says in plain words what a client did, how serious it is and what to do. You do not need to know detection rules, and **nothing has to be decrypted**. The rules are [Emerging Threats Open](https://rules.emergingthreats.net/open/) plus your own. The server downloads them by itself at its first start and once a day. The page is for administrators only.

It starts by itself at a site as soon as a firewall sends something there:

| What arrives | What is found | What you do |
|---|---|---|
| **The firewall's logs** | Clients that ask for or connect to about 41,000 known bad sites and addresses: malware, fake sign-in pages, control servers | Send the logs to the site's Stratum Sensor, see [Firewall logs](firewall.md). Nothing to install |
| **A copy of the traffic**, encrypted as it is | The same, and attacks and malware by what they send and how their encrypted connections look. All 48,000 rules | The plugin [Stratum Intake](intake.md), one line on the Stratum Sensor's computer, and a port mirror |
| **A decrypted copy** | Also what is inside encrypted pages and downloads | Optional: [Decrypted traffic](decrypted-traffic.md) |

Each row includes the one before. Turn it off per site with **Turn off**. It then stays off.

![Intrusion detection](intrusion-detection.png)

**It detects, it does not block.** The traffic is a copy, so there is nothing to stop. A serious match can raise an alert, and Stratum recommends the client for [quarantine](auto-quarantine.md). It never quarantines on a match by itself: rules can be wrong, so an administrator decides.

Not yet run against a real firewall. It was tested with the real engine, with recorded browsing and downloads, with encrypted connections and log lines made from the rules. See [what was tested](#what-was-tested).

## Is it working?

The line at the top of the page answers that. *Receiving and checking* has the number of log lines and connections of the last hour and when the last one came. *Nothing arrives* means that nothing is checked, so an empty list says nothing.

**Where it runs** shows the same for each site and each of the two sources: the last line or packet, the last hour, and a bar for every half hour of the last day. A gap in the bars is a time when nothing arrived. The page updates about every 15 seconds.

To try it, open `https://stratum-detection-test.example.com` on a computer behind the firewall. The site does not exist, and that is fine: the question for its name is enough. *Detection works* shows within two minutes, when the firewall logs DNS questions or its traffic is copied. A browser that uses DNS over HTTPS asks past the firewall, and then this test does not show.

## The firewall's logs

[Firewall logs](firewall.md) says how to send them for each vendor. If logs arrive from an address that Stratum does not know, the page names it: add it as a firewall.

Only names that the firewall writes down can be compared. On a FortiGate, let the web filter and DNS filter profiles in the policy of your clients log everything, not only what they block:

```
config webfilter profile
    edit "<your-profile>"
        set log-all-url enable
    next
end
config dnsfilter profile
    edit "<your-profile>"
        set log-all-domain enable
    next
end
config firewall policy
    edit <policy-id>
        set logtraffic all
    next
end
```

Without them only the addresses in the traffic logs are compared, and the page says so. Both need the profile to be in use in the policy.

**What logs cannot show:** what was sent inside a connection. An attack on a server, a password on a fake site that no list knows yet, or malware with a new address is only visible in a copy of the traffic. When clients ask an internal DNS server, the firewall sees that server as the one who asks. The finding says so.

## A copy of the traffic

This part needs the plugin [Stratum Intake](intake.md). Without it the page compares the firewall's logs and does not offer a copy.

1. On the Stratum Sensor's computer, run once. It needs the Stratum Sensor **in Docker** on Linux (x86-64 or arm64) and about 1 GB of free memory:

   ```sh
   sudo STRATUM_IDS=1 sh /opt/stratum-site/install.sh
   ```

   It starts one more container. `STRATUM_IDS=0` removes it again. The Stratum Sensor as a Linux service and the Windows Stratum Sensor cannot do this yet, and compare logs only.
2. Mirror a port to that computer. Any network card works, and Stratum finds it by itself. The best place is the port between your clients and the firewall, in both directions. **Copy the firewall's port** on the page does this on a switch, see below.

| From | How it reaches the Stratum Sensor |
|---|---|
| Any switch | A port mirror (SPAN) by cable to a spare network card without an address |
| A FortiSwitch, or a switch with ERSPAN | Over the network to the Stratum Sensor's normal address. GRE, ERSPAN, VXLAN and Geneve are understood |
| A FortiGate with a built-in switch | A mirror of one port of that switch to another, by cable to a spare card |

FortiSwitch, on the switch itself ([Fortinet's description](https://docs.fortinet.com/document/fortiswitch/7.2.8/administration-guide/428705)):

```
config switch mirror
    edit "stratum"
        set mode ERSPAN-auto
        set erspan-collector-ip <connector-address>
        set src-ingress "<port-to-the-firewall>"
        set src-egress "<port-to-the-firewall>"
        set status active
    next
end
```

FortiGate, for two ports of the same built-in switch. Not every model can do this:

```
config system virtual-switch
    edit "<switch-name>"
        set span enable
        set span-source-port "<port-of-your-clients>"
        set span-dest-port "<port-to-the-connector>"
        set span-direction both
    next
end
```

### From a switch, with any firewall

This needs nothing from the firewall: no API, no logs, no decryption. The computer needs a second network card. The first one stays as it is.

1. Plug the second card into a free port of the switch that the firewall is on.
2. Open **Security › Intrusion detection › Copy the firewall's port**. Stratum suggests the port to the firewall: the one where a firewall names itself (LLDP or CDP), else the one where the gateway of the site is.
3. Choose the port of the second card and read the review. **Apply** sets the mirror, reads it back, and waits until the copy arrives at the computer.

| Switch | What Stratum does |
|---|---|
| Cisco Catalyst (IOS, IOS XE), Nexus, Business 250 and 350 | Sets the mirror |
| Arista EOS, Aruba CX, ArubaOS-Switch, Juniper EX and QFX (ELS) | Sets the mirror |
| FortiSwitch behind a FortiGate, UniFi | Sets the mirror through the FortiGate or the UniFi console |
| Dell OS10, SONiC, Meraki, other | Shows the steps, with your ports filled in |

The copy is what is on the cable, so **encrypted traffic stays encrypted**. Names of sites, addresses, DNS questions and the start of connections are compared. To look inside, a firewall has to decrypt the traffic and send that copy ([Decrypted traffic](decrypted-traffic.md)).

What the review says before anything is sent:

- **Refused:** a port that leads to another network device, is an uplink, belongs to a port-channel, has an IP address, is used by more than one device, or is how the computer itself reaches Stratum.
- **Asked once more:** the switch already has a mirror and this replaces it, one device is on the port, or the port is slower than the firewall's port. A copy holds both directions, so 1 Gb/s to the firewall can need up to 2 Gb/s.
- A mirror with settings Stratum does not show (VLANs, a remote session, a filter) is listed and never changed.

Many switches allow only one or two mirrors. When there is no room, the switch refuses and nothing changes.

Afterwards the page names the card that the copy arrives on. It also says when a cable is in the wrong port (a spare card that gets broadcasts only), and when the card was nearly full in the last hour.

### Good to know

A mirror carries as much as the port it copies. Over the network that adds the same load there. Do not mirror the port that the copy itself uses.

On a card that the Stratum Sensor's computer uses for itself, only mirrored packets are read, not the computer's own traffic. On a card without an address everything is read. **Do not use a copy here** on the page stops that.

When [Decrypted traffic](decrypted-traffic.md) is on, the engine reads the card that was chosen there and no other, so that nothing is counted twice. Turned off, it goes back to any mirror.

The Stratum server needs to reach `rules.emergingthreats.net`, and the Stratum Sensor's computer needs Docker Hub once, for the engine. When `STRATUM_THREAT_INTEL=0` is set, no rules are downloaded and nothing starts by itself.

## How big the computer should be

The engine for a copy of the traffic runs on the Stratum Sensor's computer, not on the Stratum server. Give the processors and memory to that computer.

| Stratum Sensor's computer | Traffic without loss | Memory for the engine |
|---|---|---|
| 2 cores, 4 GB | About 600 Mbit/s | 2 GB |
| **4 cores, 8 GB** (recommended) | About 2 Gbit/s | 4 GB |
| 4 cores, 16 GB | About 2 Gbit/s, with more connections at the same time | 8 GB |

These are measurements on one test server with simulated traffic. Many short connections cost more than a few large downloads. More than 4 cores does not help today.

After adding cores or memory, run the line of step 1 above again. It chooses the engine's memory from what the computer has. `IDS_MEMORY=6g` in `/opt/stratum-site/.env` and then the same line sets another limit. The site on the page says how much the engine may use, and **Overloaded** when part of the traffic is not compared.

What the bigger computer does better:

- With 4 cores and 8 GB, a second process follows the connections, and the system keeps up to 128 MB of packets for each of the two. Short bursts are not lost.
- With 4 GB for the engine, it follows more connections and pages at the same time, and looks at the first 10 MB of a page or upload over HTTP/1. With 2 GB it is the first 1 MB. HTTP/2 has no such limit.

## First run with decrypted traffic on a FortiGate

Do this at one site, with one computer you can use, before clients rely on it.

1. Follow [Decrypted traffic](decrypted-traffic.md) for the network card, the mirror port and the policy. Put only your test computer in that policy at first. Go on when the page says **Reading**.
2. Install the engine as above. The site says **Running** and shows when the engine last proved that it detects.
3. On the test computer, open `https://example.com/stratum-detection-test`. The browser shows an ordinary page or an error, both are fine. Within two minutes *Detection works* appears on the page, with that computer's address. This proves the whole way: the firewall decrypts, the copy arrives, the engine matches, and Stratum shows it.
4. Add a rule of your own with severity **Serious** for a site you can visit, for example `alert http any any -> any any (msg:"My test"; http.host; content:"example.org"; startswith;)`. Turn on the alert rule **Serious match in Intrusion detection** for the site. Open that site and check that the alert reaches you. Then delete the rule.
5. On the Stratum Sensor's computer run `sudo docker compose -f /opt/stratum-site/compose.connector.yaml stop ids`. Within a minute the page says in red that intrusion detection is not working, and after 15 minutes the alert comes. Bring it back with `start ids` in place of `stop ids`, and see it recover.
6. Browse normally for a day. Look at every match, and choose **This is normal here…** for what is harmless on your network.
7. Add the other clients to the policy. Look at the page again after an hour: it must say **Running**, not **Overloaded**.

If step 3 shows nothing, open **Decrypted traffic**. When `example.com` is not listed there for that computer, the firewall does not decrypt or mirror it. When it is listed, the fault is in the engine or its container: look at `sudo docker logs stratum-site-capture-1`.

## When it does not work

A page without matches must not be mistaken for a quiet network, so Stratum checks that the engine really detects. Every minute it sends a harmless request of its own through the engine, which a rule has to find.

- **At the top of the page**, in red: nothing is compared at a site, why, and since when. Also when logs or the copy stopped arriving. In yellow: the computer is overloaded and part of the packets is not compared.
- **Times without detection** in the chosen period are listed with their reason.
- **The alert** *Serious match in Intrusion detection* also reports when a site whose engine worked has had none for 15 minutes, gets nothing from the firewall for a day, or loses more than 5% of its packets.

| What happens | What Stratum does |
|---|---|
| The engine stops, hangs, or runs out of memory | Starts it again. This takes about a minute |
| New rules do not start | Goes back to the last rules that worked, and says so |
| The download fails, is damaged, or brings far fewer rules than before | Keeps the rules it has, tries again every hour (every five minutes while it has none), and says so after three days |
| The Stratum Sensor loses Stratum | The engine goes on, and up to three hours of matches are sent later |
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

A preset decides what the page, the alerts and the quarantine recommendations use. **Where it runs → Change** sets it for each site. It works at once, also for what was found before, and the engine is not restarted. All rules are always compared, and the page says how many matches the preset leaves out.

| Preset | Shows | Rules on 2026-12-26 |
|---|---|---|
| **Recommended** | What is likely to be a real problem. Leaves out remarks, old rule families, and attack attempts from the internet that did not visibly work | 34,990 |
| **Only clear threats** | Serious matches of rules whose authors are very sure of them | 17,942 |
| **Everything** | Every match, and rules that only give hints for a hunt. Expect many that are harmless | 48,038 |

Your own rules show in every preset.

**Attack attempts from the internet:** a server that can be reached from the internet gets these all day, so Recommended does not show them. It does show signs that a break-in worked. Choose **Everything** to see the attempts too.

## Severity

| Severity | What it is | What happens |
|---|---|---|
| Serious | Traffic of malware, a password on a fake site, or a break-in that seems to have worked, from a rule its authors are at least fairly sure of | Alert rule *Serious match in Intrusion detection*, and a quarantine recommendation |
| Medium | Attack attempts and doubtful cases | Shown on the page |
| Low | Everything else | Shown with **Everything** |

Stratum leaves out rules that are remarks rather than detections. About 48,000 of 53,000 remain.

A client that only asked DNS for a bad name is shown, and raises an alert when the rule is serious, but is not recommended for quarantine: it is often the DNS server of the site, which asked for somebody else.

## Your own rules

For specialists, under **Rules, for specialists**. **Add a rule** takes one rule in Suricata's language, which is close to Snort's. They belong to the organization and run at every site that is on. A rule that only looks for a name (`dns.query`, `tls.sni` or `http.host` with one `content`) is compared with logs too. Example:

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
| Rules download, matches, page | `intrusion.py`, `intrusion.js`, migrations 139, 141 and 146 |
| Rules against log lines | `intrusion_logs.py`, called by `firewall_logs.ingest` |
| Any mirror, on any card | `packet_probe.py` (`Wide`), `decrypted.attach` |
| The switch's side | `port_mirror.py`, `port_mirror.js`, topic `mirrors` of `switch_config.py`, "port mirrors" in `drivers.py`, `unifi_config.Mirrors` |
| Presets, topics and the words | `intrusion_words.py` |
| The Stratum Sensor's side | `packet_probe.py` (`Engine`), `connector.rules_fetch`, `connector_hub.rules_stream` |
| The engine | service `ids` in `compose.connector.yaml`, pinned by digest |

The engine reads traffic that strangers can shape, so its container has no network, no rights, no writable disk and no access to the Stratum Sensor. The capture service shares one folder with it, which the engine can only read: the rules and settings, a pipe for packets, a pipe for messages, and a socket for matches. Nothing arrives over the network. When the engine stops, it is started again within half a minute, and Decrypted traffic goes on without it. When the engine is too slow or its memory is full, packets are skipped and the page says how many. When the system ends it for its memory, it goes on with the settings for 2 GB.

The rules go to the Stratum Sensor over its existing link and are checked against the checksum in the signed-in site settings.

## What was tested

With all 48,038 rules, on 2026-12-26:

- 412 encrypted connections (TLS 1.2 and 1.3) and 413 DNS questions, sent to network cards of the capture service as shipped, with 24 bad names among them. A part came inside GRE, ERSPAN or VXLAN. All 24 were found, and no ordinary site was reported.
- 910 MB of recorded browsing: nothing but one list of bad networks, because the recording has made-up addresses. The engine used 524 MB of memory.
- Log lines as a FortiGate, SonicWall, Meraki and Palo Alto write them, made up from their descriptions. 1,000 lines take the server under 0.1 seconds.
- Which packets are read: 13 kinds on a normal and on a spare card.

Port mirrors were set, changed, refused halfway and removed on simulated switches of all ten platforms, not on real ones. The commands come from the vendors' manuals, named in `drivers.py`. For Cisco Business the line that removes a session is not confirmed.

With Suricata 8.0.9 and 25,500 to 27,800 rules, in the container as shipped:

- 218 MB of recorded browsing, package and program downloads (HTTP/1 and HTTP/2, 34 sites): no match.
- 9,441 requests built from the rules: 95% found over HTTP/1 and the same over HTTP/2. With 1% of the packets removed, 98% of those were still found.
- The engine's matches of those attacks, 9,493 of them, sorted by preset: Recommended shows 5,010 findings, Only clear threats 735, Everything 9,039. These numbers say how the presets differ, not how many findings a real site has.
- The engine killed, paused, restarted, given too little memory and given broken rules: each noticed, named and recovered from.
- Recorded browsing sent to a network card of a 4-core, 16 GB server: nothing lost at 2 Gbit/s, 5% at 3 Gbit/s. With the settings for a small computer: nothing at 600 Mbit/s, 6% at 800 Mbit/s.
- A marker near the end of 2,000 web pages of 300 KB that load at the same time, at 1.2 Gbit/s: found in all 2,000. The version before found it in 459.
- A marker behind up to 20 MB of a page or upload, plain and compressed, HTTP/1 and HTTP/2: found up to the limits above.

## Licences

Suricata is GPL-2.0 and runs as its own program, unchanged, from the image `jasonish/suricata`. Emerging Threats Open is free to use, also for customers' networks (BSD, some rules GPL-2.0). Stratum does not ship either: each installation downloads them. The paid ET Pro rules and Cisco Talos rules need a contract and are not used.
