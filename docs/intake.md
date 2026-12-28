# Stratum Intake

**Stratum Intake** is a plugin. It reads a copy of a site's traffic: a switch or firewall copies a port (port mirror, SPAN) to a network card of the site's Stratum Sensor. It is off until an administrator adds it under **Administration → Plugins**, for the whole organization or for single sites.

| Part | Without Stratum Intake |
|---|---|
| **Copy the firewall's port**, which sets up the mirror on the switch | Not offered. A mirror that is already on a switch stays there |
| [Intrusion detection](intrusion-detection.md), the copy of the traffic | The page stays and compares the firewall's logs. It cannot see what was sent inside a connection |
| [Decrypted traffic](decrypted-traffic.md) | The page is not there |
| [Call quality](call-quality.md) | The page is not there |

[DNS lookups](dns-lookups.md), [Firewall logs](firewall.md), [Threat intelligence](threat-intel.md) and [Packet capture](packet-capture.md) do not read a mirror and work the same either way.

## Turn it on

1. Under **Administration → Plugins**, add **Stratum Intake** for every site or for the sites that need it.
2. The Stratum Sensor of the site needs Linux and a second network card. The Plugins page says for each one whether it can read a copy, and what is missing.
3. Open **Security → Intrusion detection** and choose **Copy the firewall's port**. Stratum finds the port, sets up the mirror after your review, or shows the steps for your switch.
4. Turn on **Decrypted traffic** and **Call quality** on their own pages if you want them. Both store personal data, so each is off until you turn it on for a site.

## Turn it off

The Stratum Sensors of those sites stop reading the copy within a few seconds. What one still sends after that is dropped. Settings and history stay, so turning it on again goes on where it stopped. History is still deleted when it reaches its age (Settings › History).

The mirror on the switch is a setting of the switch, and turning the plugin off does not change it. To remove it, choose **Remove it** under **Copy the firewall's port** before you turn the plugin off.

## After an update

Sites that use a copy keep the plugin on: those where a copy arrived, where Decrypted traffic or Call quality is on, or where one of them has stored something. Every other site starts without it.
