# Automatic quarantine

Stratum tells you which clients to put in [quarantine](client-quarantine.md), and why. It can
also do it by itself for the clearest cases, if you turn that on. **That is off until an
administrator turns it on.**

![Clients recommended for quarantine](auto-quarantine.png)

## What is recommended

| Threat | Where it comes from |
|---|---|
| Unknown DHCP server | [DHCP and ARP](dhcp-arp.md): a server nobody approved hands out addresses, or a switch blocked it |
| ARP spoofing | [DHCP and ARP](dhcp-arp.md): a device answers for the gateway, a server or other clients |
| Talks to a known bad address | [Suspicious clients](suspicious-clients.md): a client contacts a botnet server or looks up its name, or gets through to an address a list rates as high |
| Matches a detection rule | [Intrusion detection](intrusion-detection.md): a serious match in the traffic or in the firewall's logs, but not a DNS question alone. Only recommended, never quarantined automatically |

Each recommendation names one client. What belongs to the network is left out: gateways,
managed devices, firewalls, DHCP, DNS and RADIUS servers, Stratum Relays and Stratum itself.

Administrators find them at the top of **Overview › Stratum Pulse** and of **Configuration ›
Alerts**, in **Security › Quarantine**, and in the [phone app](mobile-app.md).

- **Why?** shows the evidence: what was seen, the switch messages, the connections and the
  lists behind it, when it would be harmless, and what a quarantine would do.
- **Quarantine…** reads the port, shows the exact change and sends it after you confirm. On
  the phone that is one tap to prepare it and one to send it.
- **Not a threat** hides it for everyone. It comes back only after the threat was gone for a
  week. **Recommend again** undoes this.

To be told about it, turn on the alert rule **Quarantine recommended, or done by Stratum**.
A notification opens the app; the quarantine itself needs a signed-in administrator.

## Acting without a person

Turn it on per site under **Security › Quarantine › Acting without a person**. Choose the
threats, how a client is held, for how long, and how many a day. Stratum then acts only when
all of this is true. Otherwise it recommends, and **Why?** says what held it back.

| The case is clear | |
|---|---|
| DHCP and ARP | A switch caught the client in the last hour, with DHCP snooping or ARP inspection, on the one port it is on now |
| Bad address | At least 5 connections in an hour to a server on a botnet list, spread over time, and fewer than 3 clients contacting that server. A name lookup alone is never enough |

- The threat began after you turned this on.
- The client is alone on an access port, or on Wi-Fi with
  [blocking on controllers](client-quarantine.md) turned on. An uplink, a trunk, or a port
  with a switch, access point or another device behind it is never touched.
- It is not part of the network, and not on the list under **Never quarantine**.
- Nobody dismissed it, and nobody released this client from an automatic quarantine in the
  last 30 days.
- The daily limit is not reached, and your organization does not require a
  [second administrator](approvals.md).

This setting never uses the [firewall](client-quarantine.md#block-it-at-the-firewall). For that, make
an [automation](automations.md#block-a-client-at-the-firewall).

A wired client's switch port is shut. You can choose the site's quarantine VLAN instead. A port
with a phone on it is never shut without a person: Stratum only recommends there, or moves the
computer when the site uses the VLAN. The update that
brought this (`199.sql`) set every site to shutting the port.

Everything is checked twice: before the port is read, and again before the change is sent. A
check that cannot be made counts as a no. An automatic quarantine always ends by itself,
after the time you chose, and **Release** ends it sooner. The audit log names `stratum`.

**Never quarantine** takes IP and MAC addresses. Add the server Stratum runs on, and anything
that must stay online. Where Stratum cannot tell its own address, it asks for this first.

## Limits

- A DHCP or ARP case is only clear on switches with DHCP snooping or ARP inspection that send
  their messages to Stratum.
- Bad addresses need [firewall logs](firewall.md) and a threat list, and the client's MAC
  address, which comes from DHCP or the switches' ARP tables.
- Recommendations for DHCP and ARP follow within about a minute, for addresses within five.
- Tested with simulated switches only.
