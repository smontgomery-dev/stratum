# Firewall insight from syslog

Point a firewall's syslog at the site connector and Stratum shows who talks to what, which connections were blocked, DNS lookups, DHCP leases and VPN, sign-in and threat events. Open **Security → Firewall logs**. Migration 055 adds the tables.

## How it flows

```
firewall ──syslog UDP 514 / TLS 6514──▶ site connector ══ encrypted hub link ══▶ hub ──▶ counts per 10 minutes
```

- It uses the same receiver as [switch syslog](syslog.md): nothing new listens on the main Stratum server, and the connector only accepts senders inside the site's management networks.
- The hub sends each connector the addresses of its site's firewalls ([settings from the hub](connectors.md#settings-from-the-hub)). The connector gives those addresses a larger allowance (2,000 messages a second, burst 20,000, batches of 2,000) than switches, with no restart.
- At the hub, lines from a registered firewall go to the firewall parser; all other lines go to switch syslog as before.
- **What is kept:** connection counts and bytes per source, destination, protocol, port and action in 10-minute buckets; DNS lookups per client and name; the latest DHCP lease per MAC address (IP, host name); up to 200 event lines per batch, sanitized like switch syslog (passwords and keys redacted, 512 characters). Raw lines are not stored. Data is kept `STRATUM_FIREWALL_DAYS` (default 7) days.
- Viewers see user names in event lines masked, as on the Syslog page.

## Supported formats

| Firewall | Traffic | DNS | DHCP | Events |
|---|---|---|---|---|
| pfSense, OPNsense (filterlog, IPv4 and IPv6) | yes | Unbound, dnsmasq | ISC dhcpd, Kea, dnsmasq | sshd and VPN lines |
| UniFi gateways, Linux iptables or nftables | yes (LOG lines) | dnsmasq | dnsmasq | |
| MikroTik RouterOS | yes (`log=yes` rules) | | | |
| Cisco ASA and Firepower (FTD) | 106023, 106100, 302013/14/15/16 with bytes | | | VPN, AAA, threat detection |
| Palo Alto Networks | TRAFFIC | | | THREAT, GlobalProtect |
| FortiGate | traffic | DNS filter | DHCP events | IPS, antivirus, web filter, VPN, admin sign-in |
| SonicWall, Sophos Firewall | yes | | | |
| Cisco Meraki MX | flows | | DHCP leases | |

Other firewalls still show their messages counted on the firewall card; open an issue with a sample line (documentation addresses only) to add a format.

## Set up

1. Make sure the site has a connector, and the firewall's sending address is inside the site's management networks (add a /32 for it in **Site settings** if needed).
2. In **Security → Firewall logs** choose **Add firewall**, pick the site, name it, enter the address it sends from and its make. The form shows where to set remote syslog on that make.
3. Point the firewall's remote syslog at the connector host on UDP 514 (or TCP 6514 with TLS, using the certificate from **Syslog and traps**). Turn on logging for the rules you care about; most firewalls do not log allowed traffic by default.
4. The firewall card turns to **Receiving** within a minute, and the Traffic, DNS, DHCP and Events tabs fill as lines arrive.

## Limits

- The connector at the site must run this release's code. It updates itself; older connectors still forward the lines at the switch allowance.
- Counts come from what the firewall logs. A rule without logging is invisible, and a busy firewall that logs every allowed connection can exceed the allowance (the Syslog page shows `rate limited`).
- Parsers are tested with sample lines from vendor documentation formats, not yet with every release of each firewall.
