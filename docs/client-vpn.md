# Client VPN: who is connected

**Network › Client VPN** shows who is connected to the remote access VPN of your firewalls: user, VPN address, public address, computer, VPN client, since when and how much traffic. It also keeps the history, with a chart of connected users over time. Migration 119 adds it. Site-to-site tunnels are on [VPN tunnels](firewall.md).

Stratum only reads. It cannot disconnect a user or change a firewall.

## What each vendor gives

| Firewall | From the poll | From its log (syslog) |
|---|---|---|
| Palo Alto (GlobalProtect) | Every user, with a PAN-OS API key. SNMP alone gives only the number. | GLOBALPROTECT log: gateway connects and logouts |
| FortiGate | SSL VPN users over SNMP. SSL VPN and dial-up IPsec (FortiClient) users with a REST API token that has Read on VPN. | VPN events `tunnel-up`, `tunnel-stats`, `tunnel-down` |
| Cisco ASA, Firepower Threat Defense | Secure Client (AnyConnect) and IPsec users over SNMP (`crasSessionTable`) | 722051, 713228, 113019 |
| Check Point | Connected office mode addresses over SNMP (`raUsersTable`), without user names | Log Exporter, syslog format: Log In and Log Out with the user name |
| WatchGuard Firebox | Nothing: Fireware has no list over SNMP | Mobile VPN sign-ins and sign-outs (3E00-0002, 3E00-0004) |

Poll and log complete each other: one connection is one line, whichever saw it first. A firewall that only sends logs is listed too.

## Set up

The page lists each firewall with what is missing and has these steps under **Set up each firewall**.

**Palo Alto.** Device › Admin Roles: add a role of type Device with only Operational Requests on the XML API tab, nothing on the Web UI and REST API tabs, and Command Line set to None. Device › Administrators: add an administrator with that role for Stratum only, and commit. Get its key with a POST of `type=keygen`, `user` and `password` to `https://<firewall>/api/`. In Stratum open the firewall, **Edit**, and paste the key under PAN-OS API key. After the next poll compare and trust the certificate: the key is not sent before that. The management interface must accept HTTPS from the Stratum Sensor.

**FortiGate.** Nothing for SSL VPN. For IPsec users add a REST API token as in [firewall.md](firewall.md), with Read on VPN in its profile.

**Cisco.** Nothing when SNMP works. If only the number of users appears, send messages 722051, 713228 and 113019 to the Stratum Sensor.

**Check Point.** For names, on the management server: `cp_log_export add name stratum target-server <connector> target-port <port> protocol udp format syslog`.

**WatchGuard.** System › Logging › Syslog Server: send the log to the Stratum Sensor.

## How sessions are kept

- A user missing from a complete list has left. When a firewall does not answer, or its list was cut at 2,000 users, nobody is taken as gone.
- FortiGate over SNMP lists only SSL VPN, so it never ends an IPsec session learned from the log.
- A session without any news for 24 hours ends with "No more news of it", at the time it was last seen.
- "At least" before a time means the user was connected before Stratum first looked.
- "Also connected from" marks a user who is connected from two public addresses at the same moment. That can be a second device or a shared password.
- Ended sessions are kept for 90 days (400 with an external PostgreSQL server). Settings › History changes it.

## Access and security

- Everything stays inside its organization and site. Monitor-only accounts see the numbers but no users or addresses.
- The Palo Alto read is one fixed command, `show global-protect-gateway current-user`. The key goes in a header, never in the URL, and is stored encrypted with the SNMP sign-in.
- User names, VPN addresses and public addresses are stored in plain text in the Stratum database, like the client pages.

## API

- `GET /vpn/clients?site=&state=active|ended|all&q=&firewall=&limit=`
- `GET /vpn/clients/overview?site=&hours=`

`vpn_clients.lookup()` gives other pages the sessions of an address, user or computer.

## Not verified on real equipment

Everything here follows vendor documents and MIBs and was tested with simulated answers. Compare the first list of each firewall with its own monitor page.

Sources: PAN-OS XML API and GlobalProtect log fields (docs.paloaltonetworks.com), CISCO-REMOTE-ACCESS-MONITOR-MIB and the ASA syslog messages guide, FORTINET-FORTIGATE-MIB and the FortiOS REST API, CHECKPOINT-MIB and the Log Exporter guide, and the Fireware log catalog.
