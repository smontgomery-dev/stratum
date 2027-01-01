# Firewall insight from syslog

Point a firewall's syslog at the Stratum Relay and Stratum shows who talks to what, which connections were blocked, DNS lookups, DHCP leases and VPN, sign-in and threat events. Open **Security → Firewall logs**. Migration 055 adds the tables, 129 the details of each event.

## The tabs

| Tab | What it shows |
|---|---|
| Overview | Security events, blocked and allowed connections and data for the window, connections over time, top clients, destinations, applications, ports and rules, most blocked. A tile or name opens the log with that filter |
| Traffic log | Every pair of addresses per ten minutes: allowed or blocked, host names, port, application, rule, connections and data. Search by address, host name, port, application or rule |
| Security events | Intrusions, malware, blocked websites and applications, botnet lookups, scans: severity, threat, from and to, blocked or not, rule. The same threat between the same addresses in one batch of lines is one row with a count |
| VPN | IPsec and SSL VPN messages with tunnel, peer and user |
| Admin and system | Sign-ins to the firewall (failed ones apart), configuration changes, high availability, routing and system messages. A change names the setting and the fields, never the values |
| DNS, DHCP | Looked-up and blocked names, busiest clients, leases |

FortiGate fills every tab. Palo Alto fills all but DNS and DHCP. For ASA, Sophos and Meraki the security and sign-in lines are read in detail where the table below names them. For other makes an event keeps its text, with the severity of the syslog line and the source address when the line has one. Viewers see no user names and cannot search for them; monitor-only access sees the totals but no log.

Allowed websites, applications and lookups are not security events, unless the FortiGate calls them dangerous (the categories Malicious Websites, Phishing and Spam URLs, or a botnet application). The others are in the traffic log and under DNS. When there is no security event, the page says which security profiles of the FortiGate sent logs in that time, and the firewall's card counts their lines. A lookup that the DNS filter answers with its block page counts as blocked. FortiGate statistics lines (`perf-stats`, `tunnel-stats`) are left out.

## How it flows

```
firewall ──syslog UDP 514 / TLS 6514──▶ site connector ══ encrypted hub link ══▶ hub ──▶ counts per 10 minutes
```

- It uses the same receiver as [switch syslog](syslog.md): nothing new listens on Stratum Core, and the Stratum Relay only accepts senders inside the site's management networks.
- The hub sends each Stratum Relay the addresses of its site's firewalls ([settings from the hub](connectors.md#settings-from-the-hub)). The Stratum Relay gives those addresses a larger allowance (2,000 messages a second, burst 20,000, batches of 2,000) than switches, with no restart.
- At the hub, lines from a registered firewall go to the firewall parser; all other lines go to switch syslog as before.
- **What is kept:** connection counts, bytes and how many of them the source sent (where the log says it) per source, destination, protocol, port and action in 10-minute buckets; DNS lookups per client and name; the latest DHCP lease per MAC address (IP, host name); the last rule and application of each count; up to 200 event lines per batch and kind, sanitized like switch syslog (passwords and keys redacted, 512 characters). Raw lines are not stored. Data is kept `STRATUM_FIREWALL_DAYS` days (default 7, or 30 with an external PostgreSQL server); Settings › History changes it.
- Viewers see user names in event lines masked, as on the Syslog page.

## Supported formats

| Firewall | Traffic | DNS | DHCP | Events |
|---|---|---|---|---|
| pfSense, OPNsense (filterlog, IPv4 and IPv6) | yes | Unbound, dnsmasq | ISC dhcpd, Kea, dnsmasq | sshd and VPN lines |
| UniFi Network 9.3 and later (SIEM Server, CEF) | "Blocked by Firewall", with bytes | | | "Threat Detected" |
| UniFi gateways, Linux iptables or nftables | yes (LOG lines) | dnsmasq | dnsmasq | |
| MikroTik RouterOS | yes (`log=yes` rules) | | | |
| Cisco ASA and Firepower (FTD) | 106023, 106100, 302013/14/15/16 with bytes | | | VPN, AAA, 605004/5 sign-in, 111008/10 commands, IPS, threat detection |
| Palo Alto Networks | TRAFFIC | | | THREAT, SYSTEM, CONFIG, GlobalProtect |
| FortiGate | traffic | DNS filter | DHCP events | IPS, antivirus, web filter, application control, DNS botnet, DLP, WAF, anomalies, VPN, sign-in, configuration changes, HA and system |
| WatchGuard Firebox (Fireware) | traffic log, msg_id 3000-xxxx, with bytes when logged | | dhcpd lines | BOVPN / IKE (iked) lines, port and address scans |
| Juniper SRX (RT_FLOW session create, close and deny; structured-data or plain) | yes, with bytes on close | | | |
| Check Point (Log Exporter, syslog format) | yes, with bytes when logged | | | |
| SonicWall | yes | | | |
| Sophos Firewall | yes | | | IPS, antivirus, web filter, ATP, sign-in |
| Cisco Meraki MX | flows | | DHCP leases | security_event (IDS and malware); without syslog also from the Meraki dashboard ([meraki.md](meraki.md)) |

Other firewalls still show their messages counted on the firewall card; open an issue with a sample line (documentation addresses only) to add a format.

## Set up

1. Make sure the site has a Stratum Relay, and the firewall's sending address is inside the site's management networks (add a /32 for it in **Site settings** if needed).
2. In **Security → Firewall logs** choose **Add firewall**, pick the site, name it, enter the address it sends from and its make. The form shows where to set remote syslog on that make.
3. Point the firewall's remote syslog at the Stratum Relay host on UDP 514, or [the port you choose in the form](syslog.md#in-the-console) (or TCP 6514 with TLS, using the certificate from **Syslog and traps**). Turn on logging for the rules you care about; most firewalls do not log allowed traffic by default.
4. The firewall card turns to **Receiving** within a minute, and the tabs fill as lines arrive.

## Limits

- The Stratum Relay at the site must run this release's code. It updates itself; older Stratum Relays still forward the lines at the switch allowance.
- Counts come from what the firewall logs. A rule without logging is invisible, and a busy firewall that logs every allowed connection can exceed the allowance (the Syslog page shows `rate limited`).
- Parsers are tested with sample lines from vendor documentation formats, not yet with every release of each firewall.

# Firewalls polled over SNMP, and VPN tunnels

Add a firewall on **Devices → Add device → Firewall** to read it over SNMP through its Stratum Relay. Stratum sends GET and GETBULK only. SNMPv3 with authentication and AES privacy is the default; SNMPv2c is offered for devices that have nothing else.

| Platform | Identity | Health | VPN tunnels |
|---|---|---|---|
| FortiGate (`fortigate`) | FortiOS release, serial | CPU, memory, disk, sessions, session rate, HA mode | fgVpnTunTable: every phase 1, up or down, phase 2 selectors up, bytes |
| Cisco Secure Firewall ASA (`asa`) and Threat Defense (`ftd`) | release from sysDescr, ENTITY-MIB serial | CPU (1 min), memory pools, connections in use, failover mode and this unit's role, remote access sessions | cikeTunnelTable and cipSecTunnelTable: tunnels that are up, with uptime, bytes and IPsec SA count |
| Palo Alto Networks (`panos`) | PAN-OS release, serial | data-plane CPU, sessions, GlobalProtect users, HA mode and state | `tunnel.N` interfaces, up or down (PAN-OS has no IPsec SA table in SNMP) |
| WatchGuard Firebox (`watchguard`) | Fireware release | CPU (1 min), active connections | wgIpsecTunnelTable: gateways with an SA pair up, bytes, SA count |
| SonicWall (`sonicwall`) | model, serial, SonicOS release (SNWL-COMMON-MIB) | CPU, memory, connections | sonicSAStatTable: active SAs by policy name, with bytes |
| Sophos Firewall (`sophos`) | model, appliance key, SFOS release | memory, disk | sfosIPSecVpnTunnelTable: each switched-on connection, up or down |
| Check Point (`checkpoint`) | svnVersion | CPU, memory, connections (fwNumConn) | tunnelTable: each peer, up when active |
| Juniper SRX (`srx`) | Junos release and model from sysDescr | CPU, memory and flow sessions per SPU | `st0.N` interfaces, up or down |
| MikroTik (`mikrotik`) | RouterOS release, serial | CPU (HOST-RESOURCES) | none |
| pfSense (`pfsense`), OPNsense (`opnsense`) | pfSense release from sysDescr | CPU (HOST-RESOURCES), pf states where the agent publishes BEGEMOT-PF-MIB | none |
| Barracuda CloudGen (`barracuda`) | sysDescr | CPU (HOST-RESOURCES) | none |
| Other firewall (`firewall`) | sysDescr | CPU (HOST-RESOURCES) | none |

Every polled firewall also gets its interfaces with link state, RX/TX rate (the **Traffic** column on **Network → Interfaces**) and its interface addresses (IP-MIB ipAddrTable, shown under **Network**; loopback is left out).

## Routing on firewalls

**Network → Routing** shows a polled firewall's routing table and its BGP and OSPF neighbors, read over SNMP in the same poll (no SSH, no host key to trust, no Configure or console actions). Routes come from IP-FORWARD-MIB inetCidrRouteTable (IPv4 and IPv6), falling back to ipCidrRouteTable and then RFC 1213 ipRouteTable (IPv4 only). Neighbors come from BGP4-MIB bgpPeerTable (state and remote AS) and OSPF-MIB ospfNbrTable (state). Route protocols are named from IANAipRouteProtocol: local is Connected, netmgmt is Static. A neighbor leaving Established or Full opens a neighbor-down issue as it does for switches. The read is capped at 2,000 rows per column and 12 seconds; past that the tables show as Unavailable for that poll. Routing reads follow `STRATUM_ROUTING` like switches.

| Platform | Routes | BGP | OSPF |
| --- | --- | --- | --- |
| FortiGate | REST API with a token; else SNMP (IPv4 only) | REST API with a token; SNMP BGP4-MIB is often empty | REST API with a token; not published over SNMP |
| Cisco ASA / FTD | IP-FORWARD-MIB where the release answers | BGP4-MIB where the release answers | OSPF-MIB where the release answers |
| WatchGuard | MIB-II ipRouteTable where Fireware answers | BGP4-MIB if published | OSPF-MIB if published |
| Palo Alto | Unavailable: PAN-OS publishes only the MIB-II system and interfaces groups over SNMP | Unavailable | Unavailable |

### Add a firewall with one sign-in

**Add device › Firewall**, or **Add firewall** on Firewall logs. Choose the make, type its address and give one sign-in. Stratum reads the firewall, shows every change it would make, and after **Set up and add** does all of it: SNMP, syslog to the site's Stratum Relay, the test, and the entry in Stratum with the name the firewall has.

| Make | What you give | What Stratum sets up |
|---|---|---|
| FortiGate | Admin sign-in, or an [API key](#fortigate-set-up-by-stratum) | An API administrator of its own, SNMP user and agent, SNMP on the interface, a free syslog server, all sessions logged in every policy, and blocking clients if ticked |
| Palo Alto Networks | Admin sign-in or API key | SNMP user and view, SNMP on the management port or the interface's management profile, syslog server, system and configuration logs, log forwarding for traffic and threats, commit |
| Cisco ASA | Admin sign-in, and the enable password if it is another one | SNMP user and hosts, syslog host, level informational, `write memory` |
| Cisco Meraki | API key | [Its own setup](meraki.md) |
| [WatchGuard Firebox](#watchguard-set-up-by-stratum) | Admin sign-in | Its own administrator, SNMP, a policy, syslog, and **Send a log message** in the policies |
| Sophos Firewall | Admin sign-in. Turn on the API first and allow the Stratum Relay's address: Sophos has no way to do that from outside | SNMP user and agent, a local service rule for SNMP, a syslog server with every kind of log, and **Log firewall traffic** in the rules |
| Juniper SRX | Admin sign-in | SNMP user and view, SNMP on the zone or interface, system and security logs, session logs in the policies, commit |
| Check Point | Gaia admin sign-in of the gateway | SNMP user and agent, system logs. The rule for SNMP and the connection logs belong to your management server |
| MikroTik | Admin sign-in | SNMP user, one input rule for SNMP, logs of firewall, DHCP, DNS and system, one mangle rule that logs each new connection, and logging in the rules that block |
| OPNsense | Admin sign-in, or API key and secret | The plugin `os-net-snmp`, SNMP user, a rule for SNMP, a syslog target, and **Log** in the rules |
| pfSense CE 2.7, Plus 23.01 or later | Admin sign-in | The package `net-snmp`, SNMP user, a rule for SNMP, a remote log server, and logging in the rules |
| UniFi gateway | The address and API key of its console | [The UniFi setup](unifi.md), then its syslog server |
| Firepower (FTD), SonicWall, Barracuda, others | An SNMP user you make | By hand, with the steps on the page |

- **The sign-in is used for the setup and not stored.** It is sent only after you compared the certificate or the SSH key. Afterwards Stratum reads with an SNMPv3 user whose passwords it made. An API key given for a FortiGate or a Palo Alto is kept, encrypted, because Stratum reads more with it.
- **Nothing is written before the review**, and the firewall is read again before the first change. If a step fails, or SNMP does not answer, Stratum takes its changes back, says what it could not take back, and does not add the firewall. **Add it anyway** keeps them when only SNMP does not answer. A Palo Alto is added all the same once its commit is done.
- SNMP uses SHA-256 and AES. Where a release refuses SHA-256, Stratum uses SHA-1. OPNsense and pfSense always use SHA-1.
- A commit on a Palo Alto and the plugin on OPNsense or pfSense can take some minutes. Keep the window open until then. If you close it, the firewall may be set up but is not added: add it again. Junos takes the setup back by itself after five minutes unless Stratum confirmed it.
- Stratum refuses, and says why: a Palo Alto run by Panorama, with several virtual systems, or with changes of others waiting for a commit; an ASA with several contexts or a standby unit; an SRX that somebody else is configuring.
- It is not offered while **Port changes** is off under **Settings › Device writes**, or when the organization wants a second administrator to approve changes. **Set up by hand** is always there.
- **Logging in the rules is turned on last.** It never changes what a rule allows or denies. Untick **Log the traffic of the rules** in the review to leave it alone. When a rule refuses it, the rest of the setup stays and the last step names what is left. Taking a setup back does not reach this step, because it runs only after everything else worked. A Palo Alto and an SRX get it in the same commit as the rest.
- What logs already, and where it goes, stays as it is. Syslog servers in use are never replaced without asking.
- **pfSense** has no API. Stratum signs in to its web page and runs fixed scripts on **Diagnostics › Command Prompt**, with pfSense's own functions. It refuses when the SNMP service built into pfSense is on, because that one has no encryption and another system may use it.
- **OPNsense** rules made before 26.1 cannot be changed from outside. The review says how many there are.
- **UniFi**: after the console is added, Stratum enters the Stratum Relay as its syslog server with every kind of log, unless another server is there. Only for a console at the site that is read with an API key, not through Ubiquiti's cloud or a hosted controller. It uses an API of UniFi Network that Ubiquiti does not document.

**Not tried on real firewalls.** Built from the vendors' documentation and tested against simulated ones (`test_firewall_setup.py`). Try a spare firewall of each make first.

### FortiGate: set up by Stratum

With an admin sign-in Stratum makes the API administrator itself: see [above](#add-a-firewall-with-one-sign-in). If you would rather not give one, choose **API key**. Stratum does the rest over the FortiGate's API.

1. Open **How to make one** and paste its commands on the FortiGate's command line, as a super administrator. They create the administrator profile and REST API administrator `stratum`, which may be used only from the site's Stratum Relays, and print the key. The profile cannot manage administrators.
2. Paste the key in Stratum with the address of the FortiGate, and compare its certificate. The key is not sent before that. HTTPS must be allowed on the interface Stratum reaches.
3. Read what Stratum will change, then choose **Set up and add**.

| What | On the FortiGate |
|---|---|
| SNMP | The SNMPv3 user `stratum` (SHA-256, AES, passwords made by Stratum), the SNMP agent on, SNMP allowed on the interface that has the address you gave |
| Logs | The site's Stratum Relay in the first free one of the four syslog servers. Servers in use stay as they are |
| Blocking clients | Nothing changes on the FortiGate. The tick allows [quarantine at this firewall](client-quarantine.md#block-it-at-the-firewall) in Stratum. **Block clients on controllers and firewalls** under **Settings › Device writes** has to be on too; a platform administrator can turn it on from the last step |

- The firewall is read again before the first change. Each change is read back. If one fails, or SNMP does not answer with the new user, Stratum takes its changes back and does not add the firewall. **Add it anyway** keeps them when only SNMP does not answer.
- An SNMP user `stratum` that is already there gets new passwords, which cannot be taken back. The review says so.
- A site without a Stratum Relay gets no logs. The key is then not limited to one address: add a trusted host yourself.
- It is not offered while **Port changes** is off under **Settings › Device writes**, or when the organization wants a second administrator to approve changes. **Set up by hand** asks for the SNMP user and the API key, and shows the syslog commands in its last step.
- With an API key Stratum does not change policies, because the key may only read them. To see allowed traffic, set **Log Allowed Traffic** to **All Sessions** there. With an admin sign-in Stratum does it.
- The key needs **Read/Write** on **System**, **Network** and **Log & Report** only for the setup. The last step has commands that lower them to read. Changing firewall rules, configuring FortiSwitch ports and backing up the configuration need more rights than this profile has: see [firewall-config.md](firewall-config.md), [fortinet.md](fortinet.md) and [config-backups.md](config-backups.md).
- **Not tried on a real FortiGate.** Built from Fortinet's documentation and tested against a simulated one (`test_fortigate_setup.py`). Try it on a spare FortiGate first.

### FortiGate: REST API token

The same token also brings in the FortiSwitches and FortiAPs the FortiGate manages and lets administrators configure FortiSwitch ports. See [fortinet.md](fortinet.md) for the permissions that needs; the steps below cover routing.

On a real FortiGate-60F, SNMP gave the IPv4 table but no OSPF neighbors and an empty BGP peer table. For full routing, give the firewall a read-only REST API token: **Devices → the FortiGate → Edit → FortiOS REST API token**. On the FortiGate create it under **System → Administrators → Create New → REST API Admin** with a read-only administrator profile (read access to Network, Router is enough; [Firewall rules](firewall-rules.md) also needs read access to Firewall) and the Stratum Relay's address as a trusted host. Allow HTTPS administrative access on the interface the Stratum Relay reaches; set the HTTPS port in Edit if it is not 443.

With a token, each poll sends four GET requests (`/api/v2/monitor/router/ipv4`, `ipv6`, `bgp/neighbors`, `ospf/neighbors`) with the token in the Authorization header, never in the URL. The first read reports the FortiGate's certificate fingerprint on the device panel; the token is not sent until an administrator trusts it there (or the certificate chains to `DEVICE_CA`). A refused token, an unreachable API or a monitor the release lacks falls back to the SNMP tables, and the device panel says which. The token is stored encrypted with the SNMP credentials, is never logged, and can be removed in Edit. Health, interfaces and VPN tunnels stay on SNMP.

When SNMP gives no answer, a FortiGate with a token is read over the REST API alone: name, model, serial, version, uptime, CPU, memory, disk, sessions, interfaces, routing, FortiSwitches, FortiAPs, their clients and the client VPN. Its state is then **Partial**, and the panel shows the SNMP problem separately. VPN tunnels and high availability need SNMP. This also needs **System** Read in the token's profile. An untrusted certificate must be trusted first: until then no token is sent.

### WatchGuard: set up by Stratum

**Add device › Firewall › WatchGuard Firebox** needs the sign-in of a Device Administrator, once. Stratum uses it over the Firebox's command line (SSH, TCP 4118), then makes a service account of its own and does not store the sign-in you gave. It changes no other account.

1. Enter the address of a trusted or optional interface and the administrator's user name and password. Compare the SSH key of the Firebox. The password is not sent before that.
2. Read what Stratum will change, then choose **Set up and add**.

| What | On the Firebox |
|---|---|
| Service account | `stratum`, a new Device Administrator with a password made by Stratum |
| SNMP | Version 3 with the user `stratum`, SHA-1, DES and passwords made by Stratum. SHA-1 and DES are the strongest a Firebox offers. It has one SNMP sign-in only, so another system that reads it over SNMP stops working |
| Policy | `Stratum-SNMP`: SNMP to the Firebox from the site's Stratum Relays only |
| Logs | The site's Stratum Relay in the first free one of the three syslog servers. You choose only when all are in use, or when the Firebox does not say which are |
| Policies | **Send a log message** in every policy, after everything else works |

- The Firebox is read again before the first change, and read back after the last. The service account is made last. If a step fails, or SNMP does not answer, Stratum takes back what it did and does not add the firewall. A service account that does not work is disabled, because the command line cannot delete one. The message names what is left, and what the Firebox answered. The former SNMP sign-in, and what a replaced syslog server held, cannot be put back; the review says so. **Add it anyway** keeps the changes when only SNMP does not answer.
- An account `stratum` that is already on the Firebox stays as it is. Stratum then makes `stratum-2`, and so on. One that is left from an earlier try can be deleted under **System › Users and Roles**.
- When a Firebox refuses the syslog command, Stratum asks it with `?` how it wants the command and uses that. If that does not work either, the Firebox is still added. The last step then says what to enter under **System › Logging › Syslog Server**.
- **It must be locally managed.** A Firebox that takes its settings from a WatchGuard Management Server is refused. One managed in WatchGuard Cloud gets its settings from there, and Stratum cannot tell: set it up by hand in WatchGuard Cloud.
- It needs Fireware 12.4 or later, and the policy **WatchGuard** has to allow TCP 4118 from the Stratum Relay. In a FireCluster, use the address of the cluster, not of a member. By default only one Device Administrator can be signed in for changes: sign out elsewhere first.
- WatchGuard documents no syslog port for the command line. With a Stratum Relay on another port than 514, Stratum tries and checks it. If the Firebox takes no port, set it by hand under **System › Logging › Syslog Server**, or move the relay to 514.
- A logon disclaimer on the Firebox is accepted for you.
- It is not offered while **Port changes** is off under **Settings › Device writes**, or when the organization wants a second administrator to approve changes. **Set up by hand** asks for the SNMP user instead.
- [Stratum Flare](flare.md#a-watchguard-firebox) stays a setup by hand.

**Change the passwords later.** On the page of the Firebox, **Access Stratum manages** shows when they were last changed, and **Change it now** gives the administrator and the SNMP user new ones. Only an administrator can do it. Stratum also does it by itself every 15 days; set how often under **Configuration › Device logins** ([service-accounts.md](service-accounts.md)). Stratum keeps the new passwords beside the old ones until it has signed in with them. If the connection breaks in between, the page says so and **Find out** tries both. Nobody is ever shown a password.

Removing the firewall from Stratum deletes the stored passwords, not the administrator `stratum` or the policy `Stratum-SNMP` on the Firebox. Delete those there.

**Hardly tried on a real Firebox.** On an M470 with Fireware 12.12.6 the sign-in, a new account and the SNMP sign-in worked; the syslog command and a change of an account that was already there were refused. So **Change it now** may change only the SNMP passwords; it says what the Firebox answered. Built from WatchGuard's Fireware CLI Reference and tested against a simulated Firebox (`test_watchguard_setup.py`).

### Find out why a firewall does not connect

**Test connection** is in **Add device** and on the page of every firewall, SNMP switch and UPS already added, where it uses the stored sign-in. It takes the path of a poll, out through the Stratum Relay if the site has one, and changes nothing. Each step says what it found:

| Step | What it shows |
|---|---|
| Tested from | The Stratum Relay with its address, or Stratum Core. The firewall must allow this address. If the Stratum Relay is offline, the test says so. |
| Address | Whether anything answers there: SNMP, or TCP 22, 80, 443 and the API port. A firewall may keep all of these closed, so silence is a warning. No path at all is a failure. |
| SNMP | Whether SNMP answers. With SNMPv3 this does not depend on the password. A wrong SNMPv2c community looks like silence. |
| SNMP sign-in | A wrong user, authentication or privacy password, a user that may read nothing, or another make than the one chosen in Stratum. |
| HTTPS API | FortiGate and Palo Alto: whether the port answers and its certificate is trusted. |
| API sign-in | Whether the token or key is accepted. |
| FortiAPs and FortiSwitches | How many the token lists, or the permission its profile lacks. |

SNMPv3 privacy is AES-128, and DES for a WatchGuard Firebox, which has nothing stronger. A user set to AES-256 is refused. When a firewall answers the first questions of a poll and then stops, or is too slow, Stratum keeps what it read and shows **Partial** with the reason.

**No SNMP answer** means the request was sent and nothing came back within 6 seconds. The panel names the Stratum Relay that ran the failed poll with its address, or says that Stratum Core ran it. Allow SNMP from that computer, on the interface that holds the polled address (`append allowaccess snmp` on a FortiGate). To see whether the request arrives, leave `diagnose sniffer packet any 'udp port 161' 4 0 l` running on the FortiGate and choose **Poll now**.

A table the firewall does not publish shows as **Unavailable**; a MIB that answers with nothing configured (bgpLocalAs set with no peers, or ospfAdminStat answered) shows as **None seen**. Palo Alto routing needs the PAN-OS XML API, which Stratum does not use yet.

People connected to the client VPN are on **Network › Client VPN**, see [client-vpn.md](client-vpn.md).

**Network → VPN tunnels** lists every tunnel across the chosen site (or all sites) with its firewall, peer, state, how long it has been up or down, traffic and phase 2 count. ASA, Threat Defense and WatchGuard list only tunnels that are up, so a tunnel Stratum saw before and that is missing from a poll shows as **Down** from that poll on, with the time it was last up. A tunnel down for 14 days is forgotten. When the firewall stops answering, its tunnels stay at their last state and are marked as at last poll. Monitor-only accounts see tunnel state without peer addresses.

Vendor marks on firewall cards, lists and the Add device vendor tiles come from the bundled Simple Icons set (CC0) where it has the vendor (Fortinet, Cisco, Palo Alto Networks, SonicWall, Juniper, Ubiquiti, MikroTik, pfSense, OPNsense, Dell, Linux). WatchGuard, Sophos, Check Point, Barracuda, Arista, HPE Aruba and SONiC are not in a freely licensed set and show a monogram in the brand colour; Cisco Meraki shows the Cisco logo on Meraki green. Logos are trademarks of their owners and identify the product only.

The OIDs were taken from the vendors' MIBs (FORTINET-FORTIGATE-MIB, SNWL-COMMON-MIB, SONICWALL-FIREWALL-IP-STATISTICS-MIB, SFOS-FIREWALL-MIB, CHECKPOINT-MIB, JUNIPER-SRX5000-SPU-MONITORING-MIB, MIKROTIK-MIB, BEGEMOT-PF-MIB, CISCO-IPSEC-FLOW-MONITOR-MIB, CISCO-FIREWALL-MIB, CISCO-REMOTE-ACCESS-MONITOR-MIB, PAN-COMMON-MIB, WATCHGUARD-SYSTEM-STATISTICS-MIB, WATCHGUARD-IPSEC-TUNNEL-MIB) and tested against simulated answers, not yet against each vendor's hardware. A value a firewall does not answer reads as empty, never as an error.
