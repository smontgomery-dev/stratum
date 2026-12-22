# Syslog and SNMP traps

Stratum receives syslog and SNMPv3 traps from your network devices and turns them into findings: flapping ports and routing neighbors, err-disabled ports, MAC flaps, hardware and environment faults, failed sign-ins, configuration changes, restarts and unusual log volume. Open **Monitor → Syslog and traps**. Firewalls use the same receivers; see [firewall insight](firewall.md) for traffic, DNS and DHCP from firewall syslog.

## How it flows

```
switch ──syslog UDP 514 / TLS 6514, SNMPv3 traps UDP 162──▶ site connector
site connector ══ existing encrypted hub link (mutual TLS or tunnel channel) ══▶ hub ──▶ database
```

- Devices send only to the **connector at their own site**. The main Stratum install opens **no** syslog or SNMP ports.
- The connector accepts senders inside the site's management ranges only, rate limits each sender (200 messages/s, burst 2000), buffers up to 20,000 messages while the hub is unreachable, and forwards them inside the hub link it already uses. A message leaves the buffer only after the hub has committed it.
- The hub matches each source address to an enrolled device at that connector's site. Messages from other addresses are counted under **Unknown senders** and their text is not kept.
- Stored text is sanitized: control characters removed, passwords, secrets, keys and community strings replaced with `[redacted]`, 1 KiB cap. Viewers see user names masked. Messages are kept `STRATUM_SYSLOG_DAYS` (30) days.
- Parsed transitions also feed the issues dashboard (link down/up, err-disabled, routing neighbors, hardware, MAC flaps) when it is installed.

## Protocols and security

| Listener | Host port | Notes |
|---|---|---|
| Syslog over TLS (RFC 5425) | TCP 6514 | Recommended. TLS 1.2 or 1.3, ECDHE with AES-GCM or ChaCha20 only. The connector creates its own certificate (download it from the Syslog page and import it on devices). Put `cert.pem` and `key.pem` in the connector's `syslog-tls` folder to use your own, and `client-ca.pem` to require device certificates (mutual TLS). |
| Syslog over UDP (RFC 5426) | UDP 514 | For devices without TLS. Unencrypted and unauthenticated: keep it on the management network. |
| Plain syslog over TCP (RFC 6587) | off | Add `tcp` to `CONNECTOR_INTAKE` to enable (container port 5515). |
| SNMPv3 traps | UDP 162 | **authPriv only.** HMAC-SHA-96 or HMAC-SHA-2 (224/256/384/512) authentication and AES-128 privacy. SNMPv1/v2c (community strings), MD5, DES, noAuth and authNoPriv are refused. Informs are not supported; configure traps. |

SNMPv3 details: keys are localized from the secrets with each device's engine ID (RFC 3414 A.2), so you do not configure engine IDs. Every trap's HMAC is checked, and a per-engine record of boots and time refuses replays older than 150 seconds. Set the trap user per site under **SNMPv3 traps** on the Syslog page, or let the switch setup wizard generate it. Secrets are stored encrypted with the installation key, sent to the site's connector inside its encrypted link, and kept only in the connector's memory.

## Setting up a site

1. Install or reinstall the site connector from **Sites → Connectors** (connectors installed before this release need the reinstall to get the listeners). `install.sh` publishes UDP 514, TCP 6514 and UDP 162 on the connector host when they are free; a busy port is left unpublished and the script says so. The values are `INTAKE_UDP_PUBLISH`, `INTAKE_TLS_PUBLISH` and `INTAKE_SNMP_PUBLISH` in the site's `.env`.
   The Windows connector (MSI 0.4.0 and later) listens on UDP 514, TCP 6514 and UDP 162 directly and opens them in Windows Firewall during install. Earlier MSI versions have no listeners; upgrade them. See [host firewall](#host-firewall) for who may send.
2. Enroll the devices in Stratum (syslog is matched by the device's management address). Set each device's logging source interface to that address.
3. Point devices at the connector host. Examples are on the Syslog page under **Example device configuration**; the switch setup wizard generates them per platform. Use severity informational so link and adjacency changes are included.
4. For traps, set the SNMPv3 user for the site in Stratum with the same secrets as the switches.
5. The **Receivers** panel shows each connector's listeners, counts and refusals (for example `SNMP authentication failed`, `outside management ranges`, `rate limited`).

## Host firewall

The installers allow syslog in the connector host's own firewall. They never open it to every address, and the connector still drops senders outside the site's management networks.

**Windows (MSI 0.8.1 and later).** Inbound rules named `Stratum Site Connector (...)` for UDP 514 and 162, TCP 6514 and TCP 6516, for `StratumConnector.exe` only, on every network profile (Windows often files a server's network under Public). MSI 0.4.0 to 0.8.0 added the same rules open to any source.

- Allowed sources: the local subnet, `10.0.0.0/8`, `172.16.0.0/12` and `192.168.0.0/16`. The guided setup and **Save & connect** add site networks outside those ranges and put a deleted rule back. If you add such a network in Stratum later, choose **Save & connect** once in **Connector settings**.
- To choose the sources, install from an administrator prompt: `msiexec /i Stratum-Site-Connector-x64.msi STRATUM_SYSLOG_FROM=LocalSubnet,10.1.0.0/16`. The choice is kept over upgrades and repairs. Edits made directly to the rules are not.
- Uninstalling removes the rules. A Group Policy that ignores local firewall rules, or a block rule, still wins.

**Linux and Raspberry Pi.** `install.sh` runs `site-firewall.sh`. When ufw or firewalld is active it allows UDP 514 (the port in `INTAKE_UDP_PUBLISH`) from the site's management networks. It never installs or turns on a firewall, and says so when neither is active.

- Run `sudo sh /opt/stratum-site/site-firewall.sh apply` after changing the site's networks in Stratum. To choose the senders yourself set `SYSLOG_FROM=10.1.0.0/16,...` (or `none`) in `.env` first, or pass `STRATUM_SYSLOG_FROM` to the installer.
- `sudo sh /opt/stratum-site/site-firewall.sh remove` takes back only the rules it added (listed in `.firewall-rules`). Run it before you delete the folder.
- Docker normally publishes the port ahead of ufw's rules, so ufw is rarely what stops syslog on such a host. The rule matters where Docker does not manage iptables. Allow TCP 6514 and UDP 162 yourself if your firewall blocks them.

## Findings

| Finding | Built from |
|---|---|
| Port flapping | 3 or more link-down messages for one interface within an hour |
| Routing neighbor flapping | 3 or more neighbor-down messages for one peer within an hour |
| Port err-disabled, MAC flapping, duplex mismatch, hardware, spanning tree, failed sign-ins, configuration changed, CPU or memory, duplicate IP, redundancy, device restarted, other errors | The matching messages or traps, grouped by device and interface or peer |
| Unusual log volume | 20 or more warnings in the last hour and at least four times the device's usual hourly rate |

Each finding has a short hint on what to check and a button that opens the matching messages.

## Troubleshooting

- Nothing arrives: open **Receivers** and read the connector's line.
  - **No listeners**: the connector predates intake. Reinstall it.
  - **Could not start: udp**: another program holds UDP 514 on that host.
  - **Refused: outside management ranges**: packets arrive, but the sender is not in the site's management networks. Add its network in **Site settings**.
  - **Received** counts grow but no messages show: see Unknown senders below.
  - **Received nothing yet** with no refusals: packets do not reach the connector. Check the address devices send to, network firewalls on the way and the [host firewall](#host-firewall). On Docker also check that the port is published: `docker compose -f compose.connector.yaml port --protocol udp connector 5514`. The panel cannot see that. If the installer found UDP 514 in use it left `INTAKE_UDP_PUBLISH=127.0.0.1:` in `.env`, and it stays that way until you set `0.0.0.0:514` and run `install.sh` again.
- Messages counted under Unknown senders: enroll that device, or change its logging source interface to its enrolled management address.
- `SNMP wrong auth protocol` or `authentication failed`: the user's authentication protocol or secret differs between the switch and Stratum. `not authPriv` or `v1/v2c refused`: the switch is not using SNMPv3 with privacy.
- Connector logs: `docker compose -f compose.connector.yaml logs connector` shows `syslog.listener.started` or `syslog.listener.failed` events.
