# Syslog and SNMP traps

Stratum receives syslog and SNMPv3 traps from your network devices and turns them into findings: flapping ports and routing neighbors, err-disabled ports, MAC flaps, hardware and environment faults, failed sign-ins, configuration changes, restarts and unusual log volume. Open **Monitor → Syslog and traps**. Firewalls use the same receivers; see [firewall insight](firewall.md) for traffic, DNS and DHCP from firewall syslog.

## How it flows

```
switch ──syslog UDP 514 / TLS 6514, SNMPv3 traps UDP 162──▶ site connector
site connector ══ existing encrypted hub link (mutual TLS or tunnel channel) ══▶ hub ──▶ database
```

- Devices send only to the **Stratum Sensor at their own site**. The main Stratum install opens **no** syslog or SNMP ports.
- The Stratum Sensor accepts senders inside the site's management ranges only, rate limits each sender (200 messages/s, burst 2000), keeps messages on its disk while the hub is unreachable ([logs during an outage](connectors.md#logs-during-an-outage)), and forwards them inside the hub link it already uses. A message leaves the buffer only after the hub has committed it.
- The hub matches each source address to an enrolled device at that Stratum Sensor's site. Messages from other addresses are counted under **Unknown senders** and their text is not kept.
- Stored text is sanitized: control characters removed, passwords, secrets, keys and community strings replaced with `[redacted]`, 1 KiB cap. Viewers see user names masked. Messages are kept `STRATUM_SYSLOG_DAYS` (30) days; Settings › History changes it.
- Parsed transitions also feed the issues dashboard (link down/up, err-disabled, routing neighbors, hardware, MAC flaps) when it is installed.

## Protocols and security

| Listener | Host port | Notes |
|---|---|---|
| Syslog over TLS (RFC 5425) | TCP 6514 | Recommended. TLS 1.2 or 1.3, ECDHE with AES-GCM or ChaCha20 only. The Stratum Sensor creates its own certificate (download it from the Syslog page and import it on devices). Put `cert.pem` and `key.pem` in the Stratum Sensor's `syslog-tls` folder to use your own, and `client-ca.pem` to require device certificates (mutual TLS). |
| Syslog over UDP (RFC 5426) | UDP 514 | For devices without TLS. Unencrypted and unauthenticated: keep it on the management network. |
| Plain syslog over TCP (RFC 6587) | off | Add `tcp` to `CONNECTOR_INTAKE` to enable (container port 5515). |
| SNMPv3 traps | UDP 162 | **authPriv only.** HMAC-SHA-96 or HMAC-SHA-2 (224/256/384/512) authentication and AES-128 privacy. SNMPv1/v2c (community strings), MD5, DES, noAuth and authNoPriv are refused. Informs are not supported; configure traps. |

SNMPv3 details: keys are localized from the secrets with each device's engine ID (RFC 3414 A.2), so you do not configure engine IDs. Every trap's HMAC is checked, and a per-engine record of boots and time refuses replays older than 150 seconds. Set the trap user per site under **SNMPv3 traps** on the Syslog page, or let the switch setup wizard generate it. Secrets are stored encrypted with the installation key and stay on the server: the Stratum Sensor passes a trap on as it came, and the server checks and reads it.

## Setting up a site

1. Install or reinstall the Stratum Sensor from **Sites → Stratum Sensors** (Stratum Sensors installed before this release need the reinstall to get the listeners). `install.sh` publishes UDP 514, TCP 6514 and UDP 162 on the Stratum Sensor host when they are free; a busy port is left unpublished and [reported](#another-port-when-514-or-162-is-taken). The values are `INTAKE_UDP_PUBLISH`, `INTAKE_TLS_PUBLISH` and `INTAKE_SNMP_PUBLISH` in the site's `.env`.
   The Windows Stratum Sensor (MSI 0.4.0 and later) listens on UDP 514, TCP 6514 and UDP 162 directly and opens them in Windows Firewall during install. Earlier MSI versions have no listeners; upgrade them. See [host firewall](#host-firewall) for who may send.
2. Enroll the devices in Stratum (syslog is matched by the device's management address). Set each device's logging source interface to that address.
3. Point devices at the Stratum Sensor host. Examples are on the Syslog page under **Example device configuration**; the switch setup wizard generates them per platform. Use severity informational so link and adjacency changes are included.
4. For traps, set the SNMPv3 user for the site in Stratum with the same secrets as the switches.
5. The **Receivers** panel shows each Stratum Sensor's listeners, counts and refusals (for example `SNMP authentication failed`, `outside management ranges`, `rate limited`).

## Host firewall

The installers allow syslog in the Stratum Sensor host's own firewall. They never open it to every address, and the Stratum Sensor still drops senders outside the site's management networks.

**Windows (MSI 0.9.0 and later).** Inbound rules named `Stratum Site Connector (...)` for the syslog and trap ports (UDP 514 and 162 unless [changed](#another-port-when-514-or-162-is-taken)), TCP 6514 and TCP 6516, for `StratumConnector.exe` only, on every network profile (Windows often files a server's network under Public). MSI 0.4.0 to 0.8.0 added the same rules open to any source.

- Allowed sources: the local subnet, `10.0.0.0/8`, `172.16.0.0/12` and `192.168.0.0/16`. The guided setup and **Save & connect** add site networks outside those ranges and put a deleted rule back. If you add such a network in Stratum later, choose **Save & connect** once in **Stratum Sensor settings**.
- To choose the sources, install from an administrator prompt: `msiexec /i Stratum-Site-Connector-x64.msi STRATUM_SYSLOG_FROM=LocalSubnet,10.1.0.0/16`. The choice is kept over upgrades and repairs. Edits made directly to the rules are not.
- Uninstalling removes the rules. A Group Policy that ignores local firewall rules, or a block rule, still wins.

**Linux and Raspberry Pi.** `install.sh` runs `site-firewall.sh`. When ufw or firewalld is active it allows UDP 514 (the port in `INTAKE_UDP_PUBLISH`) from the site's management networks. It never installs or turns on a firewall, and says so when neither is active.

- Run `sudo sh /opt/stratum-site/site-firewall.sh apply` after changing the site's networks in Stratum. To choose the senders yourself set `SYSLOG_FROM=10.1.0.0/16,...` (or `none`) in `.env` first, or pass `STRATUM_SYSLOG_FROM` to the installer.
- `sudo sh /opt/stratum-site/site-firewall.sh remove` takes back only the rules it added (listed in `.firewall-rules`). Run it before you delete the folder.
- Docker normally publishes the port ahead of ufw's rules, so ufw is rarely what stops syslog on such a host. The rule matters where Docker does not manage iptables. Allow TCP 6514 and UDP 162 yourself if your firewall blocks them.

## Another port when 514 or 162 is taken

Only one program on a computer can receive on a UDP port. If another one holds UDP 514 (a network monitor, a syslog server, a firewall vendor's agent), the Stratum Sensor opens its other listeners and tries 514 again every minute. **Receivers** shows `UDP 514 is in use by <program>`. The Stratum Sensor never stops the other program and never changes port by itself, because the devices must send to the new port too.

### In the console

The port belongs to the Stratum Sensor: every device that sends to it uses the same one.

- **Firewall logs → Add firewall** (and **Syslog setup** on an added firewall, and **Add device → Firewall**): the syslog port is part of the syslog step. The firewall commands below it use the port you choose. Do not enter them before the page says the Stratum Sensor is ready.
- **Syslog and traps → Receivers → Change ports**, or **Sites → Stratum Sensors → Ports**: syslog and trap ports of one Stratum Sensor.

Only an administrator who may change Stratum Sensors can save it. Organization and site administrators see the port. The page names the devices that sent to the old port in the last 7 days, and afterwards the ones not heard from since. Update those devices: nothing is changed on them.

| Shown | Meaning |
|---|---|
| Waiting for the Stratum Sensor | Saved, not confirmed yet. Usually under a minute |
| Port not available | Another program holds the new port. The Stratum Sensor names it, keeps the old port open and tries again every minute |
| Offline | Applied when the Stratum Sensor is back |
| Stratum Sensor too old | Update the Stratum Sensor first |
| Blocked by Windows Firewall, or change needed on the host | The page shows the one command to run on that computer |

The Stratum Sensor changes the port without a restart. It opens the new port before it closes the old one.

Which setting wins: the console, then `CONNECTOR_INTAKE_PORTS` in the service's environment, then the Windows app or installer, then 514 and 162. The console holds nothing until someone saves a port there, so updating Stratum never moves a Stratum Sensor that was installed on 5514. **Use the Stratum Sensor's own setting** clears it again.

Windows Firewall: the Stratum Sensor's service cannot change firewall rules and is not given that right. From MSI 0.9.1 the installer opens UDP 5140, 5162, 5514, 10162 and 10514 for the Stratum Sensor as well, to the same senders, so the console can use those directly. Any other port needs the command that the page shows.

Docker: a container cannot publish another host port. The page shows the `install.sh` command for that host and does not call the port ready until the Stratum Sensor was started with it.

### On the Stratum Sensor's computer

**Windows (MSI 0.9.0 and later).**

- The guided setup and **Save & connect** name the program and offer a free port: 5514 for syslog, 5162 for traps. Or open **Stratum Site Connector** from Start and change **Syslog and SNMP trap ports (UDP)**. Windows Firewall follows.
- Silent install, from an administrator prompt: `msiexec /i Stratum-Site-Connector-x64.msi /qn STRATUM_SYSLOG_PORT=5514 STRATUM_TRAP_PORT=5162`. Without these properties a silent install keeps the ports it had (514 and 162 at first), and a conflict is written to the Windows Application log.
- The ports are kept over upgrades and repairs (registry, `HKLM\SOFTWARE\Stratum\Site Connector`). `CONNECTOR_INTAKE_PORTS` in the service's environment overrides them, but the firewall rule does not follow it. An upgrade removes that variable. To keep its ports, update the Stratum server first and let the Stratum Sensor take the new version, then run MSI 0.9.1 or later: the Stratum Sensor saves the ports in its folder and the new version uses them.

**Linux and Raspberry Pi.** `install.sh` leaves a taken port unpublished, says which program holds it and offers 5514 or 5162 when run in a terminal. To choose the port: `sudo STRATUM_SYSLOG_PORT=5514 STRATUM_TRAP_PORT=5162 sh /opt/stratum-site/install.sh`. The ufw or firewalld rule follows. After freeing the port run `install.sh` again: it opens the port then, not before.

Any port from 1 to 65535 works except 6514 and 6516, which the Stratum Sensor uses.

**FortiGate.** Set the same port on the FortiGate. `10.0.0.5` stands for the Stratum Sensor's address:

```
config log syslogd setting
    set status enable
    set server "10.0.0.5"
    set mode udp
    set port 5514
end
```

FortiOS has four syslog servers: `syslogd`, `syslogd2`, `syslogd3` and `syslogd4`. If the first already serves another program, use a free one for Stratum. `diagnose log test` sends sample messages. The FortiGate's sending address (`set source-ip` if you need to fix it) must be inside the site's management networks.

Configuration that Stratum generates (Switch setup, NTP and syslog, removal commands, the examples on the Syslog page and the firewall steps) uses the Stratum Sensor's ports. NX-OS needs 9.3(3) and OS10 needs 10.5.0 or later for another syslog port.

## Findings

| Finding | Built from |
|---|---|
| Port flapping | 3 or more link-down messages for one interface within an hour |
| Routing neighbor flapping | 3 or more neighbor-down messages for one peer within an hour |
| Port err-disabled, MAC flapping, duplex mismatch, hardware, spanning tree, failed sign-ins, configuration changed, CPU or memory, duplicate IP, redundancy, device restarted, other errors | The matching messages or traps, grouped by device and interface or peer |
| Unusual log volume | 20 or more warnings in the last hour and at least four times the device's usual hourly rate |

Each finding has a short hint on what to check and a button that opens the matching messages.

## Troubleshooting

- Nothing arrives: open **Receivers** and choose **What it receives** on the Stratum Sensor: it shows per port who sends, what is refused and why ([connectors.md](connectors.md#what-a-stratum-sensor-receives)). Then read the Stratum Sensor's line.
  - **No listeners**: the Stratum Sensor predates intake. Reinstall it.
  - **UDP 514 is in use by ...**, or **Could not start: udp** from an older Stratum Sensor: another program holds the port on that host. Free it or use [another port](#another-port-when-514-or-162-is-taken).
  - **Refused: outside management ranges**: packets arrive, but the sender is not in the site's management networks. Add its network in **Site settings**.
  - **Received** counts grow but no messages show: see Unknown senders below.
  - **Received nothing yet** with no refusals: packets do not reach the Stratum Sensor. Check the address devices send to, network firewalls on the way and the [host firewall](#host-firewall). A Docker Stratum Sensor older than this release shows its port as listening even when the host does not publish it: run `install.sh` again.
- Messages counted under Unknown senders: enroll that device, or change its logging source interface to its enrolled management address.
- `SNMP wrong auth protocol` or `authentication failed`: the user's authentication protocol or secret differs between the switch and Stratum. `not authPriv` or `v1/v2c refused`: the switch is not using SNMPv3 with privacy.
- Stratum Sensor logs: `docker compose -f compose.connector.yaml logs connector` shows `syslog.listener.started` or `syslog.listener.failed` events.
