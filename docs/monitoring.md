# Stratum Pulse: issues and top talkers

![Monitoring page in the offline demo](monitoring.png)

**Monitoring** is the first page after sign-in once a device is enrolled (before that, the dashboard shows the first-switch steps). It answers two questions: what did the switches raise, and which clients use the most traffic. Old links to `#/dashboard` still open the dashboard.

## Issues

| Issue | Severity | Raised when | Ends when |
|---|---|---|---|
| Device unreachable | Critical | A poll fails (timeout, TLS, credentials) | The next successful poll |
| Link down | Critical | A port that leads to another switch, router, access point or aggregate goes from up to down. Desk ports going down are normal and are not raised | The port comes up or is shut on purpose |
| Port flapping | Warning | A port changes state 4 times within 30 minutes, or the switch error-disables it for link-flap | 30 minutes without a change |
| Port error-disabled | Critical | The port reports err-disabled (BPDU guard, link-flap, port security…) | The port leaves err-disabled |
| Routing neighbor down | Critical | A BGP, OSPF, OSPFv3, IS-IS, EIGRP, RIP or PIM neighbor that was up is no longer up | The neighbor is up again |
| Routing neighbor flapping | Critical | A neighbor changes state 4 times within 30 minutes | 30 minutes without a change |
| Hardware fault | Critical or warning | Syslog reports a fan, power supply, temperature, module, FPC or transceiver fault | A recovery message for the same part, or 24 hours without a repeat |
| MAC address flapping | Warning | Syslog reports a MAC moving between two ports in one VLAN | 30 minutes without a repeat |
| Damaged frames on a port, Link slower than it should be, Fiber optic weakening | Warning, critical when severe | A cable or transceiver shows signs of failing, see [cable-health.md](cable-health.md) | The port is healthy again, loses its link, or is marked as fixed |

`STRATUM_FLAP_WINDOW` (seconds, default 1800) and `STRATUM_FLAP_CHANGES` (default 4) tune flap detection. Ended issues and the changes behind them are kept for 90 days, or 400 with an external PostgreSQL server ([history.md](history.md)).

### Where issues come from

- **Polls.** Every poll is compared with the previous one of the same device: link states, error-disabled ports, device reachability and, routing neighbor states (on by default, see [routing](routing.md)). This works for every platform and needs no switch configuration, but a flap shorter than the poll interval (120 s by default) can be missed. A routing table that could not be read is treated as unknown, never as "all neighbors down".
- **Syslog.** `syslog_events.py` turns switch messages into the same changes. A change is recorded only when it differs from the last recorded state of that port or neighbor, so a syslog message and the next poll never count the same change twice, and LINK plus LINEPROTO messages count once. Recognized formats: IOS and IOS XE (`LINK`, `LINEPROTO`, `PM-4-ERR_DISABLE`, `BGP-5-ADJCHANGE`, `OSPF-5-ADJCHG`, `SW_MATM-4-MACFLAP_NOTIF`, `PLATFORM_ENV`), NX-OS (`ETHPORT`, `BGP`, `OSPF`, `PLATFORM`), Arista EOS (`LINEPROTO`, `BGP`, `OSPF`, `ETH-4-HOST_FLAPPING`, `ENVMON`), Junos (`SNMP_TRAP_LINK_*`, `RPD_BGP_NEIGHBOR_STATE_CHANGED`, `RPD_OSPF_NBR*`, `CHASSISD`), Dell OS10 (`IFM_OSTATE_*`) and AOS-S (`port N is now on-line/off-line`). Only the interface, peer, state and mnemonic are kept; the raw message is not stored. This module opens no port: the main install accepts device traffic only through Stratum Relays, and the syslog intake (separate branch `claude/syslog-logging`) forwards messages to it.

## Top talkers

The clients that sent and received the most traffic in the last hour or 24 hours, with their current rate, and over 7, 30 or 90 days or a year from the [history](history.md).

- **Wired.** The receive and transmit rate a switch reports for a port is credited to the client learned on it. A port with two to four learned addresses (a phone with a PC behind it) is listed as a shared port. Ports to other switches, routers and access points, aggregates and ports with more addresses are skipped because their traffic belongs to many clients. Today only Catalyst IOS XE 17.12 reports per-port rates; other platforms do not add wired talkers yet.
- **Wireless.** Catalyst 9800 byte counters per associated client (`Cisco-IOS-XE-wireless-client-oper` `traffic-stats` `bytes-rx` and `bytes-tx`, uint64, IOS XE 17.12.1 model), read from the same table the poll already reads for RSSI. Traffic is the difference between two polls; a counter that goes backwards (a reconnect or a roam to another controller) starts again. UniFi's Integration API reports no client traffic.

Download is traffic toward the client, upload is traffic from it. Clients are keyed by an HMAC of the organization and MAC, so one client adds up across switches and access points; identities are stored encrypted and kept for 25 hours. Viewers see shortened MAC addresses and no IP addresses.

## API

- `GET /issues?site=&hours=24` (1, 24 or 168): open issues plus those that ended inside the window, a summary by kind, the flap settings and when syslog last raised an issue.
- `GET /issues/{id}`: the recorded up and down changes behind an issue.
- `GET /talkers?site=&hours=1` (1 or 24): up to 25 clients, totals and the number of reporting devices.

Migration 030 adds `issues`, `issue_changes`, `talker_usage` and `talker_counters`.

## Limits

- Issues and traffic are tested with synthetic samples and messages only, not hardware.
- Hardware faults come only from syslog; no platform's environment (fans, power, temperature) is polled yet.
- Syslog OSPF messages name the router ID, while polls may name the interface address, so the two sources can list one neighbor under two names.
