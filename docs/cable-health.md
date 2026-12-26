# Cables and optics

**Troubleshooting › Cables and optics** lists ports whose cable, transceiver or fiber is likely to fail, with the reason and what to do. The same problems are issues in Monitoring and on the NOC dashboard, and end by themselves when the port is healthy again. Everything is read only.

Click a port for its history: damaged frames and received light per day for 90 days and per hour for 48 hours.

## When a port is listed

| Problem | Listed when | Severity |
|---|---|---|
| Damaged frames (`cable_errors`) | At least 100 damaged frames in 24 hours, with 10 or more in each of at least 3 hours. Plugging a cable damages frames once, a bad cable keeps doing it. The text says so when the count is more than twice the average of the 7 days before. | Warning, critical from 10,000 |
| Wrong speed (`link_slow`) | Half duplex. A link to another switch, router or access point at 100 Mb/s or less for an hour. A port that ran faster in the last 30 days: after 1 hour on such a link, after 3 days on other ports, since a sleeping computer slows its port down every night. | Warning |
| Weak or bad light (`optic_weak`) | Received light under the warning level the transceiver states, in two readings in a row. Received light over, or sent light under, the alarm level. Temperature over the alarm level. | Warning, critical under the low alarm level |
| Weakening light (`optic_weak`) | The last 3 days are 2 dB or more under the port's own normal level (the middle value of at least 5 days that are over a week old). Or light that fell by at least 1 dB and reaches the warning level within 90 days at the pace of the last 30 days. | Warning |

- Only ports with a link are judged. A lane under -30 dBm counts as unused.
- Aggregates (port-channels, LAGs) are judged by their member ports.
- After 30 days, a lower speed counts as normal.
- The date a fiber reaches its limit is an estimate from a straight line. Light can also fail at once.

**Mark as fixed** (administrators) is for a replaced cable or transceiver, and for a port that is fine as it is. Older readings of the port no longer count and its present speed and light become its normal level. If the problem is still there, it shows again. The audit log keeps who did it.

## What each platform reports

Port speeds come with every poll. Damaged frames, duplex and light are read beside a poll about every 15 minutes, from the server or the Stratum Sensor, and take at most 8 seconds more over HTTPS. Over SSH and SNMP they use the time the poll leaves.

| Platform | Damaged frames | Duplex | Light levels | Limits of the transceiver |
|---|---|---|---|---|
| Cisco IOS XE (RESTCONF) | Yes | Yes | Yes | Not reported: only weakening light is seen |
| Cisco IOS (SSH) | Yes | No | Yes | Yes |
| Cisco NX-OS | Yes | Yes | Yes | Yes |
| Arista EOS | Yes | Yes | Yes | Yes |
| Juniper Junos | Yes | Yes | Yes | Yes |
| SONiC | Yes | If reported | No | No |
| Dell OS10 | All input errors | No | No | No |
| Switches over SNMP | Yes | Yes | No | No |
| Aruba, Cisco Business, UniFi, Meraki, FortiSwitch, firewalls | No | No | No | No |

Every platform that reports port speeds is checked for a wrong speed. Where a device does not count damaged frames apart, all input errors are used and the page says "input errors". Transmit errors are left out: on Catalyst switches they mean a full buffer, not a bad cable. Transceivers without diagnostics (DOM) and copper ports have no light levels.

The first count of errors needs two readings. Weakening light needs about two weeks of history.

## For developers

- `drivers.LinkMonitor`, `ClassicCatalyst.links` and `SnmpSwitch.links` read. `drivers.observe` adds `_links` to a poll result; `remote_results.Link` checks what a Stratum Sensor sends.
- `link_health.py`: `poll` runs from `poll.store_sample`, `judge` holds the rules, the constants at the top hold the numbers. `cables.js` is the page.
- Migration 127: `link_state` (last reading and problems per device), `link_history` (per hour and day, kept as long as the hourly and daily history in [history.md](history.md)), `link_resets`.
- API: `GET /links?site=`, `GET /devices/{id}/links?port=`, `POST /devices/{id}/links/fixed`.
- Tests: `test_link_health.py`, with invented answers in the documented formats. Not yet read from a real switch; use Administration › Device testing for the first one of each platform.
