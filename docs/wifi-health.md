# Wi-Fi health

**Wireless › Wi-Fi health** says why a client's Wi-Fi is bad and what to do about it. It lists every wireless client as poor, fair or good, with the most likely cause, and the causes that several clients share with the access points where they are. Choose a client for the full answer. The same card is in a client's profile (**Network › Clients**) and in its signal and roaming panel.

It reads what the controllers already report with each poll. It never contacts a client, changes nothing on a controller and stores nothing new, so there is no migration. Read access to client details is enough. Viewers see shortened MAC addresses, and monitor-only access does not see the page.

## The causes and their limits

| Cause | Poor | Fair | Read from |
|---|---|---|---|
| Weak signal | under -75 dBm | -75 to -68 dBm, or half of the last hour under -75 | The client's signal at its access point |
| Stays on an access point that is too far away | the same limits, after a drop of 15 dB from -67 dBm or better on the same access point within an hour | | The signal history |
| Noise covers the signal | under 10 dB over the noise | under 20 dB | Signal and noise. Named only when the noise is above -85 dBm or the signal itself is good, because a weak signal alone also lowers this figure |
| Crowded channel | 70% in use | 50% | The radio. On a Catalyst 9800 also who uses it and a quieter channel from its own scan |
| Too many clients on one radio | 50 | 30 | Clients on the same radio |
| Many frames are lost on the air | 40% sent again | 20%, or 30% as the average of the whole radio | The client's counters since it joined (at least 500 frames), else the radio's |
| Slow roaming | a move took 2 seconds | half a second | The controller's own history of the last day. A first connection does not count |
| Jumps between access points | | 6 moves in an hour between 3 access points or fewer | The controller's history, else the polls |
| Keeps losing the connection | | joined the same access point again 4 times in an hour | The controller's history |
| No IP address | an address the client made up (169.254) | none seen for 3 polls while other clients of the controller have one | The controller's client list |
| The access point's cable is slow | | under 1 Gbps | The access point's wired port |

Two hints never lower the verdict: the client uses 2.4 GHz while others on the same network use a faster band, and the access point restarted within the hour.

The signal limits are those of the Clients list. 20 dB over the noise for data (25 dB for calls) follows [Cisco Meraki's guide](https://documentation.meraki.com/MR/Wi-Fi_Basics_and_Best_Practices/Signal-to-Noise_Ratio_(SNR)_and_Wireless_Signal_Strength). The other limits are working values of this project, constants at the top of `wifi_health.py`.

## What each controller reports

A reading that is missing shows as **Not reported** with the reason. It is never guessed, and a client without a signal reading has no verdict unless another reading shows a problem.

| Reading | Catalyst 9800 | UniFi | FortiGate (FortiAP) | Aruba controller |
|---|---|---|---|---|
| Signal, noise | Yes | With an API key that the older reads accept (`stat/sta`) | Yes | No |
| Channel use | Yes, with who uses it | Same (`stat/device`) | Yes | No |
| Frames sent again | Yes | Per client, else per radio | Yes | No |
| Clients on the radio | Yes | Same as signal | Yes | No |
| Time a move takes | Yes | No | No | No |
| Moves in the last hour | Yes | From the polls | From the polls | No |
| IP address | Yes | Yes | Yes | No |
| Access point's cable speed | Yes | No, see the switch port | Some models | No |

Aruba controllers give Stratum access points and SSIDs but no single clients, so the page says so instead of listing them. Meraki access points are not read. Moves counted from polls miss any that happen between two polls.

## For developers

- `wifi_health.judge` is a plain function: one client's readings in, verdict, findings and checks out. `listing` and `client` collect the readings.
- `GET /wireless/health?site=` and `GET /devices/{id}/clients/{client}/health`.
- `wireless.quality` holds the optional per-client readings: `snr`, `retries_pct`, `rate_mbps`, `streams`, `since`. A roaming event may carry `ms` and `how`. All are optional in `remote_results.py`, so an older site connector keeps working and its clients show fewer readings.
- Field names come from Cisco's published YANG models (17.3 to 17.15) and, for FortiGate and UniFi's older reads, from open source clients of those APIs. None was read from a real controller yet.
